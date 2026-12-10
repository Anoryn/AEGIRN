use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::{Receiver, Sender};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};
use usp_app_common::{USPError, USPResult};
use usp_event_model::UnifiedEvent;

use crate::config::PipelineConfig;
use crate::backpressure::DropAudit;
use crate::health::{PipelineHealth, PipelineState};
use crate::queue::{ConsumeOutcome, EventProducer, EventSink, QueueFullPolicy};

/// 流水线启动结果。
#[derive(Debug)]
pub struct PipelineResult {
    pub producer: EventProducer,
}

/// 流水线管理器：负责生命周期、消费者任务与异常恢复。
pub struct PipelineManager {
    config: PipelineConfig,
    tx: Option<Sender<UnifiedEvent>>,
    rx: Option<Receiver<UnifiedEvent>>,
    state: Arc<PipelineState>,
    sink: Arc<dyn EventSink>,
    consumer_handles: Vec<JoinHandle<()>>,
    running: bool,
}

impl PipelineManager {
    pub fn new(config: PipelineConfig, sink: Arc<dyn EventSink>) -> USPResult<Self> {
        config.validate()?;
        let (tx, rx) = tokio::sync::mpsc::channel(config.queue_capacity);
        Ok(Self {
            config,
            tx: Some(tx),
            rx: Some(rx),
            state: Arc::new(PipelineState::default()),
            sink,
            consumer_handles: Vec::new(),
            running: false,
        })
    }

    /// 启动流水线，返回生产者句柄。
    pub async fn start(&mut self) -> USPResult<PipelineResult> {
        if self.running {
            return Err(USPError::Pipeline("pipeline already started".to_string()));
        }
        let tx = self
            .tx
            .clone()
            .ok_or_else(|| USPError::Pipeline("pipeline already started".to_string()))?;
        let rx = self
            .rx
            .take()
            .ok_or_else(|| USPError::Pipeline("pipeline already started".to_string()))?;

        let producer = EventProducer::new(
            tx.clone(),
            self.config.queue_capacity,
            self.state.clone(),
            QueueFullPolicy::Reject,
            Arc::new(self.config.backpressure.clone()),
            Arc::new(DropAudit::new(self.config.backpressure.audit_capacity)),
        );

        let shared_rx = Arc::new(tokio::sync::Mutex::new(rx));

        for i in 0..self.config.consumer_count {
            let rx = shared_rx.clone();
            let sink = self.sink.clone();
            let state = self.state.clone();
            let config = self.config.clone();
            let handle = tokio::spawn(async move {
                consumer_loop(i, rx, sink, state, config).await;
            });
            self.consumer_handles.push(handle);
        }

        self.running = true;
        info!(
            consumer_count = self.config.consumer_count,
            capacity = self.config.queue_capacity,
            sink = self.sink.name(),
            "pipeline started"
        );
        Ok(PipelineResult { producer })
    }

    /// 优雅关闭：停止接收新事件，等待队列处理完成（带超时）。
    pub async fn shutdown(&mut self) -> USPResult<()> {
        if !self.running {
            return Ok(());
        }
        self.running = false;

        let timeout = Duration::from_millis(self.config.shutdown_timeout_ms);
        let handles: Vec<JoinHandle<()>> = self.consumer_handles.drain(..).collect();
        let shutdown_future = async {
            for handle in handles {
                let _ = handle.await;
            }
        };

        match tokio::time::timeout(timeout, shutdown_future).await {
            Ok(()) => info!("pipeline shut down gracefully"),
            Err(_) => {
                warn!("pipeline shutdown timed out; aborting consumers");
            }
        }
        Ok(())
    }

    pub fn health(&self) -> PipelineHealth {
        self.state.snapshot(self.config.queue_capacity, &self.config.backpressure)
    }

    pub fn is_running(&self) -> bool {
        self.running
    }
}

async fn consumer_loop(
    _index: usize,
    rx: Arc<tokio::sync::Mutex<Receiver<UnifiedEvent>>>,
    sink: Arc<dyn EventSink>,
    state: Arc<PipelineState>,
    config: PipelineConfig,
) {
    let mut consecutive_failures = 0u32;

    loop {
        let event = {
            let mut guard = rx.lock().await;
            guard.recv().await
        };
        let event: UnifiedEvent = match event {
            Some(event) => event,
            None => break,
        };
        state
            .queue_len
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);

        match sink.consume(event).await {
            Ok(ConsumeOutcome::Success) => {
                consecutive_failures = 0;
                state
                    .consumed
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            Ok(ConsumeOutcome::Failure) | Err(_) => {
                consecutive_failures += 1;
                state
                    .consumer_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if consecutive_failures >= config.max_consecutive_failures {
                    error!(
                        consumer = sink.name(),
                        failures = consecutive_failures,
                        "consumer reached max consecutive failures, backing off"
                    );
                    state
                        .consumer_restarts
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(config.consumer_restart_backoff_ms))
                        .await;
                    consecutive_failures = 0;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue::ConsumeOutcome;
    use async_trait::async_trait;
    use chrono::Utc;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use usp_app_common::{DeviceId, USPResult};
    use usp_event_model::{EventType, Severity};

    struct CountingSink {
        count: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl EventSink for CountingSink {
        async fn consume(&self, _event: UnifiedEvent) -> USPResult<ConsumeOutcome> {
            self.count.fetch_add(1, SeqCst);
            Ok(ConsumeOutcome::Success)
        }
        fn name(&self) -> &'static str {
            "counting-sink"
        }
    }

    fn make_event() -> UnifiedEvent {
        UnifiedEvent::new(
            DeviceId::new(),
            EventType::System,
            Utc::now(),
            "test",
            Severity::Info,
            serde_json::json!({}),
        )
    }

    #[tokio::test]
    async fn single_event_flows_through_pipeline() {
        let count = Arc::new(AtomicUsize::new(0));
        let sink = Arc::new(CountingSink { count: count.clone() });
        let config = PipelineConfig {
            queue_capacity: 100,
            consumer_count: 1,
            ..Default::default()
        };
        let mut manager = PipelineManager::new(config, sink).unwrap();
        let result = manager.start().await.unwrap();

        assert!(result.producer.send(make_event()).await.is_accepted());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(count.load(SeqCst), 1);
        manager.shutdown().await.unwrap();
        assert!(!manager.is_running());
    }

    #[tokio::test]
    async fn multiple_consumers_process_all_events() {
        let count = Arc::new(AtomicUsize::new(0));
        let sink = Arc::new(CountingSink { count: count.clone() });
        let config = PipelineConfig {
            queue_capacity: 1000,
            consumer_count: 4,
            ..Default::default()
        };
        let mut manager = PipelineManager::new(config, sink).unwrap();
        let result = manager.start().await.unwrap();

        for _ in 0..200 {
            assert!(result.producer.send(make_event()).await.is_accepted());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(count.load(SeqCst), 200);
        manager.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn double_start_is_rejected() {
        let sink = Arc::new(CountingSink {
            count: Arc::new(AtomicUsize::new(0)),
        });
        let mut manager = PipelineManager::new(PipelineConfig::default(), sink).unwrap();
        manager.start().await.unwrap();
        assert!(manager.start().await.is_err());
        manager.shutdown().await.unwrap();
    }
}
