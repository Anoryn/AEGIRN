use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::{Receiver, Sender};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};
use aegirn_app_common::{AEGIRNError, AEGIRNResult};

use crate::backpressure::DropAudit;
use crate::config::PipelineConfig;
use crate::health::{PipelineHealth, PipelineState};
use crate::queue::{ConsumeOutcome, EventProducer, EventSink, QueueFullPolicy, QueuedEvent};

/// 流水线启动结果。
#[derive(Debug)]
pub struct PipelineResult {
    pub producer: EventProducer,
}

/// 流水线管理器：负责生命周期、消费者任务与异常恢复。
pub struct PipelineManager {
    config: PipelineConfig,
    tx: Option<Sender<QueuedEvent>>,
    rx: Option<Receiver<QueuedEvent>>,
    state: Arc<PipelineState>,
    sink: Arc<dyn EventSink>,
    consumer_handles: Vec<JoinHandle<()>>,
    running: bool,
    close: tokio::sync::watch::Sender<bool>,
}

impl PipelineManager {
    pub fn new(config: PipelineConfig, sink: Arc<dyn EventSink>) -> AEGIRNResult<Self> {
        config.validate()?;
        let (tx, rx) = tokio::sync::mpsc::channel(config.queue_capacity);
        let (close, _) = tokio::sync::watch::channel(false);
        Ok(Self {
            config,
            tx: Some(tx),
            rx: Some(rx),
            state: Arc::new(PipelineState::default()),
            sink,
            consumer_handles: Vec::new(),
            running: false,
            close,
        })
    }

    /// 启动流水线，返回生产者句柄。
    pub async fn start(&mut self) -> AEGIRNResult<PipelineResult> {
        if self.running {
            return Err(AEGIRNError::Pipeline("pipeline already started".to_string()));
        }
        let tx = self
            .tx
            .clone()
            .ok_or_else(|| AEGIRNError::Pipeline("pipeline already started".to_string()))?;
        let rx = self
            .rx
            .take()
            .ok_or_else(|| AEGIRNError::Pipeline("pipeline already started".to_string()))?;

        let producer = EventProducer::new(
            tx.clone(),
            self.config.queue_capacity,
            self.state.clone(),
            QueueFullPolicy::Reject,
            Arc::new(self.config.backpressure.clone()),
            Arc::new(DropAudit::new(self.config.backpressure.audit_capacity)),
        );

        let shared_rx = Arc::new(tokio::sync::Mutex::new(rx));
        self.state
            .consumers_configured
            .store(self.config.consumer_count as u64, Relaxed);

        for i in 0..self.config.consumer_count {
            let rx = shared_rx.clone();
            let sink = self.sink.clone();
            let state = self.state.clone();
            let config = self.config.clone();
            let close = self.close.subscribe();
            let handle = tokio::spawn(async move {
                consumer_loop(i, rx, sink, state, config, close).await;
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
    pub async fn shutdown(&mut self) -> AEGIRNResult<()> {
        if !self.running {
            return Ok(());
        }
        self.running = false;

        let timeout = Duration::from_millis(self.config.shutdown_timeout_ms);
        self.close.send_replace(true);
        self.tx.take();
        let mut handles = std::mem::take(&mut self.consumer_handles);
        if tokio::time::timeout(timeout, async {
            for handle in &mut handles {
                if let Err(error) = handle.await {
                    warn!(%error, "pipeline consumer exited unexpectedly");
                }
            }
        })
        .await
        .is_err()
        {
            for handle in &handles {
                handle.abort();
            }
            warn!("pipeline shutdown timed out; aborting consumers");
            return Err(AEGIRNError::Pipeline("pipeline drain timed out".to_string()));
        }
        info!("pipeline shut down gracefully");
        Ok(())
    }

    pub fn health(&self) -> PipelineHealth {
        self.state
            .snapshot(self.config.queue_capacity, &self.config.backpressure)
    }

    pub fn state(&self) -> Arc<PipelineState> {
        self.state.clone()
    }

    pub fn is_running(&self) -> bool {
        self.running
    }
}

async fn consumer_loop(
    _index: usize,
    rx: Arc<tokio::sync::Mutex<Receiver<QueuedEvent>>>,
    sink: Arc<dyn EventSink>,
    state: Arc<PipelineState>,
    config: PipelineConfig,
    mut close: tokio::sync::watch::Receiver<bool>,
) {
    let _alive = ConsumerGuard::enter(&state.consumers_alive);
    let mut consecutive_failures = 0u32;

    loop {
        let event = {
            let mut guard = rx.lock().await;
            if *close.borrow() {
                guard.close();
                guard.recv().await
            } else {
                tokio::select! {
                    _ = close.changed() => {
                        guard.close();
                        guard.recv().await
                    }
                    event = guard.recv() => event,
                }
            }
        };
        let event: QueuedEvent = match event {
            Some(event) => event,
            None => break,
        };
        state
            .queue_len
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);

        state.watermark.observe(
            || state.utilization(config.queue_capacity),
            &config.backpressure,
        );
        let result = {
            let _busy = ConsumerGuard::enter(&state.consumers_busy);
            sink.consume_received(event.event, event.received_at).await
        };
        match result {
            Ok(ConsumeOutcome::Success) => {
                consecutive_failures = 0;
                state
                    .consumed
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            Ok(ConsumeOutcome::Failure) | Err(_) => {
                consecutive_failures += 1;
                state.record_error();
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
                    let _backoff = ConsumerGuard::enter(&state.consumers_backing_off);
                    tokio::time::sleep(Duration::from_millis(config.consumer_restart_backoff_ms))
                        .await;
                    consecutive_failures = 0;
                }
            }
        }
    }
}

struct ConsumerGuard<'a>(&'a AtomicU64);

impl<'a> ConsumerGuard<'a> {
    fn enter(counter: &'a AtomicU64) -> Self {
        counter.fetch_add(1, Relaxed);
        Self(counter)
    }
}

impl Drop for ConsumerGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue::ConsumeOutcome;
    use async_trait::async_trait;
    use chrono::Utc;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use aegirn_app_common::{DeviceId, AEGIRNResult};
    use aegirn_event_model::{EventType, Severity, UnifiedEvent};

    struct CountingSink {
        count: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl EventSink for CountingSink {
        async fn consume(&self, _event: UnifiedEvent) -> AEGIRNResult<ConsumeOutcome> {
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
        let sink = Arc::new(CountingSink {
            count: count.clone(),
        });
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
        let sink = Arc::new(CountingSink {
            count: count.clone(),
        });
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
    async fn shutdown_drains_accepted_events_with_producers_alive() {
        let count = Arc::new(AtomicUsize::new(0));
        let sink = Arc::new(CountingSink {
            count: count.clone(),
        });
        let mut manager = PipelineManager::new(PipelineConfig::default(), sink).unwrap();
        let producer = manager.start().await.unwrap().producer;
        for _ in 0..100 {
            assert!(producer.send(make_event()).await.is_accepted());
        }
        manager.shutdown().await.unwrap();
        assert!(producer.is_closed());
        assert_eq!(count.load(SeqCst), 100);
        let health = manager.health();
        assert_eq!(
            health.consumers.configured,
            PipelineConfig::default().consumer_count as u64
        );
        assert_eq!(health.consumers.alive, 0);
        assert_eq!(health.consumers.busy, 0);
        assert_eq!(health.queue_len, 0);
        assert_eq!(health.ingress_latency.unwrap().count, 100);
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
