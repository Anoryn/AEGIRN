use std::sync::Arc;

use tokio::sync::mpsc::Sender;
use usp_event_model::UnifiedEvent;

use usp_app_common::USPResult;

use crate::health::PipelineState;

/// 消费者处理结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsumeOutcome {
    Success,
    Failure,
}

/// 队列满载策略。高层级事件在满载时受保护。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueFullPolicy {
    /// 拒绝新事件并计数（默认，交由上层背压处理）。
    Reject,
    /// 等待队列腾出空间（仅用于低吞吐、拒绝丢失的场景）。
    Block,
}

/// 事件生产者。持有有界队列发送端，可 clone 供多生产者并发使用。
#[derive(Debug, Clone)]
pub struct EventProducer {
    tx: Sender<UnifiedEvent>,
    state: Arc<PipelineState>,
    policy: QueueFullPolicy,
}

impl EventProducer {
    pub(crate) fn new(
        tx: Sender<UnifiedEvent>,
        state: Arc<PipelineState>,
        policy: QueueFullPolicy,
    ) -> Self {
        Self { tx, state, policy }
    }

    /// 投递事件。返回 true 表示成功入队，false 表示被拒绝（队列满）。
    pub async fn send(&self, event: UnifiedEvent) -> bool {
        self.state
            .received
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let result = match self.policy {
            QueueFullPolicy::Reject => self.tx.try_send(event).map_err(|e| e.to_string()),
            QueueFullPolicy::Block => self
                .tx
                .send(event)
                .await
                .map_err(|e| e.to_string()),
        };

        match result {
            Ok(()) => {
                self.state
                    .enqueued
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.state
                    .queue_len
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                true
            }
            Err(_) => {
                self.state
                    .queue_full
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                false
            }
        }
    }

    pub fn len(&self) -> usize {
        self.state.queue_len.load(std::sync::atomic::Ordering::Relaxed) as usize
    }

    pub fn capacity(&self) -> usize {
        self.tx.capacity()
    }

    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

/// 事件消费者 trait。实现者负责处理事件。
#[async_trait::async_trait]
pub trait EventSink: Send + Sync + 'static {
    async fn consume(&self, event: UnifiedEvent) -> USPResult<ConsumeOutcome>;
    fn name(&self) -> &'static str {
        "unnamed-consumer"
    }
}

/// 类型别名：与 EventSink 同义，便于阅读。
pub trait EventConsumer: EventSink {}
impl<T: EventSink> EventConsumer for T {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::PipelineState;
    use chrono::Utc;
    use std::sync::atomic::Ordering::SeqCst;
    use usp_app_common::DeviceId;
    use usp_event_model::{EventType, Severity, UnifiedEvent};

    fn sample_event() -> UnifiedEvent {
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
    async fn producer_enqueues_event() {
        let state = Arc::new(PipelineState::default());
        let (tx, rx) = tokio::sync::mpsc::channel(10);
        let producer = EventProducer::new(tx, state.clone(), QueueFullPolicy::Reject);
        let rx = Arc::new(tokio::sync::Mutex::new(rx));

        assert!(producer.send(sample_event()).await);
        assert!(rx.lock().await.recv().await.is_some());
        assert_eq!(state.enqueued.load(SeqCst), 1);
        assert_eq!(state.received.load(SeqCst), 1);
    }

    #[tokio::test]
    async fn reject_policy_counts_queue_full() {
        let state = Arc::new(PipelineState::default());
        let (tx, _rx) = tokio::sync::mpsc::channel(2);
        let producer = EventProducer::new(tx, state.clone(), QueueFullPolicy::Reject);

        assert!(producer.send(sample_event()).await);
        assert!(producer.send(sample_event()).await);
        assert!(!producer.send(sample_event()).await);
        assert_eq!(state.queue_full.load(SeqCst), 1);
        assert_eq!(state.enqueued.load(SeqCst), 2);
    }

    #[tokio::test]
    async fn multiple_producers() {
        let state = Arc::new(PipelineState::default());
        let (tx, rx) = tokio::sync::mpsc::channel(100);
        let producer = EventProducer::new(tx, state.clone(), QueueFullPolicy::Reject);
        let rx = Arc::new(tokio::sync::Mutex::new(rx));

        let p1 = producer.clone();
        let p2 = producer.clone();
        let h1 = tokio::spawn(async move {
            for _ in 0..25 {
                p1.send(sample_event()).await;
            }
        });
        let h2 = tokio::spawn(async move {
            for _ in 0..25 {
                p2.send(sample_event()).await;
            }
        });
        h1.await.unwrap();
        h2.await.unwrap();

        let mut count = 0;
        let mut guard = rx.lock().await;
        while guard.try_recv().is_ok() {
            count += 1;
        }
        drop(guard);
        assert_eq!(count, 50);
        assert_eq!(state.enqueued.load(SeqCst), 50);
    }
}
