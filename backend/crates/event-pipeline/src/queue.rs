use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::mpsc::{Permit, Sender};
use usp_event_model::UnifiedEvent;

use crate::backpressure::{
    should_drop, AuditKind, BackpressureConfig, DropAudit, DropAuditEntry, DropReason, SendOutcome,
};
use crate::health::PipelineState;

/// 消费者处理结果与消费者 trait 已下沉至 event-model（供 storage 等层实现同一接口）。
/// 此处 re-export 保持既有路径 `crate::queue::ConsumeOutcome` / `EventSink` 兼容。
pub use usp_event_model::{ConsumeOutcome, EventSink};

pub(crate) struct QueuedEvent {
    pub event: UnifiedEvent,
    pub received_at: Instant,
}

/// 队列满载策略。高层级事件在满载时受保护。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueFullPolicy {
    /// 拒绝新事件并计数（默认，交由上层背压处理）。
    Reject,
    /// 等待队列腾出空间（仅用于低吞吐、拒绝丢失的场景；不走丢弃逻辑）。
    Block,
}

/// 事件生产者。持有有界队列发送端，可 clone 供多生产者并发使用。
#[derive(Debug, Clone)]
pub struct EventProducer {
    tx: Sender<QueuedEvent>,
    /// 配置的最大容量。注意 tokio Sender::capacity() 返回剩余许可数，
    /// 不可用于利用率计算，因此显式保存配置值。
    max_capacity: usize,
    state: Arc<PipelineState>,
    policy: QueueFullPolicy,
    bp_config: Arc<BackpressureConfig>,
    audit: Arc<DropAudit>,
}

impl EventProducer {
    pub(crate) fn new(
        tx: Sender<QueuedEvent>,
        max_capacity: usize,
        state: Arc<PipelineState>,
        policy: QueueFullPolicy,
        bp_config: Arc<BackpressureConfig>,
        audit: Arc<DropAudit>,
    ) -> Self {
        Self {
            tx,
            max_capacity,
            state,
            policy,
            bp_config,
            audit,
        }
    }

    fn utilization(&self) -> f64 {
        if self.max_capacity == 0 {
            return 0.0;
        }
        let len = self
            .state
            .queue_len
            .load(std::sync::atomic::Ordering::Relaxed) as f64;
        len * 100.0 / self.max_capacity as f64
    }

    /// 投递事件。返回明确的 SendOutcome：调用方必须区分成功、丢弃与保护失败。
    ///
    /// Reject 策略下的背压流程：
    /// 1. 刷新水位（带滞回）；
    /// 2. 按水位与事件级别决定是否丢弃（低优先级先丢，同级让位）；
    /// 3. try_send；满载时受保护事件返回 ProtectionFailed（显式失败，不虚报成功）。
    pub async fn send(&self, event: UnifiedEvent) -> SendOutcome {
        let received_at = Instant::now();
        self.state
            .received
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        if self.tx.is_closed() {
            return SendOutcome::Closed;
        }

        match self.policy {
            QueueFullPolicy::Block => match self.tx.reserve().await {
                Ok(permit) => self.enqueue(permit, event, received_at),
                Err(_) => SendOutcome::Closed,
            },
            QueueFullPolicy::Reject => {
                let watermark = self
                    .state
                    .watermark
                    .observe(|| self.utilization(), &self.bp_config);
                let severity = event.severity;
                let event_type = event.event_type;

                // 背压丢弃：低优先级先丢，同级不淘汰已入队事件
                if let Some(reason) = should_drop(watermark, severity, &self.bp_config) {
                    self.state
                        .dropped
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    self.audit.record(DropAuditEntry {
                        at: chrono::Utc::now(),
                        kind: AuditKind::Dropped { reason },
                        severity,
                        event_type,
                        queue_len: self.len(),
                        queue_capacity: self.max_capacity,
                        watermark,
                    });
                    return SendOutcome::Dropped { reason };
                }

                match self.tx.try_reserve() {
                    Ok(permit) => self.enqueue(permit, event, received_at),
                    Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                        self.state
                            .queue_full
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if severity >= self.bp_config.protect_min_severity {
                            // 高危保护失败：显式状态，绝不虚报成功
                            self.state
                                .protection_failures
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            self.audit.record(DropAuditEntry {
                                at: chrono::Utc::now(),
                                kind: AuditKind::ProtectionFailure,
                                severity,
                                event_type,
                                queue_len: self.len(),
                                queue_capacity: self.max_capacity,
                                watermark,
                            });
                            self.state.record_error();
                            SendOutcome::ProtectionFailed
                        } else {
                            // 理论上 Critical 水位已拦截；水位刷新窗口期的兜底
                            self.state
                                .dropped
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            self.audit.record(DropAuditEntry {
                                at: chrono::Utc::now(),
                                kind: AuditKind::Dropped {
                                    reason: DropReason::QueueFullUnprotected,
                                },
                                severity,
                                event_type,
                                queue_len: self.len(),
                                queue_capacity: self.max_capacity,
                                watermark,
                            });
                            SendOutcome::Dropped {
                                reason: DropReason::QueueFullUnprotected,
                            }
                        }
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => SendOutcome::Closed,
                }
            }
        }
    }

    fn enqueue(
        &self,
        permit: Permit<'_, QueuedEvent>,
        event: UnifiedEvent,
        received_at: Instant,
    ) -> SendOutcome {
        self.state.enqueued.fetch_add(1, Relaxed);
        self.state.queue_len.fetch_add(1, Relaxed);
        self.state.ingress_latency.record(received_at.elapsed());
        self.state
            .watermark
            .observe(|| self.utilization(), &self.bp_config);
        permit.send(QueuedEvent { event, received_at });
        SendOutcome::Accepted
    }

    pub fn len(&self) -> usize {
        self.state
            .queue_len
            .load(std::sync::atomic::Ordering::Relaxed) as usize
    }

    /// 配置的最大容量（非剩余许可数）。
    pub fn capacity(&self) -> usize {
        self.max_capacity
    }

    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    pub fn audit(&self) -> Arc<DropAudit> {
        self.audit.clone()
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

    fn producer_with(
        capacity: usize,
        state: Arc<PipelineState>,
    ) -> (EventProducer, tokio::sync::mpsc::Receiver<QueuedEvent>) {
        let (tx, rx) = tokio::sync::mpsc::channel(capacity);
        let producer = EventProducer::new(
            tx,
            capacity,
            state,
            QueueFullPolicy::Reject,
            Arc::new(BackpressureConfig::default()),
            Arc::new(DropAudit::new(1000)),
        );
        (producer, rx)
    }

    #[tokio::test]
    async fn producer_enqueues_event() {
        let state = Arc::new(PipelineState::default());
        let (tx, rx) = tokio::sync::mpsc::channel(10);
        let producer = EventProducer::new(
            tx,
            10,
            state.clone(),
            QueueFullPolicy::Reject,
            Arc::new(BackpressureConfig::default()),
            Arc::new(DropAudit::new(1000)),
        );
        let rx = Arc::new(tokio::sync::Mutex::new(rx));

        assert!(producer.send(sample_event()).await.is_accepted());
        assert!(rx.lock().await.recv().await.is_some());
        assert_eq!(state.enqueued.load(SeqCst), 1);
        assert_eq!(state.received.load(SeqCst), 1);
    }

    #[tokio::test]
    async fn queue_full_drops_unprotected_and_reports_protection_failure() {
        let state = Arc::new(PipelineState::default());
        let (producer, _rx) = producer_with(2, state.clone());

        // 两条 Info 事件入队（容量 2）
        assert!(producer.send(sample_event()).await.is_accepted());
        assert!(producer.send(sample_event()).await.is_accepted());

        // 队列满（利用率 100% >= critical 95）→ Info 被背压丢弃
        let outcome = producer.send(sample_event()).await;
        assert!(matches!(
            outcome,
            SendOutcome::Dropped {
                reason: DropReason::QueueFullUnprotected
            }
        ));

        // 高危事件在满载时尝试入队 → 明确的保护失败，不虚报成功
        let mut critical = sample_event();
        critical.severity = Severity::Critical;
        assert_eq!(producer.send(critical).await, SendOutcome::ProtectionFailed);

        assert_eq!(state.dropped.load(SeqCst), 1);
        assert_eq!(state.protection_failures.load(SeqCst), 1);

        // 审计可查询：1 条丢弃 + 1 条保护失败
        let snap = producer.audit().snapshot();
        assert_eq!(snap.total_dropped, 1);
        assert_eq!(snap.total_protection_failures, 1);
        assert!(snap.first_at.is_some());
        let totals = producer.audit().totals();
        assert_eq!(totals.by_reason[&DropReason::QueueFullUnprotected], 1);
        assert_eq!(totals.by_severity["info"], 1);
    }

    #[tokio::test]
    async fn recovery_after_drain() {
        let state = Arc::new(PipelineState::default());
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let producer = EventProducer::new(
            tx,
            4,
            state.clone(),
            QueueFullPolicy::Reject,
            Arc::new(BackpressureConfig::default()),
            Arc::new(DropAudit::new(1000)),
        );

        // 填满队列（用受保护的 Critical 事件，避免填充过程本身触发低级别丢弃）
        for _ in 0..4 {
            let mut e = sample_event();
            e.severity = Severity::Critical;
            assert!(producer.send(e).await.is_accepted());
        }

        // 第 5 条 Critical 事件：发送时利用率 100% → Critical 水位；
        // 受保护事件尝试入队 → 队列满 → 明确的保护失败
        let mut fifth = sample_event();
        fifth.severity = Severity::Critical;
        assert_eq!(producer.send(fifth).await, SendOutcome::ProtectionFailed);
        assert_eq!(state.protection_failures.load(SeqCst), 1);
        assert_eq!(
            state.watermark.current(),
            crate::backpressure::WatermarkLevel::Critical
        );

        // 排空队列（模拟消费者处理完成；消费者侧负责递减 queue_len 计数）
        for _ in 0..4 {
            rx.recv().await.unwrap();
            state
                .queue_len
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        }

        // 新事件恢复接收，水位回落（滞回生效）
        let outcome = producer.send(sample_event()).await;
        assert!(outcome.is_accepted());
        assert_eq!(
            state.watermark.current(),
            crate::backpressure::WatermarkLevel::Normal
        );
        let metrics = state.watermark.metrics();
        assert_eq!(metrics.triggers, 1);
        assert_eq!(metrics.recoveries, 1);
    }

    #[tokio::test]
    async fn multiple_producers_mixed_severity_totals_consistent() {
        let state = Arc::new(PipelineState::default());
        let (producer, _rx) = producer_with(50, state.clone());

        let p1 = producer.clone();
        let p2 = producer.clone();
        let h1 = tokio::spawn(async move {
            let mut accepted = 0;
            for i in 0..50 {
                let mut e = sample_event();
                e.severity = if i % 2 == 0 {
                    Severity::Info
                } else {
                    Severity::Critical
                };
                if p1.send(e).await.is_accepted() {
                    accepted += 1;
                }
            }
            accepted
        });
        let h2 = tokio::spawn(async move {
            let mut accepted = 0;
            for _ in 0..50 {
                let mut e = sample_event();
                e.severity = Severity::Critical;
                if p2.send(e).await.is_accepted() {
                    accepted += 1;
                }
            }
            accepted
        });
        let a1 = h1.await.unwrap();
        let a2 = h2.await.unwrap();

        let health = state.snapshot(50, &BackpressureConfig::default());
        // 接收 100 = 接受(a1+a2) + 丢弃 + 保护失败
        assert_eq!(
            health.received,
            (a1 + a2) as u64 + health.dropped + health.protection_failures
        );
        assert_eq!(health.enqueued, (a1 + a2) as u64);
    }

    #[tokio::test]
    async fn consumer_blocking_causes_backpressure_then_recovery() {
        use std::time::Duration;

        struct SlowSink;

        #[async_trait::async_trait]
        impl EventSink for SlowSink {
            async fn consume(&self, _e: UnifiedEvent) -> usp_app_common::USPResult<ConsumeOutcome> {
                tokio::time::sleep(Duration::from_millis(10)).await;
                Ok(ConsumeOutcome::Success)
            }
            fn name(&self) -> &'static str {
                "slow-sink"
            }
        }

        let config = crate::config::PipelineConfig {
            queue_capacity: 100,
            consumer_count: 1,
            ..Default::default()
        };
        let mut manager = crate::manager::PipelineManager::new(config, Arc::new(SlowSink)).unwrap();
        let result = manager.start().await.unwrap();

        // 快速发送 150 条低级别事件，消费者慢 → 队列积压触发背压
        let mut dropped = 0;
        for _ in 0..150 {
            if matches!(
                result.producer.send(sample_event()).await,
                SendOutcome::Dropped { .. }
            ) {
                dropped += 1;
            }
        }
        assert!(dropped > 0, "slow consumer must trigger backpressure drops");

        // 突发刚结束时队列仍接近满载，水位应处于升高的等级
        let health = manager.health();
        assert!(
            matches!(health.watermark.as_str(), "warning" | "high" | "critical"),
            "watermark during backlog was {}",
            health.watermark
        );

        // 等待消费者排空后恢复
        tokio::time::sleep(Duration::from_millis(2500)).await;
        let after = manager.health();
        assert!(
            after.queue_len < 60,
            "queue should drain, len={}",
            after.queue_len
        );
        // 恢复后新事件可接收
        assert!(result.producer.send(sample_event()).await.is_accepted());

        manager.shutdown().await.unwrap();
    }
}
