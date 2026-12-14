//! 采集器出站通道的两种实现（阶段 3 / M4-C 接入层）。
//!
//! 采集器只认识"把事件交给流水线"这一件事，不关心下游是共享队列还是采集器独立 lane。
//! [`Intake`] 把两者统一为一个待投递句柄：
//!
//! - [`Intake::Shared`]：阶段 2 的单一共享队列（兼容路径，测试与降级场景仍在用）；
//! - [`Intake::Lane`]：阶段 3 / M4-B 的采集器独立队列。
//!
//! 两种路径的投递语义完全一致（复用 `queue::enqueue_event`），差异只在队列边界。

use std::sync::Arc;

use aegirn_event_model::UnifiedEvent;

use crate::backpressure::{DropAudit, DropTotals, SendOutcome};
use crate::isolation::{CollectorLane, LaneProducer};
use crate::queue::EventProducer;

/// 采集器出站句柄。
#[derive(Clone, Debug)]
pub enum Intake {
    Shared(EventProducer),
    Lane(LaneProducer),
}

impl Intake {
    /// 投递一条事件。返回值必须被调用方如实区分（不得把丢弃记为成功）。
    pub async fn send(&self, event: UnifiedEvent) -> SendOutcome {
        match self {
            Self::Shared(producer) => producer.send(event).await,
            Self::Lane(producer) => producer.send(event).await,
        }
    }

    /// 当前队列深度。
    pub fn depth(&self) -> usize {
        match self {
            Self::Shared(producer) => producer.len(),
            Self::Lane(producer) => producer.len(),
        }
    }

    /// 配置容量。
    pub fn capacity(&self) -> usize {
        match self {
            Self::Shared(producer) => producer.capacity(),
            Self::Lane(producer) => producer.capacity(),
        }
    }

    pub fn is_closed(&self) -> bool {
        match self {
            Self::Shared(producer) => producer.is_closed(),
            Self::Lane(producer) => producer.is_closed(),
        }
    }

    pub fn audit(&self) -> Arc<DropAudit> {
        match self {
            Self::Shared(producer) => producer.audit(),
            Self::Lane(producer) => producer.audit(),
        }
    }

    pub fn drop_totals(&self) -> DropTotals {
        self.audit().totals()
    }

    /// 所属 lane；共享队列返回 `None`。
    pub fn lane(&self) -> Option<CollectorLane> {
        match self {
            Self::Shared(_) => None,
            Self::Lane(producer) => Some(producer.lane()),
        }
    }

    /// 指标标签：`shared` 或 lane 名。
    pub fn label(&self) -> &'static str {
        match self {
            Self::Shared(_) => "shared",
            Self::Lane(producer) => producer.lane().as_str(),
        }
    }
}

impl From<EventProducer> for Intake {
    fn from(producer: EventProducer) -> Self {
        Self::Shared(producer)
    }
}

impl From<LaneProducer> for Intake {
    fn from(producer: LaneProducer) -> Self {
        Self::Lane(producer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backpressure::BackpressureConfig;
    use crate::isolation::{IsolationConfig, LaneSet};
    use chrono::Utc;
    use aegirn_app_common::DeviceId;
    use aegirn_event_model::{EventType, Severity};

    fn event() -> UnifiedEvent {
        UnifiedEvent::new(
            DeviceId::new(),
            EventType::File,
            Utc::now(),
            "intake.test",
            Severity::Info,
            serde_json::json!({}),
        )
    }

    #[tokio::test]
    async fn lane_intake_exposes_its_own_lane_and_counters() {
        let lanes =
            LaneSet::new(IsolationConfig::default(), BackpressureConfig::default()).unwrap();
        let intake: Intake = lanes.producer(CollectorLane::Network).into();
        assert_eq!(intake.lane(), Some(CollectorLane::Network));
        assert_eq!(intake.label(), "network");
        assert_eq!(intake.depth(), 0);
        assert_eq!(intake.capacity(), 16_384);
        assert!(intake.send(event()).await.is_accepted());
        assert_eq!(intake.depth(), 1);
        assert!(!intake.is_closed());
        assert_eq!(
            intake.drop_totals().by_reason.values().sum::<u64>(),
            0,
            "accepted event must not be recorded as dropped"
        );
    }

    struct NullSink;

    #[async_trait::async_trait]
    impl crate::queue::EventSink for NullSink {
        async fn consume(
            &self,
            _event: UnifiedEvent,
        ) -> aegirn_app_common::AEGIRNResult<aegirn_event_model::ConsumeOutcome> {
            Ok(aegirn_event_model::ConsumeOutcome::Success)
        }
    }

    #[tokio::test]
    async fn shared_intake_reports_no_lane() {
        // 共享队列的 Intake 仅为兼容路径保留：lane 必须为 None，标签固定为 shared。
        let mut manager =
            crate::PipelineManager::new(crate::PipelineConfig::default(), Arc::new(NullSink))
                .unwrap();
        let producer = manager.start().await.unwrap().producer;
        let intake: Intake = producer.into();
        assert_eq!(intake.lane(), None);
        assert_eq!(intake.label(), "shared");
        assert!(intake.capacity() > 0);
        assert!(intake.send(event()).await.is_accepted());
        manager.shutdown().await.unwrap();
    }
}
