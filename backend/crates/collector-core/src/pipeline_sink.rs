//! 流水线接入层：把已解析的进程事件标准化后投递到**既有**事件流水线。
//!
//! 本层是采集器唯一的出站通道：不直接写 MySQL、不直接写 WAL、不自行缓存事件。
//! 队列有界、背压语义由 `EventProducer` 决定，投递结果逐条记账（禁止把丢弃或保护失败
//! 记为成功）。

use async_trait::async_trait;
use aegirn_app_common::AEGIRNResult;
use aegirn_event_pipeline::backpressure::SendOutcome;
use aegirn_event_pipeline::{EventProducer, Intake};

use crate::normalize::ProcessEventNormalizer;
use crate::sink::{ResolvedEvent, ResolvedEventSink, SubmitOutcome};

/// 事件流水线接收器。
pub struct PipelineEventSink {
    /// 出站句柄：共享队列（兼容路径）或采集器独立 lane（M4-B）。
    intake: Intake,
    normalizer: ProcessEventNormalizer,
}

impl PipelineEventSink {
    pub fn new(producer: EventProducer, normalizer: ProcessEventNormalizer) -> Self {
        Self {
            intake: Intake::Shared(producer),
            normalizer,
        }
    }

    /// 用采集器独立队列构造（阶段 3 / M4-B 的生产路径）。
    pub fn with_intake(intake: Intake, normalizer: ProcessEventNormalizer) -> Self {
        Self { intake, normalizer }
    }

    pub fn intake(&self) -> &Intake {
        &self.intake
    }

    pub fn normalizer(&self) -> &ProcessEventNormalizer {
        &self.normalizer
    }
}

/// `SendOutcome` → `SubmitOutcome`。一一对应，不做任何"宽容"映射。
pub fn map_outcome(outcome: SendOutcome) -> SubmitOutcome {
    match outcome {
        SendOutcome::Accepted => SubmitOutcome::Accepted,
        SendOutcome::Dropped { .. } => SubmitOutcome::Dropped,
        SendOutcome::ProtectionFailed => SubmitOutcome::ProtectionFailed,
        SendOutcome::Closed => SubmitOutcome::Closed,
    }
}

#[async_trait]
impl ResolvedEventSink for PipelineEventSink {
    async fn submit(&self, event: ResolvedEvent) -> AEGIRNResult<SubmitOutcome> {
        let unified = self.normalizer.build(&event)?;
        Ok(map_outcome(self.intake.send(unified).await))
    }

    fn name(&self) -> &'static str {
        "aegirn-event-pipeline"
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use chrono::{TimeZone, Utc};
    use aegirn_app_common::{DeviceId, InstanceId};
    use aegirn_event_model::{ConsumeOutcome, EventSink, ProcessPayload, UnifiedEvent};
    use aegirn_event_pipeline::{PipelineConfig, PipelineManager};

    use crate::event::{fields, ProcessEventKind, RawProcessEvent};
    use crate::instance::LiveInstance;
    use crate::sink::ResolvedEvent;

    use super::*;

    struct Collector;

    #[async_trait]
    impl EventSink for Collector {
        async fn consume(&self, _event: UnifiedEvent) -> AEGIRNResult<ConsumeOutcome> {
            Ok(ConsumeOutcome::Success)
        }
    }

    struct Counting {
        count: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl EventSink for Counting {
        async fn consume(&self, _event: UnifiedEvent) -> AEGIRNResult<ConsumeOutcome> {
            self.count.fetch_add(1, Ordering::SeqCst);
            Ok(ConsumeOutcome::Success)
        }
    }

    fn resolved(pid: u32, at: chrono::DateTime<Utc>) -> ResolvedEvent {
        let instance = LiveInstance {
            instance_id: InstanceId::new(),
            pid,
            created_at: at,
            process_name: Some("cmd.exe".to_string()),
            image_path: Some(r"C:\Windows\System32\cmd.exe".to_string()),
            parent_pid: None,
            parent_instance_id: None,
            user_sid: None,
            user_name: None,
            session_id: None,
            correlation: aegirn_app_common::CorrelationId::new(),
        };
        ResolvedEvent {
            kind: ProcessEventKind::Start,
            instance_id: instance.instance_id,
            live: Some(instance),
            instance_matched: true,
            raw: RawProcessEvent {
                kind: ProcessEventKind::Start,
                recorded_at: at,
                pid,
                parent_pid: None,
                image_name: Some(r"C:\Windows\System32\cmd.exe".into()),
                image_path: Some(r"C:\Windows\System32\cmd.exe".into()),
                command_line: None,
                user_sid: None,
                user_name: None,
                session_id: None,
                exit_status: None,
                process_exit_time: None,
                process_create_time: Some(at),
                provider_event_id: 1,
                provider_event_version: 4,
                missing: vec![fields::COMMAND_LINE],
            },
        }
    }

    #[tokio::test]
    async fn events_reach_the_existing_pipeline() {
        let count = Arc::new(AtomicUsize::new(0));
        let config = PipelineConfig {
            queue_capacity: 64,
            consumer_count: 1,
            ..Default::default()
        };
        let mut manager = PipelineManager::new(
            config,
            Arc::new(Counting {
                count: count.clone(),
            }),
        )
        .unwrap();
        let producer = manager.start().await.unwrap().producer;
        let sink = PipelineEventSink::new(
            producer.clone(),
            ProcessEventNormalizer::new(DeviceId::new()),
        );

        let at = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
        for pid in 1..=10u32 {
            let outcome = sink
                .submit(resolved(pid, at + chrono::Duration::microseconds(pid as i64)))
                .await
                .unwrap();
            assert_eq!(outcome, SubmitOutcome::Accepted);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(count.load(Ordering::SeqCst), 10);
        assert_eq!(sink.name(), "aegirn-event-pipeline");
        manager.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn closed_pipeline_is_reported_as_closed() {
        let config = PipelineConfig {
            queue_capacity: 8,
            consumer_count: 1,
            ..Default::default()
        };
        let mut manager = PipelineManager::new(
            config,
            Arc::new(Collector),
        )
        .unwrap();
        let producer = manager.start().await.unwrap().producer;
        let sink = PipelineEventSink::new(
            producer.clone(),
            ProcessEventNormalizer::new(DeviceId::new()),
        );
        manager.shutdown().await.unwrap();
        let at = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
        let outcome = sink.submit(resolved(1, at)).await.unwrap();
        assert_eq!(outcome, SubmitOutcome::Closed);
    }

    #[test]
    fn outcomes_are_mapped_one_to_one() {
        use aegirn_event_pipeline::backpressure::DropReason;
        assert_eq!(map_outcome(SendOutcome::Accepted), SubmitOutcome::Accepted);
        assert_eq!(
            map_outcome(SendOutcome::Dropped {
                reason: DropReason::QueueFullUnprotected
            }),
            SubmitOutcome::Dropped
        );
        assert_eq!(
            map_outcome(SendOutcome::ProtectionFailed),
            SubmitOutcome::ProtectionFailed
        );
        assert_eq!(map_outcome(SendOutcome::Closed), SubmitOutcome::Closed);
    }

    #[test]
    fn payload_of_submitted_event_is_a_process_payload() {
        let normalizer = ProcessEventNormalizer::new(DeviceId::new());
        let at = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
        let event = normalizer.build(&resolved(42, at)).unwrap();
        let payload: ProcessPayload = serde_json::from_value(event.payload).unwrap();
        assert_eq!(payload.pid, 42);
    }
}
