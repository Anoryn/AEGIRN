//! 文件事件流水线接入层：把已解析的文件事件标准化后投递到**既有**事件流水线。
//!
//! 与进程采集器一致：不直接写 MySQL、不直接写 WAL、不自行缓存事件。
//! 队列有界，背压语义由 `EventProducer` 决定，投递结果逐条记账。

use async_trait::async_trait;
use aegirn_app_common::AEGIRNResult;
use aegirn_event_pipeline::{EventProducer, Intake};

use aegirn_event_model::{Severity, UnifiedEvent};

use crate::file_normalize::{FileEventNormalizer, ResolvedFileEvent};
use crate::file_sink::{FileAlert, ResolvedFileEventSink};
use crate::pipeline_sink::map_outcome;
use crate::sink::SubmitOutcome;

/// 文件事件流水线接收器。
pub struct FilePipelineEventSink {
    /// 出站句柄：共享队列（兼容路径）或采集器独立 lane（M4-B）。
    intake: Intake,
    normalizer: FileEventNormalizer,
}

impl FilePipelineEventSink {
    pub fn new(producer: EventProducer, normalizer: FileEventNormalizer) -> Self {
        Self {
            intake: Intake::Shared(producer),
            normalizer,
        }
    }

    /// 用采集器独立队列构造（阶段 3 / M4-B 的生产路径）。
    pub fn with_intake(intake: Intake, normalizer: FileEventNormalizer) -> Self {
        Self { intake, normalizer }
    }

    pub fn intake(&self) -> &Intake {
        &self.intake
    }

    pub fn normalizer(&self) -> &FileEventNormalizer {
        &self.normalizer
    }
}

#[async_trait]
impl ResolvedFileEventSink for FilePipelineEventSink {
    async fn submit(&self, event: ResolvedFileEvent) -> AEGIRNResult<SubmitOutcome> {
        let unified = self.normalizer.build(&event)?;
        Ok(map_outcome(self.intake.send(unified).await))
    }

    async fn submit_alert(&self, alert: FileAlert) -> AEGIRNResult<SubmitOutcome> {
        let payload = serde_json::json!({
            "kind": "large_file_write",
            "pid": alert.pid,
            "path": alert.path,
            "total_bytes": alert.total_bytes,
            "threshold_bytes": alert.threshold_bytes,
            "window_secs": alert.window_secs,
            "removable_drive": alert.removable_drive,
            "detector": "collector-file",
        });
        let severity = if alert.removable_drive {
            Severity::Critical
        } else {
            Severity::High
        };
        let mut unified = UnifiedEvent::alert(
            self.normalizer.device_id(),
            alert.event_time,
            payload,
            severity,
            alert.correlation_id,
        );
        unified.source = "collector.file.write-monitor".to_string();
        unified.process_instance_id = alert.process_instance_id;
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

    use async_trait::async_trait;
    use chrono::{TimeZone, Utc};
    use aegirn_app_common::{CorrelationId, DeviceId, InstanceId};
    use aegirn_event_model::{ConsumeOutcome, EventSink, FilePayload, UnifiedEvent};
    use aegirn_event_pipeline::{PipelineConfig, PipelineManager};

    use crate::file_event::{FileEventKind, RawFileEvent};
    use crate::file_normalize::ProcessAttribution;
    use crate::file_resolver::PathSource;

    use super::*;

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

    fn resolved(index: u64) -> ResolvedFileEvent {
        let at = Utc.with_ymd_and_hms(2026, 12, 11, 10, 0, 0).unwrap();
        ResolvedFileEvent {
            kind: FileEventKind::Write,
            path: Some(format!(r"C:\Temp\file{index}.txt")),
            old_path: None,
            path_source: Some(PathSource::FileObject),
            process: ProcessAttribution::Live {
                instance_id: InstanceId::new(),
                correlation: CorrelationId::new(),
            },
            raw: RawFileEvent {
                kind: FileEventKind::Write,
                recorded_at: at,
                pid: 4242,
                tid: Some(4243),
                file_object: Some(0xffff_ab84_62d9_ad90 + index),
                file_key: None,
                raw_path: None,
                raw_old_path: None,
                path: None,
                old_path: None,
                io_size: Some(9),
                create_attributes: None,
                provider_event_id: 16,
                provider_event_version: 1,
                missing: Vec::new(),
            },
        }
    }

    #[tokio::test]
    async fn file_events_reach_the_existing_pipeline() {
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
        let sink = FilePipelineEventSink::new(producer, FileEventNormalizer::new(DeviceId::new()));

        for index in 0..10 {
            let outcome = sink.submit(resolved(index)).await.unwrap();
            assert_eq!(outcome, SubmitOutcome::Accepted);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(count.load(Ordering::SeqCst), 10);
        assert_eq!(sink.name(), "aegirn-event-pipeline");
        manager.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn closed_pipeline_is_reported_as_closed() {
        struct Noop;

        #[async_trait]
        impl EventSink for Noop {
            async fn consume(&self, _event: UnifiedEvent) -> AEGIRNResult<ConsumeOutcome> {
                Ok(ConsumeOutcome::Success)
            }
        }

        let config = PipelineConfig {
            queue_capacity: 8,
            consumer_count: 1,
            ..Default::default()
        };
        let mut manager = PipelineManager::new(config, Arc::new(Noop)).unwrap();
        let producer = manager.start().await.unwrap().producer;
        let sink = FilePipelineEventSink::new(producer, FileEventNormalizer::new(DeviceId::new()));
        manager.shutdown().await.unwrap();
        assert_eq!(sink.submit(resolved(1)).await.unwrap(), SubmitOutcome::Closed);
    }

    #[test]
    fn submitted_payload_is_a_file_payload() {
        let normalizer = FileEventNormalizer::new(DeviceId::new());
        let event = normalizer.build(&resolved(7)).unwrap();
        let payload: FilePayload = serde_json::from_value(event.payload).unwrap();
        assert_eq!(payload.path, r"C:\Temp\file7.txt");
        assert_eq!(payload.operation.as_str(), "write");
    }
}
