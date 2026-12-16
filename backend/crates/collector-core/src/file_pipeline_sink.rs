//! 文件事件流水线接入层：把已解析的文件事件标准化后投递到**既有**事件流水线。
//!
//! 与进程采集器一致：不直接写 MySQL、不直接写 WAL、不自行缓存事件。
//! 队列有界，背压语义由 `EventProducer` 决定，投递结果逐条记账。

use async_trait::async_trait;
use chrono::Utc;
use aegirn_app_common::AEGIRNResult;
use aegirn_event_model::{RiskEventPayload, Severity, UnifiedEvent};
use aegirn_event_pipeline::{EventProducer, Intake};

use crate::file_normalize::{FileEventNormalizer, ResolvedFileEvent};
use crate::file_sink::{FileAlert, FileAlertKind, ResolvedFileEventSink};
use crate::pipeline_sink::map_outcome;
use crate::sink::SubmitOutcome;
use crate::size_format::format_bytes;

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
        // 采集器告警必须落成标准 RiskEventPayload 才能进入 /api/v1/risk-events
        // （列表/详情端点会跳过非 RiskEventPayload 的旧式 alert payload）。
        // 规则 ID 即检测标识（detect.*_file_drop / large_file_write）；
        // 原始检测事实（文件路径、SHA-256、阈值等）整体放入 evidence，
        // 键名用 file_path（非 path），避免被前端的"断网"提取逻辑误当成进程镜像。
        let (payload, severity, source) = match alert.kind {
            FileAlertKind::LargeFileWrite => {
                let payload = RiskEventPayload {
                    rule_id: "large_file_write".to_string(),
                    rule_version: "1.0.0".to_string(),
                    risk_level: if alert.removable_drive { "critical" } else { "high" }.to_string(),
                    reason: format!(
                        "检测到大文件外发：{}（{} 秒内累计 {}，阈值 {}）",
                        alert.path,
                        alert.window_secs,
                        format_bytes(alert.total_bytes),
                        format_bytes(alert.threshold_bytes),
                    ),
                    confidence: 0.8,
                    evidence: serde_json::json!({
                        "kind": "large_file_write",
                        "pid": alert.pid,
                        "file_path": alert.path,
                        "total_bytes": alert.total_bytes,
                        "threshold_bytes": alert.threshold_bytes,
                        // 人类可读展示口径（1024 进制，最多 2 位小数去尾 0），
                        // 供前端直接展示；原始字节字段保留用于计算。
                        "total_display": format_bytes(alert.total_bytes),
                        "threshold_display": format_bytes(alert.threshold_bytes),
                        "window_secs": alert.window_secs,
                        "removable_drive": alert.removable_drive,
                        "detector": "collector-file",
                    }),
                    source_event_ids: Vec::new(),
                    detected_at: Utc::now(),
                    source_event_time: alert.event_time,
                };
                let severity = if alert.removable_drive {
                    Severity::Critical
                } else {
                    Severity::High
                };
                (payload, severity, "collector.file.write-monitor")
            }
            FileAlertKind::SuspiciousFileDrop => {
                let payload = RiskEventPayload {
                    rule_id: "detect.suspicious_file_drop".to_string(),
                    rule_version: "1.0.0".to_string(),
                    risk_level: "medium".to_string(),
                    reason: format!("发现可疑文件落地：{}", alert.path),
                    confidence: 0.7,
                    evidence: serde_json::json!({
                        "kind": "detect.suspicious_file_drop",
                        "pid": alert.pid,
                        "file_path": alert.path,
                        "detector": "collector-file",
                    }),
                    source_event_ids: Vec::new(),
                    detected_at: Utc::now(),
                    source_event_time: alert.event_time,
                };
                (payload, Severity::Medium, "collector.file.drop-monitor")
            }
            FileAlertKind::MaliciousFileDrop => {
                let sha256 = alert.sha256.clone().unwrap_or_default();
                let payload = RiskEventPayload {
                    rule_id: "detect.malicious_file_drop".to_string(),
                    rule_version: "1.0.0".to_string(),
                    risk_level: "critical".to_string(),
                    reason: format!("拦截恶意文件！{}（SHA-256: {sha256}）", alert.path),
                    confidence: 0.95,
                    evidence: serde_json::json!({
                        "kind": "detect.malicious_file_drop",
                        "pid": alert.pid,
                        "file_path": alert.path,
                        "sha256": sha256,
                        "detector": "collector-file",
                    }),
                    source_event_ids: Vec::new(),
                    detected_at: Utc::now(),
                    source_event_time: alert.event_time,
                };
                (payload, Severity::Critical, "collector.file.drop-monitor")
            }
        };
        let mut unified = UnifiedEvent::alert(
            self.normalizer.device_id(),
            alert.event_time,
            serde_json::to_value(&payload).unwrap_or_else(|_| serde_json::Value::Null),
            severity,
            alert.correlation_id,
        );
        unified.source = source.to_string();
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
        events: Arc<std::sync::Mutex<Vec<UnifiedEvent>>>,
    }

    #[async_trait]
    impl EventSink for Counting {
        async fn consume(&self, event: UnifiedEvent) -> AEGIRNResult<ConsumeOutcome> {
            self.count.fetch_add(1, Ordering::SeqCst);
            self.events.lock().unwrap().push(event);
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
            open_summary: None,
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
                events: Arc::new(std::sync::Mutex::new(Vec::new())),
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

    /// F2：Open 摘要事件的关联与回放等价——payload 必须携带窗口聚合事实
    /// （count/first_at/last_at）并保留进程实例关联；同一输入重建必须得到同一
    /// event_id（存储层 `INSERT IGNORE` 幂等吸收重放的基础）。
    #[test]
    fn open_summary_payload_preserves_window_facts_and_process_link() {
        use aegirn_event_model::payloads::FileOpenSummary;

        let normalizer = FileEventNormalizer::new(DeviceId::new());
        let mut event = resolved(1);
        event.kind = FileEventKind::Open;
        event.raw.kind = FileEventKind::Open;
        event.raw.provider_event_id = 12;
        let at = Utc.with_ymd_and_hms(2026, 12, 15, 8, 0, 0).unwrap();
        event.open_summary = Some(FileOpenSummary {
            count: 7,
            first_at: at,
            last_at: at + chrono::Duration::seconds(30),
        });

        let built = normalizer.build(&event).unwrap();
        assert_eq!(
            built.process_instance_id,
            event.process.instance_id(),
            "摘要事件必须保留窗口首条 Open 的进程实例关联"
        );
        let payload: FilePayload = serde_json::from_value(built.payload.clone()).unwrap();
        assert_eq!(payload.operation.as_str(), "open");
        let summary = payload.open_summary.expect("摘要必须随 payload 持久化");
        assert_eq!(summary.count, 7);
        assert_eq!(summary.first_at, at);
        assert_eq!(summary.last_at, at + chrono::Duration::seconds(30));

        let rebuilt = normalizer.build(&event).unwrap();
        assert_eq!(built.event_id, rebuilt.event_id, "重放必须得到同一事件 ID");
    }

    /// 测试用落地告警构造器。
    fn drop_alert(kind: FileAlertKind, path: &str, sha256: Option<&str>) -> FileAlert {
        FileAlert {
            kind,
            event_time: Utc.with_ymd_and_hms(2026, 12, 14, 9, 0, 0).unwrap(),
            pid: 4242,
            path: path.to_string(),
            total_bytes: 0,
            threshold_bytes: 0,
            window_secs: 0,
            removable_drive: false,
            sha256: sha256.map(|value| value.to_string()),
            process_instance_id: None,
            correlation_id: None,
        }
    }

    /// 大文件写入告警：reason 使用人类可读单位（KB/MB/GB），不得出现"字节"；
    /// evidence 保留原始字节字段用于计算，并提供 display 展示字段。
    #[tokio::test]
    async fn large_file_write_alert_formats_bytes_for_humans() {
        let count = Arc::new(AtomicUsize::new(0));
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let config = PipelineConfig {
            queue_capacity: 8,
            consumer_count: 1,
            ..Default::default()
        };
        let mut manager = PipelineManager::new(
            config,
            Arc::new(Counting {
                count: count.clone(),
                events: events.clone(),
            }),
        )
        .unwrap();
        let producer = manager.start().await.unwrap().producer;
        let sink = FilePipelineEventSink::new(producer, FileEventNormalizer::new(DeviceId::new()));

        let mut alert = drop_alert(FileAlertKind::LargeFileWrite, r"D:\docs\archive.iso", None);
        alert.total_bytes = 52432840;
        alert.threshold_bytes = 50 * 1024 * 1024;
        alert.window_secs = 60;
        sink.submit_alert(alert).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let captured = events.lock().unwrap().clone();
        assert_eq!(captured.len(), 1);
        let payload: RiskEventPayload = serde_json::from_value(captured[0].payload.clone())
            .expect("大文件告警 payload 必须能被 RiskEventPayload 解析");
        assert_eq!(payload.rule_id, "large_file_write");
        assert!(
            !payload.reason.contains("字节"),
            "reason 不得出现原始字节数: {}",
            payload.reason
        );
        assert!(payload.reason.contains("50 MB"), "reason: {}", payload.reason);
        assert!(payload.reason.contains("阈值 50 MB"), "reason: {}", payload.reason);
        // 原始字节保留用于计算。
        assert_eq!(payload.evidence["total_bytes"], 52432840);
        assert_eq!(payload.evidence["threshold_bytes"], 50 * 1024 * 1024);
        // 展示字段与前端 formatBytes 同语义。
        assert_eq!(payload.evidence["total_display"], "50 MB");
        assert_eq!(payload.evidence["threshold_display"], "50 MB");

        manager.shutdown().await.unwrap();
    }

    /// 采集器落地告警必须以标准 RiskEventPayload 进入流水线：
    /// risk-events 列表端点会跳过非 RiskEventPayload 的 alert payload，
    /// 该契约一旦破坏，前端"最近安全动态"将看不到任何文件落地告警。
    #[tokio::test]
    async fn drop_alerts_reach_the_pipeline_as_risk_event_payloads() {
        let count = Arc::new(AtomicUsize::new(0));
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let config = PipelineConfig {
            queue_capacity: 64,
            consumer_count: 1,
            ..Default::default()
        };
        let mut manager = PipelineManager::new(
            config,
            Arc::new(Counting {
                count: count.clone(),
                events: events.clone(),
            }),
        )
        .unwrap();
        let producer = manager.start().await.unwrap().producer;
        let sink = FilePipelineEventSink::new(producer, FileEventNormalizer::new(DeviceId::new()));

        sink.submit_alert(drop_alert(
            FileAlertKind::SuspiciousFileDrop,
            r"C:\Users\Public\payload.exe",
            None,
        ))
        .await
        .unwrap();
        sink.submit_alert(drop_alert(
            FileAlertKind::MaliciousFileDrop,
            r"C:\Users\Public\trojan.exe",
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        ))
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let captured = events.lock().unwrap().clone();
        assert_eq!(captured.len(), 2);

        let suspicious = &captured[0];
        assert_eq!(suspicious.source, "collector.file.drop-monitor");
        let payload: RiskEventPayload = serde_json::from_value(suspicious.payload.clone())
            .expect("可疑落地告警 payload 必须能被 RiskEventPayload 解析");
        assert_eq!(payload.rule_id, "detect.suspicious_file_drop");
        assert_eq!(payload.risk_level, "medium");
        assert!(payload.reason.contains(r"C:\Users\Public\payload.exe"));
        assert_eq!(payload.evidence["file_path"], r"C:\Users\Public\payload.exe");

        let malicious = &captured[1];
        let payload: RiskEventPayload = serde_json::from_value(malicious.payload.clone())
            .expect("恶意落地告警 payload 必须能被 RiskEventPayload 解析");
        assert_eq!(payload.rule_id, "detect.malicious_file_drop");
        assert_eq!(payload.risk_level, "critical");
        assert!(payload.reason.contains("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
        assert_eq!(payload.evidence["sha256"], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

        manager.shutdown().await.unwrap();
    }
}
