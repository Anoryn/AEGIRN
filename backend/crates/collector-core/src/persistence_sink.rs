//! 自启动告警的流水线接入层（阶段 5）。
//!
//! 采集器只负责发现事实；本层把事实**归一化为既有 `RiskEventPayload`** 后投递到
//! 既有事件流水线（WAL → 批量写入 → `/api/v1/risk-events`）。不新开持久化路径、
//! 不改数据库结构，因此前端"最近安全动态"无需任何适配即可看到这些告警。
//!
//! 归一化约定：
//! - `rule_id` 取 [`PersistenceAlertKind::rule_id`]，`risk_level = high`；
//! - `evidence` 保留真实路径 / 键名 / 值，键名 `image_path`、`process_name` 与既有
//!   信任名单（`TrustKind::ProcessPath|ProcessName`）使用同一套匹配口径，
//!   启动文件夹路径使用 `file_path`，可被 `file_path_prefix` 信任项抑制；
//! - `pid` 与 `process_instance_id` 同时给出，供告警卡片复用"终止进程"响应。

use async_trait::async_trait;
use chrono::Utc;
use serde_json::{Map, Value};
use aegirn_app_common::{AEGIRNResult, DeviceId};
use aegirn_event_model::{RiskEventPayload, Severity, UnifiedEvent};
use aegirn_event_pipeline::{EventProducer, Intake};

use crate::persistence_event::{
    display_registry_path, scheduled_task_name, PersistenceAlert, PersistenceAlertKind,
    DETECTOR, RULE_VERSION,
};
use crate::pipeline_sink::map_outcome;
use crate::sink::SubmitOutcome;

/// 告警证据最大文本长度（防止异常注册表值撑爆载荷）。
const MAX_EVIDENCE_TEXT: usize = 1024;

/// 自启动告警下游接收器。
#[async_trait]
pub trait PersistenceEventSink: Send + Sync {
    async fn submit(&self, alert: PersistenceAlert) -> AEGIRNResult<SubmitOutcome>;

    fn name(&self) -> &'static str;
}

/// 事件流水线接收器。
pub struct PersistencePipelineEventSink {
    intake: Intake,
    device_id: DeviceId,
}

impl PersistencePipelineEventSink {
    pub fn with_intake(intake: Intake, device_id: DeviceId) -> Self {
        Self { intake, device_id }
    }

    pub fn new(producer: EventProducer, device_id: DeviceId) -> Self {
        Self {
            intake: Intake::Shared(producer),
            device_id,
        }
    }

    pub fn intake(&self) -> &Intake {
        &self.intake
    }
}

#[async_trait]
impl PersistenceEventSink for PersistencePipelineEventSink {
    async fn submit(&self, alert: PersistenceAlert) -> AEGIRNResult<SubmitOutcome> {
        let event = build_alert_event(self.device_id, &alert);
        Ok(map_outcome(self.intake.send(event).await))
    }

    fn name(&self) -> &'static str {
        "aegirn-event-pipeline"
    }
}

fn truncate(text: &str) -> String {
    if text.chars().count() <= MAX_EVIDENCE_TEXT {
        return text.to_string();
    }
    let clipped: String = text.chars().take(MAX_EVIDENCE_TEXT).collect();
    format!("{clipped}…")
}

/// 构造标准 `RiskEventPayload`。纯函数，便于单元测试校验字段口径。
pub fn build_payload(alert: &PersistenceAlert) -> (RiskEventPayload, Severity) {
    let kind = alert.kind;
    let mut evidence = Map::new();
    evidence.insert("kind".into(), Value::String(kind.rule_id().into()));
    evidence.insert("detector".into(), Value::String(DETECTOR.into()));
    evidence.insert("monitor".into(), Value::String(alert.monitor.into()));
    evidence.insert("operation".into(), Value::String(alert.operation.into()));

    if let Some(pid) = alert.pid {
        evidence.insert("pid".into(), Value::Number(pid.into()));
    }
    if let Some(name) = alert.process_name.as_deref() {
        evidence.insert("process_name".into(), Value::String(name.into()));
    }
    if let Some(path) = alert.image_path.as_deref() {
        evidence.insert("image_path".into(), Value::String(path.into()));
    }
    if let Some(instance) = alert.process_instance_id {
        evidence.insert(
            "process_instance_id".into(),
            Value::String(instance.to_string()),
        );
    }
    if let Some(path) = alert.registry_key_path.as_deref() {
        evidence.insert(
            "registry_key_path".into(),
            Value::String(truncate(path)),
        );
        evidence.insert(
            "registry_key_display".into(),
            Value::String(truncate(&display_registry_path(path))),
        );
        evidence.insert(
            "registry_hive".into(),
            Value::String(crate::persistence_event::registry_hive_label(path).into()),
        );
    }
    if let Some(name) = alert.registry_value_name.as_deref() {
        evidence.insert(
            "registry_value_name".into(),
            Value::String(truncate(name)),
        );
    }
    if let Some(data) = alert.registry_value_data.as_deref() {
        evidence.insert(
            "registry_value_data".into(),
            Value::String(truncate(data)),
        );
    }
    if let Some(origin) = alert.value_data_source {
        evidence.insert(
            "registry_value_data_source".into(),
            Value::String(origin.into()),
        );
    }
    if let Some(path) = alert.file_path.as_deref() {
        evidence.insert("file_path".into(), Value::String(truncate(path)));
    }
    if let Some(name) = alert.task_name.as_deref() {
        evidence.insert("task_name".into(), Value::String(truncate(name)));
    }

    let reason = match kind {
        PersistenceAlertKind::RegistryRun => {
            let key = alert
                .registry_key_path
                .as_deref()
                .map(display_registry_path)
                .unwrap_or_else(|| "<unknown>".to_string());
            let value = alert.registry_value_name.as_deref().unwrap_or("<default>");
            let data = alert.registry_value_data.as_deref().unwrap_or("<unknown>");
            format!("检测到自启动注册表写入：{key} → {value} = {data}")
        }
        PersistenceAlertKind::StartupFolder => format!(
            "发现启动文件夹自启动项：{}",
            alert.file_path.as_deref().unwrap_or("<unknown>")
        ),
        PersistenceAlertKind::ScheduledTask => {
            let name = alert
                .task_name
                .as_deref()
                .map(str::to_string)
                .or_else(|| {
                    alert
                        .registry_key_path
                        .as_deref()
                        .and_then(scheduled_task_name)
                })
                .unwrap_or_else(|| "<unknown>".to_string());
            format!("检测到计划任务创建/修改：{name}")
        }
    };

    let payload = RiskEventPayload {
        rule_id: kind.rule_id().to_string(),
        rule_version: RULE_VERSION.to_string(),
        risk_level: kind.risk_level().to_string(),
        reason,
        confidence: kind.confidence(),
        evidence: Value::Object(evidence),
        // 本类告警来自采集层直接观测，没有上游 `UnifiedEvent` 可引用。
        source_event_ids: Vec::new(),
        detected_at: Utc::now(),
        source_event_time: alert.event_time,
    };
    (payload, Severity::High)
}

/// 构造标准告警事件。`source` 与 `process_instance_id` 必须显式写入，
/// 否则前端详情页无法跳转进程上下文、"终止进程"也没有稳定的归因。
pub fn build_alert_event(device_id: DeviceId, alert: &PersistenceAlert) -> UnifiedEvent {
    let (payload, severity) = build_payload(alert);
    let mut event = UnifiedEvent::alert(
        device_id,
        alert.event_time,
        serde_json::to_value(&payload).unwrap_or(Value::Null),
        severity,
        alert.correlation_id,
    );
    event.source = "collector.registry".to_string();
    event.process_instance_id = alert.process_instance_id;
    event
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence_event::{PersistenceAlertKind, RULE_PERSISTENCE_REGISTRY_RUN};

    fn registry_alert() -> PersistenceAlert {
        PersistenceAlert {
            kind: PersistenceAlertKind::RegistryRun,
            event_time: Utc::now(),
            pid: Some(4242),
            process_name: Some("evil.exe".to_string()),
            image_path: Some(r"C:\Users\Public\evil.exe".to_string()),
            process_instance_id: None,
            correlation_id: None,
            registry_key_path: Some(
                r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_string(),
            ),
            registry_value_name: Some("Updater".to_string()),
            registry_value_data: Some(r"C:\Users\Public\evil.exe".to_string()),
            value_data_source: Some("post_event_readback"),
            file_path: None,
            task_name: None,
            operation: "set_value",
            monitor: "etw",
        }
    }

    #[test]
    fn registry_alert_normalizes_to_risk_payload() {
        let alert = registry_alert();
        let (payload, severity) = build_payload(&alert);
        assert_eq!(payload.rule_id, RULE_PERSISTENCE_REGISTRY_RUN);
        assert_eq!(payload.risk_level, "high");
        assert_eq!(severity, Severity::High);
        assert_eq!(payload.source_event_ids.len(), 0);
        let evidence = &payload.evidence;
        assert_eq!(evidence["pid"], 4242);
        assert_eq!(evidence["registry_value_name"], "Updater");
        assert_eq!(evidence["registry_hive"], "HKLM");
        assert_eq!(
            evidence["registry_key_display"],
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
        );
        assert_eq!(evidence["process_name"], "evil.exe");
        assert_eq!(evidence["image_path"], r"C:\Users\Public\evil.exe");
        assert!(payload.reason.contains("自启动注册表写入"));
    }

    #[test]
    fn alert_event_carries_source_and_pid_evidence() {
        let event = build_alert_event(DeviceId::new(), &registry_alert());
        assert_eq!(event.source, "collector.registry");
        assert!(serde_json::from_value::<RiskEventPayload>(event.payload.clone()).is_ok());
    }

    #[test]
    fn oversized_value_is_truncated() {
        let mut alert = registry_alert();
        alert.registry_value_data = Some("A".repeat(4096));
        let (payload, _) = build_payload(&alert);
        let value = payload.evidence["registry_value_data"]
            .as_str()
            .expect("string");
        assert!(value.chars().count() <= MAX_EVIDENCE_TEXT + 1);
    }
}
