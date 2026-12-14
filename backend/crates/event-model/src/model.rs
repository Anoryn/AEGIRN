use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use aegirn_app_common::{CorrelationId, DeviceId, InstanceId};
use uuid::Uuid;

/// 当前事件 schema 版本。新增可选字段时不提升；语义变更时必须提升并在标准化阶段兼容。
pub const SCHEMA_VERSION: u16 = 1;

/// 事件类型。取值与数据库 `security_event.event_type` 保持一致。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    Process,
    File,
    Network,
    Dns,
    System,
    Api,
    Security,
    Alert,
    Audit,
}

impl EventType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Process => "process",
            Self::File => "file",
            Self::Network => "network",
            Self::Dns => "dns",
            Self::System => "system",
            Self::Api => "api",
            Self::Security => "security",
            Self::Alert => "alert",
            Self::Audit => "audit",
        }
    }
}

/// 严重级别。数值越大越严重，便于队列满载时优先保留高危事件。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// 统一事件结构。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UnifiedEvent {
    pub event_id: Uuid,
    pub device_id: DeviceId,
    pub event_type: EventType,
    pub event_time: DateTime<Utc>,
    pub ingest_time: DateTime<Utc>,
    pub source: String,
    pub process_instance_id: Option<InstanceId>,
    pub parent_instance_id: Option<InstanceId>,
    pub severity: Severity,
    pub correlation_id: Option<CorrelationId>,
    pub schema_version: u16,
    pub payload: serde_json::Value,
    pub dedup_key: Option<String>,
}

impl UnifiedEvent {
    /// 构造事件并自动填充 `event_id`、`ingest_time` 与 `schema_version`。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        device_id: DeviceId,
        event_type: EventType,
        event_time: DateTime<Utc>,
        source: impl Into<String>,
        severity: Severity,
        payload: serde_json::Value,
    ) -> Self {
        Self {
            event_id: Uuid::new_v4(),
            device_id,
            event_type,
            event_time,
            ingest_time: Utc::now(),
            source: source.into(),
            process_instance_id: None,
            parent_instance_id: None,
            severity,
            correlation_id: None,
            schema_version: SCHEMA_VERSION,
            payload,
            dedup_key: None,
        }
    }

    /// 计算去重键。相同来源、类型、进程实例与 payload 在时间窗内视为重复。
    pub fn compute_dedup_key(&self, window_sec: u64) -> String {
        let bucket = self.event_time.timestamp() / (window_sec.max(1) as i64);
        let mut hasher = Sha256::new();
        hasher.update(self.source.as_bytes());
        hasher.update(self.event_type.as_str().as_bytes());
        hasher.update(self.process_instance_id.map(|v| v.to_string()).unwrap_or_default().as_bytes());
        hasher.update(bucket.to_string().as_bytes());
        hasher.update(self.payload.to_string().as_bytes());
        format!("{:x}", hasher.finalize())
    }

    /// 构造告警事件。告警必须作为标准事件回流流水线（ADR D2）。
    pub fn alert(
        device_id: DeviceId,
        event_time: DateTime<Utc>,
        payload: serde_json::Value,
        severity: Severity,
        correlation_id: Option<CorrelationId>,
    ) -> Self {
        let mut event = Self::new(device_id, EventType::Alert, event_time, "detection.engine", severity, payload);
        event.correlation_id = correlation_id;
        event
    }
}

/// 批量事件容器，供流水线批量写入使用。
#[derive(Debug, Clone, Default)]
pub struct EventBatch {
    pub events: Vec<UnifiedEvent>,
    pub dropped_total: u64,
}

impl EventBatch {
    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event() -> UnifiedEvent {
        UnifiedEvent::new(
            DeviceId::new(),
            EventType::Process,
            Utc::now(),
            "etw.kernel_process",
            Severity::Medium,
            serde_json::json!({"pid": 1234, "action": "start"}),
        )
    }

    #[test]
    fn event_roundtrip() {
        let event = sample_event();
        let json = serde_json::to_string(&event).unwrap();
        let decoded: UnifiedEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(event, decoded);
        assert_eq!(decoded.schema_version, SCHEMA_VERSION);
    }

    #[test]
    fn dedup_key_is_stable() {
        let event = sample_event();
        assert_eq!(event.compute_dedup_key(60), event.compute_dedup_key(60));
        let mut other = event.clone();
        other.payload = serde_json::json!({"pid": 9999});
        assert_ne!(event.compute_dedup_key(60), other.compute_dedup_key(60));
    }

    #[test]
    fn severity_ordering_supports_drop_policy() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Info < Severity::Low);
    }

    #[test]
    fn alert_is_a_standard_event() {
        let alert = UnifiedEvent::alert(
            DeviceId::new(),
            Utc::now(),
            serde_json::json!({"rule_id": "r1"}),
            Severity::High,
            None,
        );
        assert_eq!(alert.event_type, EventType::Alert);
        assert_eq!(alert.source, "detection.engine");
    }
}
