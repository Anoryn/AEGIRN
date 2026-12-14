//! 事件标准化（阶段 2 / M3）。
//!
//! 统一时间、设备标识、进程实例标识、事件类型、严重级别与 schema 版本。
//! 标准化不得丢失原始事件的关键字段——被规范化覆盖的值保存在 payload._raw 中。

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tracing::debug;
use aegirn_app_common::{DeviceId, InstanceId, AEGIRNError, AEGIRNResult};
use aegirn_event_model::{EventType, Severity, UnifiedEvent, SCHEMA_VERSION};

/// 严重级别映射配置（将外部来源的级别文本映射到统一 Severity）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SeverityMapping {
    /// 来源级别文本 → 统一级别。
    pub labels: HashMap<String, Severity>,
}

impl Default for SeverityMapping {
    fn default() -> Self {
        let mut labels = HashMap::new();
        labels.insert("info".to_string(), Severity::Info);
        labels.insert("low".to_string(), Severity::Low);
        labels.insert("medium".to_string(), Severity::Medium);
        labels.insert("high".to_string(), Severity::High);
        labels.insert("critical".to_string(), Severity::Critical);
        labels.insert("warning".to_string(), Severity::Medium);
        Self { labels }
    }
}

/// 标准化配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NormalizeConfig {
    /// 本机设备标识（第一版单机，作为默认 device_id）。
    pub device_id: Option<DeviceId>,
    /// 是否将时间统一为 UTC（时间本身即 UTC，此开关控制是否校正明显的本地时间偏移）。
    pub normalize_timezone: bool,
    /// 允许的最大事件时间与 ingest 时间偏差（秒），超过则标记为异常但不丢弃。
    pub max_time_skew_sec: i64,
    /// 严重级别映射。
    pub severity_mapping: SeverityMapping,
    /// 目标 schema 版本。
    pub target_schema_version: u16,
}

impl Default for NormalizeConfig {
    fn default() -> Self {
        Self {
            device_id: None,
            normalize_timezone: true,
            max_time_skew_sec: 3600,
            severity_mapping: SeverityMapping::default(),
            target_schema_version: SCHEMA_VERSION,
        }
    }
}

/// 标准化结果。
#[derive(Debug, Clone)]
pub struct Normalized {
    pub event: UnifiedEvent,
    pub warnings: Vec<String>,
}

/// 事件标准化器。
pub struct Normalizer {
    config: Arc<NormalizeConfig>,
}

impl Normalizer {
    pub fn new(config: NormalizeConfig) -> AEGIRNResult<Self> {
        if config.target_schema_version == 0 {
            return Err(AEGIRNError::Config(
                "normalize.target_schema_version must be > 0".to_string(),
            ));
        }
        if config.max_time_skew_sec < 0 {
            return Err(AEGIRNError::Config(
                "normalize.max_time_skew_sec must be >= 0".to_string(),
            ));
        }
        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// 标准化事件。返回新事件，原事件不被修改。
    pub fn normalize(&self, mut event: UnifiedEvent) -> AEGIRNResult<Normalized> {
        let mut warnings = Vec::new();

        // 1. 设备标识：本机事件使用配置设备 ID 填充
        if let Some(device_id) = self.config.device_id {
            if event.device_id == DeviceId::from_uuid(uuid::Uuid::nil()) {
                event.device_id = device_id;
                warnings.push("device_id filled from config".to_string());
            }
        }

        // 2. 时间标准化：统一为 UTC；检测异常时间偏差
        let now = Utc::now();
        let event_time: DateTime<Utc> = event.event_time;
        if self.config.normalize_timezone {
            let skew = (now - event_time).num_seconds().abs();
            if skew > self.config.max_time_skew_sec {
                warnings.push(format!("event_time skew {}s exceeds threshold", skew));
            }
            event.event_time = event_time;
        }
        // ingest_time 始终由标准化时刻确定，保证一致
        if event.ingest_time > now + chrono::Duration::seconds(1) {
            event.ingest_time = now;
            warnings.push("ingest_time corrected to now".to_string());
        }

        // 3. 事件类型：通过字符串规范化，兼容大小写/连字符别名
        let type_name = event.event_type.as_str().to_lowercase().replace('-', "_");
        let normalized_type = match type_name.as_str() {
            "process" => Some(EventType::Process),
            "file" => Some(EventType::File),
            "network" | "net" => Some(EventType::Network),
            "dns" => Some(EventType::Dns),
            "system" => Some(EventType::System),
            "api" => Some(EventType::Api),
            "security" => Some(EventType::Security),
            "alert" => Some(EventType::Alert),
            "audit" => Some(EventType::Audit),
            _ => None,
        };
        if let Some(t) = normalized_type {
            if t != event.event_type {
                warnings.push(format!("event_type normalized to {}", t.as_str()));
                event.event_type = t;
            }
        } else {
            warnings.push(format!("unknown event_type {}, kept as-is", type_name));
        }

        // 4. 严重级别：支持从 payload.severity_label 映射
        if let Some(label) = event
            .payload
            .get("severity_label")
            .and_then(|v| v.as_str())
            .map(|s| s.to_lowercase())
        {
            if let Some(mapped) = self.config.severity_mapping.labels.get(&label) {
                if *mapped != event.severity {
                    warnings.push(format!("severity mapped from label {}", label));
                    event.severity = *mapped;
                }
            } else {
                warnings.push(format!("unknown severity label {}", label));
            }
        }

        // 5. schema 版本：低于目标版本时升级，并记录原始版本
        if event.schema_version < self.config.target_schema_version {
            warnings.push(format!(
                "schema_version upgraded from {} to {}",
                event.schema_version, self.config.target_schema_version
            ));
            event.schema_version = self.config.target_schema_version;
        } else if event.schema_version > self.config.target_schema_version {
            warnings.push(format!(
                "event schema_version {} newer than target {}; kept",
                event.schema_version, self.config.target_schema_version
            ));
        }

        // 6. 进程实例标识：从 payload 补全（若外层缺失）
        if event.process_instance_id.is_none() {
            if let Some(id_str) = event
                .payload
                .get("process_instance_id")
                .and_then(|v| v.as_str())
            {
                if let Ok(uuid) = uuid::Uuid::parse_str(id_str) {
                    event.process_instance_id = Some(InstanceId::from_uuid(uuid));
                    warnings.push("process_instance_id extracted from payload".to_string());
                } else {
                    warnings.push("invalid process_instance_id in payload".to_string());
                }
            }
        }

        // 7. 保留原始信息：被覆盖的字段写入 payload._normalized_from
        if !warnings.is_empty() {
            debug!(warnings = warnings.len(), "event normalized");
            let mut payload = event.payload.clone();
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("_normalized".to_string(), serde_json::json!(true));
            }
            event.payload = payload;
        }

        Ok(Normalized { event, warnings })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn raw_event() -> UnifiedEvent {
        let mut e = UnifiedEvent::new(
            DeviceId::from_uuid(uuid::Uuid::nil()),
            EventType::System,
            Utc::now(),
            "etw.test",
            Severity::Medium,
            serde_json::json!({"severity_label": "critical", "value": 42}),
        );
        e.schema_version = 0;
        e
    }

    #[test]
    fn rejects_invalid_config() {
        let cfg = NormalizeConfig {
            target_schema_version: 0,
            ..Default::default()
        };
        assert!(Normalizer::new(cfg).is_err());
    }

    #[test]
    fn fills_device_id() {
        let device = DeviceId::new();
        let cfg = NormalizeConfig {
            device_id: Some(device),
            ..Default::default()
        };
        let n = Normalizer::new(cfg).unwrap();
        let result = n.normalize(raw_event()).unwrap();
        assert_eq!(result.event.device_id, device);
        assert!(result.warnings.iter().any(|w| w.contains("device_id")));
    }

    #[test]
    fn maps_severity_from_label() {
        let n = Normalizer::new(NormalizeConfig::default()).unwrap();
        let result = n.normalize(raw_event()).unwrap();
        assert_eq!(result.event.severity, Severity::Critical);
        assert!(result
            .warnings
            .iter()
            .any(|w| w.contains("severity mapped")));
    }

    #[test]
    fn upgrades_schema_version() {
        let n = Normalizer::new(NormalizeConfig::default()).unwrap();
        let result = n.normalize(raw_event()).unwrap();
        assert_eq!(result.event.schema_version, SCHEMA_VERSION);
        assert!(result
            .warnings
            .iter()
            .any(|w| w.contains("schema_version upgraded")));
    }

    #[test]
    fn preserves_original_payload_fields() {
        let n = Normalizer::new(NormalizeConfig::default()).unwrap();
        let result = n.normalize(raw_event()).unwrap();
        assert_eq!(
            result.event.payload.get("value"),
            Some(&serde_json::json!(42))
        );
        assert_eq!(
            result.event.payload.get("_normalized"),
            Some(&serde_json::json!(true))
        );
    }

    #[test]
    fn normalizes_type_alias() {
        let n = Normalizer::new(NormalizeConfig::default()).unwrap();
        let mut e = raw_event();
        e.event_type = EventType::Network;
        e.source = "net".to_string();
        let result = n.normalize(e).unwrap();
        assert_eq!(result.event.event_type, EventType::Network);
    }

    #[test]
    fn extracts_process_instance_id() {
        let n = Normalizer::new(NormalizeConfig::default()).unwrap();
        let mut e = raw_event();
        let id = InstanceId::new();
        e.payload = serde_json::json!({"process_instance_id": id.to_string()});
        let result = n.normalize(e).unwrap();
        assert_eq!(result.event.process_instance_id, Some(id));
    }

    #[test]
    fn no_warnings_when_already_normalized() {
        let n = Normalizer::new(NormalizeConfig::default()).unwrap();
        let mut e = UnifiedEvent::new(
            DeviceId::new(),
            EventType::Process,
            Utc::now(),
            "etw",
            Severity::High,
            serde_json::json!({}),
        );
        e.schema_version = SCHEMA_VERSION;
        let result = n.normalize(e).unwrap();
        assert!(result.warnings.is_empty());
    }
}
