//! 公共 API 类型：规则元数据、命中结果、配置与转换（module-contract 第 3 节）。

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use aegirn_app_common::{CorrelationId, DeviceId};
use aegirn_event_model::{EventType, RiskEventPayload, Severity, UnifiedEvent};
use uuid::Uuid;

/// 风险等级。文本口径与 `RiskEventPayload.risk_level` 一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// 映射到既有 `Severity`，供上层构造 `UnifiedEvent::Alert`。
    pub fn to_severity(&self) -> Severity {
        match self {
            Self::Low => Severity::Low,
            Self::Medium => Severity::Medium,
            Self::High => Severity::High,
            Self::Critical => Severity::Critical,
        }
    }
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn empty_event_types() -> &'static [EventType] {
    &[]
}

/// 规则元数据。只读暴露给 API，供规则清单与版本追踪使用。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMeta {
    pub id: String,
    pub name: String,
    /// 规则版本（如 `1.0.0`）。版本变化会进入 dedup_key，避免跨版本命中被误判为重复。
    pub version: String,
    pub risk_level: RiskLevel,
    pub enabled: bool,
    #[serde(skip, default = "empty_event_types")]
    pub event_types: &'static [EventType],
}

impl PartialEq for RuleMeta {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.name == other.name
            && self.version == other.version
            && self.risk_level == other.risk_level
            && self.enabled == other.enabled
            && self.event_types == other.event_types
    }
}

/// 单条证据字段。证据以 `serde_json::Value` 落到 `RuleHit.evidence` 的对象中。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub key: String,
    pub value: serde_json::Value,
}

/// 规则命中结果。不含 dedup_key（由 `dedup_key()` 确定性计算后写入外层事件）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleHit {
    pub rule_id: String,
    pub rule_version: String,
    pub risk_level: RiskLevel,
    pub reason: String,
    pub confidence: f64,
    pub evidence: serde_json::Value,
    pub source_event_ids: Vec<Uuid>,
    /// 规则执行时刻（非确定性字段，不参与 dedup_key）。
    pub detected_at: DateTime<Utc>,
    /// 窗口内最早（或代表）事件时间，参与 dedup_key。
    pub source_event_time: DateTime<Utc>,
}

impl RuleHit {
    /// 幂等键：`(rule_id, rule_version, 排序后的 source_event_ids, window_bucket)`。
    /// 与 `module-contract.md` 第 3 节一致；不含 `detected_at`，因此重复处理同一批事件结果一致。
    pub fn dedup_key(&self, window_secs: u64) -> String {
        let mut ids: Vec<String> = self
            .source_event_ids
            .iter()
            .map(|id| id.to_string())
            .collect();
        ids.sort_unstable();
        let bucket = self
            .source_event_time
            .timestamp()
            .div_euclid(window_secs.max(1) as i64);
        let mut hasher = Sha256::new();
        hasher.update(self.rule_id.as_bytes());
        hasher.update([0u8]);
        hasher.update(self.rule_version.as_bytes());
        hasher.update([0u8]);
        for id in ids {
            hasher.update(id.as_bytes());
            hasher.update([0u8]);
        }
        hasher.update(bucket.to_string().as_bytes());
        format!("{:x}", hasher.finalize())
    }

    /// 转换为风险载荷（别名，便于调用方表达意图）。
    pub fn risk_payload(&self) -> RiskEventPayload {
        self.clone().into()
    }

    /// 上层据此构造 `UnifiedEvent::Alert`：payload 为风险载荷，dedup_key 写入外层事件。
    pub fn into_alert_event(
        &self,
        device_id: DeviceId,
        correlation_id: Option<CorrelationId>,
        window_secs: u64,
    ) -> UnifiedEvent {
        let payload = self.risk_payload();
        let mut alert = UnifiedEvent::alert(
            device_id,
            self.detected_at,
            serde_json::to_value(payload).expect("RiskEventPayload is serializable"),
            self.risk_level.to_severity(),
            correlation_id,
        );
        alert.dedup_key = Some(self.dedup_key(window_secs));
        alert
    }
}

impl From<RuleHit> for RiskEventPayload {
    fn from(hit: RuleHit) -> Self {
        Self {
            rule_id: hit.rule_id,
            rule_version: hit.rule_version,
            risk_level: hit.risk_level.as_str().to_string(),
            reason: hit.reason,
            confidence: hit.confidence,
            evidence: hit.evidence,
            source_event_ids: hit
                .source_event_ids
                .iter()
                .map(|id| id.to_string())
                .collect(),
            detected_at: hit.detected_at,
            source_event_time: hit.source_event_time,
        }
    }
}

/// 便于从引用构造风险载荷的扩展 trait。
pub trait RiskEventPayloadExt {
    fn to_risk_payload(&self) -> RiskEventPayload;
}

impl RiskEventPayloadExt for RuleHit {
    fn to_risk_payload(&self) -> RiskEventPayload {
        self.risk_payload()
    }
}

/// 规则 trait：有界、只读、无副作用；panic 由引擎隔离，不传播到调用方。
pub trait DetectionRule: Send + Sync {
    fn meta(&self) -> &RuleMeta;

    /// 接收当前事件与有界窗口状态，返回 0..N 个命中。
    fn evaluate(&self, event: &UnifiedEvent, ctx: &crate::DetectionContext) -> Vec<RuleHit>;
}

// --- 资源硬上限：即使调用方传入超大配置，也不能突破内存上界 ---
pub const HARD_MAX_SUBJECTS: usize = 4_096;
pub const HARD_MAX_WINDOW_EVENTS: usize = 1_024;
pub const HARD_MAX_RULES_PER_EVENT: usize = 64;

/// 检测引擎配置。默认值与 `module-contract.md` 第 3 节一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectorConfig {
    /// 最大跟踪主体数（默认 4096）。
    pub max_subjects: usize,
    /// 每主体窗口事件上限（默认 512）。
    pub window_events: usize,
    /// 时间窗口秒（默认 60）。
    pub window_secs: u64,
    /// 单事件最多执行规则数，防规则风暴（默认 32）。
    pub max_rules_per_event: usize,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            max_subjects: 4_096,
            window_events: 512,
            window_secs: 60,
            max_rules_per_event: 32,
        }
    }
}

impl DetectorConfig {
    /// 归一化到硬上限，保证任何配置下内存有界。
    pub fn sanitized(&self) -> Self {
        Self {
            max_subjects: self.max_subjects.clamp(1, HARD_MAX_SUBJECTS),
            window_events: self.window_events.clamp(1, HARD_MAX_WINDOW_EVENTS),
            window_secs: self.window_secs.clamp(1, 86_400),
            max_rules_per_event: self.max_rules_per_event.clamp(1, HARD_MAX_RULES_PER_EVENT),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_level_strings() {
        assert_eq!(RiskLevel::Low.as_str(), "low");
        assert_eq!(RiskLevel::Critical.as_str(), "critical");
        assert_eq!(RiskLevel::High.to_severity(), Severity::High);
    }

    #[test]
    fn config_is_clamped() {
        let cfg = DetectorConfig {
            max_subjects: usize::MAX,
            window_events: usize::MAX,
            window_secs: 0,
            max_rules_per_event: usize::MAX,
        }
        .sanitized();
        assert_eq!(cfg.max_subjects, HARD_MAX_SUBJECTS);
        assert_eq!(cfg.window_events, HARD_MAX_WINDOW_EVENTS);
        assert_eq!(cfg.window_secs, 1);
        assert_eq!(cfg.max_rules_per_event, HARD_MAX_RULES_PER_EVENT);
    }
}
