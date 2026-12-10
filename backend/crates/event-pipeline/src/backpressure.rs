//! 背压与丢弃策略（阶段 2 / M6）。
//!
//! 四级水位（Normal/Warning/High/Critical）+ 按优先级丢弃 + 高危事件保护
//! + 有界丢弃审计 + 滞回恢复。关键原则：
//! - 同级处理规则：新到事件让位，不淘汰已入队事件（生产者侧拒绝）。
//! - 高危保护失败必须显式上报（ProtectionFailed），不得虚报成功。
//! - 水位降级需要滞回，防止阈值附近抖动造成持续丢弃。

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use usp_app_common::USPError;
use usp_event_model::{EventType, Severity};

/// 队列水位等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatermarkLevel {
    Normal,
    Warning,
    High,
    Critical,
}

impl WatermarkLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Warning => "warning",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    fn to_u8(level: WatermarkLevel) -> u8 {
        match level {
            WatermarkLevel::Normal => 0,
            WatermarkLevel::Warning => 1,
            WatermarkLevel::High => 2,
            WatermarkLevel::Critical => 3,
        }
    }

    fn from_u8(v: u8) -> WatermarkLevel {
        match v {
            1 => WatermarkLevel::Warning,
            2 => WatermarkLevel::High,
            3 => WatermarkLevel::Critical,
            _ => WatermarkLevel::Normal,
        }
    }
}

/// 背压配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BackpressureConfig {
    /// 预警水位（百分比）。
    pub warning_pct: u8,
    /// 高水位（百分比）。
    pub high_pct: u8,
    /// 满载水位（百分比）。
    pub critical_pct: u8,
    /// 恢复滞回（百分比）：降级需利用率低于「本级阈值 − 滞回」。
    pub recovery_hysteresis_pct: u8,
    /// Warning 水位丢弃严重级别低于此值的事件。
    pub drop_at_warning_below: Severity,
    /// High 水位丢弃严重级别低于此值的事件。
    pub drop_at_high_below: Severity,
    /// 受保护最低严重级别（>= 此级别的事件在满载时仍尝试入队）。
    pub protect_min_severity: Severity,
    /// 丢弃审计环形缓冲容量。
    pub audit_capacity: usize,
}

impl Default for BackpressureConfig {
    fn default() -> Self {
        Self {
            warning_pct: 70,
            high_pct: 85,
            critical_pct: 95,
            recovery_hysteresis_pct: 10,
            drop_at_warning_below: Severity::Low,
            drop_at_high_below: Severity::Medium,
            protect_min_severity: Severity::High,
            audit_capacity: 1000,
        }
    }
}

impl BackpressureConfig {
    pub fn validate(&self) -> Result<(), USPError> {
        if !(0 < self.warning_pct
            && self.warning_pct < self.high_pct
            && self.high_pct < self.critical_pct
            && self.critical_pct <= 100)
        {
            return Err(USPError::Config(
                "backpressure thresholds must satisfy 0 < warning < high < critical <= 100"
                    .to_string(),
            ));
        }
        if self.recovery_hysteresis_pct >= self.warning_pct {
            return Err(USPError::Config(
                "recovery_hysteresis_pct must be < warning_pct".to_string(),
            ));
        }
        if self.audit_capacity == 0 || self.audit_capacity > 100_000 {
            return Err(USPError::Config(
                "audit_capacity must be in 1..=100000".to_string(),
            ));
        }
        // 丢弃阈值必须随水位单调递增，保护级别最高
        if self.drop_at_warning_below > self.drop_at_high_below
            || self.drop_at_high_below > self.protect_min_severity
        {
            return Err(USPError::Config(
                "drop thresholds must be monotonic: warning <= high <= protect_min".to_string(),
            ));
        }
        Ok(())
    }

    fn entry_threshold(&self, level: WatermarkLevel) -> f64 {
        match level {
            WatermarkLevel::Normal => 0.0,
            WatermarkLevel::Warning => self.warning_pct as f64,
            WatermarkLevel::High => self.high_pct as f64,
            WatermarkLevel::Critical => self.critical_pct as f64,
        }
    }
}

/// 带滞回的水位状态。
#[derive(Debug, Default)]
pub struct WatermarkState {
    level: AtomicU8,
}

impl WatermarkState {
    pub fn current(&self) -> WatermarkLevel {
        WatermarkLevel::from_u8(self.level.load(Ordering::Relaxed))
    }

    /// 根据当前利用率更新水位。升级立即生效；降级需利用率低于本级阈值 − 滞回。
    pub fn update(&self, utilization_pct: f64, cfg: &BackpressureConfig) -> WatermarkLevel {
        let target = Self::level_for(utilization_pct, cfg);
        let current = self.current();
        let next = if target > current {
            target
        } else if target < current {
            let downgrade_barrier = cfg.entry_threshold(current) - cfg.recovery_hysteresis_pct as f64;
            if utilization_pct < downgrade_barrier {
                target
            } else {
                current
            }
        } else {
            current
        };
        self.level
            .store(WatermarkLevel::to_u8(next), Ordering::Relaxed);
        next
    }

    fn level_for(utilization_pct: f64, cfg: &BackpressureConfig) -> WatermarkLevel {
        if utilization_pct >= cfg.critical_pct as f64 {
            WatermarkLevel::Critical
        } else if utilization_pct >= cfg.high_pct as f64 {
            WatermarkLevel::High
        } else if utilization_pct >= cfg.warning_pct as f64 {
            WatermarkLevel::Warning
        } else {
            WatermarkLevel::Normal
        }
    }
}

/// 丢弃原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DropReason {
    /// Warning 水位丢弃低优先级事件。
    BackpressureWarning,
    /// High 水位丢弃低优先级事件。
    BackpressureHigh,
    /// 满载且事件不受保护。
    QueueFullUnprotected,
}

/// 投递结果。调用方必须区分 Accepted 与其他状态，不得将丢弃/保护失败当作成功。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendOutcome {
    Accepted,
    Dropped { reason: DropReason },
    /// 高危事件在满载时无法入队：明确的保护失败状态。
    ProtectionFailed,
    /// 流水线已关闭。
    Closed,
}

impl SendOutcome {
    pub fn is_accepted(&self) -> bool {
        matches!(self, Self::Accepted)
    }
}

/// 审计条目类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    Dropped { reason: DropReason },
    ProtectionFailure,
}

/// 单条丢弃/保护失败审计记录。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DropAuditEntry {
    pub at: DateTime<Utc>,
    pub kind: AuditKind,
    pub severity: Severity,
    pub event_type: EventType,
    /// 丢弃时刻的队列状态。
    pub queue_len: usize,
    pub queue_capacity: usize,
    pub watermark: WatermarkLevel,
}

/// 丢弃审计快照：数量、原因分布、级别分布、时间范围与最近条目。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DropAuditSnapshot {
    pub total_dropped: u64,
    pub total_protection_failures: u64,
    pub by_reason: HashMap<String, u64>,
    pub by_severity: HashMap<String, u64>,
    pub first_at: Option<DateTime<Utc>>,
    pub last_at: Option<DateTime<Utc>>,
    pub recent: Vec<DropAuditEntry>,
}

/// 有界丢弃审计日志（环形，防内存无界）。
#[derive(Debug)]
pub struct DropAudit {
    capacity: usize,
    entries: Mutex<VecDeque<DropAuditEntry>>,
    total_dropped: AtomicU64,
    total_protection_failures: AtomicU64,
}

impl DropAudit {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Mutex::new(VecDeque::with_capacity(capacity.min(1024))),
            total_dropped: AtomicU64::new(0),
            total_protection_failures: AtomicU64::new(0),
        }
    }

    pub fn record(&self, entry: DropAuditEntry) {
        match entry.kind {
            AuditKind::Dropped { .. } => {
                self.total_dropped.fetch_add(1, Ordering::Relaxed);
            }
            AuditKind::ProtectionFailure => {
                self.total_protection_failures.fetch_add(1, Ordering::Relaxed);
            }
        }
        if let Ok(mut guard) = self.entries.lock() {
            if guard.len() >= self.capacity {
                guard.pop_front();
            }
            guard.push_back(entry);
        }
    }

    pub fn snapshot(&self) -> DropAuditSnapshot {
        let guard = self.entries.lock().map(|g| g.clone()).unwrap_or_default();
        let mut by_reason: HashMap<String, u64> = HashMap::new();
        let mut by_severity: HashMap<String, u64> = HashMap::new();
        for entry in &guard {
            if let AuditKind::Dropped { reason } = entry.kind {
                *by_reason.entry(format!("{:?}", reason)).or_insert(0) += 1;
            } else {
                *by_reason.entry("protection_failure".to_string()).or_insert(0) += 1;
            }
            *by_severity
                .entry(entry.severity.as_str().to_string())
                .or_insert(0) += 1;
        }
        DropAuditSnapshot {
            total_dropped: self.total_dropped.load(Ordering::Relaxed),
            total_protection_failures: self.total_protection_failures.load(Ordering::Relaxed),
            by_reason,
            by_severity,
            first_at: guard.front().map(|e| e.at),
            last_at: guard.back().map(|e| e.at),
            recent: guard.iter().rev().take(50).cloned().collect(),
        }
    }
}

/// 丢弃决策：根据水位与事件严重级别判断是否丢弃。
/// 同级规则：不淘汰队列中已有事件，仅拒绝新到事件（让位规则）。
pub fn should_drop(
    level: WatermarkLevel,
    severity: Severity,
    cfg: &BackpressureConfig,
) -> Option<DropReason> {
    let rank = severity as u8;
    match level {
        WatermarkLevel::Normal => None,
        WatermarkLevel::Warning => {
            (rank < cfg.drop_at_warning_below as u8).then_some(DropReason::BackpressureWarning)
        }
        WatermarkLevel::High => {
            (rank < cfg.drop_at_high_below as u8).then_some(DropReason::BackpressureHigh)
        }
        WatermarkLevel::Critical => (rank < cfg.protect_min_severity as u8)
            .then_some(DropReason::QueueFullUnprotected),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> BackpressureConfig {
        BackpressureConfig::default()
    }

    #[test]
    fn watermark_escalates_immediately() {
        let state = WatermarkState::default();
        let c = cfg();
        assert_eq!(state.update(50.0, &c), WatermarkLevel::Normal);
        assert_eq!(state.update(75.0, &c), WatermarkLevel::Warning);
        assert_eq!(state.update(90.0, &c), WatermarkLevel::High);
        assert_eq!(state.update(99.0, &c), WatermarkLevel::Critical);
    }

    #[test]
    fn watermark_downgrade_requires_hysteresis() {
        let state = WatermarkState::default();
        let c = cfg();
        state.update(99.0, &c);
        // 96% 仍高于 95-10=85 的降级门槛 → 保持 Critical
        assert_eq!(state.update(96.0, &c), WatermarkLevel::Critical);
        // 84% < 85% → 直接降到目标级别 Warning（快速恢复，不产生持续丢弃）
        assert_eq!(state.update(84.0, &c), WatermarkLevel::Warning);
        // 80% 目标仍为 Warning → 保持
        assert_eq!(state.update(80.0, &c), WatermarkLevel::Warning);
        // 65% 目标 Normal，但 65 >= 70-10=60 的滞回门槛 → 保持 Warning
        assert_eq!(state.update(65.0, &c), WatermarkLevel::Warning);
        // 55% < 60% → 降级到 Normal
        assert_eq!(state.update(55.0, &c), WatermarkLevel::Normal);
    }

    #[test]
    fn drop_decision_escalaes_with_level() {
        let c = cfg();
        // Normal：不丢
        assert!(should_drop(WatermarkLevel::Normal, Severity::Info, &c).is_none());
        // Warning：仅丢 Info（< Low）
        assert!(should_drop(WatermarkLevel::Warning, Severity::Info, &c).is_some());
        assert!(should_drop(WatermarkLevel::Warning, Severity::Low, &c).is_none());
        // High：丢 Info/Low（< Medium）
        assert!(should_drop(WatermarkLevel::High, Severity::Low, &c).is_some());
        assert!(should_drop(WatermarkLevel::High, Severity::Medium, &c).is_none());
        // Critical：丢 Info/Low/Medium，保护 High/Critical
        assert!(should_drop(WatermarkLevel::Critical, Severity::Medium, &c).is_some());
        assert!(should_drop(WatermarkLevel::Critical, Severity::High, &c).is_none());
        assert!(should_drop(WatermarkLevel::Critical, Severity::Critical, &c).is_none());
    }

    #[test]
    fn config_validates_monotonic_thresholds() {
        let mut c = cfg();
        assert!(c.validate().is_ok());
        // warning 阈值高于 high 阈值 → 非单调
        c.drop_at_warning_below = Severity::Medium;
        c.drop_at_high_below = Severity::Low;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_validates_threshold_order() {
        let mut c = cfg();
        c.warning_pct = 90;
        c.high_pct = 80;
        assert!(c.validate().is_err());
    }

    #[tokio::test]
    async fn audit_records_and_aggregates() {
        let audit = DropAudit::new(10);
        let mk = |kind: AuditKind, severity: Severity| DropAuditEntry {
            at: Utc::now(),
            kind,
            severity,
            event_type: EventType::System,
            queue_len: 90,
            queue_capacity: 100,
            watermark: WatermarkLevel::High,
        };
        audit.record(mk(
            AuditKind::Dropped {
                reason: DropReason::BackpressureHigh,
            },
            Severity::Info,
        ));
        audit.record(mk(AuditKind::ProtectionFailure, Severity::Critical));

        let snap = audit.snapshot();
        assert_eq!(snap.total_dropped, 1);
        assert_eq!(snap.total_protection_failures, 1);
        assert_eq!(snap.by_severity.get("info"), Some(&1));
        assert_eq!(snap.by_severity.get("critical"), Some(&1));
        assert!(snap.first_at.is_some());
        assert_eq!(snap.recent.len(), 2);
    }

    #[tokio::test]
    async fn audit_ring_buffer_is_bounded() {
        let audit = DropAudit::new(5);
        for _ in 0..20 {
            audit.record(DropAuditEntry {
                at: Utc::now(),
                kind: AuditKind::Dropped {
                    reason: DropReason::BackpressureWarning,
                },
                severity: Severity::Info,
                event_type: EventType::System,
                queue_len: 10,
                queue_capacity: 100,
                watermark: WatermarkLevel::Warning,
            });
        }
        let snap = audit.snapshot();
        assert_eq!(snap.total_dropped, 20);
        assert_eq!(snap.recent.len(), 5, "ring buffer keeps only latest entries");
    }
}
