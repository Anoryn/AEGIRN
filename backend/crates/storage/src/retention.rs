//! 数据保留清理与 MySQL 容量治理。
//!
//! 两级保留策略（按现有数据模型，安全优先）：
//! - **普通事件**（`security_event` 中 event_type ∈ {process,file,network,dns} 且 severity < 3）
//!   默认保留 3 天，分批 DELETE，走 `idx_event_time_id` 时间索引。
//! - **重要安全数据**（event_type ∈ {alert,audit,security} 或 severity ≥ 3，即告警、
//!   高风险事件及其关联证据）走独立的更长保留（默认 90 天，0 = 永不按时间删除）。
//!   容量写入保护**永不**删除该类数据换取空间。
//! - `process_instance` 归因上下文与重要数据保留期对齐，避免删除仍被引用的实例。
//! - `system_ingest_stat` 统计按普通事件保留期清理。
//! - `audit_log` 表不属于清理范围（审计记录）。
//!
//! 容量治理：实测本库占用（主库三件套 + 其他纳入预算的目录，四目录去重），
//! 按预算设四级水位：Normal / Warning（预警，默认仅观测+日志）/
//! Pressure（加压 85%，默认仅观测+日志，激进行为需显式启用）/
//! Strict（严格 95%，仅接受核心安全事件）/ Protect（100% 硬限，普通事件写入
//! 被保护性丢弃），Protect/Strict 退出共用滞回线防抖。普通事件另有
//! `critical_reserve` 高危预留：硬限触发点 = capacity * (1 - reserve)，
//! 高严重度/证据引用事件可用到全额。技术限制：无库级硬配额，此处上限是
//! **应用层写入保护**（可验证），不等同数据库层硬上限（binlog/undo 不受控）。

#![allow(non_snake_case)]

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicU8, Ordering::Relaxed};
use std::time::{Duration, Instant};

use chrono::{DateTime, TimeDelta, Utc};
use serde::Serialize;
use tracing::{info, warn};
use aegirn_event_model::UnifiedEvent;
use tokio::sync::Notify;
use uuid::Uuid;

use crate::database::Database;
use crate::evidence_pins::EvidencePinSet;

/// 单批删除写事务的硬上限（行数）。即使配置 `delete_batch_size` 更大，
/// 单个 `BEGIN IMMEDIATE` 事务也不会超过该值，保证清理持写锁时间有界。
pub const MAX_DELETE_TX_ROWS: u32 = 500;
/// 每批写事务提交后主动让出写入通道的时长（毫秒）。
pub const DELETE_BATCH_YIELD_MS: u64 = 50;

/// 保留清理暂停/恢复与运行统计控制块。
///
/// - 暂停在批次边界生效：当前有界写事务提交后停止推进，不持有写锁等待；
/// - 恢复后从暂停批次继续（游标与剩余预算由清理循环自然保持）；
/// - 统计仅记录真实执行次数/耗时，供 `/maintenance/retention/status` 与管理面观测。
#[derive(Debug)]
pub struct RetentionControl {
    paused: AtomicBool,
    notify: Notify,
    batches: AtomicU64,
    deleted: AtomicU64,
    last_batch_ms: AtomicU64,
    max_batch_ms: AtomicU64,
    total_batch_ms: AtomicU64,
    max_scan_ms: AtomicU64,
    max_lock_wait_ms: AtomicU64,
}

impl Default for RetentionControl {
    fn default() -> Self {
        Self {
            paused: AtomicBool::new(false),
            notify: Notify::new(),
            batches: AtomicU64::new(0),
            deleted: AtomicU64::new(0),
            last_batch_ms: AtomicU64::new(0),
            max_batch_ms: AtomicU64::new(0),
            total_batch_ms: AtomicU64::new(0),
            max_scan_ms: AtomicU64::new(0),
            max_lock_wait_ms: AtomicU64::new(0),
        }
    }
}

/// 清理控制状态快照（供管理 API 输出）。
#[derive(Debug, Clone, Serialize)]
pub struct RetentionControlSnapshot {
    pub paused: bool,
    pub batches: u64,
    pub deleted: u64,
    pub last_batch_ms: u64,
    pub max_batch_ms: u64,
    pub average_batch_ms: Option<f64>,
    pub max_scan_ms: u64,
    pub max_lock_wait_ms: u64,
}

impl RetentionControl {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pause(&self) {
        self.paused.store(true, std::sync::atomic::Ordering::Release);
    }

    pub fn resume(&self) {
        self.paused.store(false, std::sync::atomic::Ordering::Release);
        self.notify.notify_waiters();
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(std::sync::atomic::Ordering::Acquire)
    }

    /// 暂停期间等待恢复通知（不持有任何数据库连接或写锁）。
    pub async fn wait_if_paused(&self) {
        loop {
            if !self.is_paused() {
                return;
            }
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.is_paused() {
                return;
            }
            notified.await;
        }
    }

    fn record_batch(
        &self,
        deleted: u64,
        tx_ms: u64,
        scan_ms: u64,
        lock_wait_ms: u64,
    ) {
        self.batches
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.deleted
            .fetch_add(deleted, std::sync::atomic::Ordering::Relaxed);
        self.last_batch_ms
            .store(tx_ms, std::sync::atomic::Ordering::Relaxed);
        self.max_batch_ms
            .fetch_max(tx_ms, std::sync::atomic::Ordering::Relaxed);
        self.total_batch_ms
            .fetch_add(tx_ms, std::sync::atomic::Ordering::Relaxed);
        self.max_scan_ms
            .fetch_max(scan_ms, std::sync::atomic::Ordering::Relaxed);
        self.max_lock_wait_ms
            .fetch_max(lock_wait_ms, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> RetentionControlSnapshot {
        let batches = self.batches.load(std::sync::atomic::Ordering::Relaxed);
        let total = self.total_batch_ms.load(std::sync::atomic::Ordering::Relaxed);
        RetentionControlSnapshot {
            paused: self.is_paused(),
            batches,
            deleted: self.deleted.load(std::sync::atomic::Ordering::Relaxed),
            last_batch_ms: self.last_batch_ms.load(std::sync::atomic::Ordering::Relaxed),
            max_batch_ms: self.max_batch_ms.load(std::sync::atomic::Ordering::Relaxed),
            average_batch_ms: (batches > 0).then(|| total as f64 / batches as f64),
            max_scan_ms: self.max_scan_ms.load(std::sync::atomic::Ordering::Relaxed),
            max_lock_wait_ms: self
                .max_lock_wait_ms
                .load(std::sync::atomic::Ordering::Relaxed),
        }
    }
}

/// 普通事件类型（可按短保留期清理）。
pub const ORDINARY_EVENT_TYPES: [&str; 4] = ["process", "file", "network", "dns"];
/// 高风险严重级别下限（High=3 / Critical=4 视为重要安全数据）。
pub const PROTECTED_SEVERITY_MIN: i8 = 3;

/// 判定一行是否属于重要安全数据（告警/高风险/审计/安全类事件）。
///
/// 与 SQL 侧清理谓词（`ordinary_filter_sql` / `protected_filter_sql`）必须保持一致。
pub fn is_protected(event_type: &str, severity: i8) -> bool {
    severity >= PROTECTED_SEVERITY_MIN || !ORDINARY_EVENT_TYPES.contains(&event_type)
}

/// 容量水位状态（四级 + 滞回过渡）。
///
/// 迁移规则：
/// - 上行按阈值直接判定：`Normal → Warning(db_warning_pct) → Pressure(db_pressure_pct)
///   → Strict(db_strict_pct) → Protect(100%)`；
/// - `Protect → Recovery`：占用回落到 `recovery_pct` **以下**（滞回，避免在阈值附近
///   反复抖动）；
/// - `Strict → Recovery`：与 Protect **共用同一滞回线**（防抖），避免 90%~95% 区间内
///   反复放开/收紧普通事件写入；
/// - `Recovery → Protect`：占用反弹到严格线以上时重新硬保护；
/// - `Recovery → Normal`：占用继续回落到 `warning_pct` 以下。
///
/// 行为分级：`Warning`/`Pressure` 默认仅"观测+日志"（Pressure 的自动清理与低价值
/// 摘要削减由独立配置开关显式启用）；`Strict` 态仅接受核心安全事件（severity>=High、
/// 告警/审计/安全类、pinned 证据引用）；`Protect` 为 100% 硬限。
/// `Recovery` 态**恢复普通事件写入**，因此「回到可写」是真实可验证的状态，
/// 而不是靠放宽预算掩盖问题。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapacityState {
    /// 低于预警线，正常写入。
    #[default]
    Normal,
    /// 达到预警线（70% 口径的"预警"级），记录告警但写入不受限。
    Warning,
    /// 加压（默认 85%）：默认仅观测+日志；`auto_cleanup_on_pressure` /
    /// `suppress_low_value_on_pressure` 启用后执行对应削减。
    Pressure,
    /// 严格（默认 95%）：仅接受核心安全事件，普通事件计入 dropped。
    Strict,
    /// 达到上限（100% 硬限），普通事件写入被保护性丢弃；重要数据、审计与清理任务不受限。
    Protect,
    /// 占用已回落到滞回线以下：普通事件恢复写入，尚未回到 Normal。
    Recovery,
}

/// 默认滞回线：占用低于预算的该百分比才允许退出 Protect/Strict。
/// 依据：预留 10% 余量，使一次清理/一次突发写入不足以重新触发保护。
pub const DEFAULT_RECOVERY_PCT: u8 = 90;

/// 默认加压水位：85%。该级默认仅"观测+日志"，激进行为需显式启用。
pub const DEFAULT_PRESSURE_PCT: u8 = 85;

/// 默认严格水位：95%。达到后仅接受核心安全事件。
pub const DEFAULT_STRICT_PCT: u8 = 95;

/// 默认高危事件预留预算：5%（普通事件硬限触发点 = capacity * 95%）。
pub const DEFAULT_CRITICAL_RESERVE_PCT: u8 = 5;

/// 默认物理磁盘保护线：数据库所在卷剩余空间低于 5GiB 时强制 Protect。
pub const DEFAULT_DISK_FREE_FLOOR_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// 默认 binlog 预警线：12GiB。
///
/// 依据（2026-12-13 实测）：3 天过期窗口下 binlog 常态 5.4–12GiB（75–168 MB/h），
/// 21.78GiB 是当天批量写入后的峰值。超过 12GiB 说明写入量明显高于常态，需要干预。
pub const DEFAULT_BINLOG_BUDGET_BYTES: u64 = 12 * 1024 * 1024 * 1024;

/// 单轮清理默认时间预算：120 秒。超过即结束本轮，下一轮继续（幂等、可续）。
pub const DEFAULT_CLEANUP_TIME_BUDGET_MS: u64 = 120_000;

/// 单个清理周期（含人工触发的一轮）允许删除的最大总行数。
///
/// 依据：`delete_batch_size=500 × max_batches_per_cycle=200 = 100_000`，
/// 与「每轮最多删除 100,000 行」的运维约束一致；代码层硬限制确保任何配置
/// 组合（或未来新增清理目标）都无法绕过该上限。人工触发最多 3 轮由
/// API 层的 [`crate::retention`] 手动入口控制（见 `run_manual_retention`）。
pub const MAX_ROWS_PER_CYCLE: u64 = 100_000;

/// 单轮 Retention 内只读证据对账扫描的引用束上限（防止对账本身长时间占用数据库）。
pub const EVIDENCE_INTEGRITY_SCAN_LIMIT: usize = 20_000;

/// 由占用字节数与预算计算容量状态。`capacity_bytes == 0` 表示不启用上限。
///
/// 这是**无状态**判定（只看当前占用），滞回迁移由 [`CapacityGuard::observe`] 负责。
pub fn evaluate_capacity(used_bytes: u64, capacity_bytes: u64, warning_pct: u8) -> CapacityState {
    if capacity_bytes == 0 {
        return CapacityState::Normal;
    }
    if used_bytes >= capacity_bytes {
        return CapacityState::Protect;
    }
    let warning_at = capacity_bytes.saturating_mul(u64::from(warning_pct.min(100))) / 100;
    if used_bytes >= warning_at {
        return CapacityState::Warning;
    }
    CapacityState::Normal
}

/// 带滞回的下一状态（四级水位）。
///
/// - 上一状态为 `Protect` / `Strict` 时，只有占用 < `recovery_pct` 才进入 `Recovery`
///   （共用滞回线，防抖）；
/// - 上一状态为 `Recovery` 时，占用反弹到严格线以上即回到 `Protect`，降到预警线以下
///   才回 `Normal`；
/// - 其余状态按 `strict → pressure → warning` 阈值直接判定。
///
/// `pressure_pct` / `strict_pct` 为 `0` 表示不启用该级；低于预警线的取值在内部
/// 归一化到预警线，避免阈值错配产生抖动。
pub fn next_capacity_state(
    previous: CapacityState,
    used_bytes: u64,
    capacity_bytes: u64,
    warning_pct: u8,
    pressure_pct: u8,
    strict_pct: u8,
    recovery_pct: u8,
) -> CapacityState {
    if capacity_bytes == 0 {
        return CapacityState::Normal;
    }
    if used_bytes >= capacity_bytes {
        return CapacityState::Protect;
    }
    let threshold = |pct: u8| -> u64 {
        if pct == 0 {
            u64::MAX // 0 = 该级不启用
        } else {
            capacity_bytes.saturating_mul(u64::from(pct.min(100))) / 100
        }
    };
    let warning = warning_pct.min(100);
    let warning_at = threshold(warning);
    let pressure = if pressure_pct == 0 {
        0
    } else {
        pressure_pct.min(100).max(warning)
    };
    let strict = if strict_pct == 0 {
        0
    } else {
        strict_pct.min(100).max(pressure)
    };
    let pressure_at = threshold(pressure);
    let strict_at = threshold(strict);
    let recovery_at = capacity_bytes.saturating_mul(u64::from(recovery_pct.min(100))) / 100;
    match previous {
        CapacityState::Protect => {
            if used_bytes < recovery_at {
                CapacityState::Recovery
            } else {
                CapacityState::Protect
            }
        }
        CapacityState::Strict => {
            if used_bytes < recovery_at {
                CapacityState::Recovery
            } else {
                CapacityState::Strict
            }
        }
        CapacityState::Recovery => {
            if strict_at != u64::MAX && used_bytes >= strict_at {
                // 反弹回严格区：重新硬保护（滞回带 [recovery, strict) 内维持 Recovery）。
                CapacityState::Protect
            } else if used_bytes < warning_at {
                CapacityState::Normal
            } else {
                CapacityState::Recovery
            }
        }
        _ => {
            if used_bytes >= strict_at {
                CapacityState::Strict
            } else if used_bytes >= pressure_at {
                CapacityState::Pressure
            } else if used_bytes >= warning_at {
                CapacityState::Warning
            } else {
                CapacityState::Normal
            }
        }
    }
}

/// 容量守卫：供批量写入器在写入前做优先级准入。线程安全，状态由维护任务刷新。
#[derive(Debug)]
pub struct CapacityGuard {
    state: AtomicU8,
    capacity_bytes: u64,
    warning_pct: u8,
    /// 加压水位（0 = 不启用）。
    pressure_pct: u8,
    /// 严格水位（0 = 不启用）。
    strict_pct: u8,
    /// 高危事件预留预算（百分比，0 = 不启用）。
    critical_reserve_pct: u8,
    recovery_pct: u8,
    used_bytes: AtomicU64,
    dropped_ordinary: AtomicU64,
    /// 因严格级/高危预留线被拒的普通事件数（硬保护态丢弃不计入，⊆ dropped_ordinary）。
    dropped_reserve: AtomicU64,
    /// 普通事件按类型的丢弃计数（process/file/network/dns）。
    dropped_by_type: [AtomicU64; 4],
    /// 状态迁移次数（含进入 Protect 的次数）。
    transitions: AtomicU64,
    protect_entries: AtomicU64,
    last_change_ms: AtomicI64,
    /// 物理磁盘压力：与逻辑预算**独立**，任一满足即保护普通事件写入。
    disk_pressure: AtomicBool,
    /// 最近一次实测的卷剩余空间（字节）。
    disk_free_bytes: AtomicU64,
    /// binlog 总量压力：超过保护线时保护普通事件写入（降低 binlog 增速）。
    binlog_pressure: AtomicBool,
    /// 最近一次实测的 binlog 总占用（字节）。
    binlog_bytes: AtomicU64,
    /// 最近一次**成功**容量观测的 Unix 毫秒时间戳（0 = 从未成功观测）。
    last_observed_ms: AtomicI64,
    /// 容量观测连续失败次数（累计；失败不清零 used_bytes，也不伪造 Normal）。
    observation_failures: AtomicU64,
    /// 容量观测是否处于失联状态：true 表示最近一次观测失败，
    /// used_bytes/capacity_state 是旧数据，不得当作实时值解读。
    observation_stale: AtomicBool,
}

impl CapacityGuard {
    /// 兼容构造：默认 85% 加压 / 95% 严格 / 5% 高危预留 / 90% 滞回线。
    pub fn new(capacity_bytes: u64, warning_pct: u8) -> Self {
        Self::with_levels(
            capacity_bytes,
            warning_pct,
            DEFAULT_PRESSURE_PCT,
            DEFAULT_STRICT_PCT,
            DEFAULT_RECOVERY_PCT,
            DEFAULT_CRITICAL_RESERVE_PCT,
        )
    }

    /// 兼容构造：显式滞回线，其余取默认水位。
    pub fn with_recovery(capacity_bytes: u64, warning_pct: u8, recovery_pct: u8) -> Self {
        Self::with_levels(
            capacity_bytes,
            warning_pct,
            DEFAULT_PRESSURE_PCT,
            DEFAULT_STRICT_PCT,
            recovery_pct,
            DEFAULT_CRITICAL_RESERVE_PCT,
        )
    }

    /// 完整水位构造（应用配置管道）：四级水位 + 滞回线 + 高危预留。
    /// 各百分比在内部钳制到合法范围；`pressure_pct` / `strict_pct` 为 0 表示不启用该级。
    pub fn with_levels(
        capacity_bytes: u64,
        warning_pct: u8,
        pressure_pct: u8,
        strict_pct: u8,
        recovery_pct: u8,
        critical_reserve_pct: u8,
    ) -> Self {
        Self {
            state: AtomicU8::new(0),
            capacity_bytes,
            warning_pct: warning_pct.min(100),
            pressure_pct: pressure_pct.min(100),
            strict_pct: strict_pct.min(100),
            critical_reserve_pct: critical_reserve_pct.min(50),
            // 滞回线不得低于预警线，否则会退化成抖动。
            recovery_pct: recovery_pct.min(100).max(warning_pct.min(100)),
            used_bytes: AtomicU64::new(0),
            dropped_ordinary: AtomicU64::new(0),
            dropped_reserve: AtomicU64::new(0),
            dropped_by_type: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            transitions: AtomicU64::new(0),
            protect_entries: AtomicU64::new(0),
            last_change_ms: AtomicI64::new(0),
            disk_pressure: AtomicBool::new(false),
            disk_free_bytes: AtomicU64::new(0),
            binlog_pressure: AtomicBool::new(false),
            binlog_bytes: AtomicU64::new(0),
            last_observed_ms: AtomicI64::new(0),
            observation_failures: AtomicU64::new(0),
            observation_stale: AtomicBool::new(true),
        }
    }

    /// 当前是否硬保护普通事件写入：逻辑预算达到 100% 上限**或**物理磁盘低于保护线
    /// 或 binlog 超线。
    ///
    /// 两个条件不合并进同一个状态枚举：`capacity_state` 描述业务数据增长，
    /// `disk_pressure` 描述磁盘余量，运维需要能区分二者。
    pub fn protecting(&self) -> bool {
        self.state() == CapacityState::Protect
            || self.disk_pressure.load(Relaxed)
            || self.binlog_pressure.load(Relaxed)
    }

    /// 当前是否限制普通事件写入（软硬合计）：Strict/Protect 态、普通事件已越过
    /// 高危预留线、或物理磁盘/binlog 压力。达到该级别时 [`Self::admit`] 拒绝
    /// 非核心普通事件（核心安全事件仍可用到预算全额）。
    pub fn restricting(&self) -> bool {
        matches!(
            self.state(),
            CapacityState::Strict | CapacityState::Protect
        ) || self.disk_pressure.load(Relaxed)
            || self.binlog_pressure.load(Relaxed)
            || self.reserve_line_exceeded()
    }

    /// 当前是否处于加压级及以上（Pressure/Strict/Protect）或任一外部压力：
    /// 85% 级削减行为（低价值摘要抑制等）的判定线。
    pub fn at_pressure(&self) -> bool {
        matches!(
            self.state(),
            CapacityState::Pressure | CapacityState::Strict | CapacityState::Protect
        ) || self.disk_pressure.load(Relaxed)
            || self.binlog_pressure.load(Relaxed)
    }

    /// 普通事件是否已越过预留硬限线（capacity 不启用或预留为 0 时恒为 false）。
    fn reserve_line_exceeded(&self) -> bool {
        match self.ordinary_hard_limit_bytes() {
            Some(limit) => self.used_bytes.load(Relaxed) >= limit,
            None => false,
        }
    }

    /// 普通事件的硬限触发点：`capacity * (100 - reserve) / 100`。
    /// `capacity_bytes == 0` 或预留为 0 时返回 `None`（不启用预留）。
    /// 高严重度/告警/pinned 证据事件的硬限仍是 `capacity_bytes` 全额。
    pub fn ordinary_hard_limit_bytes(&self) -> Option<u64> {
        if self.capacity_bytes == 0 || self.critical_reserve_pct == 0 {
            return None;
        }
        let reserved = self
            .capacity_bytes
            .saturating_mul(u64::from(self.critical_reserve_pct))
            / 100;
        Some(self.capacity_bytes.saturating_sub(reserved))
    }

    pub fn pressure_pct(&self) -> u8 {
        self.pressure_pct
    }

    pub fn strict_pct(&self) -> u8 {
        self.strict_pct
    }

    pub fn critical_reserve_pct(&self) -> u8 {
        self.critical_reserve_pct
    }

    pub fn binlog_pressure(&self) -> bool {
        self.binlog_pressure.load(Relaxed)
    }

    pub fn binlog_bytes(&self) -> Option<u64> {
        let bytes = self.binlog_bytes.load(Relaxed);
        (bytes != 0).then_some(bytes)
    }

    /// 由维护任务用实测 binlog 总量刷新保护态。`protect_at_bytes == 0` 表示只观测不限制。
    pub fn observe_binlog(&self, total_bytes: u64, protect_at_bytes: u64) -> Option<(bool, bool)> {
        self.binlog_bytes.store(total_bytes, Relaxed);
        if protect_at_bytes == 0 {
            // 保护线未启用：确保压力态复位，避免旧配置残留导致永久掉普通事件。
            if self.binlog_pressure.swap(false, Relaxed) {
                return Some((true, false));
            }
            return None;
        }
        let previous = self.binlog_pressure.load(Relaxed);
        let next = total_bytes >= protect_at_bytes;
        if next == previous {
            return None;
        }
        self.binlog_pressure.store(next, Relaxed);
        self.last_change_ms
            .store(Utc::now().timestamp_millis(), Relaxed);
        Some((previous, next))
    }

    pub fn disk_pressure(&self) -> bool {
        self.disk_pressure.load(Relaxed)
    }

    pub fn disk_free_bytes(&self) -> Option<u64> {
        let free = self.disk_free_bytes.load(Relaxed);
        (free != 0).then_some(free)
    }

    /// 由维护任务用实测的卷剩余空间刷新物理保护态。返回 (旧, 新) 压力态（无变化返回 None）。
    pub fn observe_disk(&self, free_bytes: u64, floor_bytes: u64) -> Option<(bool, bool)> {
        self.disk_free_bytes.store(free_bytes, Relaxed);
        if floor_bytes == 0 {
            return None;
        }
        let previous = self.disk_pressure.load(Relaxed);
        let next = free_bytes < floor_bytes;
        if next == previous {
            return None;
        }
        self.disk_pressure.store(next, Relaxed);
        self.last_change_ms
            .store(Utc::now().timestamp_millis(), Relaxed);
        Some((previous, next))
    }

    pub fn state(&self) -> CapacityState {
        match self.state.load(Relaxed) {
            1 => CapacityState::Warning,
            2 => CapacityState::Protect,
            3 => CapacityState::Recovery,
            4 => CapacityState::Pressure,
            5 => CapacityState::Strict,
            _ => CapacityState::Normal,
        }
    }

    pub fn used_bytes(&self) -> u64 {
        self.used_bytes.load(Relaxed)
    }

    /// 最近一次成功容量观测的时间；从未成功观测时返回 None。
    pub fn last_observed_at(&self) -> Option<DateTime<Utc>> {
        let millis = self.last_observed_ms.load(Relaxed);
        (millis != 0)
            .then(|| DateTime::from_timestamp_millis(millis))
            .flatten()
    }

    /// 容量观测累计失败次数。
    pub fn observation_failures(&self) -> u64 {
        self.observation_failures.load(Relaxed)
    }

    /// 容量观测是否失联（最近一次观测失败或从未成功）。
    pub fn observation_stale(&self) -> bool {
        self.observation_stale.load(Relaxed)
    }

    /// 容量观测失败登记：只记录失败与失联状态，**绝不**修改 used_bytes、
    /// capacity_state 或 Protect 判定——旧的有效数据保持不变，也不伪造 Normal。
    pub fn observe_failed(&self) {
        self.observation_failures.fetch_add(1, Relaxed);
        self.observation_stale.store(true, Relaxed);
    }

    pub fn capacity_bytes(&self) -> u64 {
        self.capacity_bytes
    }

    /// 占用百分比（预算为 0 时返回 None，表示未启用上限）。
    pub fn percent_used(&self) -> Option<f64> {
        (self.capacity_bytes > 0).then(|| {
            self.used_bytes.load(Relaxed) as f64 * 100.0 / self.capacity_bytes as f64
        })
    }

    pub fn dropped_ordinary(&self) -> u64 {
        self.dropped_ordinary.load(Relaxed)
    }

    /// 因严格级/高危预留线被拒的普通事件数（硬保护态的丢弃不计入；
    /// 该计数是 [`Self::dropped_ordinary`] 的子集，供指标接线区分丢弃归属）。
    pub fn dropped_reserve(&self) -> u64 {
        self.dropped_reserve.load(Relaxed)
    }

    pub fn dropped_of(&self, event_type: &str) -> u64 {
        ORDINARY_EVENT_TYPES
            .iter()
            .position(|t| *t == event_type)
            .map(|index| self.dropped_by_type[index].load(Relaxed))
            .unwrap_or(0)
    }

    pub fn transitions(&self) -> u64 {
        self.transitions.load(Relaxed)
    }

    pub fn protect_entries(&self) -> u64 {
        self.protect_entries.load(Relaxed)
    }

    pub fn last_change_at(&self) -> Option<DateTime<Utc>> {
        let millis = self.last_change_ms.load(Relaxed);
        (millis != 0)
            .then(|| DateTime::from_timestamp_millis(millis))
            .flatten()
    }

    /// 由维护任务或独立容量观测任务用实测占用刷新状态。
    /// 返回状态变化（旧, 新），未变化返回 None。
    pub fn observe(&self, used_bytes: u64) -> Option<(CapacityState, CapacityState)> {
        let previous = self.state();
        let next = next_capacity_state(
            previous,
            used_bytes,
            self.capacity_bytes,
            self.warning_pct,
            self.pressure_pct,
            self.strict_pct,
            self.recovery_pct,
        );
        self.used_bytes.store(used_bytes, Relaxed);
        self.last_observed_ms
            .store(Utc::now().timestamp_millis(), Relaxed);
        self.observation_stale.store(false, Relaxed);
        if next == previous {
            return None;
        }
        let code = match next {
            CapacityState::Normal => 0,
            CapacityState::Warning => 1,
            CapacityState::Protect => 2,
            CapacityState::Recovery => 3,
            CapacityState::Pressure => 4,
            CapacityState::Strict => 5,
        };
        self.state.store(code, Relaxed);
        self.transitions.fetch_add(1, Relaxed);
        if next == CapacityState::Protect {
            self.protect_entries.fetch_add(1, Relaxed);
        }
        self.last_change_ms
            .store(Utc::now().timestamp_millis(), Relaxed);
        Some((previous, next))
    }

    /// 优先级准入：Strict/Protect 态（或普通事件越过预留线/物理压力）下只保留
    /// 重要数据行与**告警证据**，返回（保留, 丢弃数）。
    ///
    /// `pins` 为告警证据固定集合：告警已引用的原始事件即便属于普通类型也予以保留，
    /// 避免「告警留下了、证据被丢掉」的悬空引用。
    ///
    /// 高危预留语义：普通事件的硬限触发点是 `capacity * (1 - reserve)`；
    /// 高严重度/告警/pinned 证据事件在该线与 `capacity` 全额之间仍被接受，
    /// 预留不被普通事件挤占。
    pub fn admit(
        &self,
        events: Vec<UnifiedEvent>,
        pins: Option<&crate::evidence_pins::EvidencePinSet>,
    ) -> (Vec<UnifiedEvent>, usize) {
        if !self.restricting() {
            return (events, 0);
        }
        // 丢弃归属：非硬保护（Protect/磁盘/binlog）时的丢弃来自 Strict 级或预留线。
        let reserve_triggered = !self.protecting();
        let mut keep = Vec::with_capacity(events.len());
        let mut dropped = 0usize;
        for event in events {
            let ty = event.event_type.as_str();
            let protected = is_protected(ty, event.severity as i8);
            let pinned = pins.is_some_and(|set| set.contains(&event.event_id));
            if protected || pinned {
                keep.push(event);
            } else {
                dropped += 1;
                if let Some(index) = ORDINARY_EVENT_TYPES.iter().position(|t| *t == ty) {
                    self.dropped_by_type[index].fetch_add(1, Relaxed);
                }
            }
        }
        if dropped > 0 {
            self.dropped_ordinary
                .fetch_add(dropped as u64, Relaxed);
            if reserve_triggered {
                self.dropped_reserve
                    .fetch_add(dropped as u64, Relaxed);
            }
        }
        (keep, dropped)
    }

    /// 兼容入口：无证据固定集合时的准入。
    pub fn filter_events(&self, events: Vec<UnifiedEvent>) -> (Vec<UnifiedEvent>, usize) {
        self.admit(events, None)
    }
}

/// 保留策略参数（由配置映射）。
#[derive(Debug, Clone)]
pub struct RetentionParams {
    pub delete_batch_size: u32,
    pub max_batches_per_cycle: u32,
    pub event_retention_days: u32,
    /// 普通事件保留小时数；缺省时使用 `event_retention_days`。
    pub event_retention_hours: Option<u32>,
    /// 0 = 不按时间清理重要安全数据。
    pub protected_retention_days: u32,
    pub process_retention_days: u32,
    pub stat_retention_days: u32,
    pub max_consecutive_failures: u32,
    /// 物理磁盘保护线（字节）。0 = 不启用。
    pub disk_free_floor_bytes: u64,
    /// 单轮清理的时间预算（毫秒）：防止一次清理长期占用数据库。
    pub cleanup_time_budget_ms: u64,
    /// 单周期删除总行数硬预算（跨所有清理目标）。超出即结束本轮。
    pub max_rows_per_cycle: u64,
    /// 证据完整性对账（含 legacy 分类与 pin_state 重算）的最小轮次间隔。
    /// 1 = 每轮执行（库层缺省，兼容旧行为与测试）；生产配置默认降频。
    /// 上次对账发现不一致时忽略该间隔，每轮复查以便持续阻断并尽快恢复。
    pub reconcile_interval_rounds: u32,
    /// 证据字典 GC 的最小轮次间隔。1 = 每轮执行（库层缺省）。
    pub evidence_gc_interval_rounds: u32,
}

impl Default for RetentionParams {
    fn default() -> Self {
        Self {
            delete_batch_size: 500,
            max_batches_per_cycle: 200,
            event_retention_days: 3,
            event_retention_hours: None,
            protected_retention_days: 90,
            process_retention_days: 90,
            stat_retention_days: 3,
            max_consecutive_failures: 3,
            disk_free_floor_bytes: DEFAULT_DISK_FREE_FLOOR_BYTES,
            cleanup_time_budget_ms: DEFAULT_CLEANUP_TIME_BUDGET_MS,
            max_rows_per_cycle: MAX_ROWS_PER_CYCLE,
            reconcile_interval_rounds: 1,
            evidence_gc_interval_rounds: 1,
        }
    }
}

/// 单次维护周期结果（日志与测试断言用）。
#[derive(Debug, Default, Clone, Serialize)]
pub struct CycleReport {
    pub ordinary_events_deleted: u64,
    pub protected_events_deleted: u64,
    pub processes_deleted: u64,
    pub stats_deleted: u64,
    pub capacity_bytes: Option<u64>,
    pub capacity_state: CapacityState,
    /// 实测占用占预算的百分比；预算未启用时为 None。
    pub capacity_percent: Option<f64>,
    /// 实测的卷剩余空间（字节）；未探测时为 None。
    pub disk_free_bytes: Option<u64>,
    /// 本轮结束时是否处于物理磁盘压力（剩余空间低于保护线）。
    pub disk_pressure: bool,
    pub elapsed_ms: u64,
    pub reclaimed_bytes: u64,
    /// 本轮因证据固定而豁免删除的普通事件数（最多等于排除列表长度）。
    pub evidence_exempted: u64,
    /// 未进入内存快照的条目数。持久化引用仍由数据库索引保护。
    pub evidence_exempt_truncated: u64,
    /// 历史告警的引用索引完整后，才允许清理事件。
    pub evidence_index_complete: bool,
    /// 对账发现的证据不一致/历史缺失条目总数（0 表示未发现）。
    pub evidence_integrity_issues: u64,
    /// 本轮对账发现的非 legacy 缺失源事件（不同 evidence_id 数）。
    pub missing_source_events: u64,
    /// 本轮对账发现的 legacy 孤儿告警数（信息性，不阻断删除）。
    pub legacy_orphan_alerts: u64,
    /// 本轮对账发现的 legacy 告警缺失 evidence_id 数（信息性，不阻断删除）。
    pub legacy_missing_events: u64,
    /// 本轮 retention 前新登记为 legacy 的告警数。
    pub legacy_newly_marked: u64,
    /// 本轮对账发现的告警版本/内容哈希不一致条数。
    pub alert_version_mismatches: u64,
    /// 本轮对账发现的载荷引用与引用束不一致条数。
    pub alert_payload_ref_mismatches: u64,
    /// 因引用保护所依赖的结构性不一致而阻止了本轮危险删除（事件/证据 GC）。
    pub evidence_deletes_blocked: bool,
    /// 本轮是否实际执行了证据完整性对账（含 legacy 分类与 pin_state 重算）。
    pub evidence_reconcile_performed: bool,
    /// 本轮是否实际执行了证据字典 GC。
    pub evidence_gc_performed: bool,
    /// 本轮实际执行的删除写事务批次数（每批 ≤ `MAX_DELETE_TX_ROWS`）。
    pub cleanup_batches: u64,
    /// 本轮删除写事务总耗时（毫秒，BEGIN IMMEDIATE → COMMIT）。
    pub cleanup_tx_total_ms: u64,
    /// 单批删除写事务最大耗时（毫秒）。
    pub cleanup_tx_max_ms: u64,
    /// 单批候选扫描（只读，不持写锁）最大耗时（毫秒）。
    pub cleanup_scan_max_ms: u64,
    /// 等待实时写让出/写闸门最大耗时（毫秒）。
    pub cleanup_lock_wait_max_ms: u64,
    pub errors: Vec<String>,
}

/// 对账/GC 降频门控状态。
///
/// 每轮 Retention 在内存中调用一次 [`FailureCounters::note_round`] 计数。
/// 门控按轮次间隔放行：
/// - 距离上次实际执行的轮次达到间隔才再次执行；
/// - 上一轮发现不一致/失败时强制每轮复查（`last_unhealthy`），持续阻断危险删除并尽快恢复；
/// - 首次调用必定执行（`last_*_round = 0`），保证启动后的第一轮完成全量对账。
#[derive(Debug, Clone, Copy)]
struct ThrottleGate {
    last_round: u64,
    last_unhealthy: bool,
}

impl Default for ThrottleGate {
    fn default() -> Self {
        Self {
            last_round: 0,
            last_unhealthy: false,
        }
    }
}

impl ThrottleGate {
    /// 判定本轮是否执行：`interval <= 1`、首次、或上一轮不健康（强制复查）时放行。
    fn due(&self, round: u64, interval: u32) -> bool {
        let interval = u64::from(interval.max(1));
        if self.last_round == 0 || self.last_unhealthy {
            return true;
        }
        round.saturating_sub(self.last_round) >= interval
    }

    fn mark(&mut self, round: u64, healthy: bool) {
        self.last_round = round;
        self.last_unhealthy = !healthy;
    }
}

/// 各清理目标的连续失败计数（超过上限后本会话内暂停该目标，避免无限重试）。
///
/// 另记录对账/GC 降频所需的轮次计数与门控状态（仅内存，不落库）。
#[derive(Debug, Default)]
pub struct FailureCounters {
    ordinary: u32,
    protected: u32,
    process: u32,
    stat: u32,
    capacity: u32,
    /// 已执行的 Retention 轮次（从 1 开始）。
    round: u64,
    /// 证据完整性对账（含 legacy 分类）降频门控。
    reconcile_gate: ThrottleGate,
    /// 证据字典 GC 降频门控。
    evidence_gc_gate: ThrottleGate,
}

/// 执行一轮保留清理 + 容量刷新。幂等，可安全重复调用。
///
/// `pins` 为告警证据固定集合：普通事件清理会排除这些事件 ID，使仍被告警引用的
/// 证据不因容量/保留期先于告警消失。`None` 表示不启用证据豁免。
pub async fn run_cycle(
    db: &Database,
    guard: &CapacityGuard,
    params: &RetentionParams,
    failures: &mut FailureCounters,
    pins: Option<&EvidencePinSet>,
    disk_free_bytes: Option<u64>,
    other_storage_bytes: Result<u64, String>,
) -> CycleReport {
    run_cycle_inner(
        db,
        guard,
        params,
        failures,
        pins,
        disk_free_bytes,
        other_storage_bytes,
        None,
        true,
        true,
    )
    .await
}

/// 带暂停/恢复控制与批次统计的保留清理周期（生产调度入口使用）。
#[allow(clippy::too_many_arguments)]
pub async fn run_cycle_with_control(
    db: &Database,
    guard: &CapacityGuard,
    params: &RetentionParams,
    failures: &mut FailureCounters,
    pins: Option<&EvidencePinSet>,
    disk_free_bytes: Option<u64>,
    other_storage_bytes: Result<u64, String>,
    control: Option<&RetentionControl>,
) -> CycleReport {
    run_cycle_inner(
        db,
        guard,
        params,
        failures,
        pins,
        disk_free_bytes,
        other_storage_bytes,
        control,
        true,
        true,
    )
    .await
}

/// 执行一轮保留清理的内部实现。
///
/// `allow_protected_deletion=false` 时跳过重要安全数据（告警/高风险/审计）删除；
/// `allow_evidence_gc=false` 时跳过证据字典 GC。人工触发入口使用这两个限制，
/// 确保人工清理只回收过期普通事件/统计，不触碰受保护数据、告警及证据。
#[allow(clippy::too_many_arguments)]
async fn run_cycle_inner(
    db: &Database,
    guard: &CapacityGuard,
    params: &RetentionParams,
    failures: &mut FailureCounters,
    pins: Option<&EvidencePinSet>,
    disk_free_bytes: Option<u64>,
    other_storage_bytes: Result<u64, String>,
    control: Option<&RetentionControl>,
    allow_protected_deletion: bool,
    allow_evidence_gc: bool,
) -> CycleReport {
    let started = Instant::now();
    let mut report = CycleReport::default();
    let mut delete_stats = DeleteStats::default();
    let now = Utc::now();
    // 单轮总时间预算：清理不得长期占用数据库（避免与采集写入争锁、拉长同步延迟）。
    // 到期只是结束本轮，下一轮接着删（分批删除天然幂等、可续）。
    let deadline = started
        + Duration::from_millis(params.cleanup_time_budget_ms.clamp(1_000, 3_600_000));
    // 周期总行数硬预算：无论配置如何组合，单周期删除总量不得超过 MAX_ROWS_PER_CYCLE。
    // 该预算跨所有清理目标共享，先到者生效（时间预算、批次上限、行数预算三者取最严）。
    let mut row_budget = params
        .max_rows_per_cycle
        .max(1)
        .min(MAX_ROWS_PER_CYCLE);

    // 1) 容量刷新（清理任务不受写入保护影响）。
    let storage_bytes = |other: u64| db.sqlite_file_bytes().map(|value| value.saturating_add(other));
    let capacity = other_storage_bytes.as_ref().map_err(Clone::clone)
        .and_then(|other| storage_bytes(*other).map_err(|error| error.to_string()));
    match capacity {
        Ok(bytes) => {
            failures.capacity = 0;
            report.capacity_bytes = Some(bytes);
            let transition = guard.observe(bytes);
            report.capacity_state = guard.state();
            report.capacity_percent = guard.percent_used();
            if let Some((from, to)) = transition {
                match to {
                    CapacityState::Protect => warn!(
                        used = bytes,
                        capacity = guard.capacity_bytes(),
                        percent = report.capacity_percent,
                        "storage capacity limit reached; ordinary event writes are protected"
                    ),
                    CapacityState::Strict => warn!(
                        used = bytes,
                        capacity = guard.capacity_bytes(),
                        percent = report.capacity_percent,
                        ordinary_hard_limit = ?guard.ordinary_hard_limit_bytes(),
                        "storage capacity at strict level; only core security events are admitted"
                    ),
                    CapacityState::Pressure => warn!(
                        used = bytes,
                        capacity = guard.capacity_bytes(),
                        percent = report.capacity_percent,
                        auto_cleanup = "gated by maintenance.auto_cleanup_on_pressure",
                        "storage capacity at pressure level (observability only unless enforcement enabled)"
                    ),
                    CapacityState::Recovery => info!(
                        used = bytes,
                        percent = report.capacity_percent,
                        "storage capacity dropped below the recovery line; ordinary writes resumed"
                    ),
                    CapacityState::Warning => {
                        warn!(used = bytes, "storage capacity above warning threshold")
                    }
                    CapacityState::Normal => info!(
                        used = bytes,
                        from = ?from,
                        "storage capacity back to normal"
                    ),
                }
            }
        }
        Err(error) => {
            failures.capacity += 1;
            report
                .errors
                .push(format!("capacity probe failed: {error}"));
        }
    }

    // 1b) 物理磁盘保护（与逻辑预算独立）：剩余空间低于保护线时强制保护普通事件写入。
    // 依据：逻辑预算只管「业务数据长多大」，管不了 binlog/undo/构建产物把整个卷写满。
    if let Some(free) = disk_free_bytes {
        report.disk_free_bytes = Some(free);
        if let Some((from, to)) = guard.observe_disk(free, params.disk_free_floor_bytes) {
            if to {
                warn!(
                    free,
                    floor = params.disk_free_floor_bytes,
                    "disk free space below the safety floor; ordinary event writes are protected"
                );
            } else {
                info!(free, from, "disk free space recovered above the safety floor");
            }
        }
        report.disk_pressure = guard.disk_pressure();
    }

    match crate::alert_evidence::is_complete(db).await {
        Ok(complete) => report.evidence_index_complete = complete,
        Err(error) => report
            .errors
            .push(format!("alert evidence index status check failed: {error}")),
    }

    // 每轮开始时推进轮次计数（供对账/GC 降频门控判断）。
    // 若运维已暂停清理，在进入任何对账/删除之前等待恢复，不持有写锁。
    if let Some(control) = control {
        control.wait_if_paused().await;
    }
    failures.round = failures.round.saturating_add(1);
    let round = failures.round;
    // 间隔 0 按 1 处理（每轮执行），避免关闭对账而失去危险删除的阻断防线。
    let reconcile_due = failures.reconcile_gate.due(round, params.reconcile_interval_rounds);

    // 1b-2) 历史孤儿告警分类（幂等、只写独立 legacy 标记表，不改告警内容/引用）：
    // 必须在证据完整性对账之前执行，使对账能够把不可恢复的缺失与新的缺口区分开。
    // 与完整性对账共享同一降频门控（两者都是全表级扫描，须成对执行）。
    if reconcile_due && report.evidence_index_complete {
        if let Some(pool) = db.sqlite_pool() {
            match crate::alert_legacy::classify_legacy_orphans(pool).await {
                Ok(mark) => {
                    report.legacy_newly_marked = mark.newly_marked;
                    if mark.newly_marked > 0 {
                        warn!(
                            newly_marked = mark.newly_marked,
                            total_legacy = mark.total_legacy,
                            orphans_detected = mark.orphans_detected,
                            "historical orphan alerts marked as legacy (source events missing and unrecoverable)"
                        );
                    }
                }
                Err(error) => {
                    warn!(%error, "legacy classification failed; retention continues without new markers");
                }
            }
        }
    }

    // 1c) 证据对账与引用计数刷新（按 `reconcile_interval_rounds` 降频）。
    // 先做只读结构对账：发现缺失引用/孤儿/反向索引不一致时阻止本轮危险删除，
    // 绝不静默修正或丢弃证据；计数不一致与历史缺失如实计入报告。
    let mut evidence_consistent = true;
    let mut pin_state_ok = true;
    let mut needs_pin_reconcile = false;
    if reconcile_due {
        report.evidence_reconcile_performed = true;
        if let Some(pool) = db.sqlite_pool() {
            match crate::alert_evidence_store::reconcile_evidence_integrity(
                pool,
                EVIDENCE_INTEGRITY_SCAN_LIMIT,
            )
            .await
            {
                Ok(integrity) => {
                    report.missing_source_events = integrity.missing_source_events;
                    report.legacy_orphan_alerts = integrity.legacy_orphan_alerts;
                    report.legacy_missing_events = integrity.legacy_missing_events;
                    report.alert_version_mismatches = integrity.alert_version_mismatches;
                    report.alert_payload_ref_mismatches = integrity.alert_payload_ref_mismatches;
                    needs_pin_reconcile = integrity.missing_pin_states > 0
                        || integrity.orphan_pin_states > 0
                        || integrity.state_count_mismatches > 0;
                    report.evidence_integrity_issues = integrity.corrupt_bundles
                        + integrity.dangling_ref_pins
                        + integrity.orphan_index_map
                        + integrity.orphan_index_alert
                        + integrity.index_not_in_bundle
                        + integrity.missing_reverse_index
                        + integrity.bundle_without_alert
                        + integrity.missing_source_events
                        + integrity.alert_missing_version_state
                        + integrity.version_state_without_alert
                        + integrity.tombstone_with_live_alert
                        + integrity.alert_version_mismatches
                        + integrity.bundle_alert_time_mismatches
                        + integrity.alerts_missing_evidence_bundle
                        + integrity.alert_payload_ref_mismatches
                        + integrity.allocator_missing
                        + integrity.allocator_below_used
                        + integrity.missing_pin_states
                        + integrity.orphan_pin_states
                        + integrity.state_count_mismatches
                        + integrity.unrecoverable_missing;
                    if integrity.blocks_deletion() {
                        evidence_consistent = false;
                        report.evidence_deletes_blocked = true;
                        report.errors.push(format!(
                            "evidence integrity check blocked deletions: dangling_ref_pins={} orphan_index_map={} orphan_index_alert={} index_not_in_bundle={} missing_reverse_index={} bundle_without_alert={} corrupt_bundles={} missing_source_events={} alert_missing_version_state={} version_state_without_alert={} tombstone_with_live_alert={} alert_version_mismatches={} bundle_alert_time_mismatches={} alerts_missing_evidence_bundle={} alert_payload_ref_mismatches={} allocator_issue={}/{}",
                            integrity.dangling_ref_pins,
                            integrity.orphan_index_map,
                            integrity.orphan_index_alert,
                            integrity.index_not_in_bundle,
                            integrity.missing_reverse_index,
                            integrity.bundle_without_alert,
                            integrity.corrupt_bundles,
                            integrity.missing_source_events,
                            integrity.alert_missing_version_state,
                            integrity.version_state_without_alert,
                            integrity.tombstone_with_live_alert,
                            integrity.alert_version_mismatches,
                            integrity.bundle_alert_time_mismatches,
                            integrity.alerts_missing_evidence_bundle,
                            integrity.alert_payload_ref_mismatches,
                            integrity.allocator_missing,
                            integrity.allocator_below_used
                        ));
                    }
                }
                Err(error) => {
                    evidence_consistent = false;
                    report.evidence_deletes_blocked = true;
                    report
                        .errors
                        .push(format!("evidence integrity reconciliation failed: {error}"));
                }
            }
            // 结构性异常时不静默修正派生计数；只有证据一致性成立且确实存在计数漂移时才
            // 重算全部 pin_state（对账已证明一致时跳过，避免每轮对 9 万+ 行做无谓更新）。
            if evidence_consistent {
                if needs_pin_reconcile {
                    if let Err(error) =
                        crate::alert_evidence_store::reconcile_pin_states(pool).await
                    {
                        pin_state_ok = false;
                        report
                            .errors
                            .push(format!("evidence pin state reconcile failed: {error}"));
                    }
                }
            } else {
                pin_state_ok = false;
            }
        } else {
            evidence_consistent = false;
            pin_state_ok = false;
        }
        // 健康判定：结构一致（阻断条件未触发）且无错误；计数漂移可由 pin_state 重算恢复，
        // 下一轮无需强制复查（它与结构损坏不同，不会让删除越过引用保护）。
        let healthy = evidence_consistent && pin_state_ok && report.errors.is_empty();
        failures.reconcile_gate.mark(round, healthy);
    }
    let delete_safe = pin_state_ok && evidence_consistent;

    // 2) 采集统计（最低价值优先；0 = 停用）。
    //
    // 分级清理顺序（低价值优先）：统计 → 过期普通事件 → 重要安全数据 →
    // 进程归因实例 → 证据字典 GC。行数/批次/时间三类预算跨目标共享，先到者生效；
    // 任何目标都不触碰受保护表：identity_user / device_registry / audit_log /
    // system_setting / trust_list / quarantine_record / _sqlx_migrations。
    if delete_safe
        && report.evidence_index_complete
        && params.stat_retention_days > 0
        && failures.stat < params.max_consecutive_failures
    {
        let cutoff = cutoff(now, params.stat_retention_days);
        match delete_batches(
            db,
            "system_ingest_stat",
            "1=1",
            cutoff,
            params,
            &[],
            deadline,
            &mut row_budget,
            control,
            &mut delete_stats,
        )
        .await
        {
            Ok(n) => {
                failures.stat = 0;
                report.stats_deleted = n;
            }
            Err(error) => {
                failures.stat += 1;
                report.errors.push(format!("stat cleanup failed: {error}"));
            }
        }
    }

    // 3) 普通事件过期清理（分批，排除仍被存续告警引用的证据）。
    if delete_safe && report.evidence_index_complete && failures.ordinary < params.max_consecutive_failures {
        let cutoff = match params.event_retention_hours {
            // 极大保留期超出日期范围时，使用最早日期以避免删除或溢出。
            Some(hours) => now
                .checked_sub_signed(TimeDelta::hours(i64::from(hours)))
                .unwrap_or(DateTime::<Utc>::MIN_UTC),
            None => cutoff(now, params.event_retention_days),
        };
        let exemptions = pins
            .map(|set| set.snapshot_ids(crate::evidence_pins::DEFAULT_PIN_CAPACITY))
            .unwrap_or_default();
        report.evidence_exempted = exemptions.len() as u64;
        if let Some(set) = pins {
            report.evidence_exempt_truncated = set.len().saturating_sub(exemptions.len()) as u64;
        }
        match delete_batches(
            db,
            "security_event",
            ordinary_filter_sql(),
            cutoff,
            params,
            &exemptions,
            deadline,
            &mut row_budget,
            control,
            &mut delete_stats,
        )
        .await
        {
            Ok(n) => {
                failures.ordinary = 0;
                report.ordinary_events_deleted = n;
            }
            Err(error) => {
                failures.ordinary += 1;
                report
                    .errors
                    .push(format!("ordinary event cleanup failed: {error}"));
            }
        }
    }

    // 4) 重要安全数据独立保留（可关闭）。
    if allow_protected_deletion
        && delete_safe
        && report.evidence_index_complete
        && !guard.protecting()
        && params.protected_retention_days > 0
        && failures.protected < params.max_consecutive_failures
    {
        let cutoff = cutoff(now, params.protected_retention_days);
        match delete_batches(
            db,
            "security_event",
            protected_filter_sql(),
            cutoff,
            params,
            &[],
            deadline,
            &mut row_budget,
            control,
            &mut delete_stats,
        )
        .await
        {
            Ok(n) => {
                failures.protected = 0;
                report.protected_events_deleted = n;
            }
            Err(error) => {
                failures.protected += 1;
                report
                    .errors
                    .push(format!("protected event cleanup failed: {error}"));
            }
        }
    }

    // 5) 进程归因实例（与重要数据保留期对齐，保护仍在引用的上下文；0 = 停用）。
    // protected_retention_days=0 表示重要数据永不按时间删除；归因上下文与之对齐，
    // 也必须停止按时间删除，否则会删掉仍被留存告警引用的实例。
    if delete_safe
        && report.evidence_index_complete
        && params.protected_retention_days > 0
        && params.process_retention_days > 0
        && failures.process < params.max_consecutive_failures
    {
        let cutoff = cutoff(now, params.process_retention_days);
        match delete_batches(
            db,
            "process_instance",
            "1=1",
            cutoff,
            params,
            &[],
            deadline,
            &mut row_budget,
            control,
            &mut delete_stats,
        )
        .await
        {
            Ok(n) => {
                failures.process = 0;
                report.processes_deleted = n;
            }
            Err(error) => {
                failures.process += 1;
                report
                    .errors
                    .push(format!("process cleanup failed: {error}"));
            }
        }
    }

    // 6) 证据字典回收：零引用且已过安全窗（默认 24h）的条目随 Retention 一起清理。
    // 按 `evidence_gc_interval_rounds` 降频；仅在上次对账健康且本轮未出现阻断时执行。
    if pin_state_ok
        && evidence_consistent
        && allow_evidence_gc
        && failures.evidence_gc_gate.due(round, params.evidence_gc_interval_rounds)
    {
        if let Some(control) = control {
            control.wait_if_paused().await;
        }
        report.evidence_gc_performed = true;
        let mut gc_ok = true;
        if let Some(pool) = db.sqlite_pool() {
            let grace_cutoff = now
                - TimeDelta::seconds(
                    crate::alert_evidence_store::EVIDENCE_PIN_SAFETY_WINDOW_SECS,
                );
            match crate::alert_evidence_store::gc_unreferenced_pins(pool, grace_cutoff).await {
                Ok(removed) if removed > 0 => {
                    info!(removed, "evidence dictionary entries reclaimed after safety window");
                }
                Ok(_) => {}
                Err(error) => {
                    gc_ok = false;
                    report
                        .errors
                        .push(format!("evidence dictionary GC failed: {error}"));
                }
            }
        }
        failures.evidence_gc_gate.mark(round, gc_ok);
    }

    // 增量 vacuum 不再以「本轮删过行」为前提：上一轮 DELETE 遗留的 freelist 只有真正
    // 调用 reclaim_free_pages 才会从文件尾部释放。只要还在时间预算内就执行一次。
    if Instant::now() < deadline {
        if let Some(control) = control {
            control.wait_if_paused().await;
        }
        match db.reclaim_free_pages().await {
            Ok(bytes) => report.reclaimed_bytes = bytes,
            Err(error) => report.errors.push(format!("incremental vacuum failed: {error}")),
        }
    }
    if let Ok(other) = other_storage_bytes {
        if let Ok(bytes) = storage_bytes(other) {
            guard.observe(bytes);
            report.capacity_bytes = Some(bytes);
            report.capacity_state = guard.state();
            report.capacity_percent = guard.percent_used();
        }
    }
    report.cleanup_batches = delete_stats.batches;
    report.cleanup_tx_total_ms = delete_stats.tx_total_ms;
    report.cleanup_tx_max_ms = delete_stats.tx_max_ms;
    report.cleanup_scan_max_ms = delete_stats.scan_max_ms;
    report.cleanup_lock_wait_max_ms = delete_stats.lock_wait_max_ms;
    report.elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
    report
}

fn cutoff(now: DateTime<Utc>, days: u32) -> DateTime<Utc> {
    now - TimeDelta::days(i64::from(days))
}

/// 独立容量观测结果：只测量与刷新，默认不含任何删除动作。
#[derive(Debug, Default, Clone, Serialize)]
pub struct CapacityObservation {
    /// 实测的容量预算占用（主库 + WAL/SHM + 其他纳入预算的目录）；
    /// 测量失败时为 None（此时 guard 保留最近一次有效值，不重置为 0）。
    pub used_bytes: Option<u64>,
    /// 实测的卷剩余空间；探测失败时为 None。
    pub disk_free_bytes: Option<u64>,
    /// 本次观测产生的**逻辑容量状态**迁移（旧, 新）。
    /// 物理磁盘/binlog 压力边沿不在此列，避免伪 (state,state) 自迁移误触发加压清理。
    pub transitions: Vec<(CapacityState, CapacityState)>,
    /// 本次观测中的物理磁盘压力边沿（旧, 新）；与容量状态迁移独立记录。
    pub disk_pressure_transition: Option<(bool, bool)>,
    /// 观测错误明细（非空即代表本次结果不可信，guard 已标记 stale）。
    pub errors: Vec<String>,
    /// 进入加压区（Pressure/Strict/Protect）边沿触发的有界清理结果。
    /// 未启用 `auto_cleanup_on_pressure` 响应或本次无进入边沿时为 None。
    pub pressure_cleanup: Option<PressureCleanupOutcome>,
}

/// 加压边沿触发的有界清理结果（85% 级响应，`auto_cleanup_on_pressure` 语义）。
#[derive(Debug, Default, Clone, Serialize)]
pub struct PressureCleanupOutcome {
    /// 是否执行了清理轮。
    pub triggered: bool,
    /// 累计删除行数（过期普通事件/进程实例/统计；重要安全数据恒为 0）。
    pub deleted_rows: u64,
    /// 清理轮的错误明细（空 = 全部成功）。
    pub errors: Vec<String>,
}

/// 独立容量观测：与 Retention 删除**完全解耦**的只读测量。
///
/// - 与 `run_cycle` 复用同一套口径（`sqlite_file_bytes` + 其他存储目录 +
///   `data_volume_free_bytes`），避免两套统计；
/// - 只调用 `CapacityGuard::observe` / `observe_disk`，**绝不**执行删除、
///   VACUUM、incremental_vacuum 或 WAL 强制清理；
/// - 测量失败时调用 `observe_failed()`：不重置 used_bytes、不伪造 Normal，
///   只累计失败并标记失联，由 health 端如实暴露；
/// - 只做文件元数据 stat 与卷剩余空间查询，不获取 SQLite 连接/事务，
///   与写入、checkpoint 无锁竞争。
pub async fn observe_capacity(
    db: &Database,
    guard: &CapacityGuard,
    other_storage_bytes: Result<u64, String>,
    disk_free_bytes: Option<u64>,
    disk_floor_bytes: u64,
) -> CapacityObservation {
    observe_capacity_and_respond(
        db,
        guard,
        other_storage_bytes,
        disk_free_bytes,
        disk_floor_bytes,
        None,
        None,
    )
    .await
}

/// 独立容量观测 + 加压响应（`maintenance.auto_cleanup_on_pressure` 的执行入口）。
///
/// `pressure_cleanup_params` 为 `Some` 时：一旦观测到**进入**加压区
/// （Pressure/Strict/Protect）的边沿，立即执行一次有界保留清理轮。该轮与人工触发
/// 同口径：只回收过期普通事件/进程实例/统计（`allow_protected_deletion=false`、
/// `allow_evidence_gc=false`），不删除重要安全数据、不做证据 GC，并受
/// `MAX_ROWS_PER_CYCLE`、`delete_batch_size`、`max_batches_per_cycle` 与时间预算
/// 硬约束；证据保护（pins 豁免 + DELETE 内反向索引复验）完整生效。
/// 触发是**边沿**的：同处加压区的后续观测不重复触发。`None` 时行为与
/// [`observe_capacity`] 完全一致（缺省兼容）。
pub async fn observe_capacity_and_respond(
    db: &Database,
    guard: &CapacityGuard,
    other_storage_bytes: Result<u64, String>,
    disk_free_bytes: Option<u64>,
    disk_floor_bytes: u64,
    pins: Option<&EvidencePinSet>,
    pressure_cleanup_params: Option<&RetentionParams>,
) -> CapacityObservation {
    let mut result = CapacityObservation::default();
    let storage_bytes =
        |other: u64| db.sqlite_file_bytes().map(|value| value.saturating_add(other));
    let capacity = other_storage_bytes.as_ref().map_err(Clone::clone)
        .and_then(|other| storage_bytes(*other).map_err(|error| error.to_string()));
    match capacity {
        Ok(bytes) => {
            result.used_bytes = Some(bytes);
            if let Some((from, to)) = guard.observe(bytes) {
                match to {
                    CapacityState::Protect => warn!(
                        used = bytes,
                        capacity = guard.capacity_bytes(),
                        percent = guard.percent_used(),
                        "capacity observer: storage capacity limit reached; ordinary event writes are protected"
                    ),
                    CapacityState::Strict => warn!(
                        used = bytes,
                        capacity = guard.capacity_bytes(),
                        percent = guard.percent_used(),
                        ordinary_hard_limit = ?guard.ordinary_hard_limit_bytes(),
                        "capacity observer: storage capacity at strict level; only core security events are admitted"
                    ),
                    CapacityState::Pressure => warn!(
                        used = bytes,
                        capacity = guard.capacity_bytes(),
                        percent = guard.percent_used(),
                        auto_cleanup = "gated by maintenance.auto_cleanup_on_pressure",
                        "capacity observer: storage capacity at pressure level"
                    ),
                    CapacityState::Recovery => info!(
                        used = bytes,
                        percent = guard.percent_used(),
                        "capacity observer: storage capacity dropped below the recovery line; ordinary writes resumed"
                    ),
                    CapacityState::Warning => warn!(
                        used = bytes,
                        "capacity observer: storage capacity above warning threshold"
                    ),
                    CapacityState::Normal => info!(
                        used = bytes,
                        from = ?from,
                        "capacity observer: storage capacity back to normal"
                    ),
                }
                result.transitions.push((from, to));
            }
        }
        Err(error) => {
            guard.observe_failed();
            result
                .errors
                .push(format!("capacity probe failed: {error}"));
            warn!(error = %error, "capacity observation failed; keeping last known values");
        }
    }
    if let Some(free) = disk_free_bytes {
        result.disk_free_bytes = Some(free);
        if let Some(edge) = guard.observe_disk(free, disk_floor_bytes) {
            if edge.1 {
                warn!(
                    free,
                    floor = disk_floor_bytes,
                    "capacity observer: disk free space below the safety floor; ordinary event writes are protected"
                );
            } else {
                info!(free, from = edge.0, "capacity observer: disk free space recovered above the safety floor");
            }
            // 磁盘压力与逻辑容量相互独立：单独记录边沿，不写入 transitions，
            // 也不参与 entered_pressure 判定（容量状态未变时不得触发有界清理）。
            result.disk_pressure_transition = Some(edge);
        }
    }
    // 85% 加压响应：仅真实容量状态迁移进入加压区的边沿上执行一次有界清理轮
    // （maintenance.enabled 与否均可执行——该入口由独立容量观测任务调用）。
    let entered_pressure = result
        .transitions
        .iter()
        .any(|(_, to)| matches!(to, CapacityState::Pressure | CapacityState::Strict | CapacityState::Protect));
    if entered_pressure {
        if let Some(params) = pressure_cleanup_params {
            let mut failures = FailureCounters::default();
            let cycle = run_cycle_inner(
                db,
                guard,
                params,
                &mut failures,
                pins,
                disk_free_bytes,
                other_storage_bytes.clone(),
                None,
                false,
                false,
            )
            .await;
            let deleted_rows = cycle.ordinary_events_deleted
                + cycle.processes_deleted
                + cycle.stats_deleted;
            info!(
                deleted_rows,
                errors = cycle.errors.len(),
                ordinary = cycle.ordinary_events_deleted,
                stats = cycle.stats_deleted,
                processes = cycle.processes_deleted,
                "pressure-response cleanup finished (bounded, ordinary-only)"
            );
            result.pressure_cleanup = Some(PressureCleanupOutcome {
                triggered: true,
                deleted_rows,
                errors: cycle.errors,
            });
        }
    }
    result
}

/// 人工触发 Retention 的轮数上限：每次触发最多 3 轮，第 3 轮结束后必须停止，
/// 不允许自动第 4 轮。轮内每轮仍受 `MAX_ROWS_PER_CYCLE` 与时间预算约束。
pub const MANUAL_RETENTION_MAX_ROUNDS: u32 = 3;

/// 人工 Retention 触发结果（日志与 API 响应用）。
#[derive(Debug, Clone, Serialize)]
pub struct ManualRetentionReport {
    /// 实际执行的轮数（≤ MANUAL_RETENTION_MAX_ROUNDS）。
    pub rounds: u32,
    /// 每轮的周期报告。
    pub cycles: Vec<CycleReport>,
    /// 累计删除行数。
    pub total_deleted: u64,
}

/// 人工触发保留清理：最多执行 [`MANUAL_RETENTION_MAX_ROUNDS`] 轮并停止。
///
/// 该函数是唯一的人工入口：没有定时器、重试或补跑逻辑；轮数用完即返回，
/// 调用方（API handler）也不得在响应后再续跑。`manual_rounds` 允许调用方
/// 请求更少轮数（1..=3），超出范围一律收敛到 3。
pub async fn run_manual_retention(
    db: &Database,
    guard: &CapacityGuard,
    params: &RetentionParams,
    pins: Option<&EvidencePinSet>,
    disk_free_bytes: Option<u64>,
    other_storage_bytes: Result<u64, String>,
    manual_rounds: u32,
) -> ManualRetentionReport {
    run_manual_retention_with_control(
        db,
        guard,
        params,
        pins,
        disk_free_bytes,
        other_storage_bytes,
        manual_rounds,
        None,
    )
    .await
}

/// 带暂停/恢复控制的人工保留清理（API 入口使用，与自动调度共享同一控制块）。
#[allow(clippy::too_many_arguments)]
pub async fn run_manual_retention_with_control(
    db: &Database,
    guard: &CapacityGuard,
    params: &RetentionParams,
    pins: Option<&EvidencePinSet>,
    disk_free_bytes: Option<u64>,
    other_storage_bytes: Result<u64, String>,
    manual_rounds: u32,
    control: Option<&RetentionControl>,
) -> ManualRetentionReport {
    let rounds = manual_rounds.clamp(1, MANUAL_RETENTION_MAX_ROUNDS);
    let mut report = ManualRetentionReport {
        rounds: 0,
        cycles: Vec::new(),
        total_deleted: 0,
    };
    for _ in 0..rounds {
        // 每轮使用独立的 FailureCounters：人工触发不受上一次会话失败暂停状态影响，
        // 但单目标连续失败仍受 max_consecutive_failures 约束，不会无限重试。
        let mut failures = FailureCounters::default();
        // 人工清理只允许回收过期普通事件/进程/统计：明确跳过受保护数据（告警/
        // 高风险/审计）删除与证据字典 GC，确保告警及证据不会被人工入口清理。
        let cycle = run_cycle_inner(
            db,
            guard,
            params,
            &mut failures,
            pins,
            disk_free_bytes,
            other_storage_bytes.clone(),
            control,
            false,
            false,
        )
        .await;
        report.total_deleted += cycle.ordinary_events_deleted
            + cycle.protected_events_deleted
            + cycle.processes_deleted
            + cycle.stats_deleted;
        report.rounds += 1;
        let done = cycle.ordinary_events_deleted == 0
            && cycle.protected_events_deleted == 0
            && cycle.processes_deleted == 0
            && cycle.stats_deleted == 0;
        let failed = !cycle.errors.is_empty();
        report.cycles.push(cycle);
        // 出错（锁冲突、磁盘不足、证据不一致等）立即停止后续轮次，避免在压力下
        // 重复尝试；已提交的批次保留，失败批次已在单事务内整体回滚。
        if done || failed {
            break;
        }
    }
    info!(
        rounds = report.rounds,
        total_deleted = report.total_deleted,
        "manual retention finished (max 3 rounds per trigger)"
    );
    report
}

fn ordinary_filter_sql() -> &'static str {
    // 与 `is_protected` 互为补集：可删除 = 普通类型 且 严重级别 < 3。
    "event_type IN ('process','file','network','dns') AND severity < 3"
}

fn protected_filter_sql() -> &'static str {
    "(event_type NOT IN ('process','file','network','dns') OR severity >= 3)"
}

fn time_column(table: &str) -> &'static str {
    match table {
        "security_event" => "event_time",
        "process_instance" => "create_time",
        "system_ingest_stat" => "bucket_start",
        _ => "event_time",
    }
}

/// 证据保护 SQL 谓词（与旧实现逐字同义；最终删除事务内逐行复验）。
const EVIDENCE_PROTECTION_SQL: &str = " AND NOT EXISTS (\
    SELECT 1 FROM evidence_id_map m \
    LEFT JOIN evidence_pin_state s ON s.pin_id = m.pin_id \
    WHERE m.evidence_id = security_event.event_id \
      AND (s.pin_id IS NULL OR s.ref_count > 0 OR s.zero_since IS NULL \
           OR s.zero_since > ? \
           OR EXISTS (SELECT 1 FROM alert_evidence_index i WHERE i.pin_id = m.pin_id))) \
  AND NOT EXISTS (SELECT 1 FROM retention_evidence_pin \
    WHERE evidence_id = security_event.event_id)";

/// 一次保留清理周期内跨清理目标的删除批次统计（真实写入/锁定耗时）。
#[derive(Debug, Default, Clone, Copy)]
struct DeleteStats {
    deleted: u64,
    batches: u64,
    tx_total_ms: u64,
    tx_max_ms: u64,
    scan_max_ms: u64,
    lock_wait_max_ms: u64,
}

impl DeleteStats {
    fn record(&mut self, deleted: u64, tx_ms: u64, scan_ms: u64, lock_wait_ms: u64) {
        self.deleted = self.deleted.saturating_add(deleted);
        self.batches = self.batches.saturating_add(1);
        self.tx_total_ms = self.tx_total_ms.saturating_add(tx_ms);
        self.tx_max_ms = self.tx_max_ms.max(tx_ms);
        self.scan_max_ms = self.scan_max_ms.max(scan_ms);
        self.lock_wait_max_ms = self.lock_wait_max_ms.max(lock_wait_ms);
    }
}

/// 一个候选删除行（只读扫描得到，写事务内必须重新校验后才能删除）。
#[derive(Debug, Clone)]
struct CandidateRow {
    rowid: i64,
    time_key: String,
    key2: String,
    event_type: String,
}

#[derive(Debug, Clone)]
enum BatchCursor {
    Security {
        event_time: String,
        event_id: String,
    },
    Rowid {
        time_key: String,
        rowid: i64,
    },
}

fn ms_u64(duration: Duration) -> u64 {
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}

/// 只读选择一批候选行（不持写事务）。
///
/// `security_event` 强制走 `idx_event_time_id` 并按 `(event_time, event_id)` keyset
/// 游标前进：受证据保护的旧行只会在每个周期被扫描一次（游标越过即不再重扫），
/// 不再出现旧实现「每批都从最早时间重扫数十万受保护行」的 O(N²) 扫描。
async fn select_candidates(
    db: &Database,
    table: &str,
    filter_sql: &str,
    cutoff: DateTime<Utc>,
    limit: u32,
    safety_cutoff: &str,
    exemptions_json: Option<&str>,
    cursor: Option<&BatchCursor>,
) -> Result<Vec<CandidateRow>, String> {
    let pool = db
        .sqlite_pool()
        .ok_or_else(|| "SQLite store unavailable".to_string())?;
    if table == "security_event" {
        let mut sql = String::from(
            "SELECT rowid, event_time, event_id, event_type \
             FROM security_event INDEXED BY idx_event_time_id \
             WHERE event_time < ?",
        );
        if matches!(cursor, Some(BatchCursor::Security { .. })) {
            sql.push_str(" AND (event_time, event_id) > (?, ?)");
        }
        sql.push_str(" AND ");
        sql.push_str(filter_sql);
        sql.push_str(EVIDENCE_PROTECTION_SQL);
        if exemptions_json.is_some() {
            sql.push_str(" AND event_id NOT IN (SELECT value FROM json_each(?))");
        }
        sql.push_str(" ORDER BY event_time, event_id LIMIT ?");
        let mut query = sqlx::query_as::<_, (i64, String, String, String)>(&sql).bind(cutoff);
        if let Some(BatchCursor::Security {
            event_time,
            event_id,
        }) = cursor
        {
            query = query.bind(event_time).bind(event_id);
        }
        query = query.bind(safety_cutoff);
        if let Some(json) = exemptions_json {
            query = query.bind(json);
        }
        query = query.bind(i64::from(limit));
        let rows = query.fetch_all(pool).await.map_err(|e| e.to_string())?;
        Ok(rows
            .into_iter()
            .map(|(rowid, event_time, event_id, event_type)| CandidateRow {
                rowid,
                time_key: event_time,
                key2: event_id,
                event_type,
            })
            .collect())
    } else {
        let time_col = time_column(table);
        let mut sql = format!(
            "SELECT rowid, {time_col} FROM {table} WHERE {time_col} < ?"
        );
        if matches!(cursor, Some(BatchCursor::Rowid { .. })) {
            sql.push_str(&format!(" AND ({time_col}, rowid) > (?, ?)"));
        }
        sql.push_str(&format!(" AND {filter_sql} ORDER BY {time_col}, rowid LIMIT ?"));
        let mut query = sqlx::query_as::<_, (i64, String)>(&sql).bind(cutoff);
        if let Some(BatchCursor::Rowid { time_key, rowid }) = cursor {
            query = query.bind(time_key).bind(rowid);
        }
        query = query.bind(i64::from(limit));
        let rows = query.fetch_all(pool).await.map_err(|e| e.to_string())?;
        Ok(rows
            .into_iter()
            .map(|(rowid, time_key)| CandidateRow {
                rowid,
                time_key,
                key2: rowid.to_string(),
                event_type: String::new(),
            })
            .collect())
    }
}

/// 单批写事务：按候选 rowid 逐行带完整谓词复验删除（每行 PK 点查，无全索引扫描）。
///
/// 返回 `(实际删除行数, 写事务耗时 ms, 等待写闸门 ms)`。
async fn delete_candidates_tx(
    db: &Database,
    table: &str,
    filter_sql: &str,
    cutoff: DateTime<Utc>,
    safety_cutoff: &str,
    exemptions_json: Option<&str>,
    candidates: &[CandidateRow],
) -> Result<(u64, u64, u64), String> {
    // 后台清理写闸门：实时优先；登记等待后不再允许新实时写插队，保证本轮有界推进。
    let gate_started = Instant::now();
    let guard = db.maintenance_write_guard().await;
    let lock_wait_ms = ms_u64(gate_started.elapsed());
    let tx_started = Instant::now();

    let result = async {
        let mut tx = db
            .begin_immediate_sqlite()
            .await
            .map_err(|e| e.to_string())?;
        let mut deleted = 0u64;
        if table == "security_event" {
            let mut delete_sql = format!(
                "DELETE FROM security_event WHERE rowid = ? AND event_time < ? AND {filter_sql} {EVIDENCE_PROTECTION_SQL}"
            );
            if exemptions_json.is_some() {
                delete_sql.push_str(" AND event_id NOT IN (SELECT value FROM json_each(?))");
            }
            delete_sql.push_str(" RETURNING event_id, event_type, payload");
            let mut affected_pins: std::collections::BTreeSet<u32> =
                std::collections::BTreeSet::new();
            for candidate in candidates {
                // 告警删除前先取其引用束 pin 列表（删除会级联移除索引/引用束），
                // 事务结束前只刷新受影响 pin 的计数，避免全表 30 万+ pin 重算。
                if candidate.event_type == "alert" {
                    let blob: Option<Vec<u8>> = sqlx::query_scalar(
                        "SELECT evidence_ids FROM alert_evidence_ref_v2 WHERE alert_id = ?",
                    )
                    .bind(&candidate.key2)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| e.to_string())?;
                    if let Some(blob) = blob {
                        if let Ok(pins) = crate::alert_evidence_store::decode_pin_ids(&blob) {
                            affected_pins.extend(pins);
                        }
                    }
                }
                let mut query =
                    sqlx::query_as::<_, (String, String, serde_json::Value)>(&delete_sql)
                        .bind(candidate.rowid)
                        .bind(cutoff)
                        .bind(safety_cutoff);
                if let Some(json) = exemptions_json {
                    query = query.bind(json);
                }
                let row: Option<(String, String, serde_json::Value)> = query
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| e.to_string())?;
                if let Some((event_id, event_type, payload)) = row {
                    deleted += 1;
                    if event_type == "alert" {
                        crate::alert_version::tombstone_alert_tx(&mut tx, &event_id, &payload)
                            .await
                            .map_err(|e| e.to_string())?;
                    }
                }
            }
            if !affected_pins.is_empty() {
                crate::alert_evidence_store::refresh_pin_states(&mut tx, &affected_pins)
                    .await
                    .map_err(|e| e.to_string())?;
            }
        } else {
            let time_col = time_column(table);
            let delete_sql =
                format!("DELETE FROM {table} WHERE rowid = ? AND {time_col} < ? AND {filter_sql}");
            for candidate in candidates {
                let result = sqlx::query(&delete_sql)
                    .bind(candidate.rowid)
                    .bind(cutoff)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| e.to_string())?;
                deleted += result.rows_affected();
            }
        }
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok::<u64, String>(deleted)
    }
    .await;
    let tx_ms = ms_u64(tx_started.elapsed());
    drop(guard);
    result.map(|deleted| (deleted, tx_ms, lock_wait_ms))
}

/// 分批清理：每批 `delete_batch_size`（并硬限制为 [`MAX_DELETE_TX_ROWS`]）行，
/// 批间让出写入通道并支持暂停/恢复，最多 `max_batches_per_cycle` 批，
/// 且受调用方传入的**周期总行数预算**硬约束（跨清理目标共享，先到者生效）。
///
/// 流程：只读候选扫描（游标不重扫受保护前缀）→ 写闸门 → 单批有界写事务
/// （逐行复验保护谓词并删除）→ 提交释放锁 → 休眠让出。失败重试只重做本批。
#[allow(clippy::too_many_arguments)]
async fn delete_batches(
    db: &Database,
    table: &str,
    filter_sql: &str,
    cutoff: DateTime<Utc>,
    params: &RetentionParams,
    exemptions: &[Uuid],
    deadline: Instant,
    row_budget: &mut u64,
    control: Option<&RetentionControl>,
    stats: &mut DeleteStats,
) -> Result<u64, String> {
    let before = stats.deleted;
    let safety_cutoff = (Utc::now()
        - TimeDelta::seconds(crate::alert_evidence_store::EVIDENCE_PIN_SAFETY_WINDOW_SECS))
    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let exemptions_json: Option<String> = if exemptions.is_empty() {
        None
    } else {
        let ids: Vec<String> = exemptions.iter().map(Uuid::to_string).collect();
        Some(serde_json::to_string(&ids).unwrap_or_else(|_| "[]".to_string()))
    };
    let max_batch = params.delete_batch_size.max(1).min(MAX_DELETE_TX_ROWS);
    let mut cursor: Option<BatchCursor> = None;

    for _ in 0..params.max_batches_per_cycle {
        if Instant::now() >= deadline || *row_budget == 0 {
            break;
        }
        if let Some(control) = control {
            control.wait_if_paused().await;
        }
        if Instant::now() >= deadline || *row_budget == 0 {
            break;
        }
        let batch_limit = max_batch
            .min((*row_budget).min(u64::from(u32::MAX)) as u32)
            .max(1);

        // 1) 只读候选扫描：不持有写事务/写锁；受保护旧行由游标越过不再重扫。
        let scan_started = Instant::now();
        let candidates = select_candidates(
            db,
            table,
            filter_sql,
            cutoff,
            batch_limit,
            &safety_cutoff,
            exemptions_json.as_deref(),
            cursor.as_ref(),
        )
        .await?;
        let scan_ms = ms_u64(scan_started.elapsed());
        let Some(last) = candidates.last() else {
            break;
        };
        cursor = Some(if table == "security_event" {
            BatchCursor::Security {
                event_time: last.time_key.clone(),
                event_id: last.key2.clone(),
            }
        } else {
            BatchCursor::Rowid {
                time_key: last.time_key.clone(),
                rowid: last.rowid,
            }
        });

        // 2) 写闸门 + 单批有界写事务（含锁冲突重试，重试只重做本批）。
        let mut outcome: Option<(u64, u64, u64)> = None;
        let mut last_busy: Option<String> = None;
        for attempt in 0..4u64 {
            if let Some(control) = control {
                control.wait_if_paused().await;
            }
            match delete_candidates_tx(
                db,
                table,
                filter_sql,
                cutoff,
                &safety_cutoff,
                exemptions_json.as_deref(),
                &candidates,
            )
            .await
            {
                Ok(result) => {
                    outcome = Some(result);
                    break;
                }
                Err(error)
                    if attempt < 3
                        && (aegirn_app_common::error::is_lock_conflict_text(&error)
                            || error.contains("database is locked")
                            || error.contains("code: 5")
                            || error.contains("SQLITE_BUSY")) =>
                {
                    last_busy = Some(error);
                    let backoff = crate::batch_writer::backoff_with_jitter(
                        150 * (attempt + 1),
                        (attempt + 1) as u32,
                    );
                    tokio::time::sleep(Duration::from_millis(backoff)).await;
                }
                Err(error) => return Err(error),
            }
        }
        let (deleted, tx_ms, lock_wait_ms) = match outcome {
            Some(outcome) => outcome,
            None => {
                return Err(last_busy
                    .unwrap_or_else(|| "delete batch failed after lock retries".to_string()))
            }
        };
        *row_budget = row_budget.saturating_sub(deleted);
        stats.record(deleted, tx_ms, scan_ms, lock_wait_ms);
        if let Some(control) = control {
            control.record_batch(deleted, tx_ms, scan_ms, lock_wait_ms);
        }
        if deleted == 0 {
            // 候选全部在写事务内被复验保护（并发新增引用等）：游标已前进，继续下一批。
            continue;
        }
        if deleted < u64::from(batch_limit) {
            break;
        }
        // 批间主动让出写入通道：实时写优先，同时靠有界批间休眠保证清理不被永久饿死。
        tokio::time::sleep(Duration::from_millis(DELETE_BATCH_YIELD_MS)).await;
    }
    Ok(stats.deleted.saturating_sub(before))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegirn_app_common::DeviceId;
    use aegirn_event_model::{EventType, Severity};

    #[tokio::test]
    async fn retention_hours_override_days_for_ordinary_events_only() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("events.db")).await;
        let mut expired = mk(EventType::File, Severity::Low);
        let mut recent = mk(EventType::File, Severity::Low);
        let mut severe = mk(EventType::File, Severity::High);
        let mut evidence = mk(EventType::File, Severity::Low);
        let mut alert = mk(EventType::Alert, Severity::Low);
        let now = Utc::now();
        expired.event_time = now - TimeDelta::hours(13);
        recent.event_time = now - TimeDelta::hours(11);
        severe.event_time = expired.event_time;
        evidence.event_time = expired.event_time;
        alert.event_time = expired.event_time;
        alert.payload = serde_json::json!({"source_event_ids": [evidence.event_id.to_string()]});
        let pool = db.sqlite_pool().unwrap();
        let survivor_ids = [
            recent.event_id,
            severe.event_id,
            evidence.event_id,
            alert.event_id,
        ];
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &[expired, recent, severe, evidence, alert])
            .await
            .unwrap();
        let guard = CapacityGuard::new(0, 80);
        let mut failures = FailureCounters::default();
        let mut params = RetentionParams {
            event_retention_days: 1,
            ..Default::default()
        };
        let daily = run_cycle(&db, &guard, &params, &mut failures, None, None, Ok(0)).await;
        assert!(daily.errors.is_empty(), "{:?}", daily.errors);
        assert_eq!(daily.ordinary_events_deleted, 0);

        params.event_retention_hours = Some(12);
        let hourly = run_cycle(&db, &guard, &params, &mut failures, None, None, Ok(0)).await;
        assert!(hourly.errors.is_empty(), "{:?}", hourly.errors);
        assert_eq!(hourly.ordinary_events_deleted, 1);
        assert_eq!(hourly.protected_events_deleted, 0);
        for id in survivor_ids {
            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
                    .bind(id.to_string())
                    .fetch_one(pool)
                    .await
                    .unwrap();
            assert_eq!(count, 1, "expected event {id} to survive");
        }
    }

    #[tokio::test]
    async fn retention_preserves_durable_pins_without_materialized_refs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.db");
        let db = crate::test_support::connect_sqlite(&path).await;
        let mut pinned = mk(EventType::File, Severity::Low);
        let mut unpinned = mk(EventType::File, Severity::Low);
        pinned.event_time = Utc::now() - TimeDelta::hours(13);
        unpinned.event_time = pinned.event_time;
        let pinned_id = pinned.event_id.to_string();
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &[pinned, unpinned])
            .await
            .unwrap();

        let pool = db.sqlite_pool().unwrap();
        sqlx::query("INSERT INTO retention_evidence_pin (evidence_id) VALUES (?)")
            .bind(&pinned_id)
            .execute(pool)
            .await
            .unwrap();
        db.close().await;

        let db = Database::connect_sqlite(&path, 5_000).await.unwrap();
        let params = RetentionParams {
            event_retention_hours: Some(12),
            ..Default::default()
        };
        let guard = CapacityGuard::new(0, 80);
        let mut failures = FailureCounters::default();
        let report = run_cycle(&db, &guard, &params, &mut failures, None, None, Ok(0)).await;
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.ordinary_events_deleted, 1);

        let remaining_id: String = sqlx::query_scalar("SELECT event_id FROM security_event")
            .fetch_one(db.sqlite_pool().unwrap())
            .await
            .unwrap();
        assert_eq!(remaining_id, pinned_id);
    }

    #[tokio::test]
    async fn retention_preserves_persisted_evidence_outside_the_memory_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.db");
        let db = crate::test_support::connect_sqlite(&path).await;
        let mut evidence = mk(EventType::File, Severity::Low);
        let mut ordinary = mk(EventType::File, Severity::Low);
        let old = Utc::now() - TimeDelta::days(2);
        evidence.event_time = old;
        ordinary.event_time = old;
        let mut alert = mk(EventType::Alert, Severity::High);
        alert.payload = serde_json::json!({"source_event_ids": [evidence.event_id.to_string()]});
        crate::BatchWriter::new(Default::default()).unwrap()
            .write_batch(&db, &[evidence.clone(), ordinary, alert]).await.unwrap();
        db.close().await;

        // 重新打开连接，证明保护来自持久化字典而非进程内固定集合。
        let db = Database::connect_sqlite(&path, 5_000).await.unwrap();
        let params = RetentionParams { event_retention_days: 1, ..Default::default() };
        let guard = CapacityGuard::new(1, 80);
        let report = run_cycle(
            &db, &guard, &params, &mut FailureCounters::default(), None, None, Ok(0),
        ).await;
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(report.evidence_index_complete, "write-through evidence index ready");
        assert_eq!(report.ordinary_events_deleted, 1);
        let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
            .bind(evidence.event_id.to_string()).fetch_one(db.sqlite_pool().unwrap()).await.unwrap();
        assert_eq!(exists, 1, "historical evidence must survive cleanup");
        db.close().await;
    }

    fn mk(ty: EventType, sev: Severity) -> UnifiedEvent {
        UnifiedEvent::new(
            DeviceId::new(),
            ty,
            Utc::now(),
            "retention-test",
            sev,
            serde_json::json!({}),
        )
    }

    #[test]
    fn ordinary_events_are_not_protected() {
        for ty in ["process", "file", "network", "dns"] {
            assert!(!is_protected(ty, 0), "{ty} sev0");
            assert!(!is_protected(ty, 1), "{ty} sev1");
            assert!(!is_protected(ty, 2), "{ty} sev2");
        }
    }

    #[test]
    fn alerts_and_high_severity_are_protected() {
        assert!(is_protected("process", 3), "high severity process");
        assert!(is_protected("process", 4), "critical process");
        assert!(is_protected("alert", 0), "alert any severity");
        assert!(is_protected("audit", 0), "audit rows");
        assert!(is_protected("security", 2), "security type");
        assert!(is_protected("system", 1), "system type not ordinary");
        assert!(is_protected("api", 1), "api type not ordinary");
    }

    #[test]
    fn capacity_states_follow_budget() {
        assert_eq!(evaluate_capacity(0, 1000, 80), CapacityState::Normal);
        assert_eq!(evaluate_capacity(799, 1000, 80), CapacityState::Normal);
        assert_eq!(evaluate_capacity(800, 1000, 80), CapacityState::Warning);
        assert_eq!(evaluate_capacity(999, 1000, 80), CapacityState::Warning);
        assert_eq!(evaluate_capacity(1000, 1000, 80), CapacityState::Protect);
        assert_eq!(evaluate_capacity(10_000, 1000, 80), CapacityState::Protect);
        // 预算为 0 表示不启用上限。
        assert_eq!(evaluate_capacity(10_000, 0, 80), CapacityState::Normal);
    }

    /// 四态迁移：Protect 只有在占用跌到滞回线（90%）以下才退出，避免抖动。
    #[test]
    fn protect_needs_hysteresis_to_recover() {
        let guard = CapacityGuard::with_recovery(1000, 80, 90);
        assert_eq!(guard.state(), CapacityState::Normal);

        assert_eq!(
            guard.observe(1000),
            Some((CapacityState::Normal, CapacityState::Protect))
        );
        assert_eq!(guard.protect_entries(), 1);

        // 仍在 90%~100% 之间：保持 Protect（滞回），不得抖动回可写。
        assert_eq!(guard.observe(950), None);
        assert_eq!(guard.state(), CapacityState::Protect);
        assert_eq!(guard.observe(905), None);

        // 跌到 90% 以下：进入 Recovery（恢复普通事件写入）。
        assert_eq!(
            guard.observe(890),
            Some((CapacityState::Protect, CapacityState::Recovery))
        );
        assert_ne!(guard.state(), CapacityState::Protect);

        // Recovery 中回升到预算：立刻回到 Protect。
        assert_eq!(
            guard.observe(1000),
            Some((CapacityState::Recovery, CapacityState::Protect))
        );
        // 再次跌到 90% 以下 → Recovery；继续跌到预警线以下 → Normal。
        assert_eq!(
            guard.observe(880),
            Some((CapacityState::Protect, CapacityState::Recovery))
        );
        assert_eq!(
            guard.observe(700),
            Some((CapacityState::Recovery, CapacityState::Normal))
        );
        assert_eq!(guard.transitions(), 5, "Normal→Protect→Recovery→Protect→Recovery→Normal");
        assert!(guard.last_change_at().is_some());
        assert_eq!(guard.percent_used(), Some(70.0));
    }

    #[test]
    fn recovery_state_resumes_ordinary_writes() {
        let guard = CapacityGuard::with_recovery(1000, 80, 90);
        guard.observe(1000);
        assert_eq!(guard.state(), CapacityState::Protect);
        guard.observe(850);
        assert_eq!(guard.state(), CapacityState::Recovery);
        let batch = vec![mk(EventType::File, Severity::Low)];
        let (keep, dropped) = guard.admit(batch, None);
        assert_eq!(dropped, 0, "Recovery 态必须恢复普通事件写入");
        assert_eq!(keep.len(), 1);
    }

    #[test]
    fn guard_drops_only_ordinary_when_protecting() {
        let guard = CapacityGuard::new(100, 80);
        assert_eq!(guard.state(), CapacityState::Normal);
        let batch = vec![
            mk(EventType::Process, Severity::Low),
            mk(EventType::File, Severity::Medium),
            mk(EventType::Alert, Severity::Info),
            mk(EventType::Process, Severity::High),
        ];
        let (keep, dropped) = guard.filter_events(batch);
        assert_eq!(dropped, 0, "no filtering in normal state");
        assert_eq!(keep.len(), 4);

        guard.observe(100);
        assert_eq!(guard.state(), CapacityState::Protect);
        let batch = vec![
            mk(EventType::Process, Severity::Low),
            mk(EventType::File, Severity::Medium),
            mk(EventType::Alert, Severity::Info),
            mk(EventType::Process, Severity::High),
        ];
        let (keep, dropped) = guard.filter_events(batch);
        assert_eq!(dropped, 2, "ordinary rows dropped");
        assert_eq!(keep.len(), 2, "alert + high-severity kept");
        assert!(keep
            .iter()
            .all(|e| is_protected(e.event_type.as_str(), e.severity as i8)));
        assert_eq!(guard.dropped_ordinary(), 2);
        // 丢弃必须可按类型追溯（记录数量与原因）。
        assert_eq!(guard.dropped_of("process"), 1);
        assert_eq!(guard.dropped_of("file"), 1);
        assert_eq!(guard.dropped_of("network"), 0);
    }

    /// 物理磁盘保护与逻辑预算**互相独立**：任一成立都必须保护普通事件写入。
    #[test]
    fn disk_floor_forces_protection_independently_of_budget() {
        const GB: u64 = 1024 * 1024 * 1024;
        // 逻辑预算不启用（0），因此 Protect 只可能来自物理磁盘保护线。
        let guard = CapacityGuard::with_recovery(0, 80, 90);
        assert!(!guard.protecting());
        assert_eq!(guard.observe_disk(4 * GB, 5 * GB), Some((false, true)));
        assert!(guard.protecting(), "磁盘低于保护线必须保护普通事件写入");
        assert_eq!(guard.state(), CapacityState::Normal, "逻辑状态不因此改变");

        let (keep, dropped) = guard.admit(
            vec![mk(EventType::File, Severity::Low), mk(EventType::Alert, Severity::Info)],
            None,
        );
        assert_eq!((keep.len(), dropped), (1, 1), "普通事件被降级，重要数据保留");

        assert_eq!(guard.observe_disk(9 * GB, 5 * GB), Some((true, false)));
        assert!(!guard.protecting(), "磁盘恢复后普通事件恢复写入");
        assert_eq!(guard.disk_free_bytes(), Some(9 * GB));

        // 保护线 0 = 不启用：不产生压力状态。
        assert_eq!(guard.observe_disk(1, 0), None);
        assert!(!guard.protecting());
    }

    #[test]
    fn protect_keeps_pinned_evidence() {
        use crate::evidence_pins::EvidencePinSet;
        let guard = CapacityGuard::new(100, 80);
        guard.observe(100);
        assert_eq!(guard.state(), CapacityState::Protect);

        let evidence = mk(EventType::File, Severity::Low);
        let other = mk(EventType::File, Severity::Low);
        let pins = EvidencePinSet::default();
        pins.pin_many([evidence.event_id]);

        let (keep, dropped) = guard.admit(vec![evidence.clone(), other], Some(&pins));
        assert_eq!(keep.len(), 1, "被告警引用的证据必须保留");
        assert_eq!(keep[0].event_id, evidence.event_id);
        assert_eq!(dropped, 1, "未被引用的普通事件仍被容量保护丢弃");
    }

    #[tokio::test]
    async fn evidence_is_protected_while_alert_exists_then_reclaimed_after_safety_window() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("gc.db")).await;
        let now = Utc::now();
        let mut evidence = mk(EventType::File, Severity::Low);
        evidence.event_time = now - TimeDelta::hours(13);
        let evidence_id = evidence.event_id.to_string();
        let mut alert = mk(EventType::Alert, Severity::Low);
        alert.event_time = evidence.event_time;
        alert.payload = serde_json::json!({
            "rule_id": "x",
            "rule_version": "1.0.0",
            "source_event_ids": [evidence_id]
        });
        let alert_id = alert.event_id.to_string();
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &[evidence, alert])
            .await
            .unwrap();

        let guard = CapacityGuard::new(0, 80);
        let mut failures = FailureCounters::default();
        let params = RetentionParams {
            event_retention_hours: Some(12),
            ..Default::default()
        };
        let protected = run_cycle(&db, &guard, &params, &mut failures, None, None, Ok(0)).await;
        assert!(protected.errors.is_empty(), "{:?}", protected.errors);
        assert_eq!(protected.ordinary_events_deleted, 0, "存续告警引用的证据必须受保护");

        // 删除告警：引用清零进入安全窗，安全窗内证据仍保留。
        crate::alert_version::tombstone_alert(&db, &alert_id)
            .await
            .unwrap();
        sqlx::query("DELETE FROM security_event WHERE event_id = ?")
            .bind(&alert_id)
            .execute(db.sqlite_pool().unwrap())
            .await
            .unwrap();
        let in_window = run_cycle(&db, &guard, &params, &mut failures, None, None, Ok(0)).await;
        assert!(in_window.errors.is_empty(), "{:?}", in_window.errors);
        assert_eq!(in_window.ordinary_events_deleted, 0, "安全窗内不得提前删除证据");
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
            .bind(&evidence_id)
            .fetch_one(db.sqlite_pool().unwrap())
            .await
            .unwrap();
        assert_eq!(count, 1);

        // 安全窗期满：证据随普通保留期清理，字典条目一并回收。
        let old = (now - TimeDelta::hours(25))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        sqlx::query("UPDATE evidence_pin_state SET zero_since = ?")
            .bind(old)
            .execute(db.sqlite_pool().unwrap())
            .await
            .unwrap();
        let after_grace = run_cycle(&db, &guard, &params, &mut failures, None, None, Ok(0)).await;
        assert!(after_grace.errors.is_empty(), "{:?}", after_grace.errors);
        assert_eq!(after_grace.ordinary_events_deleted, 1, "安全窗后证据应被清理");
        let map_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM evidence_id_map")
            .fetch_one(db.sqlite_pool().unwrap())
            .await
            .unwrap();
        assert_eq!(map_rows, 0, "零引用且过安全窗的字典条目应被回收");
        db.close().await;
    }

    /// 独立容量观测：maintenance 关闭时也持续刷新 used_bytes / capacity_state。
    #[tokio::test]
    async fn observe_capacity_refreshes_guard_without_deleting() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("events.db")).await;
        let guard = CapacityGuard::new(10, 80); // 预算 10 字节：写入即超限
        assert!(guard.observation_stale(), "从未观测前应处于失联态");
        assert_eq!(guard.used_bytes(), 0);
        assert!(guard.last_observed_at().is_none());

        let observation = observe_capacity(&db, &guard, Ok(0), Some(1 << 30), 0).await;
        assert!(
            observation.errors.is_empty(),
            "unexpected errors: {:?}",
            observation.errors
        );
        let used = observation.used_bytes.expect("sqlite file must be measurable");
        assert!(used > 0, "观测必须得到非零实测占用");
        assert_eq!(guard.used_bytes(), used);
        assert!(!guard.observation_stale());
        assert!(guard.last_observed_at().is_some());
        assert_eq!(guard.state(), CapacityState::Protect, "used >= 预算即 Protect");

        // 观测绝不删除：表行数与观测前一致。
        let rows: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM security_event")
                .fetch_one(db.sqlite_pool().unwrap())
                .await
                .unwrap();
        assert_eq!(rows, 0, "容量观测不得触碰任何数据行");
        db.close().await;
    }

    /// 观测失败：不得重置 used_bytes 为 0，也不得伪报 Normal，只标记失联。
    #[tokio::test]
    async fn observe_failure_keeps_last_values_and_marks_stale() {
        let guard = CapacityGuard::new(1_000, 80);
        guard.observe(849); // 成功观测：Warning（>= 80% 预警线，< 85% 加压线）
        assert_eq!(guard.state(), CapacityState::Warning);
        assert!(!guard.observation_stale());

        let before = guard.used_bytes();
        guard.observe_failed();
        assert_eq!(guard.used_bytes(), before, "失败不得清零 used_bytes");
        assert_eq!(guard.state(), CapacityState::Warning, "失败不得伪报 Normal");
        assert!(guard.observation_stale());
        assert_eq!(guard.observation_failures(), 1);

        // 恢复：成功观测清除失联态。
        guard.observe(100);
        assert!(!guard.observation_stale());
        assert_eq!(guard.state(), CapacityState::Normal);
    }

    /// 周期总行数硬预算：单周期删除不得超过 max_rows_per_cycle（≤ 100,000）。
    #[tokio::test]
    async fn run_cycle_respects_global_row_budget() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("events.db")).await;
        let mut events = Vec::new();
        let now = Utc::now();
        for _ in 0..250 {
            let mut event = mk(EventType::File, Severity::Low);
            event.event_time = now - TimeDelta::hours(48);
            events.push(event);
        }
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &events)
            .await
            .unwrap();

        let guard = CapacityGuard::new(0, 80);
        let mut failures = FailureCounters::default();
        let params = RetentionParams {
            event_retention_hours: Some(1),
            // 预算 100 行 < 事件总数 250：预算先于批次上限生效。
            delete_batch_size: 60,
            max_batches_per_cycle: 100,
            max_rows_per_cycle: 100,
            ..Default::default()
        };
        let report = run_cycle(&db, &guard, &params, &mut failures, None, None, Ok(0)).await;
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(
            report.ordinary_events_deleted, 100,
            "单周期删除必须被行数预算截断在 100"
        );

        // 下一周期继续删除剩余 150 行（预算内）。
        let mut failures2 = FailureCounters::default();
        let params2 = RetentionParams {
            event_retention_hours: Some(1),
            delete_batch_size: 60,
            max_batches_per_cycle: 100,
            max_rows_per_cycle: MAX_ROWS_PER_CYCLE,
            ..Default::default()
        };
        let second = run_cycle(&db, &guard, &params2, &mut failures2, None, None, Ok(0)).await;
        assert_eq!(second.ordinary_events_deleted, 150);
        db.close().await;
    }

    /// 人工触发：最多 3 轮，第 3 轮后必须停止，不允许第 4 轮。
    #[tokio::test]
    async fn manual_retention_runs_at_most_three_rounds() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("events.db")).await;
        let mut events = Vec::new();
        let now = Utc::now();
        for _ in 0..500 {
            let mut event = mk(EventType::Process, Severity::Low);
            event.event_time = now - TimeDelta::hours(48);
            events.push(event);
        }
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &events)
            .await
            .unwrap();

        let guard = CapacityGuard::new(0, 80);
        let params = RetentionParams {
            event_retention_hours: Some(1),
            delete_batch_size: 60,
            max_batches_per_cycle: 100,
            ..Default::default()
        };
        let report = run_manual_retention(&db, &guard, &params, None, None, Ok(0), 3).await;
        assert!(report.rounds <= MANUAL_RETENTION_MAX_ROUNDS);
        assert!(
            report.total_deleted <= MANUAL_RETENTION_MAX_ROUNDS as u64 * MAX_ROWS_PER_CYCLE,
            "3 轮 × 每轮 100,000 行硬上限"
        );
        // 全部 500 行在预算内删完；轮数不超过 3（空轮提前停止）。
        assert_eq!(report.total_deleted, 500);
        assert!(report.rounds <= 3);
        assert_eq!(report.cycles.len(), report.rounds as usize);

        // 请求超过 3 轮也收敛到 3；无数据可删时空轮提前停止（执行 1 轮即止）。
        let report2 = run_manual_retention(&db, &guard, &params, None, None, Ok(0), 99).await;
        assert_eq!(report2.rounds, 1, "无数据可删时首轮即停止，不空转 3 轮");
        assert_eq!(report2.total_deleted, 0);
        db.close().await;
    }

    /// 人工触发：不得删除受保护数据/告警/证据，也不得 GC 证据字典。
    #[tokio::test]
    async fn manual_retention_preserves_protected_alerts_and_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("manual-safe.db")).await;
        let old = Utc::now() - TimeDelta::hours(48);
        let mut ordinary = mk(EventType::File, Severity::Low);
        ordinary.event_time = old;
        let mut evidence = mk(EventType::File, Severity::Low);
        evidence.event_time = old;
        let evidence_id = evidence.event_id.to_string();
        let mut high_proc = mk(EventType::Process, Severity::High);
        high_proc.event_time = old;
        let mut alert = mk(EventType::Alert, Severity::High);
        alert.event_time = old;
        alert.payload = serde_json::json!({
            "rule_id": "manual-safe",
            "rule_version": "1.0.0",
            "source_event_ids": [evidence_id]
        });
        let mut garbage_alert = mk(EventType::Alert, Severity::High);
        garbage_alert.event_time = old;
        garbage_alert.payload = serde_json::json!({
            "rule_id": "manual-safe-gc",
            "rule_version": "1.0.0",
            "source_event_ids": [uuid::Uuid::new_v4().to_string()]
        });
        let garbage_alert_id = garbage_alert.event_id.to_string();
        let ordinary_id = ordinary.event_id.to_string();
        let high_proc_id = high_proc.event_id.to_string();
        let alert_id = alert.event_id.to_string();
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &[ordinary, evidence, high_proc, alert, garbage_alert])
            .await
            .unwrap();
        let pool = db.sqlite_pool().unwrap();
        // 制造一个零引用且已过安全窗的字典条目：人工触发仍不得 GC。
        crate::alert_version::tombstone_alert(&db, &garbage_alert_id)
            .await
            .unwrap();
        sqlx::query("DELETE FROM security_event WHERE event_id = ?")
            .bind(&garbage_alert_id)
            .execute(pool)
            .await
            .unwrap();
        crate::alert_evidence_store::reconcile_pin_states(pool).await.unwrap();
        let old_text = (Utc::now() - TimeDelta::hours(25))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        sqlx::query("UPDATE evidence_pin_state SET zero_since = ?")
            .bind(&old_text)
            .execute(pool)
            .await
            .unwrap();
        let dict_before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM evidence_id_map")
            .fetch_one(pool)
            .await
            .unwrap();

        let guard = CapacityGuard::new(0, 80);
        let params = RetentionParams {
            event_retention_hours: Some(1),
            event_retention_days: 1,
            protected_retention_days: 1,
            process_retention_days: 1,
            stat_retention_days: 1,
            delete_batch_size: 100,
            max_batches_per_cycle: 100,
            ..Default::default()
        };
        let report =
            run_manual_retention(&db, &guard, &params, None, Some(1 << 34), Ok(0), 3).await;
        assert!(report.cycles.iter().all(|cycle| cycle.errors.is_empty()), "{:?}", report.cycles);
        assert_eq!(report.total_deleted, 1, "only the unreferenced ordinary event is deleted");
        assert!(report.cycles.iter().all(|cycle| cycle.protected_events_deleted == 0));

        for (label, id) in [
            ("alert", alert_id.as_str()),
            ("high_severity", high_proc_id.as_str()),
            ("pinned_evidence", evidence_id.as_str()),
        ] {
            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
                    .bind(id)
                    .fetch_one(pool)
                    .await
                    .unwrap();
            assert_eq!(count, 1, "{label} must survive manual retention");
        }
        let ordinary_left: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
                .bind(&ordinary_id)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(ordinary_left, 0, "expired ordinary event should be cleaned");
        let dict_after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM evidence_id_map")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(dict_after, dict_before, "manual retention must not GC evidence dictionary");
        db.close().await;
    }

    /// 人工触发遇错（锁冲突/磁盘不足/探测失败）必须立即停止，不继续后续轮次。
    #[tokio::test]
    async fn manual_retention_stops_on_cycle_error() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("manual-stop.db")).await;
        let guard = CapacityGuard::new(0, 80);
        let params = RetentionParams {
            event_retention_hours: Some(1),
            ..Default::default()
        };
        let report = run_manual_retention(
            &db,
            &guard,
            &params,
            None,
            Some(1 << 34),
            Err("simulated disk probe/lock failure".to_string()),
            3,
        )
        .await;
        assert_eq!(report.rounds, 1, "error must stop remaining rounds");
        assert!(!report.cycles[0].errors.is_empty());
        db.close().await;
    }

    /// 证据结构不一致时必须阻止危险删除，且不得静默删除证据。
    #[tokio::test]
    async fn retention_blocks_deletion_when_evidence_integrity_is_inconsistent() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("blocked.db")).await;
        let old = Utc::now() - TimeDelta::hours(48);
        let mut evidence = mk(EventType::File, Severity::Low);
        evidence.event_time = old;
        let evidence_id = evidence.event_id.to_string();
        let mut unrelated = mk(EventType::File, Severity::Low);
        unrelated.event_time = old;
        let unrelated_id = unrelated.event_id.to_string();
        let mut alert = mk(EventType::Alert, Severity::High);
        alert.event_time = old;
        alert.payload = serde_json::json!({
            "rule_id": "blocked",
            "rule_version": "1.0.0",
            "source_event_ids": [evidence_id]
        });
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &[evidence, unrelated, alert])
            .await
            .unwrap();
        let pool = db.sqlite_pool().unwrap();
        // 破坏反向索引：引用 blob 仍在，但索引缺失。
        sqlx::query("DELETE FROM alert_evidence_index")
            .execute(pool)
            .await
            .unwrap();
        let guard = CapacityGuard::new(0, 80);
        let params = RetentionParams {
            event_retention_hours: Some(1),
            event_retention_days: 1,
            ..Default::default()
        };
        let report = run_cycle(&db, &guard, &params, &mut FailureCounters::default(), None, None, Ok(0)).await;
        assert!(report.evidence_deletes_blocked);
        assert!(report.evidence_integrity_issues > 0);
        assert!(report.errors.iter().any(|error| error.contains("integrity")), "{:?}", report.errors);
        assert_eq!(report.ordinary_events_deleted, 0, "no event deletion while inconsistent");
        for id in [&evidence_id, &unrelated_id] {
            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
                    .bind(id)
                    .fetch_one(pool)
                    .await
                    .unwrap();
            assert_eq!(count, 1, "deletion must be blocked for {id}");
        }
        db.close().await;
    }

    /// 存在“源事件缺失”这一无关缺口时：未被引用的普通事件仍可被清理，
    /// 缺失源事件的告警本身保留；不再全局停删。
    #[tokio::test]
    async fn unreferenced_ordinary_deleted_when_unrelated_missing_source_gap_exists() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("missing-source.db")).await;
        let old = Utc::now() - TimeDelta::hours(48);
        let mut ordinary = mk(EventType::File, Severity::Low);
        ordinary.event_time = old;
        let ordinary_id = ordinary.event_id.to_string();
        let mut alert = mk(EventType::Alert, Severity::High);
        alert.event_time = old;
        alert.payload = serde_json::json!({
            "rule_id": "missing-source",
            "rule_version": "1.0.0",
            "source_event_ids": [uuid::Uuid::new_v4().to_string()]
        });
        let alert_id = alert.event_id.to_string();
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &[ordinary, alert])
            .await
            .unwrap();
        let guard = CapacityGuard::new(0, 80);
        let params = RetentionParams {
            event_retention_hours: Some(1),
            event_retention_days: 1,
            ..Default::default()
        };
        let report = run_cycle(&db, &guard, &params, &mut FailureCounters::default(), None, None, Ok(0)).await;
        assert!(!report.evidence_deletes_blocked, "数据缺口不应全局阻断: {:?}", report.errors);
        // 源事件缺失的告警在本轮被分类为 legacy：不再计入非 legacy 缺口，单独报告。
        assert_eq!(report.legacy_newly_marked, 1);
        assert_eq!(report.missing_source_events, 0, "legacy 缺失不计入非 legacy 缺口");
        assert_eq!(report.legacy_orphan_alerts, 1, "legacy 孤儿缺口仍需如实报告");
        assert_eq!(report.legacy_missing_events, 1);
        assert!(!report.errors.iter().any(|error| error.contains("blocked deletions")), "{:?}", report.errors);
        assert_eq!(report.ordinary_events_deleted, 1, "未被引用的普通事件应被删除");
        let pool = db.sqlite_pool().unwrap();
        let ordinary_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
            .bind(&ordinary_id)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(ordinary_count, 0, "unreferenced ordinary event must be deleted");
        let alert_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
            .bind(&alert_id)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(alert_count, 1, "alert itself must be kept (90-day protected retention)");
        db.close().await;
    }

    /// legacy 标记的孤儿告警不再阻止普通事件 retention，告警本身保留（未到 90 天）。
    #[tokio::test]
    async fn legacy_orphan_alert_is_marked_kept_and_does_not_block_ordinary_retention() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("legacy-ok.db")).await;
        let old = Utc::now() - TimeDelta::hours(48);
        let mut ordinary = mk(EventType::File, Severity::Low);
        ordinary.event_time = old;
        let ordinary_id = ordinary.event_id.to_string();
        let mut alert = mk(EventType::Alert, Severity::High);
        alert.event_time = old;
        alert.payload = serde_json::json!({
            "rule_id": "legacy-orphan",
            "rule_version": "1.0.0",
            "source_event_ids": [uuid::Uuid::new_v4().to_string()]
        });
        let alert_id = alert.event_id.to_string();
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &[ordinary, alert])
            .await
            .unwrap();
        let guard = CapacityGuard::new(0, 80);
        let params = RetentionParams {
            event_retention_hours: Some(1),
            event_retention_days: 1,
            protected_retention_days: 90,
            ..Default::default()
        };
        let report = run_cycle(&db, &guard, &params, &mut FailureCounters::default(), None, None, Ok(0)).await;
        assert_eq!(report.legacy_newly_marked, 1, "orphan alert must be marked legacy: {:?}", report.errors);
        assert_eq!(report.missing_source_events, 0, "legacy gap must not count as actionable missing");
        assert_eq!(report.legacy_orphan_alerts, 1);
        assert_eq!(report.legacy_missing_events, 1);
        assert!(!report.evidence_deletes_blocked, "{:?}", report.errors);
        assert_eq!(report.ordinary_events_deleted, 1, "legacy alert must not block ordinary retention");
        let pool = db.sqlite_pool().unwrap();
        let ordinary_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
            .bind(&ordinary_id)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(ordinary_count, 0);
        let alert_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
            .bind(&alert_id)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(alert_count, 1, "legacy alert must be kept within 90-day retention");
        let legacy_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alert_evidence_legacy WHERE alert_id = ?")
            .bind(&alert_id)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(legacy_count, 1);
        db.close().await;
    }

    /// legacy 告警本身仍按 90 天 retention 到期删除（不提前删、不过期后永久保留）。
    #[tokio::test]
    async fn legacy_alert_expires_with_protected_retention_90d() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("legacy-expire.db")).await;
        let old_100d = Utc::now() - TimeDelta::days(100);
        let recent_10d = Utc::now() - TimeDelta::days(10);
        let make_alert = |at: DateTime<Utc>| {
            let mut alert = mk(EventType::Alert, Severity::High);
            alert.event_time = at;
            alert.payload = serde_json::json!({
                "rule_id": "legacy-expire",
                "rule_version": "1.0.0",
                "source_event_ids": [uuid::Uuid::new_v4().to_string()]
            });
            alert
        };
        let expired = make_alert(old_100d);
        let kept = make_alert(recent_10d);
        let expired_id = expired.event_id.to_string();
        let kept_id = kept.event_id.to_string();
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &[expired, kept])
            .await
            .unwrap();
        let guard = CapacityGuard::new(0, 80);
        let params = RetentionParams {
            event_retention_hours: Some(1),
            event_retention_days: 1,
            protected_retention_days: 90,
            ..Default::default()
        };
        let report = run_cycle(&db, &guard, &params, &mut FailureCounters::default(), None, None, Ok(0)).await;
        assert_eq!(report.legacy_newly_marked, 2, "both orphan alerts marked legacy: {:?}", report.errors);
        assert_eq!(report.protected_events_deleted, 1, "only the >90-day legacy alert expires");
        let pool = db.sqlite_pool().unwrap();
        let after = crate::alert_evidence_store::reconcile_evidence_integrity(pool, usize::MAX)
            .await
            .unwrap();
        assert_eq!(after.legacy_orphan_alerts, 1, "only the kept legacy alert remains: {after:?}");
        let expired_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
            .bind(&expired_id)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(expired_count, 0, "legacy alert past 90 days must expire via protected retention");
        let kept_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
            .bind(&kept_id)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(kept_count, 1, "legacy alert within 90 days must be retained");
        let legacy_rows: Vec<String> = sqlx::query_scalar("SELECT alert_id FROM alert_evidence_legacy")
            .fetch_all(pool)
            .await
            .unwrap();
        assert_eq!(legacy_rows, vec![kept_id], "expired alert legacy marker must be cleaned with the alert");
        db.close().await;
    }

    /// 存在无关缺口时，被存续告警引用的证据事件仍按引用保留，未被引用的普通事件可删除。
    #[tokio::test]
    async fn referenced_evidence_retained_while_unreferenced_ordinary_deleted_with_gap() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("referenced-keep.db")).await;
        let old = Utc::now() - TimeDelta::hours(48);
        let mut evidence = mk(EventType::File, Severity::Low);
        evidence.event_time = old;
        let evidence_id = evidence.event_id.to_string();
        let mut unreferenced = mk(EventType::File, Severity::Low);
        unreferenced.event_time = old;
        let unreferenced_id = unreferenced.event_id.to_string();
        let mut alert = mk(EventType::Alert, Severity::High);
        alert.event_time = old;
        alert.payload = serde_json::json!({
            "rule_id": "keep-ref",
            "rule_version": "1.0.0",
            "source_event_ids": [evidence_id]
        });
        let alert_id = alert.event_id.to_string();
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &[evidence, unreferenced, alert])
            .await
            .unwrap();
        let pool = db.sqlite_pool().unwrap();
        // 人为制造无关缺口：版本状态不一致（非结构性）。
        sqlx::query("UPDATE alert_version_state SET accepted_version = 7 WHERE alert_id = ?")
            .bind(&alert_id)
            .execute(pool)
            .await
            .unwrap();
        let guard = CapacityGuard::new(0, 80);
        let params = RetentionParams {
            event_retention_hours: Some(1),
            event_retention_days: 1,
            ..Default::default()
        };
        let report = run_cycle(&db, &guard, &params, &mut FailureCounters::default(), None, None, Ok(0)).await;
        assert!(!report.evidence_deletes_blocked, "{:?}", report.errors);
        assert_eq!(report.alert_version_mismatches, 1, "无关缺口需如实报告");
        assert_eq!(report.ordinary_events_deleted, 1, "仅未被引用的普通事件被删除");
        let evidence_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
            .bind(&evidence_id)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(evidence_count, 1, "referenced evidence must be retained");
        let unreferenced_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
            .bind(&unreferenced_id)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(unreferenced_count, 0, "unreferenced ordinary event must be deleted");
        let alert_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
            .bind(&alert_id)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(alert_count, 1, "live alert must be retained");
        db.close().await;
    }

    /// 结构性异常期间证据字典 GC 也必须被阻止（即使零引用且过安全窗）。
    #[tokio::test]
    async fn retention_blocks_evidence_gc_when_integrity_is_inconsistent() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("gc-blocked.db")).await;
        let writer = crate::BatchWriter::new(Default::default()).unwrap();
        let pool = db.sqlite_pool().unwrap();
        let old = Utc::now() - TimeDelta::hours(48);

        let source = mk(EventType::File, Severity::Low);
        let evidence_id = source.event_id.to_string();
        let mut alert = mk(EventType::Alert, Severity::High);
        alert.event_time = old;
        alert.payload = serde_json::json!({
            "rule_id": "main",
            "rule_version": "1.0.0",
            "source_event_ids": [evidence_id]
        });
        let garbage_source = mk(EventType::File, Severity::Low);
        let garbage_evidence = garbage_source.event_id.to_string();
        let mut garbage_alert = mk(EventType::Alert, Severity::High);
        garbage_alert.payload = serde_json::json!({
            "rule_id": "garbage",
            "rule_version": "1.0.0",
            "source_event_ids": [garbage_evidence]
        });
        let garbage_alert_id = garbage_alert.event_id.to_string();
        writer
            .write_batch(&db, &[source, alert, garbage_source, garbage_alert])
            .await
            .unwrap();
        crate::alert_version::tombstone_alert(&db, &garbage_alert_id)
            .await
            .unwrap();
        sqlx::query("DELETE FROM security_event WHERE event_id = ?")
            .bind(&garbage_alert_id)
            .execute(pool)
            .await
            .unwrap();
        crate::alert_evidence_store::reconcile_pin_states(pool).await.unwrap();
        let old_text = (Utc::now() - TimeDelta::hours(25))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        sqlx::query("UPDATE evidence_pin_state SET zero_since = ?")
            .bind(&old_text)
            .execute(pool)
            .await
            .unwrap();
        // 破坏主告警的反向索引，触发结构性阻断。
        sqlx::query("DELETE FROM alert_evidence_index")
            .execute(pool)
            .await
            .unwrap();
        let dict_before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM evidence_id_map")
            .fetch_one(pool)
            .await
            .unwrap();

        let guard = CapacityGuard::new(0, 80);
        let params = RetentionParams {
            event_retention_hours: Some(1),
            event_retention_days: 1,
            ..Default::default()
        };
        let report = run_cycle(&db, &guard, &params, &mut FailureCounters::default(), None, None, Ok(0)).await;
        assert!(report.evidence_deletes_blocked);
        let dict_after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM evidence_id_map")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(dict_after, dict_before, "GC must be blocked while integrity is inconsistent");
        let garbage_left: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM evidence_id_map WHERE evidence_id = ?")
                .bind(&garbage_evidence)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(garbage_left, 1, "aged zero-ref evidence must not be GC'd during block");
        db.close().await;
    }

    /// 计数漂移但反向索引仍在：对账应报告；DELETE 语句内的反向索引复验仍保护证据，
    /// 且 reconcile 将计数恢复到真实值。
    #[tokio::test]
    async fn retention_protects_referenced_evidence_despite_stale_refcount() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("stale-count.db")).await;
        let old = Utc::now() - TimeDelta::hours(48);
        let mut evidence = mk(EventType::File, Severity::Low);
        evidence.event_time = old;
        let evidence_id = evidence.event_id.to_string();
        let mut ordinary = mk(EventType::File, Severity::Low);
        ordinary.event_time = old;
        let ordinary_id = ordinary.event_id.to_string();
        let mut alert = mk(EventType::Alert, Severity::High);
        alert.event_time = old;
        alert.payload = serde_json::json!({
            "rule_id": "stale",
            "rule_version": "1.0.0",
            "source_event_ids": [evidence_id]
        });
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &[evidence, ordinary, alert])
            .await
            .unwrap();
        let pool = db.sqlite_pool().unwrap();
        let old_text = (Utc::now() - TimeDelta::hours(25))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        sqlx::query("UPDATE evidence_pin_state SET ref_count = 0, zero_since = ?")
            .bind(&old_text)
            .execute(pool)
            .await
            .unwrap();
        let guard = CapacityGuard::new(0, 80);
        let params = RetentionParams {
            event_retention_hours: Some(1),
            event_retention_days: 1,
            ..Default::default()
        };
        let report = run_cycle(&db, &guard, &params, &mut FailureCounters::default(), None, None, Ok(0)).await;
        assert!(!report.evidence_deletes_blocked, "count drift is reconcilable, not structural");
        assert!(report.evidence_integrity_issues >= 1, "count mismatch must be detected/reported");
        assert_eq!(report.ordinary_events_deleted, 1, "only unreferenced ordinary event removed");
        for (id, expected) in [(&evidence_id, 1i64), (&ordinary_id, 0)] {
            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
                    .bind(id)
                    .fetch_one(pool)
                    .await
                    .unwrap();
            assert_eq!(count, expected, "event {id}");
        }
        let ref_count: i64 = sqlx::query_scalar(
            "SELECT s.ref_count FROM evidence_pin_state s JOIN evidence_id_map m ON m.pin_id = s.pin_id WHERE m.evidence_id = ?",
        )
        .bind(&evidence_id)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(ref_count, 1, "refcount refreshed from reverse index");
        db.close().await;
    }

    /// N8 容量组成闭合：`used_bytes` 必须恰好等于 `sqlite_file_bytes`（主库三件套）
    /// 加上"其他存储"目录字节，逐字节吻合、不重复计算、不遗漏。
    #[tokio::test]
    async fn observe_capacity_used_equals_sqlite_trio_plus_other_without_double_counting() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("events.db")).await;
        // 写一行触发 WAL 侧车文件产生，保证三件套口径被真实覆盖。
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &[mk(EventType::File, Severity::Low)])
            .await
            .unwrap();

        let wal_dir = dir.path().join("wal");
        std::fs::create_dir_all(wal_dir.join("dead_letter")).unwrap();
        std::fs::write(wal_dir.join("wal-0001.seg"), vec![0u8; 128]).unwrap();
        std::fs::write(wal_dir.join("dead_letter").join("dead.seg"), vec![0u8; 32]).unwrap();
        let log_dir = dir.path().join("log");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::write(log_dir.join("service.log"), vec![0u8; 64]).unwrap();
        let other = 128 + 32 + 64;

        let guard = CapacityGuard::new(0, 80);
        let observation = observe_capacity(&db, &guard, Ok(other), None, 0).await;
        assert!(observation.errors.is_empty(), "{:?}", observation.errors);
        let trio = db.sqlite_file_bytes().unwrap();
        let used = guard.used_bytes();
        assert_eq!(
            used,
            trio + other,
            "used_bytes 必须逐字节等于主库三件套 + 其他存储目录（含子目录）之和"
        );
        assert!(observation.used_bytes == Some(used));
        db.close().await;
    }

    /// N8 硬上限后不无界增长 + 高危预留不被挤占：进入 Protect 后，重复提交
    /// 普通事件批次（含在途大批次）不产生任何通过行；alert/高危/pinned 证据
    /// 在任意超限深度下都完整保留。
    #[test]
    fn protect_hard_cap_keeps_zero_ordinary_and_full_reserved_across_repeated_batches() {
        let guard = CapacityGuard::with_recovery(1_000, 80, 90);
        guard.observe(10_000); // 深度超限：Protect
        assert_eq!(guard.state(), CapacityState::Protect);

        let mut total_dropped = 0usize;
        let mut total_kept = 0usize;
        for batch_index in 0..5 {
            // 每批混合：2 条普通 + 1 条高危 + 1 条告警（模拟在途批次整体提交）。
            let batch = vec![
                mk(EventType::File, Severity::Low),
                mk(EventType::Process, Severity::Medium),
                mk(EventType::Process, Severity::High),
                mk(EventType::Alert, Severity::Info),
            ];
            let (keep, dropped) = guard.admit(batch, None);
            assert_eq!(
                dropped, 2,
                "第 {batch_index} 批的普通事件必须全部被容量保护丢弃"
            );
            assert_eq!(keep.len(), 2, "高危 + 告警必须完整保留");
            assert!(keep.iter().all(|e| is_protected(
                e.event_type.as_str(),
                e.severity as i8
            )));
            total_dropped += dropped;
            total_kept += keep.len();
        }
        assert_eq!(total_dropped, 10, "重复批次丢弃计数精确累计，无遗漏无重复");
        assert_eq!(total_kept, 10, "预留席位不因超限深度被挤占");

        // pinned 证据即便属于普通类型也必须保留（告警证据不悬空）。
        use crate::evidence_pins::EvidencePinSet;
        let pinned = mk(EventType::File, Severity::Low);
        let pins = EvidencePinSet::default();
        pins.pin_many([pinned.event_id]);
        let (keep, dropped) = guard.admit(
            vec![pinned.clone(), mk(EventType::File, Severity::Low)],
            Some(&pins),
        );
        assert_eq!((keep.len(), dropped), (1, 1));
        assert_eq!(keep[0].event_id, pinned.event_id);
    }

    /// N8 在途写入边界：批次是原子准入单位——同一批内的普通/保护事件在同一
    /// 瞬间判定，不存在"半个批次通过"的中间态。
    #[test]
    fn inflight_batch_admission_is_atomic_per_batch() {
        let guard = CapacityGuard::new(1_000, 80);
        // Normal 态：整批通过。
        let normal_batch = vec![
            mk(EventType::File, Severity::Low),
            mk(EventType::Alert, Severity::Info),
        ];
        let (keep, dropped) = guard.admit(normal_batch, None);
        assert_eq!((keep.len(), dropped), (2, 0));

        // 越限后同一批：整批重新判定，普通全部丢弃，保护全部保留，无部分通过。
        guard.observe(5_000);
        assert_eq!(guard.state(), CapacityState::Protect);
        let inflight = vec![
            mk(EventType::Network, Severity::Low),
            mk(EventType::Dns, Severity::Low),
            mk(EventType::File, Severity::Low),
            mk(EventType::Security, Severity::Low),
            mk(EventType::File, Severity::High),
        ];
        let (keep, dropped) = guard.admit(inflight, None);
        assert_eq!(dropped, 3, "三条普通事件整体丢弃");
        assert_eq!(keep.len(), 2, "security 类型 + 高危两条保护事件整体保留");
        assert!(keep.iter().all(|e| is_protected(
            e.event_type.as_str(),
            e.severity as i8
        )));
        assert_eq!(guard.dropped_ordinary(), 3);
        assert_eq!(guard.dropped_of("network"), 1);
        assert_eq!(guard.dropped_of("dns"), 1);
        assert_eq!(guard.dropped_of("file"), 1);
    }

    /// 四级水位边界：恰在阈值进入该级、差 1 字节保持上一级；
    /// Strict 与 Protect 共用滞回线（防抖）；Recovery 反弹回严格区立即重新硬保护；
    /// `0` 表示该级不启用。
    #[test]
    fn four_level_water_marks_transition_at_exact_thresholds_with_hysteresis() {
        // 70 / 85 / 95 / 100 四级口径，滞回线 90。
        let guard = CapacityGuard::with_levels(1000, 70, 85, 95, 90, 5);
        assert_eq!(guard.state(), CapacityState::Normal);

        assert_eq!(guard.observe(699), None, "差 1 字节不迁移");
        assert_eq!(
            guard.observe(700),
            Some((CapacityState::Normal, CapacityState::Warning)),
            "恰在预警线进入 Warning"
        );
        assert_eq!(guard.observe(849), None);
        assert_eq!(
            guard.observe(850),
            Some((CapacityState::Warning, CapacityState::Pressure))
        );
        assert_eq!(guard.observe(949), None);
        assert_eq!(
            guard.observe(950),
            Some((CapacityState::Pressure, CapacityState::Strict))
        );
        assert_eq!(guard.observe(999), None);
        assert_eq!(
            guard.observe(1000),
            Some((CapacityState::Strict, CapacityState::Protect))
        );

        // Protect 滞回：90%~100% 区间不退出。
        assert_eq!(guard.observe(960), None);
        assert_eq!(
            guard.observe(899),
            Some((CapacityState::Protect, CapacityState::Recovery))
        );
        // Recovery 反弹到严格线：重新硬保护。
        assert_eq!(guard.observe(940), None, "滞回带内维持 Recovery");
        assert_eq!(
            guard.observe(950),
            Some((CapacityState::Recovery, CapacityState::Protect))
        );
        assert_eq!(guard.protect_entries(), 2);

        // Strict 滞回：与 Protect 共用 recovery 线，90%~95% 区间不放开普通写入。
        let strict = CapacityGuard::with_levels(1000, 70, 85, 95, 90, 0);
        strict.observe(950);
        assert_eq!(strict.state(), CapacityState::Strict);
        assert_eq!(strict.observe(920), None, "Strict 滞回防抖");
        assert_eq!(
            strict.observe(899),
            Some((CapacityState::Strict, CapacityState::Recovery))
        );

        // 0 = 不启用该级：不产生 Pressure/Strict。
        let legacy = CapacityGuard::with_levels(1000, 80, 0, 0, 90, 0);
        assert_eq!(legacy.observe(900), Some((CapacityState::Normal, CapacityState::Warning)));
        assert_eq!(legacy.observe(999), None);
    }

    /// 95% 严格级准入：普通事件被拒并计数，核心安全事件（高危/告警/安全类/pinned）
    /// 通过；Pressure 态（默认仅观测+日志）不拒普通事件。
    #[test]
    fn strict_level_admits_only_core_security_events() {
        use crate::evidence_pins::EvidencePinSet;
        // reserve=0：隔离严格级语义，不与预留线耦合。
        let guard = CapacityGuard::with_levels(1000, 80, 85, 95, 90, 0);
        guard.observe(950);
        assert_eq!(guard.state(), CapacityState::Strict);
        assert!(guard.restricting());
        assert!(!guard.protecting(), "Strict 不是硬保护态");

        let pinned = mk(EventType::File, Severity::Low);
        let pins = EvidencePinSet::default();
        pins.pin_many([pinned.event_id]);
        let batch = vec![
            mk(EventType::File, Severity::Low),
            mk(EventType::Network, Severity::Medium),
            mk(EventType::Process, Severity::High),
            mk(EventType::Alert, Severity::Info),
            mk(EventType::Security, Severity::Low),
            pinned.clone(),
        ];
        let (keep, dropped) = guard.admit(batch, Some(&pins));
        assert_eq!(dropped, 2, "两条普通事件被严格级拒绝");
        assert_eq!(keep.len(), 4, "高危/告警/安全类/pinned 证据保留");
        assert!(keep.iter().all(|e| {
            is_protected(e.event_type.as_str(), e.severity as i8) || e.event_id == pinned.event_id
        }));
        assert_eq!(guard.dropped_ordinary(), 2);
        assert_eq!(guard.dropped_reserve(), 2, "非硬保护丢弃归属严格级/预留口径");

        // Pressure 态默认仅观测+日志：普通事件零丢弃。
        let soft = CapacityGuard::with_levels(1000, 80, 85, 95, 90, 0);
        soft.observe(900);
        assert_eq!(soft.state(), CapacityState::Pressure);
        assert!(!soft.restricting());
        let (keep, dropped) = soft.admit(vec![mk(EventType::File, Severity::Low)], None);
        assert_eq!((keep.len(), dropped), (1, 0));
        assert_eq!(soft.dropped_ordinary(), 0);
    }

    /// 高危预留不被挤占：普通事件在 capacity*(1-reserve) 处被拒；
    /// 高严重度/pinned 证据可用到 capacity 全额（含 100% 硬限处）；
    /// reserve=0 时预留不启用。
    #[test]
    fn critical_reserve_blocks_ordinary_but_admits_critical_events() {
        use crate::evidence_pins::EvidencePinSet;
        // reserve=10%、禁用严格级：隔离预留语义（普通硬限 900 < Pressure 线 850 之上）。
        let guard = CapacityGuard::with_levels(1000, 80, 85, 0, 90, 10);
        assert_eq!(guard.ordinary_hard_limit_bytes(), Some(900));
        guard.observe(920);
        assert_eq!(guard.state(), CapacityState::Pressure);

        let pinned = mk(EventType::File, Severity::Low);
        let pins = EvidencePinSet::default();
        pins.pin_many([pinned.event_id]);
        let batch = vec![
            mk(EventType::File, Severity::Low),
            mk(EventType::Network, Severity::Medium),
            mk(EventType::Process, Severity::High),
            pinned.clone(),
        ];
        let (keep, dropped) = guard.admit(batch, Some(&pins));
        assert_eq!(dropped, 2, "普通事件在预留线（900）被拒");
        assert_eq!(keep.len(), 2, "高危与 pinned 证据越过预留线仍被接受");
        assert_eq!(guard.dropped_reserve(), 2);
        assert_eq!(guard.dropped_ordinary(), 2);

        // 回落到预留线下 1 字节：普通事件恢复写入。
        guard.observe(899);
        let (keep, dropped) = guard.admit(vec![mk(EventType::File, Severity::Low)], None);
        assert_eq!((keep.len(), dropped), (1, 0), "恰低于预留线恢复准入");

        // 100% 硬限处：普通事件拒、高危仍收（预留不被普通事件挤占的镜像语义）。
        guard.observe(1000);
        assert_eq!(guard.state(), CapacityState::Protect);
        let (keep, dropped) = guard.admit(
            vec![mk(EventType::File, Severity::Low), mk(EventType::Process, Severity::High)],
            None,
        );
        assert_eq!((keep.len(), dropped), (1, 1));
        assert_eq!(keep[0].severity, Severity::High);

        // reserve = 0：预留不启用，990% 处 Pressure 态不拒普通事件。
        let no_reserve = CapacityGuard::with_levels(1000, 80, 85, 0, 90, 0);
        assert_eq!(no_reserve.ordinary_hard_limit_bytes(), None);
        no_reserve.observe(990);
        assert_eq!(no_reserve.state(), CapacityState::Pressure);
        let (keep, dropped) = no_reserve.admit(vec![mk(EventType::File, Severity::Low)], None);
        assert_eq!((keep.len(), dropped), (1, 0));
    }

    /// 85% 加压边沿触发一次有界清理轮（auto_cleanup_on_pressure 语义）：
    /// 只回收过期普通事件/统计/进程实例，告警与被告警引用的证据不动；
    /// 同处加压区不重复触发；未启用响应时与 observe_capacity 完全一致。
    #[tokio::test]
    async fn pressure_entry_triggers_one_bounded_ordinary_cleanup() {
        use crate::evidence_pins::EvidencePinSet;
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("pressure.db")).await;
        let old = Utc::now() - TimeDelta::hours(48);
        let mut events = Vec::new();
        for _ in 0..30 {
            let mut event = mk(EventType::File, Severity::Low);
            event.event_time = old;
            events.push(event);
        }
        let mut evidence = mk(EventType::File, Severity::Low);
        evidence.event_time = old;
        let evidence_id = evidence.event_id.to_string();
        let mut alert = mk(EventType::Alert, Severity::High);
        alert.event_time = old;
        alert.payload = serde_json::json!({
            "rule_id": "pressure",
            "rule_version": "1.0.0",
            "source_event_ids": [evidence_id]
        });
        events.push(evidence);
        events.push(alert);
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &events)
            .await
            .unwrap();

        // 过期隔离记录属于受保护表：created_at 远早于保留窗口也不得被清理。
        let quarantine_id = "pressure-expired-quarantine";
        let old_quarantine = (Utc::now() - TimeDelta::days(365))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        sqlx::query(
            "INSERT INTO quarantine_record \
             (id, original_path, quarantine_path, sha256, file_size, created_at, status) \
             VALUES (?, ?, ?, ?, 1, ?, 'quarantined')",
        )
        .bind(quarantine_id)
        .bind("/tmp/original.bin")
        .bind("/tmp/quarantine/original.bin")
        .bind("0".repeat(64))
        .bind(&old_quarantine)
        .execute(db.sqlite_pool().unwrap())
        .await
        .unwrap();

        // 预算 1 字节：首次观测必然跨过全部水位（进入加压区）。
        let guard = CapacityGuard::new(1, 80);
        let params = RetentionParams {
            event_retention_hours: Some(1),
            delete_batch_size: 10,
            max_batches_per_cycle: 10,
            ..Default::default()
        };
        let pins = EvidencePinSet::default();
        let first = observe_capacity_and_respond(
            &db,
            &guard,
            Ok(0),
            Some(1 << 34),
            0,
            Some(&pins),
            Some(&params),
        )
        .await;
        assert!(first.errors.is_empty(), "{:?}", first.errors);
        let outcome = first
            .pressure_cleanup
            .expect("进入加压区必须触发一次有界清理");
        assert!(outcome.triggered);
        assert_eq!(outcome.deleted_rows, 30, "过期普通事件在一轮预算内清完");
        assert!(outcome.errors.is_empty(), "{:?}", outcome.errors);

        // 清理后引用完整性：告警与被告警引用的证据不得成为孤儿。
        let pool = db.sqlite_pool().unwrap();
        let alerts: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_type = 'alert'")
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(alerts, 1, "告警不得被加压清理触碰");
        let evidence_left: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
                .bind(&evidence_id)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(evidence_left, 1, "被告警引用的证据不得因加压清理悬空");
        let quarantine_left: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM quarantine_record WHERE id = ?")
                .bind(quarantine_id)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(quarantine_left, 1, "隔离记录属于受保护表，清理后必须仍在");

        // 仍在加压区（无新的进入边沿）：不得重复触发。
        let second = observe_capacity_and_respond(
            &db,
            &guard,
            Ok(0),
            Some(1 << 34),
            0,
            Some(&pins),
            Some(&params),
        )
        .await;
        assert!(
            second.pressure_cleanup.is_none(),
            "同处加压区不得重复触发清理"
        );

        // 未启用响应（None）：行为与 observe_capacity 完全一致，不删除任何行。
        let rows_before: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM security_event")
                .fetch_one(pool)
                .await
                .unwrap();
        let third = observe_capacity(&db, &guard, Ok(0), Some(1 << 34), 0).await;
        assert!(third.pressure_cleanup.is_none());
        let rows_after: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM security_event")
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(rows_before, rows_after, "默认观测路径不得删除任何行");
        db.close().await;
    }

    /// 分级清理顺序（低价值优先）：行数预算耗尽时统计先删、普通事件排在统计之后。
    #[tokio::test]
    async fn run_cycle_cleans_low_value_targets_first_under_budget() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("order.db")).await;
        let pool = db.sqlite_pool().unwrap();
        let old = (Utc::now() - TimeDelta::days(5))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        // 大 device_id 使 15 行统计至少占满若干独立页：删除后 freelist 非空，
        // 才能实测 incremental_vacuum 是否真正回收页面，而非仅复用页内空洞。
        let padded_device = "d".repeat(4096);
        for _ in 0..20 {
            sqlx::query(
                "INSERT INTO system_ingest_stat (bucket_start, device_id, received) VALUES (?, ?, 1)",
            )
            .bind(&old)
            .bind(&padded_device)
            .execute(pool)
            .await
            .unwrap();
        }
        let mut events = Vec::new();
        for _ in 0..30 {
            let mut event = mk(EventType::File, Severity::Low);
            event.event_time = Utc::now() - TimeDelta::hours(48);
            events.push(event);
        }
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &events)
            .await
            .unwrap();

        let guard = CapacityGuard::new(0, 80);
        let params = RetentionParams {
            event_retention_hours: Some(1),
            stat_retention_days: 1,
            delete_batch_size: 10,
            max_batches_per_cycle: 100,
            // 预算 15 行 < 统计 20 行 + 普通事件 30 行：预算先于目标穷尽。
            max_rows_per_cycle: 15,
            ..Default::default()
        };
        let bytes_before = db.sqlite_file_bytes().unwrap();
        let report =
            run_cycle(&db, &guard, &params, &mut FailureCounters::default(), None, None, Ok(0)).await;
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.stats_deleted, 15, "最低价值的统计先删，预算耗尽");
        assert_eq!(report.ordinary_events_deleted, 0, "普通事件必须排在统计之后");

        let bytes_after = db.sqlite_file_bytes().unwrap();
        assert!(
            report.reclaimed_bytes > 0,
            "首轮 vacuum 必须真正回收 freelist；bytes_before={bytes_before} bytes_after={bytes_after}"
        );
        // WAL 语义如实记录：incremental_vacuum 先把页面回收写进 -wal，主库文件要等
        // checkpoint 才会物理收缩；本测试窗口内 WAL 远小于 autocheckpoint 阈值且连接
        // 未关闭，不会触发 checkpoint，故不伪造「主库文件字节下降」断言。磁盘回收的
        // 可信证据是上面的 reclaimed_bytes>0（直接来自 page_count 前后差值）。

        // 下一周期继续：剩余统计 5 行删完后，剩余预算给普通事件。
        let second =
            run_cycle(&db, &guard, &params, &mut FailureCounters::default(), None, None, Ok(0)).await;
        assert!(second.errors.is_empty(), "{:?}", second.errors);
        assert_eq!(second.stats_deleted, 5);
        assert_eq!(second.ordinary_events_deleted, 10);
        db.close().await;
    }

    /// 容量状态未变时，磁盘压力边沿不得伪造自迁移，也不得触发有界清理。
    #[tokio::test]
    async fn disk_pressure_edge_does_not_trigger_pressure_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("disk-edge.db")).await;
        let pool = db.sqlite_pool().unwrap();
        let old = Utc::now() - TimeDelta::hours(48);
        let make_expired = || {
            let mut event = mk(EventType::File, Severity::Low);
            event.event_time = old;
            event
        };
        let params = RetentionParams {
            event_retention_hours: Some(1),
            delete_batch_size: 10,
            max_batches_per_cycle: 10,
            ..Default::default()
        };

        // 预算 1 字节：首次观测必然产生真实容量迁移（Normal→Protect），触发一次清理。
        let guard = CapacityGuard::new(1, 80);
        let first_batch: Vec<_> = (0..4).map(|_| make_expired()).collect();
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &first_batch)
            .await
            .unwrap();
        let first = observe_capacity_and_respond(
            &db, &guard, Ok(0), Some(1 << 34), 0, None, Some(&params),
        )
        .await;
        assert!(first.errors.is_empty(), "{:?}", first.errors);
        assert_eq!(
            first.pressure_cleanup.expect("真实容量迁移必须触发一次清理").deleted_rows,
            4
        );

        // 容量仍在 Protect（无新迁移），仅磁盘压力边沿翻转：不得再触发清理。
        let second_batch: Vec<_> = (0..4).map(|_| make_expired()).collect();
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &second_batch)
            .await
            .unwrap();
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_event")
            .fetch_one(pool)
            .await
            .unwrap();
        let second = observe_capacity_and_respond(
            &db, &guard, Ok(0), Some(1), 1 << 34, None, Some(&params),
        )
        .await;
        assert!(second.errors.is_empty(), "{:?}", second.errors);
        assert!(second.transitions.is_empty(), "磁盘边沿不得伪造容量状态迁移");
        assert_eq!(second.disk_pressure_transition, Some((false, true)));
        assert!(guard.disk_pressure());
        assert!(second.pressure_cleanup.is_none(), "磁盘边沿不得触发有界清理");
        let after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_event")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(after, rows, "容量状态未变时不得删除任何事件");
        db.close().await;
    }

    /// protected_retention_days=0（重要数据永不按时间删除）时，归因实例同样不得删除。
    #[tokio::test]
    async fn process_instances_survive_when_protected_retention_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("process-retention.db")).await;
        let pool = db.sqlite_pool().unwrap();
        let old = (Utc::now() - TimeDelta::days(100))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let instance_id = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO process_instance (instance_id, device_id, pid, process_name, create_time) \
             VALUES (?, ?, 1, 'p', ?)",
        )
        .bind(&instance_id)
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&old)
        .execute(pool)
        .await
        .unwrap();

        let guard = CapacityGuard::new(0, 80);
        let disabled = RetentionParams {
            protected_retention_days: 0,
            process_retention_days: 1,
            event_retention_hours: Some(1),
            ..Default::default()
        };
        let report = run_cycle(
            &db, &guard, &disabled, &mut FailureCounters::default(), None, None, Ok(0),
        )
        .await;
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(
            report.processes_deleted, 0,
            "protected_retention_days=0 时归因实例不得按时间删除"
        );
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM process_instance WHERE instance_id = ?")
                .bind(&instance_id)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(count, 1);

        // 恢复重要数据保留期后，进程实例仍按 process_retention_days 正常清理。
        let enabled = RetentionParams {
            protected_retention_days: 90,
            process_retention_days: 1,
            event_retention_hours: Some(1),
            ..Default::default()
        };
        let report2 = run_cycle(
            &db, &guard, &enabled, &mut FailureCounters::default(), None, None, Ok(0),
        )
        .await;
        assert!(report2.errors.is_empty(), "{:?}", report2.errors);
        assert_eq!(report2.processes_deleted, 1);
        db.close().await;
    }

    // ------------------------------------------------------------------
    // 降频门控与 DELETE 单谓词物化测试
    // ------------------------------------------------------------------

    /// 门控纯逻辑：按轮次间隔放行；不健康强制每轮复查；首次必执行。
    #[test]
    fn throttle_gate_respects_interval_and_forced_recheck() {
        let mut gate = ThrottleGate::default();
        // 首次（last_round=0）放行，即使间隔很大。
        assert!(gate.due(1, 10));
        gate.mark(1, true);
        assert!(!gate.due(2, 10), "healthy round 2 must be skipped");
        assert!(!gate.due(10, 10), "round 10 is 9 rounds after round 1");
        assert!(gate.due(11, 10), "round 11 reaches the 10-round interval");

        // 不健康强制复查：即使间隔未到也执行。
        gate.mark(11, false);
        assert!(gate.due(12, 10), "unhealthy gate must force a recheck every round");
        gate.mark(12, true);
        assert!(!gate.due(13, 10));

        // 间隔 1 / 0 都按每轮执行处理。
        let mut every = ThrottleGate::default();
        every.mark(1, true);
        assert!(every.due(2, 1));
        assert!(every.due(2, 0));
    }

    /// 降频：`reconcile_interval_rounds=3` 时仅第 1、4 轮执行对账（含 legacy 分类），
    /// 中间轮仍可正常清理过期普通事件；GC 同理按间隔执行。
    #[tokio::test]
    async fn reconcile_and_gc_are_throttled_by_round_interval() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("throttle.db")).await;
        let old = Utc::now() - TimeDelta::hours(48);
        let mut events = Vec::new();
        for _ in 0..6 {
            let mut event = mk(EventType::File, Severity::Low);
            event.event_time = old;
            events.push(event);
        }
        // 孤儿告警（缺源事件）用于证明 legacy 分类随对账轮次一起执行。
        let mut orphan = mk(EventType::Alert, Severity::High);
        orphan.event_time = old;
        orphan.payload = serde_json::json!({
            "rule_id": "throttle-orphan",
            "rule_version": "1.0.0",
            "source_event_ids": [uuid::Uuid::new_v4().to_string()]
        });
        events.push(orphan);
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &events)
            .await
            .unwrap();

        let guard = CapacityGuard::new(0, 80);
        let params = RetentionParams {
            event_retention_hours: Some(1),
            delete_batch_size: 2,
            max_batches_per_cycle: 10,
            reconcile_interval_rounds: 3,
            evidence_gc_interval_rounds: 3,
            ..Default::default()
        };
        let mut failures = FailureCounters::default();

        // 第 1 轮：首次对账，legacy 分类执行，孤儿被标记，普通事件全部删完。
        let first = run_cycle(&db, &guard, &params, &mut failures, None, None, Ok(0)).await;
        assert!(first.errors.is_empty(), "{:?}", first.errors);
        assert!(first.evidence_reconcile_performed, "first round must reconcile");
        assert!(first.evidence_gc_performed, "first round must run evidence GC");
        assert_eq!(first.legacy_newly_marked, 1, "legacy classification runs with reconcile");
        assert_eq!(first.ordinary_events_deleted, 6, "all expired ordinary events removed in round 1");

        // 补充 4 条新的过期普通事件，用于证明对账/GC 被跳过的轮次仍能正常删除。
        let mut more = Vec::new();
        for _ in 0..4 {
            let mut event = mk(EventType::File, Severity::Low);
            event.event_time = old;
            more.push(event);
        }
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &more)
            .await
            .unwrap();

        // 第 2、3 轮：跳过对账与 GC，但仍能删除过期普通事件。
        let second = run_cycle(&db, &guard, &params, &mut failures, None, None, Ok(0)).await;
        assert!(second.errors.is_empty(), "{:?}", second.errors);
        assert!(!second.evidence_reconcile_performed, "round 2 must skip reconcile");
        assert!(!second.evidence_gc_performed, "round 2 must skip evidence GC");
        assert_eq!(second.ordinary_events_deleted, 4, "deletion continues while reconcile is throttled");
        let third = run_cycle(&db, &guard, &params, &mut failures, None, None, Ok(0)).await;
        assert!(third.errors.is_empty(), "{:?}", third.errors);
        assert!(!third.evidence_reconcile_performed);
        assert!(!third.evidence_gc_performed);
        assert_eq!(third.ordinary_events_deleted, 0);

        // 第 4 轮：到达间隔，重新执行对账与 GC。
        let fourth = run_cycle(&db, &guard, &params, &mut failures, None, None, Ok(0)).await;
        assert!(fourth.errors.is_empty(), "{:?}", fourth.errors);
        assert!(fourth.evidence_reconcile_performed, "round 4 must reconcile again");
        assert!(fourth.evidence_gc_performed, "round 4 must run evidence GC again");
        assert_eq!(fourth.legacy_newly_marked, 0, "legacy marking is idempotent");

        let left: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM security_event WHERE event_type = 'file'",
        )
        .fetch_one(db.sqlite_pool().unwrap())
        .await
        .unwrap();
        assert_eq!(left, 0, "all expired ordinary events removed across throttled rounds");
        db.close().await;
    }

    /// 降频不得削弱安全语义：对账轮次发现结构性不一致后，后续未到间隔的轮次
    /// 仍被强制复查并持续阻断删除；修复后第一轮即恢复删除。
    #[tokio::test]
    async fn throttled_reconcile_forces_recheck_while_unhealthy() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("throttle-unsafe.db")).await;
        let old = Utc::now() - TimeDelta::hours(48);
        let mut evidence = mk(EventType::File, Severity::Low);
        evidence.event_time = old;
        let evidence_id = evidence.event_id.to_string();
        let mut ordinary = mk(EventType::File, Severity::Low);
        ordinary.event_time = old;
        let mut alert = mk(EventType::Alert, Severity::High);
        alert.event_time = old;
        alert.payload = serde_json::json!({
            "rule_id": "throttle-unsafe",
            "rule_version": "1.0.0",
            "source_event_ids": [evidence_id]
        });
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &[evidence, ordinary, alert])
            .await
            .unwrap();
        let pool = db.sqlite_pool().unwrap();
        // 破坏反向索引 → 结构性阻断。
        sqlx::query("DELETE FROM alert_evidence_index")
            .execute(pool)
            .await
            .unwrap();

        let guard = CapacityGuard::new(0, 80);
        let params = RetentionParams {
            event_retention_hours: Some(1),
            reconcile_interval_rounds: 100,
            evidence_gc_interval_rounds: 100,
            ..Default::default()
        };
        let mut failures = FailureCounters::default();
        let first = run_cycle(&db, &guard, &params, &mut failures, None, None, Ok(0)).await;
        assert!(first.evidence_deletes_blocked);
        assert_eq!(first.ordinary_events_deleted, 0);

        // 第 2 轮本应被 100 轮间隔跳过，但上次不健康 → 强制复查并继续阻断。
        let second = run_cycle(&db, &guard, &params, &mut failures, None, None, Ok(0)).await;
        assert!(second.evidence_reconcile_performed, "unhealthy gate forces reconcile");
        assert!(second.evidence_deletes_blocked);
        assert_eq!(second.ordinary_events_deleted, 0, "deletion stays blocked while inconsistent");

        // 修复反向索引（按字典重新插入缺失的反向索引行），随后下一轮必须立即解除阻断。
        let alert_id: String = sqlx::query_scalar(
            "SELECT alert_id FROM alert_evidence_ref_v2 LIMIT 1",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT OR IGNORE INTO alert_evidence_index (pin_id, alert_id) \
             SELECT m.pin_id, ? FROM evidence_id_map m WHERE m.evidence_id = ?",
        )
        .bind(&alert_id)
        .bind(&evidence_id)
        .execute(pool)
        .await
        .unwrap();
        let third = run_cycle(&db, &guard, &params, &mut failures, None, None, Ok(0)).await;
        assert!(third.evidence_reconcile_performed, "still unhealthy on entry → recheck");
        assert!(!third.evidence_deletes_blocked, "repaired index unblocks deletion: {:?}", third.errors);
        assert_eq!(third.ordinary_events_deleted, 1);
        db.close().await;
    }

    /// DELETE 单谓词物化（RETURNING）保持引用保护语义：
    /// 被告警引用的证据仍保留，未被引用的普通事件被删除，且告警墓碑正确写入。
    #[tokio::test]
    async fn single_statement_delete_preserves_evidence_protection_and_alert_tombstone() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("delete-returning.db")).await;
        let old = Utc::now() - TimeDelta::hours(48);
        let mut evidence = mk(EventType::File, Severity::Low);
        evidence.event_time = old;
        let evidence_id = evidence.event_id.to_string();
        let mut ordinary = mk(EventType::File, Severity::Low);
        ordinary.event_time = old;
        let ordinary_id = ordinary.event_id.to_string();
        let mut alert = mk(EventType::Alert, Severity::High);
        // 告警置于受保护数据 90 天保留期之外（100 天前），使其进入受保护删除路径。
        // 注意：写入后再 UPDATE event_time 会被 alert_evidence_ref_v2 的复合外键
        // (alert_id, alert_time) REFERENCES security_event(event_id, event_time) 拦截，
        // 因此必须在写入前设置。
        alert.event_time = Utc::now() - TimeDelta::days(100);
        alert.payload = serde_json::json!({
            "rule_id": "delete-returning",
            "rule_version": "1.0.0",
            "source_event_ids": [evidence_id]
        });
        let alert_id = alert.event_id.to_string();
        crate::BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &[evidence, ordinary, alert])
            .await
            .unwrap();
        let pool = db.sqlite_pool().unwrap();
        // 告警版本状态的时间基线不参与校验逻辑；直接跑一轮清理。
        let guard = CapacityGuard::new(0, 80);
        let params = RetentionParams {
            event_retention_hours: Some(1),
            protected_retention_days: 90,
            delete_batch_size: 10,
            max_batches_per_cycle: 10,
            ..Default::default()
        };
        let report = run_cycle(&db, &guard, &params, &mut FailureCounters::default(), None, None, Ok(0)).await;
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(!report.evidence_deletes_blocked);
        assert_eq!(report.ordinary_events_deleted, 1, "only unreferenced ordinary event deleted");
        assert_eq!(report.protected_events_deleted, 1, "expired alert deleted");
        let ordinary_left: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
                .bind(&ordinary_id)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(ordinary_left, 0);
        let evidence_left: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
                .bind(&evidence_id)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(evidence_left, 1, "alert-referenced evidence must survive");
        let alert_left: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
                .bind(&alert_id)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(alert_left, 0, "expired alert deleted");
        let tombstone: i64 = sqlx::query_scalar(
            "SELECT tombstone FROM alert_version_state WHERE alert_id = ?",
        )
        .bind(&alert_id)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(tombstone, 1, "deleted alert must leave a tombstone");
        db.close().await;
    }
}
