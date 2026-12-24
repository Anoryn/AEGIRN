use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::watch;
use uuid::Uuid;
use aegirn_app_common::metrics::WindowSummary;
use aegirn_event_model::{BatchPersistOutcome, EventType, Severity, UnifiedEvent};
use aegirn_event_pipeline::backpressure::DropTotals;
use aegirn_event_pipeline::processing::ProcessingMetrics;
use aegirn_event_pipeline::{IsolationHealth, PipelineHealth, SchedulerMetrics};
use aegirn_storage::wal::{BatchSinkMetrics, PersistenceMetrics, WalConfig, WalMetrics, WalSpaceUsage, WalStatus};
use aegirn_storage::{
    BatchMetrics, CapacityState, DatabaseMetrics, EvidencePinMetrics, StorageMeasurement,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeStatus {
    Healthy,
    Degraded,
    Failed,
    Recovering,
    Stopping,
}

#[derive(Clone, Debug, Serialize)]
pub struct PipelineMetrics {
    pub sampled_at: DateTime<Utc>,
    pub event_received_per_second: Option<f64>,
    /// 四条采集器 lane 的聚合视图（向后兼容：旧客户端只读这个字段）。
    pub queue: Option<PipelineHealth>,
    /// 每条采集器 lane 的独立快照（M4-D）。聚合值不得替代它做单点故障判定。
    #[serde(default)]
    pub isolation: Option<IsolationHealth>,
    /// 持久化调度器计数器（批次、等待、失败）。
    #[serde(default)]
    pub scheduler: Option<SchedulerMetrics>,
    /// 批量持久化适配器计数器（写入/重复/死信/失败）。
    #[serde(default)]
    pub batch: Option<BatchSinkMetrics>,
    pub drops: Option<DropTotals>,
    pub processing: Option<ProcessingMetrics>,
    pub wal: Option<WalMetrics>,
    pub database: DatabaseMetrics,
    pub batch_writer: Option<BatchMetrics>,
    pub persistence: Option<PersistenceMetrics>,
    /// 容量治理状态（P3 四态 + 普通事件丢弃计数）。旧客户端可忽略。
    #[serde(default)]
    pub capacity: Option<CapacityMetrics>,
    /// 告警证据固定集合指标（P3）。旧客户端可忽略。
    #[serde(default)]
    pub evidence_pins: Option<EvidencePinMetrics>,
    /// B4：同一采样时刻对齐的 1s/60s/5min 多窗口速率与字节变化统计。
    #[serde(default)]
    pub rate_windows: Option<RateWindowSnapshot>,
    /// G5：本 run_id 的期初/新增/删除/期末真实计数账本快照。
    #[serde(default)]
    pub run_ledger: Option<aegirn_app_common::metrics::RunLedgerSnapshot>,
    /// F3：按 非Open / T1 / T2 / 证据固化 / 其他 分支的真实编码字节与提交计数分解。
    #[serde(default)]
    pub tier_breakdown: Option<TierBreakdown>,
    /// B4/R3-15/R2-5：主库、SQLite 侧车、逻辑页、应用 WAL、卷余量的实测快照。
    #[serde(default)]
    pub storage: Option<StorageMeasurement>,
    /// R2-5：实际生效 WAL 配额/段大小/峰值占用/数据库与卷余量的可复算报告。
    #[serde(default)]
    pub wal_quota: Option<WalQuotaReport>,
}

/// B4：同一采样时刻的固定窗口统计快照。
///
/// 所有窗口共享同一个 `sampled_at`（`aligned_sample_window=true`），窗口为左开右闭
/// `(now-window, now]`；空窗口不输出条目，不用 0 填充。
#[derive(Clone, Debug, Default, Serialize)]
pub struct RateWindowSnapshot {
    pub aligned_sample_window: bool,
    pub event_received: Vec<WindowSummary>,
    pub event_persisted: Vec<WindowSummary>,
    pub wal_bytes: Vec<WindowSummary>,
    pub sqlite_bytes: Vec<WindowSummary>,
    pub boundary_note: String,
}

impl RateWindowSnapshot {
    pub fn new(
        event_received: Vec<WindowSummary>,
        event_persisted: Vec<WindowSummary>,
        wal_bytes: Vec<WindowSummary>,
        sqlite_bytes: Vec<WindowSummary>,
    ) -> Self {
        Self {
            aligned_sample_window: true,
            event_received,
            event_persisted,
            wal_bytes,
            sqlite_bytes,
            boundary_note: "all windows are 1s/60s/5min left-open right-closed (now-window, now] evaluated at the same sampled_at; rates are per-second deltas from cumulative counters/gauges; empty windows are omitted, never zero-filled".to_string(),
        }
    }
}

/// F3：事件分支（互斥归类，仅用于测量，不执行丢弃）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TierBranch {
    NonOpen,
    T1,
    T2,
    EvidenceFixed,
    Other,
}

impl TierBranch {
    fn index(self) -> usize {
        match self {
            Self::NonOpen => 0,
            Self::T1 => 1,
            Self::T2 => 2,
            Self::EvidenceFixed => 3,
            Self::Other => 4,
        }
    }
}

pub const TIER_CLASSIFICATION_RULES: &str =
    "mutually exclusive precedence: alert => evidence_fixed; security/audit or severity high/critical => t1; file operation write/create/delete/rename/move => t2; other file operations except open (read/access/close/modify/attribute_change) => non_open; remaining events (including file open, process/network/dns/system/api, unknown operation) => other";

pub const TIER_BYTE_BASIS: &str =
    "actual application-WAL record encoded bytes per event (36-byte record header + encoded payload); excludes segment headers and ACK records; not a row-count or JSON-length estimate";

/// 按分支累计的真实字节与计数。`staged_*` 为进入 WAL 暂存路径的事件，
/// `committed_*` 为成功提交批次携带的事件（提交成功后才累加）。
#[derive(Clone, Debug, Default, Serialize)]
pub struct BranchBytes {
    pub staged_events: u64,
    pub staged_bytes: u64,
    pub committed_events: u64,
    pub committed_bytes: u64,
    pub unique_event_ids: u64,
    pub duplicate_event_ids: u64,
}

/// F3 输出：同流同窗的互斥分支分解。
#[derive(Clone, Debug, Default, Serialize)]
pub struct TierBreakdown {
    pub non_open: BranchBytes,
    pub t1: BranchBytes,
    pub t2: BranchBytes,
    pub evidence_fixed: BranchBytes,
    pub other: BranchBytes,
    pub staged_total_events: u64,
    pub staged_total_bytes: u64,
    pub committed_total_events: u64,
    pub committed_total_bytes: u64,
    pub committed_batches: u64,
    pub persisted_rows: u64,
    pub duplicate_rows: u64,
    pub quarantined_rows: u64,
    pub unique_event_ids: u64,
    pub duplicate_event_ids: u64,
    pub id_tracking_truncated: bool,
    pub byte_basis: String,
    pub classification_rules: String,
}

impl TierBreakdown {
    pub fn branch(&self, branch: TierBranch) -> &BranchBytes {
        match branch {
            TierBranch::NonOpen => &self.non_open,
            TierBranch::T1 => &self.t1,
            TierBranch::T2 => &self.t2,
            TierBranch::EvidenceFixed => &self.evidence_fixed,
            TierBranch::Other => &self.other,
        }
    }
}

/// 判定事件所属的测量分支。规则固定且互斥，不因容量/水位改变。
pub fn classify_event(event: &UnifiedEvent) -> TierBranch {
    if event.event_type == EventType::Alert {
        return TierBranch::EvidenceFixed;
    }
    if matches!(event.event_type, EventType::Security | EventType::Audit)
        || matches!(event.severity, Severity::Critical | Severity::High)
    {
        return TierBranch::T1;
    }
    if event.event_type == EventType::File {
        let operation = event
            .payload
            .get("operation")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        return match operation {
            "open" | "" => TierBranch::Other,
            "write" | "create" | "delete" | "rename" | "move" => TierBranch::T2,
            _ => TierBranch::NonOpen,
        };
    }
    TierBranch::Other
}

/// 单条事件在应用 WAL 中的真实编码字节。
pub fn encoded_event_bytes(event: &UnifiedEvent) -> u64 {
    aegirn_storage::wal::encoded_event_record_len(event, u32::MAX).unwrap_or(0)
}

const MAX_TRACKED_EVENT_IDS: usize = 131_072;

#[derive(Default)]
struct TierState {
    branches: [BranchBytes; 5],
    seen_ids: HashSet<Uuid>,
    staged_total_events: u64,
    staged_total_bytes: u64,
    committed_total_events: u64,
    committed_total_bytes: u64,
    committed_batches: u64,
    persisted_rows: u64,
    duplicate_rows: u64,
    quarantined_rows: u64,
    unique_event_ids: u64,
    duplicate_event_ids: u64,
    id_tracking_truncated: bool,
}

/// F3 线程安全计数器：由持久化适配器包装层在 stage/commit 边界喂入真实事件。
#[derive(Default)]
pub struct TierByteCounter {
    state: Mutex<TierState>,
}

impl TierByteCounter {
    pub fn record_staged(&self, event: &UnifiedEvent) {
        let bytes = encoded_event_bytes(event);
        let branch = classify_event(event).index();
        if let Ok(mut state) = self.state.lock() {
            let entry = &mut state.branches[branch];
            entry.staged_events = entry.staged_events.saturating_add(1);
            entry.staged_bytes = entry.staged_bytes.saturating_add(bytes);
            state.staged_total_events = state.staged_total_events.saturating_add(1);
            state.staged_total_bytes = state.staged_total_bytes.saturating_add(bytes);
        }
    }

    pub fn record_commit(&self, events: &[UnifiedEvent], outcome: &BatchPersistOutcome) {
        if let Ok(mut state) = self.state.lock() {
            state.committed_batches = state.committed_batches.saturating_add(1);
            state.persisted_rows = state.persisted_rows.saturating_add(outcome.persisted);
            state.duplicate_rows = state.duplicate_rows.saturating_add(outcome.duplicates);
            state.quarantined_rows = state.quarantined_rows.saturating_add(outcome.quarantined);
            for event in events {
                let bytes = encoded_event_bytes(event);
                let branch = classify_event(event).index();
                enum IdOutcome {
                    Unique,
                    Duplicate,
                    Truncated,
                }
                let id_outcome = if state.seen_ids.len() < MAX_TRACKED_EVENT_IDS {
                    if state.seen_ids.insert(event.event_id) {
                        IdOutcome::Unique
                    } else {
                        IdOutcome::Duplicate
                    }
                } else {
                    state.id_tracking_truncated = true;
                    IdOutcome::Truncated
                };
                state.committed_total_events = state.committed_total_events.saturating_add(1);
                state.committed_total_bytes = state.committed_total_bytes.saturating_add(bytes);
                let (entry_branch, unique_inc, duplicate_inc) = match id_outcome {
                    IdOutcome::Unique => {
                        state.unique_event_ids = state.unique_event_ids.saturating_add(1);
                        (branch, 1u64, 0u64)
                    }
                    IdOutcome::Duplicate => {
                        state.duplicate_event_ids = state.duplicate_event_ids.saturating_add(1);
                        (branch, 0u64, 1u64)
                    }
                    IdOutcome::Truncated => (branch, 0u64, 0u64),
                };
                let entry = &mut state.branches[entry_branch];
                entry.committed_events = entry.committed_events.saturating_add(1);
                entry.committed_bytes = entry.committed_bytes.saturating_add(bytes);
                entry.unique_event_ids = entry.unique_event_ids.saturating_add(unique_inc);
                entry.duplicate_event_ids = entry.duplicate_event_ids.saturating_add(duplicate_inc);
            }
        }
    }

    pub fn snapshot(&self) -> TierBreakdown {
        let Ok(state) = self.state.lock() else {
            return TierBreakdown {
                byte_basis: TIER_BYTE_BASIS.to_string(),
                classification_rules: TIER_CLASSIFICATION_RULES.to_string(),
                ..Default::default()
            };
        };
        TierBreakdown {
            non_open: state.branches[TierBranch::NonOpen.index()].clone(),
            t1: state.branches[TierBranch::T1.index()].clone(),
            t2: state.branches[TierBranch::T2.index()].clone(),
            evidence_fixed: state.branches[TierBranch::EvidenceFixed.index()].clone(),
            other: state.branches[TierBranch::Other.index()].clone(),
            staged_total_events: state.staged_total_events,
            staged_total_bytes: state.staged_total_bytes,
            committed_total_events: state.committed_total_events,
            committed_total_bytes: state.committed_total_bytes,
            committed_batches: state.committed_batches,
            persisted_rows: state.persisted_rows,
            duplicate_rows: state.duplicate_rows,
            quarantined_rows: state.quarantined_rows,
            unique_event_ids: state.unique_event_ids,
            duplicate_event_ids: state.duplicate_event_ids,
            id_tracking_truncated: state.id_tracking_truncated,
            byte_basis: TIER_BYTE_BASIS.to_string(),
            classification_rules: TIER_CLASSIFICATION_RULES.to_string(),
        }
    }
}

/// R2-5：WAL 配额与现场核验报告（只读汇总，不修改配额）。
#[derive(Clone, Debug, Serialize)]
pub struct WalQuotaReport {
    pub max_segment_size_bytes: u64,
    pub total_quota_bytes: u64,
    pub space_warning_pct: u8,
    pub min_free_disk_bytes: u64,
    pub flush_policy: serde_json::Value,
    pub quota_basis: String,
    pub quota_check_boundary: String,
    pub wal_bytes: Option<u64>,
    pub peak_wal_bytes: Option<u64>,
    pub peak_utilization_pct: Option<f64>,
    /// `total_quota_bytes - peak_wal_bytes`；负值表示实测峰值越过配额（非原子预占的越界）。
    pub nominal_headroom_bytes: Option<i64>,
    pub segments: Option<usize>,
    pub current_segment_bytes: Option<u64>,
    pub segment_limit_bytes: Option<u64>,
    pub disk_free_bytes: Option<u64>,
    pub sqlite_journal_size_limit_bytes: Option<i64>,
    /// 恒为 false：`journal_size_limit` 不是硬上限，不能用来证明 WAL 被硬限制。
    pub sqlite_journal_size_limit_is_hard_limit: bool,
    pub sqlite_journal_size_limit_basis: String,
    pub sqlite_journal_mode: Option<String>,
    pub sqlite_synchronous: Option<i64>,
    pub sqlite_main_bytes: Option<u64>,
    pub sqlite_wal_bytes: Option<u64>,
    pub sqlite_shm_bytes: Option<u64>,
    pub sqlite_logical_total_bytes: Option<u64>,
    pub sqlite_effective_bytes: Option<u64>,
    pub sqlite_reusable_bytes: Option<u64>,
    pub volume_free_bytes: Option<u64>,
}

impl WalQuotaReport {
    pub fn from_parts(
        config: &WalConfig,
        peak_wal_bytes: Option<u64>,
        space: Option<&WalSpaceUsage>,
        storage: Option<&StorageMeasurement>,
    ) -> Self {
        let nominal_headroom_bytes = peak_wal_bytes.map(|peak| {
            (config.total_quota_bytes as i128 - peak as i128)
                .clamp(i64::MIN as i128, i64::MAX as i128) as i64
        });
        let peak_utilization_pct = peak_wal_bytes.and_then(|peak| {
            (config.total_quota_bytes > 0)
                .then(|| peak as f64 * 100.0 / config.total_quota_bytes as f64)
        });
        Self {
            max_segment_size_bytes: config.max_segment_size,
            total_quota_bytes: config.total_quota_bytes,
            space_warning_pct: config.space_warning_pct,
            min_free_disk_bytes: config.min_free_disk_bytes,
            flush_policy: serde_json::to_value(&config.flush).unwrap_or(serde_json::Value::Null),
            quota_basis: "physical bytes of top-level files in app WAL dir (same scan as WalManager::measure_space/wal_dir_size); includes .seg and .wal.lock; subdirectories excluded".to_string(),
            quota_check_boundary: "check_space() rejects append when measured used >= total_quota_bytes BEFORE writing; not an atomic reservation, so an in-flight append/batch or segment rotation can overshoot by its encoded bytes plus segment header; segments are not pre-allocated".to_string(),
            wal_bytes: space.map(|usage| usage.wal_bytes),
            peak_wal_bytes,
            peak_utilization_pct,
            nominal_headroom_bytes,
            segments: space.map(|usage| usage.segments),
            current_segment_bytes: space.map(|usage| usage.current_segment_bytes),
            segment_limit_bytes: space.map(|usage| usage.segment_limit_bytes),
            disk_free_bytes: space.map(|usage| usage.disk_free_bytes),
            sqlite_journal_size_limit_bytes: storage.map(|value| value.runtime.journal_size_limit_bytes),
            sqlite_journal_size_limit_is_hard_limit: false,
            sqlite_journal_size_limit_basis: storage
                .map(|value| value.runtime.journal_size_limit_basis.clone())
                .unwrap_or_else(|| aegirn_storage::JOURNAL_SIZE_LIMIT_BASIS.to_string()),
            sqlite_journal_mode: storage.map(|value| value.runtime.journal_mode.clone()),
            sqlite_synchronous: storage.map(|value| value.runtime.synchronous),
            sqlite_main_bytes: storage.map(|value| value.physical.main_bytes),
            sqlite_wal_bytes: storage.map(|value| value.physical.wal_bytes),
            sqlite_shm_bytes: storage.map(|value| value.physical.shm_bytes),
            sqlite_logical_total_bytes: storage.map(|value| value.logical.logical_total_bytes),
            sqlite_effective_bytes: storage.map(|value| value.logical.effective_bytes),
            sqlite_reusable_bytes: storage.map(|value| value.logical.reusable_bytes),
            volume_free_bytes: storage.and_then(|value| value.volume_free_bytes),
        }
    }
}

/// 容量治理快照（P3）。
///
/// `dropped_*` 是**真实丢弃计数**：Protect 态下普通事件被保护性丢弃时累加，
/// 用于区分「容量保护生效」与「采集链路故障」。
#[derive(Clone, Debug, Serialize)]
pub struct CapacityMetrics {
    /// 四级水位 + 滞回过渡（`normal` / `warning` / `pressure` / `strict` /
    /// `protect` / `recovery`，snake_case 序列化）。
    pub state: CapacityState,
    /// 应用层预算（0 = 未启用上限）。
    pub capacity_bytes: u64,
    /// information_schema 实测 data+index 占用。
    pub used_bytes: u64,
    /// 占用百分比（预算未启用时为空）。
    pub percent_used: Option<f64>,
    pub dropped_ordinary: u64,
    /// 严格级/预留线口径的丢弃子集（`CapacityGuard::dropped_reserve`）。
    /// **它是 `dropped_ordinary` 的子集**，只用于区分 Strict 级准入丢弃与
    /// Protect 硬限丢弃，不得与 `dropped_ordinary` 或其他 `dropped_*` 相加。
    pub dropped_reserve: u64,
    pub dropped_process: u64,
    pub dropped_file: u64,
    pub dropped_network: u64,
    pub dropped_dns: u64,
    /// 四态迁移次数。
    pub transitions: u64,
    /// 进入 Protect 的次数。
    pub protect_entries: u64,
    pub last_change_at: Option<DateTime<Utc>>,
    /// 物理磁盘压力：数据库所在卷剩余空间低于保护线。
    ///
    /// 与 `state` 独立呈现：四态描述的是「业务数据相对预算」，
    /// 磁盘/binlog 压力可以在 `state = normal` 时单独成立并限制普通事件写入，
    /// 若只暴露 `state`，运维会看到「状态正常但事件被丢弃」的自相矛盾画面。
    pub disk_pressure: bool,
    /// binlog 总量是否达到保护线。
    pub binlog_pressure: bool,
    /// 有效保护：任一压力成立或处于 Protect 时，普通事件写入被限制。
    pub protecting: bool,
    /// 实测 binlog 总占用（探测失败为空，不伪造 0）。
    pub binlog_bytes: Option<u64>,
    /// 最近一次**成功**容量观测时间（从未成功为空）。观测与 Retention 删除
    /// 解耦后，该时间戳持续更新；长时间不更新说明容量监控失效。
    pub last_observed_at: Option<DateTime<Utc>>,
    /// 容量观测累计失败次数。
    pub observation_failures: u64,
    /// 容量观测是否失联：true 时 used_bytes/state 是旧数据，health 应降级呈现。
    pub observation_stale: bool,
    /// 加压级阈值（`db_pressure_pct`；0 表示未启用该级）。来源：`CapacityGuard::pressure_pct()`。
    pub pressure_pct: u8,
    /// 严格级阈值（`db_strict_pct`；0 表示未启用该级）。来源：`CapacityGuard::strict_pct()`。
    ///
    /// 语义收紧提示：Strict 态（默认 95%）只接受核心安全事件，普通事件被准入丢弃；
    /// 该级**默认启用**，运维通过 `state == strict` 与 `dropped_reserve` 观察其生效。
    pub strict_pct: u8,
    /// 高危事件预留百分比（`db_critical_reserve_pct`）。来源：`CapacityGuard::critical_reserve_pct()`。
    pub critical_reserve_pct: u8,
    /// 普通事件硬限触发点 `capacity * (1 - reserve/100)`（预算未启用或预留为 0 时为空）。
    /// 来源：`CapacityGuard::ordinary_hard_limit_bytes()`，非估算值。
    pub ordinary_hard_limit_bytes: Option<u64>,
    /// 当前四级水位状态的字符串形式
    /// （`normal` / `warning` / `pressure` / `strict` / `protect` / `recovery`）。
    /// 与 `state`（枚举序列化）同源：`CapacityGuard::state()`，只为便于文本告警规则匹配。
    pub capacity_state: String,
    /// **无自动回落路径**：`maintenance.enabled == false` 且当前处于 Strict/Protect 时
    /// 为 true —— 此时容量观测任务只测量不清理，退出该级只能靠人工清理/重启。
    /// 这是部署事实的如实呈现，不是故障标志。
    pub protect_no_auto_recovery: bool,
    /// 加压级自动清理开关（`maintenance.auto_cleanup_on_pressure`，默认 false）。
    /// true 时容量观测任务在进入加压区的边沿执行一次有界保留清理轮。
    pub auto_cleanup_enabled: bool,
}

/// 单个采集器的健康状态：与持久化健康分开呈现，避免"总队列正常"掩盖单点问题。
#[derive(Clone, Debug, Serialize)]
pub struct CollectorHealth {
    /// process / file / network / dns
    pub lane: String,
    pub status: RuntimeStatus,
    pub depth: usize,
    pub capacity: usize,
    pub utilization_pct: f64,
    pub watermark: String,
    pub dropped: u64,
    pub protection_failures: u64,
    /// 该采集器涉及的提交失败次数（0 表示落盘侧无异常）。
    pub persist_failures: u64,
    /// 该采集器"入队 → 落盘"延迟的 p99（毫秒）。
    pub persist_p99_ms: Option<u64>,
    /// 该 lane 累计接收事件数（丢弃率分母）。
    pub received: u64,
    /// 该 lane 已成功落盘事件数。
    pub persisted: u64,
    /// 丢弃率百分比（dropped / received * 100）。
    pub drop_rate_pct: f64,
    /// 消费延迟 p99（毫秒，入队到落盘的语义化别名）。
    pub consume_latency_p99_ms: Option<u64>,
    /// 落盘吞吐（事件/秒，由监控采样区间增量计算；首个样本为 None）。
    pub throughput_events_per_sec: Option<f64>,
    /// 队列深度峰值（进程启动以来）。
    #[serde(default)]
    pub peak_depth: usize,
    /// 累计成功入队事件数。
    #[serde(default)]
    pub enqueued: u64,
    /// 累计成功出队事件数。
    #[serde(default)]
    pub dequeued: u64,
    /// 入队速率（事件/秒，按采样区间增量计算；首个样本为 None）。
    #[serde(default)]
    pub enqueue_rate: Option<f64>,
    /// 出队速率（事件/秒，按采样区间增量计算；首个样本为 None）。
    #[serde(default)]
    pub dequeue_rate: Option<f64>,
    /// 非空队列中最早事件年龄上界（毫秒；空队列为 None）。
    #[serde(default)]
    pub oldest_event_age_ms: Option<u64>,
    /// 消费延迟（入队 → 落盘）p50（毫秒）。
    #[serde(default)]
    pub consume_latency_p50_ms: Option<u64>,
    /// 消费延迟 p95（毫秒）。
    #[serde(default)]
    pub consume_latency_p95_ms: Option<u64>,
    /// 落盘提交等待 SQLite 写锁的 p95（毫秒；含清理让位等待）。
    #[serde(default)]
    pub write_lock_wait_ms: Option<u64>,
    /// 落盘提交等待 SQLite 写锁的最大值（毫秒）。
    #[serde(default)]
    pub write_lock_wait_max_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PipelineHealthSnapshot {
    pub status: RuntimeStatus,
    pub sampled_at: DateTime<Utc>,
    pub queue: Option<RuntimeStatus>,
    /// 每个采集器的独立状态（M4-D）。空表示流水线未启用隔离队列。
    #[serde(default)]
    pub collectors: Vec<CollectorHealth>,
    /// 调度器健康：未启动 / 正常 / 有失败。
    #[serde(default)]
    pub scheduler: Option<RuntimeStatus>,
    pub backpressure: Option<RuntimeStatus>,
    pub wal: Option<RuntimeStatus>,
    pub batch_writer: Option<RuntimeStatus>,
    pub last_persisted_at: Option<DateTime<Utc>>,
    pub last_error_at: Option<DateTime<Utc>>,
    pub degradation_reasons: Vec<&'static str>,
    pub critical_faults: Vec<&'static str>,
}

impl PipelineHealthSnapshot {
    pub fn evaluate(
        metrics: &PipelineMetrics,
        wal_open_failed: bool,
        recovering: bool,
        stopping: bool,
        pipeline_unavailable: bool,
    ) -> Self {
        use RuntimeStatus::*;
        let mut reasons = Vec::new();
        let mut faults = Vec::new();
        let queue = metrics.queue.as_ref().map(|queue| {
            if queue.protection_failures > 0 {
                faults.push("event_protection_failed");
                Failed
            } else if queue.watermark != "normal" {
                Degraded
            } else {
                Healthy
            }
        });
        let backpressure = metrics.queue.as_ref().map(|queue| {
            if queue.watermark == "normal" {
                Healthy
            } else {
                reasons.push("queue_backpressure");
                Degraded
            }
        });
        if pipeline_unavailable && !stopping && !recovering {
            faults.push("pipeline_unavailable");
        }

        // 逐采集器健康（M4-D）：与持久化健康分开，聚合水位正常也不掩盖单条 lane 的问题。
        let mut collectors: Vec<CollectorHealth> = Vec::new();
        if let Some(isolation) = metrics.isolation.as_ref() {
            for lane in &isolation.lanes {
                let lane_persist = metrics.scheduler.as_ref().and_then(|scheduler| {
                    scheduler.lanes.iter().find(|entry| entry.lane == lane.lane)
                });
                let persist_failures = lane_persist
                    .map(|entry| entry.persist_failures)
                    .unwrap_or(0);
                let persist_p99_ms = lane_persist
                    .and_then(|entry| entry.persist_latency.as_ref())
                    .map(|latency| latency.p99_us / 1_000);
                let status = if lane.protection_failures > 0 {
                    faults.push("collector_protection_failed");
                    Failed
                } else if lane.has_loss() || persist_failures > 0 {
                    reasons.push("collector_event_loss");
                    Degraded
                } else if lane.watermark != "normal" {
                    reasons.push("collector_backpressure");
                    Degraded
                } else {
                    Healthy
                };
                let persisted = lane_persist
                    .map(|entry| entry.persisted)
                    .unwrap_or(0);
                let consume_p50_ms = lane_persist
                    .and_then(|entry| entry.persist_latency.as_ref())
                    .map(|latency| latency.p50_us / 1_000);
                let consume_p95_ms = lane_persist
                    .and_then(|entry| entry.persist_latency.as_ref())
                    .map(|latency| latency.p95_us / 1_000);
                let write_lock_p95_ms = lane_persist
                    .and_then(|entry| entry.write_lock_wait.as_ref())
                    .map(|latency| latency.p95_us / 1_000);
                let write_lock_max_ms = lane_persist
                    .and_then(|entry| entry.write_lock_wait.as_ref())
                    .map(|latency| latency.max_us / 1_000);
                let drop_rate_pct = if lane.received > 0 {
                    lane.dropped as f64 * 100.0 / lane.received as f64
                } else {
                    0.0
                };
                collectors.push(CollectorHealth {
                    lane: lane.lane.clone(),
                    status,
                    depth: lane.depth,
                    capacity: lane.capacity,
                    utilization_pct: lane.utilization_pct,
                    watermark: lane.watermark.clone(),
                    dropped: lane.dropped,
                    protection_failures: lane.protection_failures,
                    persist_failures,
                    persist_p99_ms,
                    received: lane.received,
                    persisted,
                    drop_rate_pct,
                    consume_latency_p99_ms: persist_p99_ms,
                    consume_latency_p50_ms: consume_p50_ms,
                    consume_latency_p95_ms: consume_p95_ms,
                    throughput_events_per_sec: None,
                    peak_depth: lane.peak_depth,
                    enqueued: lane.enqueued,
                    dequeued: lane.dequeued,
                    enqueue_rate: None,
                    dequeue_rate: None,
                    oldest_event_age_ms: lane.oldest_event_age_ms,
                    write_lock_wait_ms: write_lock_p95_ms,
                    write_lock_wait_max_ms: write_lock_max_ms,
                });
            }
        }
        let scheduler = metrics.scheduler.as_ref().map(|scheduler| {
            if scheduler.persist_failures > 0
                || scheduler.pending_batches > 0
                || scheduler.lost_batches > 0
            {
                reasons.push("persistence_scheduler_failures");
                Degraded
            } else if !scheduler.running {
                reasons.push("persistence_scheduler_stopped");
                Degraded
            } else {
                Healthy
            }
        });
        let wal = if wal_open_failed {
            faults.push("wal_open_failed");
            Some(Failed)
        } else {
            match metrics.wal.as_ref() {
                Some(wal) if wal.space.as_ref().is_some_and(|space| space.disk_space_low) => {
                    faults.push("wal_disk_space_low");
                    Some(Failed)
                }
                Some(wal)
                    if wal.status == WalStatus::Failed
                        || wal.write_failures > 0
                        || wal.sync_failures > 0 =>
                {
                    faults.push("wal_io_failure");
                    Some(Failed)
                }
                Some(wal) if wal.status == WalStatus::Degraded => {
                    reasons.push("wal_space_warning");
                    Some(Degraded)
                }
                Some(wal) if wal.status == WalStatus::Recovering => Some(Recovering),
                Some(wal) if wal.status == WalStatus::Stopping => Some(Stopping),
                Some(wal) if wal.space.is_none() => {
                    reasons.push("wal_space_unavailable");
                    Some(Degraded)
                }
                Some(_) => Some(Healthy),
                None => {
                    reasons.push("wal_sample_unavailable");
                    None
                }
            }
        };
        let batch_writer = metrics.batch_writer.as_ref().map(|batch| {
            if batch.last_error_at.is_some() && batch.last_error_at >= batch.last_success_at {
                reasons.push("batch_persistence_failed");
                Degraded
            } else {
                Healthy
            }
        });
        if metrics
            .wal
            .as_ref()
            .is_some_and(|wal| wal.unacked_events > 0)
            && metrics
                .batch_writer
                .as_ref()
                .is_some_and(|batch| batch.event_persist_failed > 0)
        {
            reasons.push("wal_pending_after_persistence_failure");
        }
        if metrics
            .persistence
            .as_ref()
            .is_some_and(|persistence| persistence.event_replay_failed > 0)
            && wal == Some(Recovering)
        {
            reasons.push("wal_replay_failed");
        }
        let status = if stopping {
            Stopping
        } else if !faults.is_empty() {
            Failed
        } else if recovering || wal == Some(Recovering) {
            Recovering
        } else if reasons.is_empty() {
            Healthy
        } else {
            Degraded
        };
        Self {
            status,
            sampled_at: metrics.sampled_at,
            queue,
            collectors,
            scheduler,
            backpressure,
            wal,
            batch_writer,
            last_persisted_at: metrics
                .batch_writer
                .as_ref()
                .and_then(|batch| batch.last_success_at),
            last_error_at: [
                metrics
                    .batch_writer
                    .as_ref()
                    .and_then(|batch| batch.last_error_at),
                metrics.wal.as_ref().and_then(|wal| wal.last_error_at),
                metrics.queue.as_ref().and_then(|queue| queue.last_error_at),
                (metrics.database.connected == Some(false)).then_some(metrics.sampled_at),
            ]
            .into_iter()
            .flatten()
            .max(),
            degradation_reasons: reasons,
            critical_faults: faults,
        }
    }

    pub fn stale(&mut self) {
        if self.status == RuntimeStatus::Healthy {
            self.status = RuntimeStatus::Degraded;
        }
        self.degradation_reasons.push("monitor_sample_stale");
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct MetricHistoryPoint {
    pub sampled_at: DateTime<Utc>,
    pub event_received_per_second: Option<f64>,
    pub queue_length: Option<usize>,
    pub wal_bytes_used: Option<u64>,
    pub event_persisted: Option<u64>,
}

impl From<&PipelineMetrics> for MetricHistoryPoint {
    fn from(metrics: &PipelineMetrics) -> Self {
        Self {
            sampled_at: metrics.sampled_at,
            event_received_per_second: metrics.event_received_per_second,
            queue_length: metrics.queue.as_ref().map(|queue| queue.queue_len),
            wal_bytes_used: metrics
                .wal
                .as_ref()
                .and_then(|wal| wal.space.as_ref())
                .map(|space| space.wal_bytes),
            event_persisted: metrics
                .batch_writer
                .as_ref()
                .map(|batch| batch.event_persisted),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct MonitoringSnapshot {
    pub health: PipelineHealthSnapshot,
    pub metrics: PipelineMetrics,
    pub history: Vec<MetricHistoryPoint>,
    #[serde(skip)]
    pub expires_at: Instant,
}

impl MonitoringSnapshot {
    pub fn health_now(&self) -> PipelineHealthSnapshot {
        let mut health = self.health.clone();
        if self.expired() {
            health.stale();
        }
        health
    }

    pub fn expired(&self) -> bool {
        Instant::now().saturating_duration_since(self.expires_at) > Duration::ZERO
    }
}

pub type MonitoringReceiver = watch::Receiver<Option<Arc<MonitoringSnapshot>>>;

#[cfg(test)]
mod tests {
    use super::*;

    use aegirn_event_pipeline::backpressure::WatermarkMetrics;
    use aegirn_event_pipeline::{IsolationHealth, LaneHealth};

    fn lane(
        name: &str,
        depth: usize,
        capacity: usize,
        watermark: &str,
        dropped: u64,
    ) -> LaneHealth {
        LaneHealth {
            lane: name.to_string(),
            depth,
            capacity,
            weight: 2,
            utilization_pct: depth as f64 * 100.0 / capacity as f64,
            watermark: watermark.to_string(),
            received: depth as u64 + dropped,
            enqueued: depth as u64,
            dropped,
            dequeued: 0,
            peak_depth: depth,
            oldest_event_age_ms: None,
            protection_failures: 0,
            backpressure: WatermarkMetrics::default(),
        }
    }

    fn isolation(lanes: Vec<LaneHealth>) -> IsolationHealth {
        IsolationHealth {
            total_depth: lanes.iter().map(|lane| lane.depth).sum(),
            total_capacity: lanes.iter().map(|lane| lane.capacity).sum(),
            lanes,
        }
    }

    fn metrics_with(isolation: Option<IsolationHealth>) -> PipelineMetrics {
        PipelineMetrics {
            sampled_at: Utc::now(),
            isolation,
            scheduler: None,
            batch: None,
            event_received_per_second: None,
            queue: None,
            drops: None,
            processing: None,
            wal: None,
            database: DatabaseMetrics::unavailable(),
            batch_writer: None,
            capacity: None,
            evidence_pins: None,
            persistence: None,
            rate_windows: None,
            run_ledger: None,
            tier_breakdown: None,
            storage: None,
            wal_quota: None,
        }
    }

    #[test]
    fn each_collector_has_its_own_health_entry() {
        // 文件 lane 打满、其余 lane 空闲：聚合利用率看似正常，但逐 lane 必须暴露出来。
        let metrics = metrics_with(Some(isolation(vec![
            lane("process", 0, 16_384, "normal", 0),
            lane("file", 32_000, 32_768, "critical", 120),
            lane("network", 10, 16_384, "normal", 0),
            lane("dns", 0, 8_192, "normal", 0),
        ])));
        let health = PipelineHealthSnapshot::evaluate(&metrics, false, false, false, false);
        assert_eq!(health.collectors.len(), 4);
        let file = health
            .collectors
            .iter()
            .find(|entry| entry.lane == "file")
            .unwrap();
        let process = health
            .collectors
            .iter()
            .find(|entry| entry.lane == "process")
            .unwrap();
        assert_eq!(process.status, RuntimeStatus::Healthy);
        assert_ne!(file.status, RuntimeStatus::Healthy);
        assert!(file.dropped > 0);
        assert!(health.degradation_reasons.contains(&"collector_event_loss"));
    }

    #[test]
    fn missing_isolation_data_keeps_the_legacy_shape() {
        let metrics = metrics_with(None);
        let health = PipelineHealthSnapshot::evaluate(&metrics, false, false, false, false);
        assert!(health.collectors.is_empty());
        assert_eq!(health.scheduler, None);
    }

    #[test]
    fn collector_protection_failure_is_a_critical_fault() {
        let mut file = lane("file", 32_768, 32_768, "critical", 0);
        file.protection_failures = 3;
        let metrics = metrics_with(Some(isolation(vec![file])));
        let health = PipelineHealthSnapshot::evaluate(&metrics, false, false, false, false);
        assert_eq!(health.status, RuntimeStatus::Failed);
        assert!(health
            .critical_faults
            .contains(&"collector_protection_failed"));
        assert_eq!(health.collectors[0].status, RuntimeStatus::Failed);
    }

    #[test]
    fn scheduler_failures_degrade_but_do_not_mask_collectors() {
        use aegirn_event_pipeline::SchedulerMetrics;
        let mut metrics = metrics_with(Some(isolation(vec![lane("file", 0, 32_768, "normal", 0)])));
        metrics.scheduler = Some(SchedulerMetrics {
            running: true,
            batches: 10,
            events_picked: 5_000,
            events_staged: 5_000,
            events_persisted: 4_990,
            events_filtered: 0,
            events_quarantined: 0,
            persist_failures: 2,
            last_batch_size: 500,
            average_batch_size: Some(499.0),
            last_wait_ms: 3,
            batch_wait: None,
            persist_latency: None,
            pending_batches: 0,
            lost_batches: 0,
            drop_record_failures: 0,
            alerts_generated: 0,
            alerts_dropped: 0,
            alerts_last_truncation_at_ms: 0,
            detection_errors: 0,
            detection_events_scanned: 0,
            behavior_hits: 0,
            behavior_alerts_dropped: 0,
            behavior_active_subjects: 0,
            alerts_raw_triggers: 0,
            alerts_aggregated: 0,
            alerts_cooldown_suppressed: 0,
            alerts_dedup_suppressed: 0,
            alerts_deduplicated: 0,
            alerts_forced_flushes: 0,
            alerts_active_buckets: 0,
            lanes: Vec::new(),
        });
        let health = PipelineHealthSnapshot::evaluate(&metrics, false, false, false, false);
        assert_eq!(health.scheduler, Some(RuntimeStatus::Degraded));
        assert!(health
            .degradation_reasons
            .contains(&"persistence_scheduler_failures"));
        assert_eq!(health.collectors.len(), 1, "collector view survives");
    }

    #[test]
    fn health_precedence_and_unavailable_fields() {
        let metrics = PipelineMetrics {
            sampled_at: Utc::now(),
            isolation: None,
            scheduler: None,
            batch: None,
            event_received_per_second: None,
            queue: None,
            drops: None,
            processing: None,
            wal: None,
            database: DatabaseMetrics::unavailable(),
            batch_writer: None,
            capacity: None,
            evidence_pins: None,
            persistence: None,
            rate_windows: None,
            run_ledger: None,
            tier_breakdown: None,
            storage: None,
            wal_quota: None,
        };
        let health = PipelineHealthSnapshot::evaluate(&metrics, false, false, false, false);
        assert_eq!(health.status, RuntimeStatus::Degraded);
        let health = PipelineHealthSnapshot::evaluate(&metrics, false, true, false, true);
        assert_eq!(health.status, RuntimeStatus::Recovering);
        let health = PipelineHealthSnapshot::evaluate(&metrics, true, true, false, true);
        assert_eq!(health.status, RuntimeStatus::Failed);
        assert_eq!(health.critical_faults, ["wal_open_failed"]);
        let health = PipelineHealthSnapshot::evaluate(&metrics, true, false, true, true);
        assert_eq!(health.status, RuntimeStatus::Stopping);
    }

    #[test]
    fn tier_breakdown_classifies_mutually_exclusive_branches_with_real_encoded_bytes() {
        use chrono::Utc;
        use aegirn_app_common::DeviceId;

        let file = |operation: &str, severity: Severity| {
            UnifiedEvent::new(
                DeviceId::new(),
                EventType::File,
                Utc::now(),
                "file.test",
                severity,
                serde_json::json!({"operation": operation, "path": "C:\\tmp\\a.txt"}),
            )
        };
        let alert = UnifiedEvent::alert(
            DeviceId::new(),
            Utc::now(),
            serde_json::json!({"rule_id": "r1"}),
            Severity::High,
            None,
        );
        let security = UnifiedEvent::new(
            DeviceId::new(),
            EventType::Security,
            Utc::now(),
            "security.test",
            Severity::Low,
            serde_json::json!({"k": "v"}),
        );
        let write = file("write", Severity::Medium);
        let read = file("read", Severity::Low);
        let open = file("open", Severity::Low);
        let network = UnifiedEvent::new(
            DeviceId::new(),
            EventType::Network,
            Utc::now(),
            "net.test",
            Severity::Low,
            serde_json::json!({"remote_port": 443}),
        );

        assert_eq!(classify_event(&alert), TierBranch::EvidenceFixed);
        assert_eq!(classify_event(&security), TierBranch::T1);
        assert_eq!(classify_event(&write), TierBranch::T2);
        assert_eq!(classify_event(&read), TierBranch::NonOpen);
        assert_eq!(classify_event(&open), TierBranch::Other);
        assert_eq!(classify_event(&network), TierBranch::Other);

        let counter = TierByteCounter::default();
        let events = vec![
            alert.clone(),
            security,
            write.clone(),
            read,
            open,
            network,
        ];
        for event in &events {
            counter.record_staged(event);
        }
        // 成功提交：一条重复事件 ID 也必须被真实识别。
        let mut duplicate = write.clone();
        duplicate.event_id = write.event_id;
        let commit_events = vec![write.clone(), duplicate];
        let outcome = BatchPersistOutcome {
            persisted: 1,
            duplicates: 1,
            quarantined: 0,
        };
        counter.record_commit(&commit_events, &outcome);

        let snapshot = counter.snapshot();
        assert_eq!(snapshot.staged_total_events, 6);
        assert_eq!(snapshot.evidence_fixed.staged_events, 1);
        assert_eq!(snapshot.t1.staged_events, 1);
        assert_eq!(snapshot.t2.staged_events, 1);
        assert_eq!(snapshot.non_open.staged_events, 1);
        assert_eq!(snapshot.other.staged_events, 2);
        assert_eq!(snapshot.staged_total_bytes, events.iter().map(encoded_event_bytes).sum::<u64>());
        assert_eq!(snapshot.t2.committed_events, 2);
        assert_eq!(snapshot.t2.committed_bytes, 2 * encoded_event_bytes(&write));
        assert_eq!(snapshot.unique_event_ids, 1);
        assert_eq!(snapshot.duplicate_event_ids, 1);
        assert_eq!(snapshot.t2.duplicate_event_ids, 1);
        assert_eq!(snapshot.persisted_rows, 1);
        assert_eq!(snapshot.duplicate_rows, 1);
        assert_eq!(snapshot.committed_batches, 1);
        assert!(snapshot.byte_basis.contains("36-byte record header"));
        // 分支互斥且无重叠：提交字节总和等于各分支之和。
        let branch_sum: u64 = [
            TierBranch::NonOpen,
            TierBranch::T1,
            TierBranch::T2,
            TierBranch::EvidenceFixed,
            TierBranch::Other,
        ]
        .into_iter()
        .map(|branch| snapshot.branch(branch).committed_bytes)
        .sum();
        assert_eq!(branch_sum, snapshot.committed_total_bytes);
        assert!(encoded_event_bytes(&write) > 36);
    }

    #[test]
    fn wal_quota_report_exposes_configured_quota_peak_and_soft_journal_limit() {
        use aegirn_storage::wal::{FlushPolicy, WalConfig, WalSpaceUsage};
        use aegirn_storage::{
            AppWalFootprint, LogicalPageBytes, SqliteFileBytes, SqliteRuntimeConfig,
            StorageMeasurement,
        };

        let config = WalConfig {
            max_segment_size: 16 * 1024 * 1024,
            total_quota_bytes: 128 * 1024 * 1024,
            min_free_disk_bytes: 512 * 1024 * 1024,
            space_warning_pct: 80,
            flush: FlushPolicy::EveryRecord,
            ..Default::default()
        };
        let space = WalSpaceUsage {
            wal_bytes: 107_978_879,
            quota_bytes: 128 * 1024 * 1024,
            disk_free_bytes: 10_000_000_000,
            segments: 7,
            current_segment_bytes: 4_000_000,
            segment_limit_bytes: 16 * 1024 * 1024,
            available_quota_bytes: 26_238_849,
            quota_warning: true,
            disk_space_low: false,
        };
        let storage = StorageMeasurement {
            measured_at: Utc::now(),
            sqlite_path: "var/aegirn.db".into(),
            physical: SqliteFileBytes {
                main_bytes: 2_000_000_000,
                wal_bytes: 40_000_000,
                wal_present: true,
                shm_bytes: 32_768,
                shm_present: true,
                total_bytes: 2_040_032_768,
            },
            logical: LogicalPageBytes {
                page_size: 4096,
                page_count: 500_000,
                freelist_pages: 1_000,
                effective_pages: 499_000,
                reusable_pages: 1_000,
                logical_total_bytes: 2_048_000_000,
                effective_bytes: 2_043_904_000,
                reusable_bytes: 4_096_000,
            },
            runtime: SqliteRuntimeConfig {
                journal_mode: "wal".into(),
                synchronous: 1,
                journal_size_limit_bytes: 64 * 1024 * 1024,
                journal_size_limit_is_hard_limit: false,
                journal_size_limit_basis: aegirn_storage::JOURNAL_SIZE_LIMIT_BASIS.into(),
                auto_vacuum: 2,
            },
            app_wal: AppWalFootprint {
                dir: "var/wal".into(),
                dir_exists: true,
                segment_count: 7,
                segment_bytes: 107_978_879,
                other_file_bytes: 0,
                total_bytes: 107_978_879,
            },
            volume_free_bytes: Some(50_000_000_000),
            physical_byte_basis: aegirn_storage::PHYSICAL_BYTE_BASIS.into(),
            logical_byte_basis: aegirn_storage::LOGICAL_BYTE_BASIS.into(),
            app_wal_byte_basis: aegirn_storage::APP_WAL_BYTE_BASIS.into(),
        };

        let report = WalQuotaReport::from_parts(&config, Some(107_978_879), Some(&space), Some(&storage));
        assert_eq!(report.max_segment_size_bytes, 16 * 1024 * 1024);
        assert_eq!(report.total_quota_bytes, 128 * 1024 * 1024);
        assert_eq!(report.peak_wal_bytes, Some(107_978_879));
        assert_eq!(report.nominal_headroom_bytes, Some(26_238_849));
        assert!((report.peak_utilization_pct.unwrap() - 80.4505).abs() < 0.01);
        assert_eq!(report.segments, Some(7));
        assert_eq!(report.segment_limit_bytes, Some(16 * 1024 * 1024));
        assert_eq!(report.sqlite_journal_size_limit_bytes, Some(64 * 1024 * 1024));
        assert!(!report.sqlite_journal_size_limit_is_hard_limit);
        assert!(report.sqlite_journal_size_limit_basis.contains("not a hard quota"));
        assert_eq!(report.sqlite_wal_bytes, Some(40_000_000));
        assert_eq!(report.sqlite_reusable_bytes, Some(4_096_000));
        assert_eq!(report.volume_free_bytes, Some(50_000_000_000));
        assert!(report.quota_check_boundary.contains("not an atomic reservation"));

        // 峰值越过配额时余量为负，不能把它报告成 0 或正数。
        let over = WalQuotaReport::from_parts(
            &config,
            Some(128 * 1024 * 1024 + 100),
            Some(&space),
            None,
        );
        assert_eq!(over.nominal_headroom_bytes, Some(-100));
        assert!(over.peak_utilization_pct.unwrap() > 100.0);
        assert!(!over.sqlite_journal_size_limit_is_hard_limit);
        assert!(over.sqlite_journal_size_limit_basis.contains("soft truncation"));
    }

    /// G5：`run_ledger` 的暴露载荷必须携带真实账本快照（closing = opening + added
    /// − deleted 自洽），而不是测试模拟值或写死常量。
    #[test]
    fn run_ledger_is_published_with_self_consistent_real_counters() {
        use aegirn_app_common::metrics::{RunLedger, RunStatKind};

        let ledger = RunLedger::new("run-api");
        ledger.add(RunStatKind::Received, 25);
        ledger.add(RunStatKind::Persisted, 20);
        ledger.add(RunStatKind::Filtered, 2);
        ledger.add(RunStatKind::Dropped, 3);
        let snapshot = ledger.snapshot();
        assert!(snapshot.identity_ok);
        assert_eq!(snapshot.closing.received, 25);

        let mut metrics = metrics_with(None);
        metrics.run_ledger = Some(snapshot);
        let json = serde_json::to_value(&metrics).unwrap();
        let published = &json["run_ledger"];
        assert_eq!(published["run_id"], "run-api");
        assert_eq!(published["identity_ok"], true);
        assert_eq!(published["opening"]["received"], 0);
        assert_eq!(published["added"]["received"], 25);
        assert_eq!(published["deleted"]["received"], 0);
        assert_eq!(published["closing"]["received"], 25);
        assert_eq!(published["closing"]["persisted"], 20);
        assert_eq!(published["closing"]["filtered"], 2);
        assert_eq!(published["added"]["dropped"], 3);
        assert_eq!(published["closing"]["capacity_guard_dropped_reserve"], 0);
    }

    /// 存储治理可观测性：`CapacityMetrics` 的新增水位/预留/回落路径字段必须出现在
    /// API 序列化载荷中，命名与既有 snake_case 风格一致。
    #[test]
    fn capacity_metrics_exposes_watermark_levels_and_no_auto_recovery_field() {
        let metrics = CapacityMetrics {
            state: CapacityState::Strict,
            capacity_bytes: 1_500_000_000,
            used_bytes: 1_430_000_000,
            percent_used: Some(95.3),
            dropped_ordinary: 12,
            dropped_reserve: 12,
            dropped_process: 0,
            dropped_file: 12,
            dropped_network: 0,
            dropped_dns: 0,
            transitions: 3,
            protect_entries: 1,
            last_change_at: None,
            disk_pressure: false,
            binlog_pressure: false,
            protecting: false,
            binlog_bytes: None,
            last_observed_at: None,
            observation_failures: 0,
            observation_stale: false,
            pressure_pct: 85,
            strict_pct: 95,
            critical_reserve_pct: 5,
            ordinary_hard_limit_bytes: Some(1_425_000_000),
            capacity_state: "strict".to_string(),
            protect_no_auto_recovery: true,
            auto_cleanup_enabled: false,
        };
        let json = serde_json::to_value(&metrics).unwrap();
        assert_eq!(json["dropped_reserve"], 12);
        assert_eq!(json["pressure_pct"], 85);
        assert_eq!(json["strict_pct"], 95);
        assert_eq!(json["critical_reserve_pct"], 5);
        assert_eq!(json["ordinary_hard_limit_bytes"], 1_425_000_000u64);
        assert_eq!(json["capacity_state"], "strict");
        assert_eq!(json["protect_no_auto_recovery"], true);
        assert_eq!(json["auto_cleanup_enabled"], false);
    }
}
