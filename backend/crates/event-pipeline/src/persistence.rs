//! 统一持久化调度（阶段 3 / M4-C）。
//!
//! 目标：在保持"共享存储、单一提交顺序"的前提下，让四条采集器队列**公平**地进入持久化，
//! 并把"每事件一次 fsync + 一次事务"摊薄为"每批一次"（审计实测 65.2x / 5.8x）。
//!
//! ## 为什么必须是单调度器
//!
//! M7 的 WAL 语义是：sequence 单调分配，Ack 只推进**连续已确认前缀**，崩溃后按 sequence 重放。
//! 只要存在多个并发提交者，就可能出现"后一段已提交、前一段未提交"，前缀停在缺口上，
//! WAL 无限增长；若为了提高并发而放宽前缀语义，就等于破坏 M7 已验证的正确性。
//!
//! 因此本模块采用：**单一调度任务 → 串行 stage/commit**。并发度让位给批量化，
//! 换来的是"提交顺序 == sequence 顺序"这一最简单、最可验证的性质。
//!
//! ## 两阶段提交接口（防重复 append）
//!
//! `BatchEventSink` 故意拆成两步，而不是一次 `persist(&[events])`：
//!
//! ```text
//! stage(events)  -> StagedBatch { first_sequence, last_sequence }   // 只写 WAL 一次
//! commit(staged) -> BatchPersistOutcome                            // MySQL 事务 + 前缀 Ack，可重试
//! ```
//!
//! 若合成一步，MySQL 提交失败后重试会**再次 append**，同一事件在 WAL 里出现两条不同 sequence，
//! 崩溃重放时产生重复写（虽被 `INSERT IGNORE` 幂等吸收，但 WAL 体积与序号语义被污染）。
//! 拆成两步后，重试只重复 commit，stage 只在批次重建时发生。
//!
//! ## 公平性
//!
//! 每批按"轮"取事件：每轮给每条 lane `quantum × weight` 条配额，取满一批为止；
//! 每批的起始 lane 轮转一位，因此任何 lane 最坏只等 `lane 数 − 1` 批就能排到第一位。
//! 这既避免"文件队列洪峰吃满整批"，也避免"高权重 lane 永久饿死低权重 lane"。

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use serde::Serialize;
use tokio::sync::mpsc::Receiver;
use tokio::sync::{watch, Notify};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};
use aegirn_app_common::metrics::{LatencyHistogram, LatencySnapshot};
use aegirn_app_common::{AEGIRNError, AEGIRNResult, RuntimePolicy};
use aegirn_event_model::UnifiedEvent;

use crate::isolation::{
    CollectorLane, IsolationConfig, IsolationHealth, LaneProducer, LaneSet, SchedulerConfig,
};
use crate::queue::QueuedEvent;

/// 单批 commit 的单次调度尝试上限。超出后批次不丢弃：已 stage 进 WAL 的
/// 失败批次保留在调度器待重试队列，存储恢复后按序补提交；关闭阶段由
/// `shutdown_timeout_ms` 兜底，避免无界重试卡住退出。
const MAX_COMMIT_ATTEMPTS: u32 = 8;

/// 批量端口定义在 event-model（与 `EventSink` 同层），此处 re-export 保持
/// `aegirn_event_pipeline::persistence::*` 的既有路径可用。
pub use aegirn_event_model::{BatchEventSink, BatchPersistOutcome, StagedBatch};

/// 事件预处理（过滤 → 规范化 → 去重）。返回 `None` 表示"有意过滤/重复"，
/// 这类事件不进入 WAL，因此不占用 sequence（与既有 `ProcessingSink` 行为一致）。
#[async_trait]
pub trait EventPreprocessor: Send + Sync {
    async fn prepare(&self, event: UnifiedEvent) -> AEGIRNResult<Option<UnifiedEvent>>;
    fn name(&self) -> &'static str;
}

/// 单条 lane 的持久化统计（M4-D 的 `per_collector_persist_*` 来源）。
/// 队列深度与丢弃数由 `LaneSet` 提供，这里只记录"落盘侧"的事实，避免两处重复计数。
#[derive(Debug, Clone, Serialize)]
pub struct LanePersistMetrics {
    pub lane: String,
    /// 该 lane 中已成功提交的事件数。
    pub persisted: u64,
    /// 该 lane 涉及的提交失败次数（批次失败按 lane 各记一次，不做分摊）。
    pub persist_failures: u64,
    /// 从入队到提交成功的延迟（含排队与组批等待）。
    pub persist_latency: Option<LatencySnapshot>,
    /// 该 lane 所在批次等待 SQLite 写锁的耗时分布（含清理让位等待）。
    pub write_lock_wait: Option<LatencySnapshot>,
}

/// 调度器统计。
#[derive(Debug, Clone, Serialize)]
pub struct SchedulerMetrics {
    pub running: bool,
    pub batches: u64,
    pub events_picked: u64,
    pub events_staged: u64,
    pub events_persisted: u64,
    pub events_filtered: u64,
    pub events_quarantined: u64,
    pub persist_failures: u64,
    /// 最近一批的事件数。
    pub last_batch_size: usize,
    pub average_batch_size: Option<f64>,
    /// 最近一批的组批等待（首个事件入批 → 提交开始）。
    pub last_wait_ms: u64,
    pub batch_wait: Option<LatencySnapshot>,
    /// 单批 stage + commit 的耗时（不含排队等待）。
    pub persist_latency: Option<LatencySnapshot>,
    /// 已进入 WAL 但尚未 commit 的批次数（进程恢复/重启重放时可补提交，可恢复）。
    pub pending_batches: u64,
    /// 未能进入 WAL 的批次数（事件只存在于内存，已丢失，不可重放恢复）。
    pub lost_batches: u64,
    /// 耐久 drop_record 写入失败次数（不吸收错误；由监控侧用于统计闭合）。
    pub drop_record_failures: u64,
    /// 检测阶段生成的告警事件数（随同批写入 WAL 与 MySQL）。
    pub alerts_generated: u64,
    /// 因单批上限被丢弃的告警数（计数，不无界增长）。
    pub alerts_dropped: u64,
    /// 最近一次普通告警截断时间（Unix 毫秒；0 = 从未截断）。截断可追踪。
    pub alerts_last_truncation_at_ms: i64,
    /// 检测引擎规则错误（隔离执行，不影响主链路）。
    pub detection_errors: u64,
    /// 已进入检测阶段的事件数（用于区分"未运行"与"运行但无命中"）。
    pub detection_events_scanned: u64,
    /// 行为关联阶段建立的行为链数（含被去重抑制前的原始命中）。
    pub behavior_hits: u64,
    /// 行为关联阶段因单批上限被丢弃的告警数。
    pub behavior_alerts_dropped: u64,
    /// 行为关联阶段当前活跃主体数（有界）。
    pub behavior_active_subjects: u64,
    /// 聚合层：进入聚合层的原始命中总数。
    pub alerts_raw_triggers: u64,
    /// 聚合层：被合并进已有周期的命中数。
    pub alerts_aggregated: u64,
    /// 聚合层：冷却期内被抑制的命中数。
    pub alerts_cooldown_suppressed: u64,
    /// 聚合层：与已输出身份重复而被抑制的次数。
    pub alerts_dedup_suppressed: u64,
    /// 普通告警去重/幂等抑制总数（与 `alerts_dedup_suppressed` 同口径的显式别名口径）。
    pub alerts_deduplicated: u64,
    /// 聚合层：周期表满载强制冲出的周期数。
    pub alerts_forced_flushes: u64,
    /// 聚合层：当前打开的聚合周期数（有界）。
    pub alerts_active_buckets: u64,
    pub lanes: Vec<LanePersistMetrics>,
}

#[derive(Default)]
struct SchedulerCounters {
    batches: AtomicU64,
    events_picked: AtomicU64,
    events_staged: AtomicU64,
    events_persisted: AtomicU64,
    events_filtered: AtomicU64,
    events_quarantined: AtomicU64,
    persist_failures: AtomicU64,
    last_batch_size: AtomicU64,
    last_wait_us: AtomicU64,
    pending_batches: AtomicU64,
    lost_batches: AtomicU64,
    drop_record_failures: AtomicU64,
    alerts_generated: AtomicU64,
    alerts_dropped: AtomicU64,
    alerts_last_truncation_at_ms: AtomicI64,
    detection_errors: AtomicU64,
    detection_events_scanned: AtomicU64,
    behavior_hits: AtomicU64,
    behavior_alerts_dropped: AtomicU64,
    behavior_active_subjects: AtomicU64,
    alerts_raw_triggers: AtomicU64,
    alerts_aggregated: AtomicU64,
    alerts_cooldown_suppressed: AtomicU64,
    alerts_dedup_suppressed: AtomicU64,
    alerts_forced_flushes: AtomicU64,
    alerts_active_buckets: AtomicU64,
    wait: LatencyHistogram,
    persist: LatencyHistogram,
}

/// 单条 lane 的快照构造（`LaneSet` 与 `PipelineView` 共用，避免两处口径漂移）。
fn lane_health_of(
    lane: CollectorLane,
    capacity: usize,
    weight: u32,
    state: &crate::health::PipelineState,
) -> crate::isolation::LaneHealth {
    use crate::isolation::LaneHealth;
    use crate::queue::{depth_of, utilization_of};
    let depth = depth_of(state);
    let oldest_enqueued_ms = state
        .oldest_enqueued_ms
        .load(Relaxed);
    let oldest_event_age_ms = if depth > 0 && oldest_enqueued_ms > 0 {
        Some((Utc::now().timestamp_millis() - oldest_enqueued_ms).max(0) as u64)
    } else {
        None
    };
    LaneHealth {
        lane: lane.as_str().to_string(),
        depth,
        capacity,
        weight,
        utilization_pct: utilization_of(state, capacity),
        watermark: state.watermark.current().as_str().to_string(),
        received: state.received.load(Relaxed),
        enqueued: state.enqueued.load(Relaxed),
        dropped: state.dropped.load(Relaxed),
        dequeued: state.dequeued.load(Relaxed),
        peak_depth: state.peak_depth.load(Relaxed) as usize,
        oldest_event_age_ms,
        protection_failures: state.protection_failures.load(Relaxed),
        backpressure: state.watermark.metrics(),
    }
}

fn isolation_health_of(lanes: Vec<crate::isolation::LaneHealth>) -> IsolationHealth {
    IsolationHealth {
        total_depth: lanes.iter().map(|lane| lane.depth).sum(),
        total_capacity: lanes.iter().map(|lane| lane.capacity).sum(),
        lanes,
    }
}

/// 采样视图：只持有 `Arc` 引用，读取不加锁、不阻塞采集与调度。
#[derive(Clone)]
pub struct PipelineView {
    lanes: Vec<(
        CollectorLane,
        usize,
        u32,
        Arc<crate::health::PipelineState>,
        Arc<crate::backpressure::DropAudit>,
    )>,
    lane_counters: Vec<(CollectorLane, Arc<LaneCounters>)>,
    counters: Option<Arc<SchedulerCounters>>,
    running: Arc<AtomicBool>,
}

impl std::fmt::Debug for PipelineView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipelineView")
            .field("lanes", &self.lanes.len())
            .field("scheduler", &self.counters.is_some())
            .finish()
    }
}

impl PipelineView {
    pub fn health(&self) -> IsolationHealth {
        isolation_health_of(
            self.lanes
                .iter()
                .map(|(lane, capacity, weight, state, _audit)| {
                    lane_health_of(*lane, *capacity, *weight, state)
                })
                .collect(),
        )
    }

    pub fn metrics(&self) -> Option<SchedulerMetrics> {
        self.counters
            .as_ref()
            .map(|counters| counters.snapshot(&self.lane_counters(), self.running.load(Relaxed)))
    }

    pub fn is_running(&self) -> bool {
        self.counters.is_some() && self.running.load(Relaxed)
    }

    /// 四条 lane 的丢弃原因/级别分布合计。`None` 表示没有隔离队列。
    pub fn drop_totals(&self) -> Option<crate::backpressure::DropTotals> {
        use std::collections::HashMap;
        if self.lanes.is_empty() {
            return None;
        }
        let mut by_reason: HashMap<crate::backpressure::DropReason, u64> = HashMap::new();
        let mut by_severity: HashMap<&'static str, u64> = HashMap::new();
        for (_, _, _, _, audit) in &self.lanes {
            let totals = audit.totals();
            for (reason, count) in totals.by_reason {
                *by_reason.entry(reason).or_insert(0) += count;
            }
            for (severity, count) in totals.by_severity {
                *by_severity.entry(severity).or_insert(0) += count;
            }
        }
        Some(crate::backpressure::DropTotals {
            by_reason,
            by_severity,
        })
    }

    fn lane_counters(&self) -> Vec<(CollectorLane, Arc<LaneCounters>)> {
        self.lane_counters.clone()
    }
}

impl SchedulerCounters {
    fn snapshot(
        &self,
        lanes: &[(CollectorLane, Arc<LaneCounters>)],
        running: bool,
    ) -> SchedulerMetrics {
        let batches = self.batches.load(Relaxed);
        let persisted = self.events_persisted.load(Relaxed);
        SchedulerMetrics {
            running,
            batches,
            events_picked: self.events_picked.load(Relaxed),
            events_staged: self.events_staged.load(Relaxed),
            events_persisted: persisted,
            events_filtered: self.events_filtered.load(Relaxed),
            events_quarantined: self.events_quarantined.load(Relaxed),
            persist_failures: self.persist_failures.load(Relaxed),
            last_batch_size: self.last_batch_size.load(Relaxed) as usize,
            average_batch_size: (batches > 0).then(|| persisted as f64 / batches as f64),
            last_wait_ms: self.last_wait_us.load(Relaxed) / 1_000,
            batch_wait: self.wait.snapshot(),
            persist_latency: self.persist.snapshot(),
            pending_batches: self.pending_batches.load(Relaxed),
            lost_batches: self.lost_batches.load(Relaxed),
            drop_record_failures: self.drop_record_failures.load(Relaxed),
            alerts_generated: self.alerts_generated.load(Relaxed),
            alerts_dropped: self.alerts_dropped.load(Relaxed),
            alerts_last_truncation_at_ms: self.alerts_last_truncation_at_ms.load(Relaxed),
            detection_errors: self.detection_errors.load(Relaxed),
            detection_events_scanned: self.detection_events_scanned.load(Relaxed),
            behavior_hits: self.behavior_hits.load(Relaxed),
            behavior_alerts_dropped: self.behavior_alerts_dropped.load(Relaxed),
            behavior_active_subjects: self.behavior_active_subjects.load(Relaxed),
            alerts_raw_triggers: self.alerts_raw_triggers.load(Relaxed),
            alerts_aggregated: self.alerts_aggregated.load(Relaxed),
            alerts_cooldown_suppressed: self.alerts_cooldown_suppressed.load(Relaxed),
            alerts_dedup_suppressed: self.alerts_dedup_suppressed.load(Relaxed),
            alerts_deduplicated: self.alerts_dedup_suppressed.load(Relaxed),
            alerts_forced_flushes: self.alerts_forced_flushes.load(Relaxed),
            alerts_active_buckets: self.alerts_active_buckets.load(Relaxed),
            lanes: lanes
                .iter()
                .map(|(lane, counters)| LanePersistMetrics {
                    lane: lane.as_str().to_string(),
                    persisted: counters.persisted.load(Relaxed),
                    persist_failures: counters.failures.load(Relaxed),
                    persist_latency: counters.latency.snapshot(),
                    write_lock_wait: counters.write_lock_wait.snapshot(),
                })
                .collect(),
        }
    }
}

#[derive(Default)]
struct LaneCounters {
    persisted: AtomicU64,
    failures: AtomicU64,
    latency: LatencyHistogram,
    write_lock_wait: LatencyHistogram,
}

struct LaneReader {
    lane: CollectorLane,
    weight: u32,
    rx: Receiver<QueuedEvent>,
    /// 与生产者共享的队列状态：出队时递减 `queue_len`，保证深度指标真实。
    state: Arc<crate::health::PipelineState>,
    counters: Arc<LaneCounters>,
}

impl LaneReader {
    fn quota(&self, quantum: u32, batch_size: usize) -> usize {
        (quantum as usize)
            .saturating_mul(self.weight as usize)
            .clamp(1, batch_size)
    }
}

/// 一个待持久化事件。`received_at` 是入队时刻，用于计算采集→落盘延迟。
struct PendingEvent {
    lane: CollectorLane,
    event: UnifiedEvent,
    received_at: Instant,
}

/// 已 stage 进 WAL、commit 失败后保留待重试的批次。
///
/// 重试只重做 `commit`，绝不重新 `stage`：句柄与事件切片原样保留，
/// 因此不会产生重复 WAL sequence。按到达顺序排队，队首未提交前不推进
/// 新批次，保证 WAL 前缀确认顺序。
#[derive(Clone)]
struct PendingCommit {
    staged: StagedBatch,
    events: Vec<UnifiedEvent>,
    metadata: Vec<(CollectorLane, Instant)>,
}

#[derive(Debug, Clone)]
struct DropNotice {
    count: u64,
    detail: String,
}

/// 暂存告警的来源阶段：用于在能力被关闭时精确门控各自输出。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AlertSource {
    Detection,
    Behavior,
}

/// 批次无余量时暂存的到期告警（带来源，便于按策略丢弃或保留）。
#[derive(Debug, Clone)]
struct DeferredAlert {
    source: AlertSource,
    event: UnifiedEvent,
}

/// 统一持久化调度器。
pub(crate) struct PersistenceScheduler {
    readers: Vec<LaneReader>,
    config: SchedulerConfig,
    preprocessor: Arc<dyn EventPreprocessor>,
    sink: Arc<dyn BatchEventSink>,
    counters: Arc<SchedulerCounters>,
    notify: Arc<Notify>,
    close: watch::Sender<bool>,
    /// 下一批的起始 lane，轮转以消除固定起点带来的偏置。
    start_lane: usize,
    /// 检测阶段（单实例；None 表示关闭检测）。
    detection: Option<crate::detection_stage::DetectionStage>,
    /// 行为关联阶段（单实例；None 表示关闭跨维度关联）。
    behavior: Option<crate::behavior_stage::BehaviorStage>,
    /// 聚合到期告警的暂存队列：批次无余量时暂存，下一批优先写出。
    /// 上限等于批大小（有界），溢出计数丢弃并可在指标中观测。
    deferred_alerts: VecDeque<DeferredAlert>,
    /// 共享运行时防护策略：暂停期间不输出检测暂存告警；行为关联关闭时不输出行为暂存告警。
    protection: Arc<RuntimePolicy>,
    /// commit 失败后保留待重试的批次（已 stage 进 WAL，按序补提交）。
    pending_commits: VecDeque<PendingCommit>,
}

impl PersistenceScheduler {
    pub(crate) fn new(
        isolation: &IsolationConfig,
        receivers: Vec<(
            CollectorLane,
            u32,
            Arc<crate::health::PipelineState>,
            Receiver<QueuedEvent>,
        )>,
        preprocessor: Arc<dyn EventPreprocessor>,
        sink: Arc<dyn BatchEventSink>,
        notify: Arc<Notify>,
        detection: Option<crate::detection_stage::DetectionStage>,
        behavior: Option<crate::behavior_stage::BehaviorStage>,
    ) -> AEGIRNResult<Self> {
        isolation.scheduler.validate()?;
        if receivers.is_empty() {
            return Err(AEGIRNError::Config(
                "persistence scheduler requires at least one collector lane".to_string(),
            ));
        }
        let mut readers = Vec::with_capacity(receivers.len());
        for (lane, weight, state, rx) in receivers {
            readers.push(LaneReader {
                lane,
                weight,
                rx,
                state,
                counters: Arc::new(LaneCounters::default()),
            });
        }
        readers.sort_by_key(|reader| reader.lane.index());
        let (close, _) = watch::channel(false);
        Ok(Self {
            readers,
            config: isolation.scheduler,
            preprocessor,
            sink,
            counters: Arc::new(SchedulerCounters::default()),
            notify,
            close,
            start_lane: 0,
            detection,
            behavior,
            deferred_alerts: VecDeque::new(),
            protection: Arc::new(RuntimePolicy::default()),
            pending_commits: VecDeque::new(),
        })
    }

    /// 注入共享运行时防护策略（默认不暂停、全能力启用，保持既有调用兼容）。
    pub(crate) fn with_protection(mut self, policy: Arc<RuntimePolicy>) -> Self {
        self.protection = policy;
        self
    }

    /// 启动调度任务。返回句柄用于读取指标与关闭。
    pub fn start(self) -> PersistenceHandle {
        let close_rx = self.close.subscribe();
        let close_tx = self.close.clone();
        let counters = self.counters.clone();
        let lanes: Vec<(CollectorLane, Arc<LaneCounters>)> = self
            .readers
            .iter()
            .map(|reader| (reader.lane, reader.counters.clone()))
            .collect();
        let mut scheduler = self;
        let handle = tokio::spawn(async move {
            scheduler.run(close_rx).await;
        });
        PersistenceHandle {
            handle: Some(handle),
            close: close_tx,
            counters,
            lanes,
            running: Arc::new(AtomicBool::new(true)),
        }
    }

    /// 补发暂存告警，并把检测/行为阶段到期的聚合告警并入本批。
    ///
    /// `capacity` 是本批事件总数的硬上限（`batch_size` + 告警预算），三个来源共享：
    /// 先补发上一批暂存，再直接把到期告警放入本批，放不下的进入暂存队列
    /// （队列上限为批大小，队列也满时计数丢弃 —— 有界降级，可观测）。
    fn collect_aggregated_alerts(
        &mut self,
        events: &mut Vec<UnifiedEvent>,
        capacity: usize,
    ) -> Vec<DropNotice> {
        let queue_cap = self.config.batch_size;
        let mut notices: Vec<DropNotice> = Vec::new();
        // 策略门控（调度器出口）：
        // - 全局暂停：不输出任何暂存告警（保留队列，恢复后继续）；
        // - 行为关联关闭：丢弃行为来源的暂存告警（检测来源不受影响）。
        if !self.protection.paused() {
            let behavior_enabled = self.protection.behavior_correlation_enabled();
            while events.len() < capacity {
                let Some(front) = self.deferred_alerts.front() else {
                    break;
                };
                if front.source == AlertSource::Behavior && !behavior_enabled {
                    self.deferred_alerts.pop_front();
                    continue;
                }
                let Some(alert) = self.deferred_alerts.pop_front() else {
                    break;
                };
                self.counters.alerts_generated.fetch_add(1, Relaxed);
                events.push(alert.event);
            }
        }

        let now = Utc::now();
        // 阶段自身的 flush_due 已按同一策略门控（暂停/行为关闭时返回空），
        // 这里仍按来源记录，保证暂存后的下一批也遵守同一门控。
        let mut due: Vec<(AlertSource, UnifiedEvent)> = Vec::new();
        if let Some(detection) = self.detection.as_mut() {
            due.extend(
                detection
                    .flush_due(now)
                    .into_iter()
                    .map(|alert| (AlertSource::Detection, alert)),
            );
        }
        if let Some(behavior) = self.behavior.as_mut() {
            due.extend(
                behavior
                    .flush_due(now)
                    .into_iter()
                    .map(|alert| (AlertSource::Behavior, alert)),
            );
        }
        for (source, alert) in due {
            if events.len() < capacity {
                self.counters.alerts_generated.fetch_add(1, Relaxed);
                events.push(alert);
            } else if self.deferred_alerts.len() < queue_cap {
                self.deferred_alerts.push_back(DeferredAlert {
                    source,
                    event: alert,
                });
            } else {
                self.counters.alerts_dropped.fetch_add(1, Relaxed);
                // 不再仅记日志静默丢弃：返回丢弃通知，由 persist_batch 写耐久记录。
                if let Some(notice) = notices.first_mut() {
                    notice.count += 1;
                } else {
                    notices.push(DropNotice {
                        count: 1,
                        detail: format!(
                            "aggregated alert deferred queue full (capacity={queue_cap})"
                        ),
                    });
                }
            }
        }
        notices
    }

    async fn run(&mut self, mut close: watch::Receiver<bool>) {
        info!(
            lanes = self.readers.len(),
            batch_size = self.config.batch_size,
            max_wait_ms = self.config.max_wait_ms,
            sink = self.sink.name(),
            "persistence scheduler started"
        );
        let batch_size = self.config.batch_size;
        let fill_capacity = self.fill_capacity();
        debug_assert_eq!(batch_size, fill_capacity, "填充容量必须等于批大小");
        let max_wait = Duration::from_millis(self.config.max_wait_ms);

        loop {
            // 队首待重试批次优先补提交；队首未提交前不推进新批次，保持 WAL 前缀顺序。
            self.drain_pending_commits().await;
            if !self.pending_commits.is_empty() {
                if *close.borrow() {
                    // 关闭阶段：头部仍不可用，剩余批次留在 WAL 待重放；
                    // 优雅退出，不依赖 shutdown 超时 abort 任务。
                    break;
                }
                // 头部仍不可用：退避后下一轮再试，不在其后 stage 新批次。
                continue;
            }

            let mut batch: Vec<PendingEvent> = Vec::with_capacity(fill_capacity);
            let deadline = Instant::now() + max_wait;
            let mut closing = *close.borrow();

            // 组批：不足一批则等到 max_wait，或等到关闭信号。
            loop {
                let disconnected = self.fill(&mut batch, fill_capacity);
                if batch.len() >= fill_capacity {
                    break;
                }
                if disconnected && batch.is_empty() {
                    break;
                }
                if !batch.is_empty() && Instant::now() >= deadline {
                    break;
                }
                let wait = if batch.is_empty() {
                    max_wait
                } else {
                    deadline.saturating_duration_since(Instant::now())
                };
                let wait = wait.max(Duration::from_millis(1));
                tokio::select! {
                    _ = self.notify.notified() => {}
                    _ = tokio::time::sleep(wait) => {}
                    _ = close.changed() => {
                        closing = true;
                    }
                }
                if closing {
                    // 采集器已停止写入：把 lane 中剩余事件取走（受 batch_size 约束，
                    // 其余由关闭阶段的排空循环处理）。
                    self.fill(&mut batch, fill_capacity);
                    break;
                }
            }

            if batch.is_empty() {
                if closing || self.all_disconnected() {
                    break;
                }
                continue;
            }

            self.persist_batch(batch).await;

            if closing {
                // 关闭阶段：持续取剩余事件直到 lane 空。
                loop {
                    let capacity = self.fill_capacity();
                    let mut rest: Vec<PendingEvent> = Vec::with_capacity(capacity);
                    self.fill(&mut rest, capacity);
                    if rest.is_empty() {
                        break;
                    }
                    self.persist_batch(rest).await;
                }
                break;
            }
            if self.all_disconnected() {
                break;
            }
        }
        info!(
            batches = self.counters.batches.load(Relaxed),
            persisted = self.counters.events_persisted.load(Relaxed),
            failures = self.counters.persist_failures.load(Relaxed),
            "persistence scheduler stopped"
        );
    }

    /// 按轮次从各 lane 取事件，每轮每 lane 至多 `quota` 条。
    /// 返回是否所有接收端都已断开（全部 lane 关闭）。
    fn fill(&mut self, batch: &mut Vec<PendingEvent>, batch_size: usize) -> bool {
        let mut progressed = true;
        let start = self.start_lane;
        while batch.len() < batch_size && progressed {
            progressed = false;
            for offset in 0..self.readers.len() {
                if batch.len() >= batch_size {
                    break;
                }
                let index = (start + offset) % self.readers.len();
                let reader = &mut self.readers[index];
                let quota = reader.quota(self.config.quantum, batch_size);
                for _ in 0..quota {
                    if batch.len() >= batch_size {
                        break;
                    }
                    match reader.rx.try_recv() {
                        Ok(queued) => {
                            // 出队即从深度中扣除（与旧消费者循环的行为一致）。
                            let previous = reader.state.queue_len.fetch_sub(1, Relaxed);
                            if previous <= 1 {
                                reader.state.oldest_enqueued_ms.store(0, Relaxed);
                            }
                            reader.state.dequeued.fetch_add(1, Relaxed);
                            batch.push(PendingEvent {
                                lane: reader.lane,
                                event: queued.event,
                                received_at: queued.received_at,
                            });
                            progressed = true;
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        self.start_lane = (start + 1) % self.readers.len();
        self.all_disconnected()
    }

    /// 本批可填充的**采集事件**数。
    ///
    /// 固定等于 `batch_size`：批次构成不得因为「是否为告警预留位置」而被压缩。
    /// 回归背景（P3 收尾）：上一版把告警余量从填充容量里预先扣掉，
    /// `m4h_scheduler_fairness::commit_retry_never_restages_or_duplicates_sequences`
    /// 中 50 条事件 / `batch_size=64` 因此被压到 48 填充位，同一逻辑批被拆成 48+2，
    /// 两次 stage（`stage_calls` 由 1 变 2），违背「重试不重复 stage」的批次语义。
    fn fill_capacity(&self) -> usize {
        self.config.batch_size.max(1)
    }

    /// 告警预算 `(detection, behavior)`：在 `batch_size` **之外**给告警留出的追加空间。
    ///
    /// 告警不占用采集事件的批次位置，而是作为追加事件写入同一批次（同一 WAL 序号区间）。
    /// 这样「满载批次仍能写出告警（不饿死）」与「批次大小稳定（不拆分）」同时成立。
    /// 预算上限为 `batch_size / 4`，避免小批次配置被告警预算淹没。
    fn alert_budget(&self) -> (usize, usize) {
        let detection = self
            .detection
            .as_ref()
            .map_or(0, |stage| stage.max_alerts_per_batch());
        let behavior = self
            .behavior
            .as_ref()
            .map_or(0, |stage| stage.max_alerts_per_batch());
        let total = detection + behavior;
        if total == 0 {
            return (0, 0);
        }
        let budget = total.min(self.config.batch_size / 4).max(1);
        // 按各阶段自身上限的比例切分：两个阶段都能拿到空间，且不会互相饿死。
        let detection_budget = detection * budget / total;
        (detection_budget, budget - detection_budget)
    }

    fn all_disconnected(&self) -> bool {
        self.readers.iter().all(|reader| reader.rx.is_closed())
    }

    async fn persist_batch(&mut self, batch: Vec<PendingEvent>) {
        self.counters
            .events_picked
            .fetch_add(batch.len() as u64, Relaxed);

        // 1) 预处理：过滤/去重/规范化。被过滤的事件不占 WAL sequence。
        let mut metadata: Vec<(CollectorLane, Instant)> = Vec::with_capacity(batch.len());
        let mut events: Vec<UnifiedEvent> = Vec::with_capacity(batch.len());
        let mut filtered = 0u64;
        for pending in batch {
            match self.preprocessor.prepare(pending.event).await {
                Ok(Some(event)) => {
                    metadata.push((pending.lane, pending.received_at));
                    events.push(event);
                }
                Ok(None) => filtered += 1,
                Err(error) => {
                    // 规范化失败：事件不可写入，按过滤记账（与既有 ProcessingSink 一致）。
                    filtered += 1;
                    warn!(
                        code = error.code(),
                        lane = pending.lane.as_str(),
                        "event dropped before persistence: preprocessing failed"
                    );
                }
            }
        }
        if filtered > 0 {
            self.counters.events_filtered.fetch_add(filtered, Relaxed);
        }
        // 1.4) 聚合窗口收口：即使本批没有原始事件也必须执行，
        // 否则到期的聚合告警只能等到下一批有事件时才写出。
        // 告警预算在 `batch_size` 之外追加，因此满载批次也不会把告警饿死。
        let (detection_budget, behavior_budget) = self.alert_budget();
        let detection_limit = self.config.batch_size.saturating_add(detection_budget);
        let hard_limit = detection_limit.saturating_add(behavior_budget);
        let drop_notices = self.collect_aggregated_alerts(&mut events, hard_limit);
        for notice in drop_notices {
            if let Err(error) = self
                .sink
                .record_drop(
                    "persistence.deferred_alerts",
                    "queue_full",
                    notice.count,
                    &notice.detail,
                )
                .await
            {
                self.counters.drop_record_failures.fetch_add(1, Relaxed);
                error!(
                    count = notice.count,
                    %error,
                    "durable drop record failed for deferred alert drop"
                );
            }
        }
        if events.is_empty() {
            return;
        }

        // 1.5) 检测：告警随同批 stage/commit（同一 WAL 序号区间），保证不丢失、可重放。
        // 只在批量路径执行，ETW 采集回调不承担检测成本；告警事件本身不再进入检测。
        if let Some(detection) = self.detection.as_mut() {
            let room = detection_limit.saturating_sub(events.len());
            let alerts = detection.scan(&events, room);
            if !alerts.is_empty() {
                self.counters
                    .alerts_generated
                    .fetch_add(alerts.len() as u64, Relaxed);
                events.extend(alerts);
            }
            // 普通告警截断不再静默：写耐久丢弃记录（与聚合队列丢弃同一通道），
            // Critical 告警始终无条件保留、不会出现在该记录里。
            if let Some(notice) = detection.take_truncation_notice() {
                if let Err(error) = self
                    .sink
                    .record_drop(
                        "detection.batch_limit",
                        "ordinary_truncated",
                        notice.dropped_ordinary,
                        &notice.detail(),
                    )
                    .await
                {
                    self.counters.drop_record_failures.fetch_add(1, Relaxed);
                    error!(
                        count = notice.dropped_ordinary,
                        %error,
                        "durable drop record failed for detection truncation"
                    );
                }
            }
            let metrics = detection.metrics();
            self.counters
                .alerts_dropped
                .store(metrics.alerts_dropped, Relaxed);
            self.counters
                .alerts_last_truncation_at_ms
                .store(metrics.last_truncation_at_ms, Relaxed);
            self.counters
                .detection_errors
                .store(metrics.detection_errors, Relaxed);
            self.counters
                .detection_events_scanned
                .store(metrics.events_scanned, Relaxed);
        }

        // 1.6) 跨维度行为关联：与检测阶段同批 stage/commit，保证行为告警同样不丢失、可重放。
        // 只看本批原始事件（不含刚生成的告警），避免告警回流成链。
        if let Some(behavior) = self.behavior.as_mut() {
            // 即使本批没有余量也必须扫描：关联状态需要连续推进，否则行为链永远不成立。
            // 无余量时的命中进入有界待发队列，下一批优先写出（不丢、不无界）。
            let room = hard_limit.saturating_sub(events.len());
            let hits = behavior.scan(&events, room);
            if !hits.is_empty() {
                self.counters
                    .alerts_generated
                    .fetch_add(hits.len() as u64, Relaxed);
                events.extend(hits);
            }
            if let Some(notice) = behavior.take_drop_notice() {
                if let Err(error) = self
                    .sink
                    .record_drop(
                        "behavior.batch_limit",
                        "ordinary_truncated",
                        notice.dropped_ordinary,
                        &notice.detail(),
                    )
                    .await
                {
                    self.counters.drop_record_failures.fetch_add(1, Relaxed);
                    error!(
                        count = notice.dropped_ordinary,
                        %error,
                        "durable drop record failed for behavior alert drop"
                    );
                }
            }
            let metrics = behavior.metrics();
            self.counters
                .behavior_alerts_dropped
                .store(metrics.alerts_dropped, Relaxed);
            self.counters
                .behavior_hits
                .store(metrics.hits, Relaxed);
            self.counters
                .behavior_active_subjects
                .store(metrics.active_subjects, Relaxed);
        }

        // 1.7) 聚合层指标汇总（检测 + 行为两处聚合器，口径统一到一个快照）。
        // 这些数值回答「原始触发多少、聚合后留多少、冷却抑制多少」，
        // 是判断告警风暴是否被控制的一手依据。
        {
            let mut raw = 0u64;
            let mut aggregated = 0u64;
            let mut cooldown = 0u64;
            let mut dedup = 0u64;
            let mut forced = 0u64;
            let mut buckets = 0u64;
            if let Some(detection) = self.detection.as_ref() {
                let unit = detection.metrics().aggregation;
                raw += unit.raw_triggers;
                aggregated += unit.aggregated_triggers;
                cooldown += unit.cooldown_suppressed;
                dedup += unit.dedup_suppressed;
                forced += unit.forced_flushes;
                buckets += unit.active_buckets;
            }
            if let Some(behavior) = self.behavior.as_ref() {
                let unit = behavior.metrics().aggregation;
                raw += unit.raw_triggers;
                aggregated += unit.aggregated_triggers;
                cooldown += unit.cooldown_suppressed;
                dedup += unit.dedup_suppressed;
                forced += unit.forced_flushes;
                buckets += unit.active_buckets;
            }
            self.counters.alerts_raw_triggers.store(raw, Relaxed);
            self.counters.alerts_aggregated.store(aggregated, Relaxed);
            self.counters
                .alerts_cooldown_suppressed
                .store(cooldown, Relaxed);
            self.counters.alerts_dedup_suppressed.store(dedup, Relaxed);
            self.counters.alerts_forced_flushes.store(forced, Relaxed);
            self.counters.alerts_active_buckets.store(buckets, Relaxed);
        }


        let wait = metadata
            .iter()
            .map(|(_, received_at)| received_at.elapsed())
            .max()
            .unwrap_or_default();
        self.counters.wait.record(wait);
        self.counters
            .last_wait_us
            .store(wait.as_micros().min(u64::MAX as u128) as u64, Relaxed);
        self.counters
            .last_batch_size
            .store(events.len() as u64, Relaxed);

        // 2) 写 WAL：Critical 告警可能超出单批硬上限，必须跨批拆分为多个连续批次，
        // 并在任何 commit 之前把所有批次都 stage 进 WAL —— 这样进程在提交中途
        // 重启时，未确认批次仍可从 WAL 重放恢复，且事件 ID 确定性保证重放幂等。
        let chunk_size = hard_limit.max(1);
        let chunks: Vec<&[UnifiedEvent]> = events.chunks(chunk_size).collect();
        let mut staged_chunks = Vec::with_capacity(chunks.len());
        for chunk in &chunks {
            let Some(staged) = self.stage_with_retry(chunk, &metadata).await else {
                // 此前已 stage 进 WAL 但尚未 commit 的批次：待补提交（可重放，计入 pending）；
                // 本次未 stage 成功的批次已由 `stage_with_retry` 计入 lost。
                self.counters
                    .pending_batches
                    .fetch_add(staged_chunks.len() as u64, Relaxed);
                error!(
                    staged = staged_chunks.len(),
                    total = chunks.len(),
                    "cross-batch stage abandoned; staged batches remain in WAL, failed batch never reached WAL"
                );
                return;
            };
            self.counters
                .events_staged
                .fetch_add(staged.events as u64, Relaxed);
            staged_chunks.push(staged);
        }

        // 队首已有待重试批次：本批只入队、不越序提交，保持 WAL 前缀顺序；
        // 已 stage 的事件留在 WAL，关闭时可重放恢复。
        if !self.pending_commits.is_empty() {
            for (chunk, staged) in chunks.iter().zip(staged_chunks.iter()) {
                self.pending_commits.push_back(PendingCommit {
                    staged: staged.clone(),
                    events: chunk.to_vec(),
                    metadata: metadata.clone(),
                });
                self.counters.pending_batches.fetch_add(1, Relaxed);
            }
            return;
        }

        // 3) 提交流程：可重试，绝不重复 stage；按 WAL 顺序逐批提交。
        let started = Instant::now();
        let mut total_persisted = 0u64;
        let mut total_duplicates = 0u64;
        let mut total_quarantined = 0u64;
        let mut retained = false;
        for (chunk, staged) in chunks.iter().zip(staged_chunks.iter()) {
            if retained {
                // 队首已失败：后续已 stage 的 chunk 一并保留，禁止越序提交。
                self.pending_commits.push_back(PendingCommit {
                    staged: staged.clone(),
                    events: chunk.to_vec(),
                    metadata: metadata.clone(),
                });
                self.counters.pending_batches.fetch_add(1, Relaxed);
                continue;
            }
            let outcome = self.commit_retry(staged, chunk, &metadata).await;
            match outcome {
                Some(outcome) => {
                    total_persisted += outcome.persisted;
                    total_duplicates += outcome.duplicates;
                    total_quarantined += outcome.quarantined;
                    self.record_commit_outcome(&outcome, &metadata);
                }
                None => {
                    // 批次已 stage 进 WAL：保留到待重试队列，存储恢复后按序补提交；
                    // 不重新 stage、不产生重复 sequence。
                    self.pending_commits.push_back(PendingCommit {
                        staged: staged.clone(),
                        events: chunk.to_vec(),
                        metadata: metadata.clone(),
                    });
                    self.counters.pending_batches.fetch_add(1, Relaxed);
                    retained = true;
                }
            }
        }
        let elapsed = started.elapsed();
        self.counters.persist.record(elapsed);

        let first_sequence = staged_chunks
            .first()
            .map_or(0, |staged| staged.first_sequence);
        let last_sequence = staged_chunks
            .last()
            .map_or(0, |staged| staged.last_sequence);
        info!(
            events = events.len(),
            persisted = total_persisted,
            duplicates = total_duplicates,
            quarantined = total_quarantined,
            chunks = staged_chunks.len(),
            elapsed_ms = elapsed.as_millis(),
            first_sequence,
            last_sequence,
            "batch persisted"
        );
    }

    /// stage 的重试循环：WAL 不可写时事件尚未持久化，必须重试而不是丢弃。
    /// 若关闭信号到达，则放弃并计数（事件只存在于内存，已丢失，必须显式告警）。
    async fn stage_with_retry(
        &self,
        events: &[UnifiedEvent],
        metadata: &[(CollectorLane, Instant)],
    ) -> Option<StagedBatch> {
        let mut backoff = self.config.retry_backoff_ms;
        loop {
            match self.sink.stage(events).await {
                Ok(staged) => return Some(staged),
                Err(error) => {
                    self.counters.persist_failures.fetch_add(1, Relaxed);
                    for lane in distinct_lanes(metadata) {
                        self.lane_counters(lane).failures.fetch_add(1, Relaxed);
                    }
                    if *self.close.borrow() {
                        // 事件从未进入 WAL：不可重放恢复，计入 lost。
                        self.counters.lost_batches.fetch_add(1, Relaxed);
                        error!(
                            code = error.code(),
                            events = events.len(),
                            "wal stage failed during shutdown; events never reached WAL"
                        );
                        return None;
                    }
                    warn!(
                        code = error.code(),
                        backoff_ms = backoff,
                        events = events.len(),
                        "wal stage failed; retrying before any commit"
                    );
                    tokio::time::sleep(Duration::from_millis(backoff)).await;
                    backoff = (backoff * 2).min(self.config.max_retry_backoff_ms);
                }
            }
        }
    }

    /// 单批 commit 的有界重试：超出 `MAX_COMMIT_ATTEMPTS` 后返回 `None`，
    /// 由调用方把已 stage 进 WAL 的批次保留到待重试队列，存储恢复后补提交。
    /// 重试只重做 commit，绝不重新 stage。
    async fn commit_retry(
        &self,
        staged: &StagedBatch,
        events: &[UnifiedEvent],
        metadata: &[(CollectorLane, Instant)],
    ) -> Option<BatchPersistOutcome> {
        let mut attempt = 0u32;
        let mut backoff = self.config.retry_backoff_ms;
        loop {
            match self.sink.commit(staged, events).await {
                Ok(outcome) => return Some(outcome),
                Err(error) => {
                    attempt += 1;
                    self.counters.persist_failures.fetch_add(1, Relaxed);
                    for lane in distinct_lanes(metadata) {
                        self.lane_counters(lane).failures.fetch_add(1, Relaxed);
                    }
                    if attempt >= MAX_COMMIT_ATTEMPTS {
                        error!(
                            code = error.code(),
                            attempt,
                            events = events.len(),
                            "batch commit exhausted attempts; retained in WAL for retry"
                        );
                        return None;
                    }
                    warn!(
                        code = error.code(),
                        attempt,
                        backoff_ms = backoff,
                        events = events.len(),
                        "batch commit failed; events remain in WAL, retrying"
                    );
                    tokio::time::sleep(Duration::from_millis(backoff)).await;
                    backoff = (backoff * 2).min(self.config.max_retry_backoff_ms);
                }
            }
        }
    }

    /// 提交成功后的记账：批次/事件计数与逐 lane 延迟。
    fn record_commit_outcome(
        &self,
        outcome: &BatchPersistOutcome,
        metadata: &[(CollectorLane, Instant)],
    ) {
        self.counters.batches.fetch_add(1, Relaxed);
        self.counters
            .events_persisted
            .fetch_add(outcome.persisted, Relaxed);
        self.counters
            .events_quarantined
            .fetch_add(outcome.quarantined, Relaxed);
        // 写锁等待来自本次 commit 的真实测量（仅真实提交产生样本；重试/暂存不计成功）。
        let lock_wait = self.sink.take_write_lock_wait();
        for (lane, received_at) in metadata {
            let counters = self.lane_counters(*lane);
            counters.persisted.fetch_add(1, Relaxed);
            counters.latency.record(received_at.elapsed());
            if let Some(wait) = lock_wait {
                counters.write_lock_wait.record(wait);
            }
        }
    }

    /// 补提交待重试队列的队首批次：队首成功后继续下一批；仍失败则保留队首，
    /// 退避后由下一轮调度重试（保序，不越过未提交的前缀）。
    async fn drain_pending_commits(&mut self) {
        while let Some(head) = self.pending_commits.front().cloned() {
            let outcome = self
                .commit_retry(&head.staged, &head.events, &head.metadata)
                .await;
            match outcome {
                Some(outcome) => {
                    self.pending_commits.pop_front();
                    self.counters.pending_batches.fetch_sub(1, Relaxed);
                    self.record_commit_outcome(&outcome, &head.metadata);
                }
                None => {
                    tokio::time::sleep(Duration::from_millis(
                        self.config.retry_backoff_ms.min(self.config.max_retry_backoff_ms),
                    ))
                    .await;
                    return;
                }
            }
        }
    }

    fn lane_counters(&self, lane: CollectorLane) -> Arc<LaneCounters> {
        self.readers
            .iter()
            .find(|reader| reader.lane == lane)
            .map(|reader| reader.counters.clone())
            .unwrap_or_else(|| Arc::new(LaneCounters::default()))
    }
}

fn distinct_lanes(metadata: &[(CollectorLane, Instant)]) -> Vec<CollectorLane> {
    let mut lanes: Vec<CollectorLane> = metadata.iter().map(|(lane, _)| *lane).collect();
    lanes.sort_by_key(|lane| lane.index());
    lanes.dedup();
    lanes
}

/// 调度器的外部句柄：指标 + 关闭。
pub struct PersistenceHandle {
    handle: Option<JoinHandle<()>>,
    close: watch::Sender<bool>,
    counters: Arc<SchedulerCounters>,
    lanes: Vec<(CollectorLane, Arc<LaneCounters>)>,
    running: Arc<AtomicBool>,
}

impl PersistenceHandle {
    pub fn metrics(&self) -> SchedulerMetrics {
        self.counters
            .snapshot(&self.lanes, self.running.load(Relaxed))
    }

    /// 供 `IsolatedPipeline::view` 构造无锁采样视图。
    fn counters(&self) -> Arc<SchedulerCounters> {
        self.counters.clone()
    }

    fn running_flag(&self) -> Arc<AtomicBool> {
        self.running.clone()
    }

    fn lane_counters(&self) -> Vec<(CollectorLane, Arc<LaneCounters>)> {
        self.lanes.clone()
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Relaxed)
    }

    /// 优雅关闭：停止组批、排空 lane、落盘后退出。
    ///
    /// M4-H-F：超时后必须显式取消调度任务。`tokio::time::timeout`
    /// 所有权形式会在超时丢弃 `JoinHandle` 时被 Tokio 当作 detach，任务
    /// 仍在后台持有 lane 接收端/在途批次，而下方 `running` 已被置为 false，
    /// 造成“已关闭但仍在写入”的状态不一致。改为可变借用并在超时分支
    /// `abort()` 并等待任务退出。超时也可能发生在 stage 或预处理期间。
    pub async fn shutdown(&mut self, timeout: Duration) -> AEGIRNResult<()> {
        self.close.send_replace(true);
        let Some(mut handle) = self.handle.take() else {
            return Ok(());
        };
        let result = match tokio::time::timeout(timeout, &mut handle).await {
            Ok(Ok(())) if self.counters.lost_batches.load(Relaxed) > 0 => Err(
                AEGIRNError::Pipeline(
                    "persistence scheduler stopped with batches outside WAL (events never reached WAL)".into(),
                ),
            ),
            Ok(Ok(())) => {
                let pending = self.counters.pending_batches.load(Relaxed);
                if pending > 0 {
                    warn!(
                        pending,
                        "staged batches remain in WAL; recoverable on next replay"
                    );
                }
                Ok(())
            }
            Ok(Err(error)) => Err(AEGIRNError::Pipeline(format!(
                "persistence scheduler task failed: {error}"
            ))),
            Err(_) => {
                handle.abort();
                let _ = handle.await;
                Err(AEGIRNError::Pipeline(
                    "persistence scheduler drain timed out".to_string(),
                ))
            }
        };
        self.running.store(false, Relaxed);
        result
    }
}

/// 采集器 lane + 调度器的组合体：采集器只拿到 `LaneProducer`，
/// 调度器独占四条接收端，二者通过有界队列解耦。
pub struct IsolatedPipeline {
    lanes: LaneSet,
    preprocessor: Arc<dyn EventPreprocessor>,
    sink: Arc<dyn BatchEventSink>,
    isolation: IsolationConfig,
    handle: Option<PersistenceHandle>,
    /// 关闭后的最终指标快照：关闭流程会交出 handle，但验收与排障仍需要最终数字。
    last_metrics: Option<SchedulerMetrics>,
    /// 共享运行时防护策略（注入检测/行为阶段与调度器出口）。
    protection: Arc<RuntimePolicy>,
}

impl IsolatedPipeline {
    pub fn with_backpressure(
        isolation: IsolationConfig,
        backpressure: crate::backpressure::BackpressureConfig,
        preprocessor: Arc<dyn EventPreprocessor>,
        sink: Arc<dyn BatchEventSink>,
    ) -> AEGIRNResult<Self> {
        isolation.validate()?;
        let lanes = LaneSet::new(isolation.clone(), backpressure)?;
        Ok(Self {
            lanes,
            preprocessor,
            sink,
            isolation,
            handle: None,
            last_metrics: None,
            protection: Arc::new(RuntimePolicy::default()),
        })
    }

    /// 注入共享运行时防护策略（默认不暂停、全能力启用，保持既有调用兼容）。
    pub fn with_protection(mut self, policy: Arc<RuntimePolicy>) -> Self {
        self.protection = policy;
        self
    }

    pub fn start(&mut self) -> AEGIRNResult<()> {
        if self.handle.is_some() {
            return Err(AEGIRNError::Pipeline(
                "isolated pipeline already started".to_string(),
            ));
        }
        let receivers = self.lanes.take_receivers();
        if receivers.is_empty() {
            return Err(AEGIRNError::Pipeline(
                "isolated pipeline has no collector lane".to_string(),
            ));
        }
        let detection = self.isolation.detection.enabled.then(|| {
            crate::detection_stage::DetectionStage::new(
                aegirn_detection::DetectorConfig::default(),
                self.isolation.detection.max_alerts_per_batch,
            )
            .with_policy(self.protection.clone())
        });
        // 行为关联：配置在装配期已校验，这里再判一次上限，避免非法值进入运行期。
        let behavior = (self.isolation.behavior.enabled && self.isolation.behavior.validate())
            .then(|| {
                crate::behavior_stage::BehaviorStage::new(
                    self.isolation.behavior.engine_config(),
                    self.isolation.behavior.max_alerts_per_batch,
                )
                .with_policy(self.protection.clone())
            });
        let scheduler = PersistenceScheduler::new(
            &self.isolation,
            receivers,
            self.preprocessor.clone(),
            self.sink.clone(),
            self.lanes.notifier(),
            detection,
            behavior,
        )?
        .with_protection(self.protection.clone());
        self.handle = Some(scheduler.start());
        Ok(())
    }

    pub fn producer(&self, lane: CollectorLane) -> LaneProducer {
        self.lanes.producer(lane)
    }

    pub fn health(&self) -> IsolationHealth {
        self.lanes.health()
    }

    /// 无锁采样视图：`Arc` 克隆，读指标不加锁、不阻塞采集或调度。
    pub fn view(&self) -> PipelineView {
        let (counters, running, lane_counters) = match self.handle.as_ref() {
            Some(handle) => (
                Some(handle.counters()),
                handle.running_flag(),
                handle.lane_counters(),
            ),
            None => (None, Arc::new(AtomicBool::new(false)), Vec::new()),
        };
        PipelineView {
            lanes: self.lanes.view_parts(),
            lane_counters,
            counters,
            running,
        }
    }

    pub fn metrics(&self) -> Option<SchedulerMetrics> {
        self.handle
            .as_ref()
            .map(PersistenceHandle::metrics)
            .or_else(|| self.last_metrics.clone())
    }

    pub fn is_running(&self) -> bool {
        self.handle
            .as_ref()
            .is_some_and(PersistenceHandle::is_running)
    }

    pub async fn shutdown(&mut self) -> AEGIRNResult<()> {
        let Some(mut handle) = self.handle.take() else {
            return Ok(());
        };
        let timeout = Duration::from_millis(self.isolation.scheduler.shutdown_timeout_ms);
        // 唤醒可能在等待通知的调度器，否则关闭信号要等到下一次超时才生效。
        self.lanes.notifier().notify_waiters();
        let result = handle.shutdown(timeout).await;
        let metrics = handle.metrics();
        self.last_metrics = Some(metrics.clone());
        if metrics.lost_batches > 0 {
            error!(
                lost = metrics.lost_batches,
                "persistence scheduler stopped with batches outside WAL; events never reached WAL"
            );
        }
        if metrics.pending_batches > 0 {
            warn!(
                pending = metrics.pending_batches,
                "staged batches remain in WAL; recoverable on next replay"
            );
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering::SeqCst;
    use std::sync::Mutex;

    use chrono::Utc;
    use aegirn_app_common::DeviceId;
    use aegirn_event_model::{EventType, Severity};

    use crate::backpressure::BackpressureConfig;
    use crate::isolation::LaneConfig;

    /// 记录批次行为的内存 sink：可注入 stage/commit 失败，用于验证重试语义。
    struct TestSink {
        stage_calls: AtomicU64,
        commit_calls: AtomicU64,
        stage_failures: AtomicU64,
        commit_failures: AtomicU64,
        next_sequence: AtomicU64,
        persisted: Mutex<Vec<(u64, String)>>,
        persisted_types: Mutex<Vec<EventType>>,
    }

    impl TestSink {
        fn new(stage_failures: u64, commit_failures: u64) -> Self {
            Self {
                stage_calls: AtomicU64::new(0),
                commit_calls: AtomicU64::new(0),
                stage_failures: AtomicU64::new(stage_failures),
                commit_failures: AtomicU64::new(commit_failures),
                next_sequence: AtomicU64::new(0),
                persisted: Mutex::new(Vec::new()),
                persisted_types: Mutex::new(Vec::new()),
            }
        }

        fn persisted_count(&self) -> usize {
            self.persisted.lock().unwrap().len()
        }

        fn alert_count(&self) -> usize {
            self.persisted_types
                .lock()
                .unwrap()
                .iter()
                .filter(|kind| **kind == EventType::Alert)
                .count()
        }

        fn persisted_sequences(&self) -> Vec<u64> {
            self.persisted
                .lock()
                .unwrap()
                .iter()
                .map(|(sequence, _)| *sequence)
                .collect()
        }
    }

    #[async_trait]
    impl BatchEventSink for TestSink {
        async fn stage(&self, events: &[UnifiedEvent]) -> AEGIRNResult<StagedBatch> {
            self.stage_calls.fetch_add(1, SeqCst);
            if self.stage_failures.load(SeqCst) > 0 {
                self.stage_failures.fetch_sub(1, SeqCst);
                return Err(AEGIRNError::Database("wal unavailable".to_string()));
            }
            let first = self.next_sequence.fetch_add(events.len() as u64, SeqCst) + 1;
            Ok(StagedBatch {
                first_sequence: first,
                last_sequence: first + events.len() as u64 - 1,
                events: events.len(),
            })
        }

        async fn commit(
            &self,
            staged: &StagedBatch,
            events: &[UnifiedEvent],
        ) -> AEGIRNResult<BatchPersistOutcome> {
            self.commit_calls.fetch_add(1, SeqCst);
            if self.commit_failures.load(SeqCst) > 0 {
                self.commit_failures.fetch_sub(1, SeqCst);
                return Err(AEGIRNError::Database("mysql unavailable".to_string()));
            }
            assert_eq!(staged.events, events.len());
            let mut guard = self.persisted.lock().unwrap();
            let mut types = self.persisted_types.lock().unwrap();
            for (index, event) in events.iter().enumerate() {
                guard.push((
                    staged.first_sequence + index as u64,
                    event.event_id.to_string(),
                ));
                types.push(event.event_type);
            }
            Ok(BatchPersistOutcome {
                persisted: events.len() as u64,
                duplicates: 0,
                quarantined: 0,
            })
        }

        fn name(&self) -> &'static str {
            "test-sink"
        }
    }

    struct PassThrough;

    #[async_trait]
    impl EventPreprocessor for PassThrough {
        async fn prepare(&self, event: UnifiedEvent) -> AEGIRNResult<Option<UnifiedEvent>> {
            Ok(Some(event))
        }
        fn name(&self) -> &'static str {
            "pass-through"
        }
    }

    /// 丢弃载荷中 `seq` 为奇数的 事件，模拟过滤/去重命中。
    struct DropOdd;

    #[async_trait]
    impl EventPreprocessor for DropOdd {
        async fn prepare(&self, event: UnifiedEvent) -> AEGIRNResult<Option<UnifiedEvent>> {
            let odd = event
                .payload
                .get("seq")
                .and_then(|value| value.as_u64())
                .is_some_and(|seq| seq % 2 == 1);
            Ok((!odd).then_some(event))
        }
        fn name(&self) -> &'static str {
            "drop-odd"
        }
    }

    fn event(lane: EventType, seq: u64) -> UnifiedEvent {
        let mut event = UnifiedEvent::new(
            DeviceId::new(),
            lane,
            Utc::now(),
            "persistence.test",
            Severity::Info,
            serde_json::json!({ "seq": seq }),
        );
        event.dedup_key = Some(format!("persist:{seq}:{}", event.event_id));
        event
    }

    fn config(batch_size: usize, max_wait_ms: u64, quantum: u32, weight: u32) -> IsolationConfig {
        let lane = LaneConfig {
            capacity: 4_096,
            weight,
        };
        IsolationConfig {
            process: lane,
            file: lane,
            network: lane,
            dns: lane,
            scheduler: SchedulerConfig {
                batch_size,
                max_wait_ms,
                quantum,
                retry_backoff_ms: 10,
                max_retry_backoff_ms: 20,
                shutdown_timeout_ms: 5_000,
            },
            detection: crate::isolation::DetectionConfig::default(),
            behavior: Default::default(),
        }
    }

    async fn wait_until(mut condition: impl FnMut() -> bool) {
        for _ in 0..500 {
            if condition() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("condition not reached within 5s");
    }

    fn process_start(
        instance: aegirn_app_common::InstanceId,
        parent: Option<aegirn_app_common::InstanceId>,
        path: &str,
        seq: u64,
    ) -> UnifiedEvent {
        let payload = serde_json::json!({
            "action": "start", "pid": 4000 + seq as u32, "parent_pid": 4000,
            "image_path": path, "command_line": null, "user_name": null,
            "signature_status": 0, "signer": null, "sha256": null,
            "process_name": "p4-sched.exe", "user_sid": null, "session_id": null,
            "exit_status": null, "completeness": [],
            "collector": {"provider":"test","provider_event_id":1,"provider_event_version":1,"recorded_at":"2026-12-13T00:00:00Z"}
        });
        let mut event = UnifiedEvent::new(
            DeviceId::new(),
            EventType::Process,
            Utc::now(),
            "persistence.test",
            Severity::Info,
            payload,
        );
        event.process_instance_id = Some(instance);
        event.parent_instance_id = parent;
        event.correlation_id = Some(aegirn_app_common::CorrelationId::new());
        event.dedup_key = Some(format!("p4:{seq}:{}", event.event_id));
        event
    }

    #[tokio::test]
    async fn detection_alerts_are_staged_and_persisted_with_batch() {
        let sink = Arc::new(TestSink::new(0, 0));
        let mut isolation = config(100, 20, 10, 2);
        isolation.detection = crate::isolation::DetectionConfig {
            enabled: true,
            max_alerts_per_batch: 8,
        };
        let mut pipeline = IsolatedPipeline::with_backpressure(
            isolation,
            BackpressureConfig::default(),
            Arc::new(PassThrough),
            sink.clone(),
        )
        .unwrap();
        pipeline.start().unwrap();

        let producer = pipeline.producer(CollectorLane::Process);
        let parent = aegirn_app_common::InstanceId::new();
        assert!(producer
            .send(process_start(
                parent,
                None,
                "C:////Windows////System32////services.exe",
                0
            ))
            .await
            .is_accepted());
        for seq in 1..=30u64 {
            assert!(producer
                .send(process_start(
                    aegirn_app_common::InstanceId::new(),
                    Some(parent),
                    "C:////Windows////System32////cmd.exe",
                    seq,
                ))
                .await
                .is_accepted());
        }

        wait_until(|| {
            pipeline
                .metrics()
                .is_some_and(|metrics| metrics.events_persisted >= 31)
        })
        .await;
        let metrics = pipeline.metrics().unwrap();
        assert_eq!(
            metrics.alerts_generated, 1,
            "burst rule fires once at threshold"
        );
        assert_eq!(sink.alert_count(), 1, "alert persisted with the batch");
        assert_eq!(
            sink.persisted_count(),
            32,
            "31 originals + 1 alert in same staged batch"
        );
        assert_eq!(metrics.persist_failures, 0);
        pipeline.shutdown().await.unwrap();
    }

    /// 记录 stage/commit 顺序与已提交事件（按确定性主键幂等，模拟 WAL 重放落库）。
    struct CaptureSink {
        staged_log: Arc<Mutex<Vec<Vec<UnifiedEvent>>>>,
        order_log: Arc<Mutex<Vec<&'static str>>>,
        committed: Mutex<std::collections::HashSet<(String, i64)>>,
        duplicates: AtomicU64,
        next_sequence: AtomicU64,
        block_commit: AtomicBool,
    }

    impl CaptureSink {
        fn new() -> Self {
            Self {
                staged_log: Arc::new(Mutex::new(Vec::new())),
                order_log: Arc::new(Mutex::new(Vec::new())),
                committed: Mutex::new(std::collections::HashSet::new()),
                duplicates: AtomicU64::new(0),
                next_sequence: AtomicU64::new(0),
                block_commit: AtomicBool::new(false),
            }
        }

        fn committed_count(&self) -> usize {
            self.committed.lock().unwrap().len()
        }
    }

    #[async_trait]
    impl BatchEventSink for CaptureSink {
        async fn stage(&self, events: &[UnifiedEvent]) -> AEGIRNResult<StagedBatch> {
            self.order_log.lock().unwrap().push("stage");
            self.staged_log.lock().unwrap().push(events.to_vec());
            let first = self.next_sequence.fetch_add(events.len() as u64, SeqCst) + 1;
            Ok(StagedBatch {
                first_sequence: first,
                last_sequence: first + events.len() as u64 - 1,
                events: events.len(),
            })
        }

        async fn commit(
            &self,
            staged: &StagedBatch,
            events: &[UnifiedEvent],
        ) -> AEGIRNResult<BatchPersistOutcome> {
            self.order_log.lock().unwrap().push("commit");
            if self.block_commit.load(SeqCst) {
                std::future::pending::<()>().await;
            }
            assert_eq!(staged.events, events.len());
            let mut committed = self.committed.lock().unwrap();
            let mut persisted = 0u64;
            let mut duplicates = 0u64;
            for event in events {
                let key = (event.event_id.to_string(), event.event_time.timestamp_millis());
                if committed.insert(key) {
                    persisted += 1;
                } else {
                    duplicates += 1;
                }
            }
            self.duplicates.fetch_add(duplicates, SeqCst);
            Ok(BatchPersistOutcome {
                persisted,
                duplicates,
                quarantined: 0,
            })
        }

        fn name(&self) -> &'static str {
            "capture-sink"
        }
    }

    fn critical_alert(index: u128) -> UnifiedEvent {
        let mut event = UnifiedEvent::new(
            DeviceId::new(),
            EventType::Alert,
            chrono::DateTime::from_timestamp(1_800_000_000 + index as i64, 0).unwrap(),
            "overflow-test",
            Severity::Critical,
            serde_json::json!({
                "rule_id": "critical.overflow.test",
                "rule_version": "1.0.0",
                "source_event_ids": []
            }),
        );
        event.event_id = uuid::Uuid::from_u128(0x1000 + index);
        event
    }

    fn ordinary_alert(index: u128) -> UnifiedEvent {
        let mut event = critical_alert(0x9000 + index);
        event.severity = Severity::Medium;
        event
    }

    fn overflow_scheduler(
        sink: Arc<dyn BatchEventSink>,
        batch_size: usize,
        max_alerts: usize,
        injected: Vec<UnifiedEvent>,
    ) -> PersistenceScheduler {
        overflow_scheduler_with_protection(
            sink,
            batch_size,
            max_alerts,
            injected,
            Arc::new(RuntimePolicy::default()),
        )
    }

    fn overflow_scheduler_with_protection(
        sink: Arc<dyn BatchEventSink>,
        batch_size: usize,
        max_alerts: usize,
        injected: Vec<UnifiedEvent>,
        protection: Arc<RuntimePolicy>,
    ) -> PersistenceScheduler {
        let mut isolation = config(batch_size, 10_000, 1, 1);
        isolation.behavior.enabled = false;
        isolation.detection = crate::isolation::DetectionConfig {
            enabled: true,
            max_alerts_per_batch: max_alerts,
        };
        let (_tx, rx) = tokio::sync::mpsc::channel::<crate::queue::QueuedEvent>(1);
        let state = Arc::new(crate::health::PipelineState::default());
        let mut detection = crate::detection_stage::DetectionStage::new(
            aegirn_detection::DetectorConfig::default(),
            max_alerts,
        )
        .with_policy(protection.clone());
        detection.inject_alerts_for_test(injected);
        PersistenceScheduler::new(
            &isolation,
            vec![(CollectorLane::File, 1, state, rx)],
            Arc::new(PassThrough),
            sink,
            Arc::new(Notify::new()),
            Some(detection),
            None,
        )
        .unwrap()
        .with_protection(protection)
    }

    fn pending_source(seq: u64) -> PendingEvent {
        PendingEvent {
            lane: CollectorLane::File,
            event: event(EventType::File, seq),
            received_at: Instant::now(),
        }
    }

    /// 包装 sink：stage/commit 行为透传给内层 CaptureSink，但 `record_drop` 恒定失败，
    /// 用于验证耐久丢弃记录写失败被如实计数（drop_record_failures），不被吞掉。
    struct DropRecordFailSink(Arc<CaptureSink>);

    #[async_trait]
    impl BatchEventSink for DropRecordFailSink {
        async fn stage(&self, events: &[UnifiedEvent]) -> AEGIRNResult<StagedBatch> {
            self.0.stage(events).await
        }

        async fn commit(
            &self,
            staged: &StagedBatch,
            events: &[UnifiedEvent],
        ) -> AEGIRNResult<BatchPersistOutcome> {
            self.0.commit(staged, events).await
        }

        async fn record_drop(
            &self,
            _source: &str,
            _reason: &str,
            _count: u64,
            _detail: &str,
        ) -> AEGIRNResult<()> {
            Err(AEGIRNError::Database("drop record unavailable".to_string()))
        }

        fn name(&self) -> &'static str {
            "drop-record-fail-sink"
        }
    }

    /// G5：失败路径计数——普通告警截断后写耐久丢弃记录失败，必须计入
    /// `drop_record_failures`，截断本身照常计入 `alerts_dropped`。
    #[tokio::test]
    async fn drop_record_write_failure_is_counted_not_swallowed() {
        let capture = Arc::new(CaptureSink::new());
        let mut injected = Vec::new();
        for index in 0..8u128 {
            injected.push(critical_alert(index));
        }
        for index in 0..5u128 {
            injected.push(ordinary_alert(index));
        }
        let mut scheduler = overflow_scheduler(
            Arc::new(DropRecordFailSink(capture.clone())) as Arc<dyn BatchEventSink>,
            2,
            2,
            injected,
        );
        scheduler.persist_batch(vec![pending_source(1)]).await;

        let metrics = scheduler.counters.snapshot(&[], true);
        assert_eq!(
            metrics.alerts_dropped, 5,
            "ordinary truncation is still counted honestly"
        );
        assert_eq!(
            metrics.drop_record_failures, 1,
            "the failed durable drop-record write must be counted"
        );
        assert_eq!(
            capture.committed_count(),
            9,
            "source event + all Critical alerts still committed"
        );
    }

    #[tokio::test]
    async fn critical_overflow_spills_into_staged_batches_without_dropping_critical() {
        let sink = Arc::new(CaptureSink::new());
        let mut injected = Vec::new();
        for index in 0..8u128 {
            injected.push(critical_alert(index));
        }
        for index in 0..5u128 {
            injected.push(ordinary_alert(index));
        }
        let mut scheduler = overflow_scheduler(sink.clone(), 2, 2, injected);
        // batch_size=2, detection budget=1 -> hard_limit=3；1 条源事件 + 8 条 Critical
        // 需要 3 个批次，普通告警不得占用 Critical 的配额。
        scheduler.persist_batch(vec![pending_source(1)]).await;

        let chunks = sink.staged_log.lock().unwrap().clone();
        assert_eq!(chunks.len(), 3, "overflow must spill into multiple durable batches");
        assert!(chunks.iter().all(|chunk| chunk.len() <= 3), "each chunk must respect hard limit");
        let all_events: Vec<UnifiedEvent> = chunks.iter().flatten().cloned().collect();
        let critical_count = all_events
            .iter()
            .filter(|event| event.event_type == EventType::Alert && event.severity == Severity::Critical)
            .count();
        let ordinary_count = all_events
            .iter()
            .filter(|event| event.event_type == EventType::Alert && event.severity != Severity::Critical)
            .count();
        assert_eq!(critical_count, 8, "every Critical alert must be kept across batches");
        assert_eq!(ordinary_count, 0, "ordinary alerts must not consume Critical dedicated capacity");
        assert_eq!(sink.committed_count(), 9, "source event + all Critical alerts committed");
        let metrics = scheduler.counters.snapshot(&[], true);
        assert_eq!(metrics.alerts_generated, 8);
        assert_eq!(metrics.alerts_dropped, 5, "ordinary truncation is counted honestly");
        // stage 全部先于任何 commit：崩溃时所有批次都已在 WAL 中。
        let order = sink.order_log.lock().unwrap().clone();
        let first_commit = order.iter().position(|entry| *entry == "commit").unwrap();
        assert!(order[..first_commit].iter().all(|entry| *entry == "stage"));
        assert_eq!(order[..first_commit].len(), 3);
    }

    #[tokio::test]
    async fn critical_overflow_when_queue_full_still_drains_and_never_drops() {
        let sink = Arc::new(CaptureSink::new());
        let mut injected = Vec::new();
        for index in 0..5u128 {
            injected.push(critical_alert(0x100 + index));
        }
        for index in 0..3u128 {
            injected.push(ordinary_alert(0x100 + index));
        }
        // batch_size=4，4 条源事件把采集批次/队列填满；Critical 仍必须全部写出。
        let mut scheduler = overflow_scheduler(sink.clone(), 4, 4, injected);
        let batch = (1..=4).map(pending_source).collect();
        scheduler.persist_batch(batch).await;
        let all_events: Vec<UnifiedEvent> =
            sink.staged_log.lock().unwrap().iter().flatten().cloned().collect();
        let critical_count = all_events
            .iter()
            .filter(|event| event.event_type == EventType::Alert && event.severity == Severity::Critical)
            .count();
        assert_eq!(critical_count, 5, "full queue must not lose Critical alerts");
        assert_eq!(
            all_events
                .iter()
                .filter(|event| event.event_type == EventType::Alert && event.severity != Severity::Critical)
                .count(),
            0,
            "ordinary alerts cannot take Critical capacity under full queue"
        );
        assert_eq!(sink.committed_count(), 9);
    }

    #[tokio::test]
    async fn critical_overflow_is_durable_before_commit_and_recovers_idempotently_after_restart() {
        let sink = Arc::new(CaptureSink::new());
        sink.block_commit.store(true, SeqCst);
        let mut injected = Vec::new();
        for index in 0..7u128 {
            injected.push(critical_alert(0x200 + index));
        }
        let mut scheduler = overflow_scheduler(sink.clone(), 2, 2, injected);
        // 模拟 stage 全部完成后、commit 之前进程崩溃/取消：所有批次必须已经在 WAL(暂存日志) 中。
        let timed_out = tokio::time::timeout(
            Duration::from_millis(80),
            scheduler.persist_batch(vec![pending_source(1)]),
        )
        .await;
        assert!(timed_out.is_err(), "commit is blocked to simulate crash before ack");
        drop(scheduler);
        let staged = sink.staged_log.lock().unwrap().clone();
        assert_eq!(staged.len(), 3, "all overflow batches staged before any commit");
        let staged_critical: std::collections::HashSet<String> = staged
            .iter()
            .flatten()
            .filter(|event| event.event_type == EventType::Alert && event.severity == Severity::Critical)
            .map(|event| event.event_id.to_string())
            .collect();
        assert_eq!(staged_critical.len(), 7, "no Critical lost at crash boundary");

        // 重启：新进程对 WAL 中全部暂存批次做重放（模拟 DB 主键幂等），重复重放不新增。
        let restarted = Arc::new(CaptureSink::new());
        for _replay in 0..2 {
            for (index, chunk) in staged.iter().enumerate() {
                let first = (index as u64) * 100 + 1;
                let staged_batch = StagedBatch {
                    first_sequence: first,
                    last_sequence: first + chunk.len() as u64 - 1,
                    events: chunk.len(),
                };
                restarted.commit(&staged_batch, chunk).await.unwrap();
            }
        }
        assert_eq!(restarted.committed_count(), 8, "1 source event + 7 Critical recovered");
        let recovered_critical: std::collections::HashSet<String> = restarted
            .committed
            .lock()
            .unwrap()
            .iter()
            .filter(|(id, _)| {
                staged_critical
                    .iter()
                    .any(|critical_id| critical_id == id)
            })
            .map(|(id, _)| id.clone())
            .collect();
        assert_eq!(recovered_critical.len(), 7, "all Critical alerts recovered after restart");
        assert_eq!(
            restarted.duplicates.load(SeqCst),
            8,
            "second replay is absorbed as duplicates (idempotent)"
        );
    }

    #[tokio::test]
    async fn scheduler_batches_events_from_every_lane() {
        let sink = Arc::new(TestSink::new(0, 0));
        let mut pipeline = IsolatedPipeline::with_backpressure(
            config(100, 20, 10, 2),
            BackpressureConfig::default(),
            Arc::new(PassThrough),
            sink.clone(),
        )
        .unwrap();
        pipeline.start().unwrap();

        for lane in CollectorLane::ALL {
            let producer = pipeline.producer(lane);
            for seq in 0..200u64 {
                assert!(producer
                    .send(event(EventType::File, seq))
                    .await
                    .is_accepted());
            }
        }

        let metrics_handle = pipeline.metrics();
        wait_until(|| {
            pipeline
                .metrics()
                .is_some_and(|metrics| metrics.events_persisted == 800)
        })
        .await;
        let metrics = pipeline.metrics().unwrap();
        assert_eq!(metrics.events_picked, 800);
        assert_eq!(metrics.events_filtered, 0);
        assert_eq!(metrics.persist_failures, 0);
        assert!(metrics.batches >= 8, "800 events with batch 100");
        assert!(metrics.average_batch_size.unwrap() <= 100.0);
        for lane in &metrics.lanes {
            assert_eq!(lane.persisted, 200, "lane {} persisted", lane.lane);
        }
        assert!(metrics_handle.is_some());
        assert_eq!(sink.persisted_count(), 800);

        pipeline.shutdown().await.unwrap();
        assert!(!pipeline.is_running());
    }

    #[tokio::test]
    async fn sequences_are_assigned_in_commit_order() {
        let sink = Arc::new(TestSink::new(0, 0));
        let mut pipeline = IsolatedPipeline::with_backpressure(
            config(50, 20, 5, 1),
            BackpressureConfig::default(),
            Arc::new(PassThrough),
            sink.clone(),
        )
        .unwrap();
        pipeline.start().unwrap();

        let producer = pipeline.producer(CollectorLane::Process);
        for seq in 0..150u64 {
            producer.send(event(EventType::Process, seq)).await;
        }
        wait_until(|| {
            pipeline
                .metrics()
                .is_some_and(|m| m.events_persisted == 150)
        })
        .await;

        let sequences = sink.persisted_sequences();
        assert_eq!(sequences.len(), 150);
        // WAL 语义：sequence 连续且严格递增，中间没有空洞。
        for window in sequences.windows(2) {
            assert_eq!(window[1], window[0] + 1, "sequences must be contiguous");
        }
        pipeline.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn commit_retry_never_stages_twice() {
        let sink = Arc::new(TestSink::new(0, 2));
        let mut pipeline = IsolatedPipeline::with_backpressure(
            config(50, 20, 5, 1),
            BackpressureConfig::default(),
            Arc::new(PassThrough),
            sink.clone(),
        )
        .unwrap();
        pipeline.start().unwrap();

        let producer = pipeline.producer(CollectorLane::Network);
        for seq in 0..20u64 {
            producer.send(event(EventType::Network, seq)).await;
        }
        wait_until(|| pipeline.metrics().is_some_and(|m| m.events_persisted == 20)).await;

        let metrics = pipeline.metrics().unwrap();
        let stage_calls = sink.stage_calls.load(SeqCst);
        let commit_calls = sink.commit_calls.load(SeqCst);
        assert_eq!(
            commit_calls,
            stage_calls + 2,
            "two commit failures must not add stage calls"
        );
        assert_eq!(metrics.persist_failures, 2);
        assert_eq!(sink.persisted_count(), 20, "no duplicated persistence");
        pipeline.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn stage_failure_is_retried_without_losing_events() {
        let sink = Arc::new(TestSink::new(1, 0));
        let mut pipeline = IsolatedPipeline::with_backpressure(
            config(50, 20, 5, 1),
            BackpressureConfig::default(),
            Arc::new(PassThrough),
            sink.clone(),
        )
        .unwrap();
        pipeline.start().unwrap();

        let producer = pipeline.producer(CollectorLane::Dns);
        for seq in 0..10u64 {
            producer.send(event(EventType::Dns, seq)).await;
        }
        wait_until(|| pipeline.metrics().is_some_and(|m| m.events_persisted == 10)).await;
        assert_eq!(sink.persisted_count(), 10);
        assert_eq!(sink.stage_calls.load(SeqCst), 2, "stage retried once");
        assert_eq!(pipeline.metrics().unwrap().pending_batches, 0);
        pipeline.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn filtered_events_do_not_consume_wal_sequences() {
        let sink = Arc::new(TestSink::new(0, 0));
        let mut pipeline = IsolatedPipeline::with_backpressure(
            config(50, 20, 5, 1),
            BackpressureConfig::default(),
            Arc::new(DropOdd),
            sink.clone(),
        )
        .unwrap();
        pipeline.start().unwrap();

        let producer = pipeline.producer(CollectorLane::File);
        for seq in 0..10u64 {
            producer.send(event(EventType::File, seq)).await;
        }
        wait_until(|| pipeline.metrics().is_some_and(|m| m.events_filtered == 5)).await;
        let metrics = pipeline.metrics().unwrap();
        assert_eq!(metrics.events_staged, 5, "filtered events never staged");
        assert_eq!(metrics.events_persisted, 5);
        pipeline.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn a_single_batch_cannot_be_monopolised_by_one_lane() {
        let mut lanes_config = config(100, 20, 10, 2);
        lanes_config.process.capacity = 1_024;
        lanes_config.file.capacity = 1_024;
        lanes_config.network.capacity = 1_024;
        lanes_config.dns.capacity = 1_024;
        let mut lanes = LaneSet::new(lanes_config.clone(), BackpressureConfig::default()).unwrap();
        for lane in CollectorLane::ALL {
            let producer = lanes.producer(lane);
            for seq in 0..500u64 {
                producer.send(event(EventType::File, seq)).await;
            }
        }
        let receivers = lanes.take_receivers();
        let mut scheduler = PersistenceScheduler::new(
            &lanes_config,
            receivers,
            Arc::new(PassThrough),
            Arc::new(TestSink::new(0, 0)),
            lanes.notifier(),
            None,
            None,
        )
        .unwrap();

        let mut batch = Vec::new();
        scheduler.fill(&mut batch, 100);
        assert_eq!(batch.len(), 100);
        for lane in CollectorLane::ALL {
            let count = batch.iter().filter(|item| item.lane == lane).count();
            // quota = quantum(10) × weight(2) = 20，四条 lane 都能进入同一批。
            assert!(
                count >= 20,
                "lane {lane} contributed only {count} events in one batch"
            );
        }
    }

    #[tokio::test]
    async fn weights_decide_the_share_when_every_lane_is_full() {
        let mut lanes_config = config(120, 20, 10, 1);
        lanes_config.process.weight = 4;
        lanes_config.file.weight = 1;
        lanes_config.network.weight = 1;
        lanes_config.dns.weight = 1;
        lanes_config.process.capacity = 1_024;
        lanes_config.file.capacity = 1_024;
        lanes_config.network.capacity = 1_024;
        lanes_config.dns.capacity = 1_024;
        let mut lanes = LaneSet::new(lanes_config.clone(), BackpressureConfig::default()).unwrap();
        for lane in CollectorLane::ALL {
            let producer = lanes.producer(lane);
            for seq in 0..500u64 {
                producer.send(event(EventType::Process, seq)).await;
            }
        }
        let receivers = lanes.take_receivers();
        let mut scheduler = PersistenceScheduler::new(
            &lanes_config,
            receivers,
            Arc::new(PassThrough),
            Arc::new(TestSink::new(0, 0)),
            lanes.notifier(),
            None,
            None,
        )
        .unwrap();

        let mut batch = Vec::new();
        scheduler.fill(&mut batch, 120);
        let process = batch
            .iter()
            .filter(|item| item.lane == CollectorLane::Process)
            .count();
        let file = batch
            .iter()
            .filter(|item| item.lane == CollectorLane::File)
            .count();
        assert!(
            process >= file * 2,
            "weight 4 lane must dominate weight 1 lane: process={process} file={file}"
        );
        assert!(file > 0, "low-weight lane must not be starved");
    }

    #[tokio::test]
    async fn shutdown_drains_every_queued_event() {
        let sink = Arc::new(TestSink::new(0, 0));
        let mut pipeline = IsolatedPipeline::with_backpressure(
            config(100, 20, 10, 2),
            BackpressureConfig::default(),
            Arc::new(PassThrough),
            sink.clone(),
        )
        .unwrap();
        pipeline.start().unwrap();

        for lane in CollectorLane::ALL {
            let producer = pipeline.producer(lane);
            for seq in 0..100u64 {
                producer.send(event(EventType::File, seq)).await;
            }
        }
        // 不等待：关闭时必须把 lane 中剩余事件全部落盘。
        pipeline.shutdown().await.unwrap();
        let metrics = pipeline.metrics().unwrap();
        assert_eq!(metrics.pending_batches, 0);
        assert_eq!(sink.persisted_count(), 400);
        assert_eq!(metrics.events_persisted, 400);
    }

    #[tokio::test]
    async fn shutdown_reports_events_that_failed_to_reach_wal() {
        let sink = Arc::new(TestSink::new(u64::MAX, 0));
        let mut pipeline = IsolatedPipeline::with_backpressure(
            config(100, 20, 10, 2),
            BackpressureConfig::default(),
            Arc::new(PassThrough),
            sink.clone(),
        )
        .unwrap();
        pipeline.start().unwrap();
        let producer = pipeline.producer(CollectorLane::File);
        assert!(producer.send(event(EventType::File, 1)).await.is_accepted());
        let error = pipeline.shutdown().await.unwrap_err();
        assert!(error.to_string().contains("batches outside WAL"));
        let metrics = pipeline.metrics().unwrap();
        assert_eq!(metrics.lost_batches, 1, "stage failure means events never reached WAL");
        assert_eq!(metrics.pending_batches, 0);
        assert_eq!(metrics.events_staged, 0);
        assert_eq!(sink.commit_calls.load(SeqCst), 0);
        assert!(!pipeline.is_running());
    }

    #[tokio::test]
    async fn idle_scheduler_does_not_spin_or_persist_empty_batches() {
        let sink = Arc::new(TestSink::new(0, 0));
        let mut pipeline = IsolatedPipeline::with_backpressure(
            config(50, 20, 5, 1),
            BackpressureConfig::default(),
            Arc::new(PassThrough),
            sink.clone(),
        )
        .unwrap();
        pipeline.start().unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        let metrics = pipeline.metrics().unwrap();
        assert_eq!(metrics.batches, 0);
        assert_eq!(sink.stage_calls.load(SeqCst), 0);
        pipeline.shutdown().await.unwrap();
    }

    /// stage 在第 N 次调用时失败，其余透传：用于验证跨批 stage 中途放弃的 pending 记账。
    struct FailStageAtSink {
        inner: CaptureSink,
        fail_at: u64,
        stage_calls: AtomicU64,
    }

    impl FailStageAtSink {
        fn new(fail_at: u64) -> Self {
            Self {
                inner: CaptureSink::new(),
                fail_at,
                stage_calls: AtomicU64::new(0),
            }
        }
    }

    #[async_trait]
    impl BatchEventSink for FailStageAtSink {
        async fn stage(&self, events: &[UnifiedEvent]) -> AEGIRNResult<StagedBatch> {
            let call = self.stage_calls.fetch_add(1, SeqCst) + 1;
            if call == self.fail_at {
                return Err(AEGIRNError::Database("wal unavailable".to_string()));
            }
            self.inner.stage(events).await
        }

        async fn commit(
            &self,
            staged: &StagedBatch,
            events: &[UnifiedEvent],
        ) -> AEGIRNResult<BatchPersistOutcome> {
            self.inner.commit(staged, events).await
        }

        fn name(&self) -> &'static str {
            "fail-stage-at-sink"
        }
    }

    #[tokio::test]
    async fn commit_retries_are_bounded_and_record_pending_on_exhaustion() {
        let sink = Arc::new(TestSink::new(0, u64::MAX));
        let mut scheduler = overflow_scheduler(sink.clone(), 8, 0, Vec::new());
        scheduler.persist_batch(vec![pending_source(1)]).await;

        // commit 永久失败：单次调度内有限次尝试后退出，不无限重试；批次保留在
        // 待重试队列（pending），存储恢复后由调度器补提交，而不是被丢弃。
        assert_eq!(
            sink.commit_calls.load(SeqCst),
            MAX_COMMIT_ATTEMPTS as u64,
            "commit retries must be bounded per scheduling pass"
        );
        let metrics = scheduler.counters.snapshot(&[], true);
        assert_eq!(metrics.persist_failures, MAX_COMMIT_ATTEMPTS as u64);
        assert_eq!(
            metrics.pending_batches, 1,
            "retained batch must be counted as pending (staged in WAL)"
        );
        assert_eq!(metrics.lost_batches, 0);
        assert_eq!(metrics.events_persisted, 0);
    }

    #[tokio::test]
    async fn commit_retries_up_to_bound_on_shutdown_signal() {
        let sink = Arc::new(TestSink::new(0, u64::MAX));
        let mut scheduler = overflow_scheduler(sink.clone(), 8, 0, Vec::new());
        // 关闭信号已到达：失败后仍在尝试上限内继续重试，不首次失败即放弃；
        // 整体退出由 shutdown 超时兜底。
        scheduler.close.send_replace(true);
        scheduler.persist_batch(vec![pending_source(1)]).await;

        assert_eq!(
            sink.commit_calls.load(SeqCst),
            MAX_COMMIT_ATTEMPTS as u64,
            "shutdown must not short-circuit commit retries below the attempt bound"
        );
        let metrics = scheduler.counters.snapshot(&[], true);
        assert_eq!(metrics.persist_failures, MAX_COMMIT_ATTEMPTS as u64);
        assert_eq!(metrics.pending_batches, 1);
        assert_eq!(metrics.lost_batches, 0);
    }

    #[tokio::test]
    async fn aborted_cross_batch_stage_counts_staged_batches_as_pending() {
        let sink = Arc::new(FailStageAtSink::new(2));
        let mut scheduler = overflow_scheduler(sink.clone(), 2, 0, Vec::new());
        // batch_size=2、告警预算=0 → chunk_size=4；9 条源事件切成 3 批，
        // 第 2 批 stage 时遇关闭信号而放弃。
        scheduler.close.send_replace(true);
        let batch: Vec<_> = (1..=9).map(pending_source).collect();
        scheduler.persist_batch(batch).await;

        let metrics = scheduler.counters.snapshot(&[], true);
        // 第 1 批已 stage 未 commit → pending（可重放）；第 2 批 stage 失败 → lost。
        assert_eq!(
            metrics.pending_batches, 1,
            "staged-but-uncommitted batches must be counted as pending"
        );
        assert_eq!(metrics.lost_batches, 1, "failed stage never reached WAL");
        assert_eq!(sink.inner.committed_count(), 0, "no batch reached commit");
    }

    /// 先失败固定次数、随后恢复的内存 sink：模拟 SQLite 临时不可用后自愈。
    /// 复刻 WalManager 的连续前缀语义：只有队首批次提交后 ack 前缀才推进。
    struct RecoverySink {
        stage_calls: AtomicU64,
        commit_calls: AtomicU64,
        failures_left: AtomicU64,
        next_sequence: AtomicU64,
        staged_ranges: Mutex<Vec<(u64, u64)>>,
        committed_ranges: Mutex<Vec<(u64, u64)>>,
        committed_ids: Mutex<Vec<String>>,
        acked_prefix: AtomicU64,
    }

    impl RecoverySink {
        fn new(failures: u64) -> Self {
            Self {
                stage_calls: AtomicU64::new(0),
                commit_calls: AtomicU64::new(0),
                failures_left: AtomicU64::new(failures),
                next_sequence: AtomicU64::new(0),
                staged_ranges: Mutex::new(Vec::new()),
                committed_ranges: Mutex::new(Vec::new()),
                committed_ids: Mutex::new(Vec::new()),
                acked_prefix: AtomicU64::new(0),
            }
        }

        fn persisted_count(&self) -> usize {
            self.committed_ids.lock().unwrap().len()
        }

        fn staged_ranges(&self) -> Vec<(u64, u64)> {
            self.staged_ranges.lock().unwrap().clone()
        }

        fn committed_ids(&self) -> Vec<String> {
            self.committed_ids.lock().unwrap().clone()
        }

        fn committed_ranges(&self) -> Vec<(u64, u64)> {
            self.committed_ranges.lock().unwrap().clone()
        }

        fn acked_prefix(&self) -> u64 {
            self.acked_prefix.load(SeqCst)
        }
    }

    #[async_trait]
    impl BatchEventSink for RecoverySink {
        async fn stage(&self, events: &[UnifiedEvent]) -> AEGIRNResult<StagedBatch> {
            self.stage_calls.fetch_add(1, SeqCst);
            assert!(!events.is_empty());
            let n = events.len() as u64;
            let first = self.next_sequence.fetch_add(n, SeqCst) + 1;
            let last = first + n - 1;
            self.staged_ranges.lock().unwrap().push((first, last));
            Ok(StagedBatch {
                first_sequence: first,
                last_sequence: last,
                events: events.len(),
            })
        }

        async fn commit(
            &self,
            staged: &StagedBatch,
            events: &[UnifiedEvent],
        ) -> AEGIRNResult<BatchPersistOutcome> {
            self.commit_calls.fetch_add(1, SeqCst);
            if self.failures_left.load(SeqCst) > 0 {
                self.failures_left.fetch_sub(1, SeqCst);
                return Err(AEGIRNError::Database("sqlite unavailable".to_string()));
            }
            assert_eq!(staged.events, events.len());
            self.committed_ranges.lock().unwrap().push((staged.first_sequence, staged.last_sequence));
            if staged.first_sequence == self.acked_prefix.load(SeqCst) + 1 {
                self.acked_prefix.store(staged.last_sequence, SeqCst);
            }
            self.committed_ids
                .lock()
                .unwrap()
                .extend(events.iter().map(|event| event.event_id.to_string()));
            Ok(BatchPersistOutcome {
                persisted: events.len() as u64,
                duplicates: 0,
                quarantined: 0,
            })
        }

        fn name(&self) -> &'static str {
            "recovery-sink"
        }
    }

    /// 回归（Finding 1）：commit 失败超过单次尝试上限后，已 stage 进 WAL 的批次
    /// 必须保留在调度器待重试队列；存储恢复后无需重启即可补提交，WAL ack 前缀
    /// 随之推进，且不重复 stage、不产生重复 sequence。
    #[tokio::test]
    async fn failed_batch_retained_committed_after_storage_recovery_without_restart() {
        let sink = Arc::new(RecoverySink::new(10)); // > MAX_COMMIT_ATTEMPTS(8) 次失败
        let mut scheduler = overflow_scheduler(sink.clone(), 8, 0, Vec::new());
        scheduler
            .persist_batch((1..=5).map(pending_source).collect())
            .await;

        // 尚未恢复：批次保留在待重试队列；只 stage 一次，尚未提交。
        assert_eq!(sink.stage_calls.load(SeqCst), 1, "stage must happen exactly once");
        assert_eq!(sink.persisted_count(), 0);
        let metrics = scheduler.counters.snapshot(&[], true);
        assert_eq!(metrics.pending_batches, 1);
        assert_eq!(metrics.lost_batches, 0);
        assert_eq!(metrics.events_persisted, 0);

        // 存储恢复：调度器按序补提交队首批次（两轮调度用掉剩余失败尝试后成功）。
        scheduler.drain_pending_commits().await;
        scheduler.drain_pending_commits().await;

        let metrics = scheduler.counters.snapshot(&[], true);
        assert_eq!(metrics.pending_batches, 0, "retained batch committed after recovery");
        assert_eq!(metrics.events_persisted, 5);
        assert_eq!(sink.persisted_count(), 5);
        assert_eq!(
            sink.stage_calls.load(SeqCst),
            1,
            "commit retry must not re-stage the batch"
        );
        let staged = sink.staged_ranges();
        assert_eq!(staged.len(), 1);
        assert_eq!(
            sink.acked_prefix(),
            staged[0].1,
            "WAL ack prefix advances once the head-of-line batch commits"
        );
        let ids = sink.committed_ids();
        let unique: std::collections::HashSet<String> = ids.iter().cloned().collect();
        assert_eq!(ids.len(), 5);
        assert_eq!(unique.len(), 5, "retry must not duplicate any event");
    }

    /// 回归（Finding 1）：关闭信号到达时队首批次仍永久失败，调度器必须优雅退出，
    /// 不依赖 shutdown 超时 abort 任务；残留批次计入可重放的 pending_batches，
    /// 不得计入 lost_batches（事件已在 WAL）。
    #[tokio::test]
    async fn shutdown_exits_gracefully_with_pending_retained_batch_not_lost() {
        let sink = Arc::new(TestSink::new(0, u64::MAX));
        let mut pipeline = IsolatedPipeline::with_backpressure(
            config(100, 20, 10, 2),
            BackpressureConfig::default(),
            Arc::new(PassThrough),
            sink.clone(),
        )
        .unwrap();
        pipeline.start().unwrap();
        let producer = pipeline.producer(CollectorLane::File);
        assert!(producer.send(event(EventType::File, 1)).await.is_accepted());

        // 关闭：失败批次保留在 WAL 待重放；不应超时 abort。
        pipeline.shutdown().await.expect("graceful exit, pending batch is WAL-recoverable");
        let metrics = pipeline.metrics().unwrap();
        assert_eq!(metrics.pending_batches, 1, "retained staged batch stays pending");
        assert_eq!(metrics.lost_batches, 0, "staged events must not be counted lost");
        assert_eq!(
            sink.commit_calls.load(SeqCst),
            MAX_COMMIT_ATTEMPTS as u64
        );
        assert!(!pipeline.is_running());
    }

    /// 回归（Finding 1/5）：队首已有待重试批次时，后一批 stage 后只能入队、
    /// 不得越序提交；恢复后按 FIFO（旧→新）提交，ack 前缀推进到第二批末尾。
    #[tokio::test]
    async fn later_batch_queues_behind_failed_head_and_commits_in_prefix_order() {
        let sink = Arc::new(RecoverySink::new(10)); // > MAX_COMMIT_ATTEMPTS(8) 次失败
        let mut scheduler = overflow_scheduler(sink.clone(), 8, 0, Vec::new());

        // 第一批：8 次失败后保留为队首。
        scheduler
            .persist_batch((1..=3).map(pending_source).collect())
            .await;
        // 第二批：队首仍在，只入队、不提交。
        scheduler
            .persist_batch((4..=6).map(pending_source).collect())
            .await;

        assert_eq!(sink.stage_calls.load(SeqCst), 2, "both batches staged once");
        assert_eq!(sink.persisted_count(), 0, "nothing may commit ahead of the head");
        let metrics = scheduler.counters.snapshot(&[], true);
        assert_eq!(metrics.pending_batches, 2);
        assert_eq!(metrics.lost_batches, 0);

        // 存储恢复：两轮调度先补队首，再按序补第二批。
        scheduler.drain_pending_commits().await;
        scheduler.drain_pending_commits().await;

        let metrics = scheduler.counters.snapshot(&[], true);
        assert_eq!(metrics.pending_batches, 0, "both queued batches committed after recovery");
        assert_eq!(metrics.events_persisted, 6);
        assert_eq!(sink.persisted_count(), 6);
        let staged = sink.staged_ranges();
        assert_eq!(staged.len(), 2);
        let committed = sink.committed_ranges();
        assert_eq!(
            committed, staged,
            "commits must preserve oldest→newest prefix order"
        );
        assert_eq!(
            sink.acked_prefix(),
            staged[1].1,
            "ack prefix advances to the second batch's last sequence"
        );
        let ids = sink.committed_ids();
        let unique: std::collections::HashSet<String> = ids.iter().cloned().collect();
        assert_eq!(ids.len(), 6);
        assert_eq!(unique.len(), 6, "no duplicate events across retries");
    }

    #[tokio::test]
    async fn paused_policy_suppresses_detection_alerts_while_raw_events_persist_and_resumes() {
        use aegirn_app_common::ProtectionFlags;

        let protection = Arc::new(RuntimePolicy::default());
        protection.replace(ProtectionFlags {
            paused: true,
            ..ProtectionFlags::default()
        });
        let sink = Arc::new(CaptureSink::new());
        // 注入两条 Critical 告警：暂停期间不得随批次写出，也不得被消耗。
        let injected = vec![critical_alert(0x700), critical_alert(0x701)];
        let mut scheduler = overflow_scheduler_with_protection(
            sink.clone(),
            8,
            4,
            injected,
            protection.clone(),
        );
        scheduler.persist_batch(vec![pending_source(1)]).await;

        // 原始事件照常持久化；检测告警被策略抑制。
        assert_eq!(
            sink.committed_count(),
            1,
            "raw events must still be persisted while paused"
        );
        let metrics = scheduler.counters.snapshot(&[], true);
        assert_eq!(metrics.alerts_generated, 0, "paused policy must not emit alerts");

        // 恢复后：此前被抑制的检测告警在下一次扫描正常输出。
        protection.replace(ProtectionFlags::default());
        scheduler.persist_batch(vec![pending_source(2)]).await;
        assert_eq!(
            sink.committed_count(),
            4,
            "2 raw events + 2 alerts after resuming"
        );
        let metrics = scheduler.counters.snapshot(&[], true);
        assert_eq!(metrics.alerts_generated, 2);
    }

    #[tokio::test]
    async fn deferred_alerts_obey_pause_and_behavior_gates() {
        use aegirn_app_common::ProtectionFlags;

        let protection = Arc::new(RuntimePolicy::default());
        let sink = Arc::new(CaptureSink::new());
        let mut scheduler = overflow_scheduler_with_protection(
            sink.clone(),
            8,
            0,
            Vec::new(),
            protection.clone(),
        );
        scheduler.deferred_alerts.push_back(DeferredAlert {
            source: AlertSource::Detection,
            event: critical_alert(0x710),
        });
        scheduler.deferred_alerts.push_back(DeferredAlert {
            source: AlertSource::Behavior,
            event: critical_alert(0x711),
        });

        // 暂停期间：暂存告警一律不输出，原始事件照常落库；队列保留。
        protection.replace(ProtectionFlags {
            paused: true,
            ..ProtectionFlags::default()
        });
        scheduler.persist_batch(vec![pending_source(1)]).await;
        assert_eq!(sink.committed_count(), 1, "paused deferred alerts must not be emitted");
        assert_eq!(scheduler.deferred_alerts.len(), 2, "deferred queue retained while paused");

        // 仅关闭行为关联（未暂停）：检测暂存输出，行为暂存被丢弃。
        protection.replace(ProtectionFlags {
            behavior_correlation: false,
            ..ProtectionFlags::default()
        });
        scheduler.persist_batch(vec![pending_source(2)]).await;
        assert_eq!(
            sink.committed_count(),
            3,
            "raw + detection deferred must persist; behavior deferred must be dropped"
        );
        let committed = sink.committed.lock().unwrap();
        let ids: Vec<String> = committed.iter().map(|(id, _)| id.clone()).collect();
        drop(committed);
        assert!(ids.contains(&critical_alert(0x710).event_id.to_string()));
        assert!(!ids.contains(&critical_alert(0x711).event_id.to_string()));
        assert!(scheduler.deferred_alerts.is_empty());
    }
}
