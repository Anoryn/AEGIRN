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

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::Serialize;
use tokio::sync::mpsc::Receiver;
use tokio::sync::{watch, Notify};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};
use usp_app_common::metrics::{LatencyHistogram, LatencySnapshot};
use usp_app_common::{USPError, USPResult};
use usp_event_model::UnifiedEvent;

use crate::isolation::{
    CollectorLane, IsolationConfig, IsolationHealth, LaneProducer, LaneSet, SchedulerConfig,
};
use crate::queue::QueuedEvent;

/// 批量端口定义在 event-model（与 `EventSink` 同层），此处 re-export 保持
/// `usp_event_pipeline::persistence::*` 的既有路径可用。
pub use usp_event_model::{BatchEventSink, BatchPersistOutcome, StagedBatch};

/// 事件预处理（过滤 → 规范化 → 去重）。返回 `None` 表示"有意过滤/重复"，
/// 这类事件不进入 WAL，因此不占用 sequence（与既有 `ProcessingSink` 行为一致）。
#[async_trait]
pub trait EventPreprocessor: Send + Sync {
    async fn prepare(&self, event: UnifiedEvent) -> USPResult<Option<UnifiedEvent>>;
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
    /// 关闭时仍未能落盘的批次数（应恒为 0；非 0 表示事件未进入 WAL，已如实告警）。
    pub pending_batches: u64,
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
    LaneHealth {
        lane: lane.as_str().to_string(),
        depth: depth_of(state),
        capacity,
        weight,
        utilization_pct: utilization_of(state, capacity),
        watermark: state.watermark.current().as_str().to_string(),
        received: state.received.load(Relaxed),
        enqueued: state.enqueued.load(Relaxed),
        dropped: state.dropped.load(Relaxed),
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
            lanes: lanes
                .iter()
                .map(|(lane, counters)| LanePersistMetrics {
                    lane: lane.as_str().to_string(),
                    persisted: counters.persisted.load(Relaxed),
                    persist_failures: counters.failures.load(Relaxed),
                    persist_latency: counters.latency.snapshot(),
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

/// 统一持久化调度器。
pub struct PersistenceScheduler {
    readers: Vec<LaneReader>,
    config: SchedulerConfig,
    preprocessor: Arc<dyn EventPreprocessor>,
    sink: Arc<dyn BatchEventSink>,
    counters: Arc<SchedulerCounters>,
    notify: Arc<Notify>,
    close: watch::Sender<bool>,
    /// 下一批的起始 lane，轮转以消除固定起点带来的偏置。
    start_lane: usize,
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
    ) -> USPResult<Self> {
        isolation.scheduler.validate()?;
        if receivers.is_empty() {
            return Err(USPError::Config(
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
        })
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

    async fn run(&mut self, mut close: watch::Receiver<bool>) {
        info!(
            lanes = self.readers.len(),
            batch_size = self.config.batch_size,
            max_wait_ms = self.config.max_wait_ms,
            sink = self.sink.name(),
            "persistence scheduler started"
        );
        let batch_size = self.config.batch_size;
        let max_wait = Duration::from_millis(self.config.max_wait_ms);

        loop {
            let mut batch: Vec<PendingEvent> = Vec::with_capacity(batch_size);
            let deadline = Instant::now() + max_wait;
            let mut closing = *close.borrow();

            // 组批：不足一批则等到 max_wait，或等到关闭信号。
            loop {
                let disconnected = self.fill(&mut batch, batch_size);
                if batch.len() >= batch_size {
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
                    self.fill(&mut batch, batch_size);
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
                    let mut rest: Vec<PendingEvent> = Vec::with_capacity(batch_size);
                    self.fill(&mut rest, batch_size);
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
                            reader.state.queue_len.fetch_sub(1, Relaxed);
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
        if events.is_empty() {
            return;
        }

        let wait = metadata
            .iter()
            .map(|(_, received_at)| received_at.elapsed())
            .max()
            .unwrap_or_default();
        self.counters.wait.record(wait);
        self.counters.last_wait_us.store(
            wait.as_micros().min(u64::MAX as u128) as u64,
            Relaxed,
        );
        self.counters
            .last_batch_size
            .store(events.len() as u64, Relaxed);

        // 2) 写 WAL（一次），得到连续序号区间。失败则退避重试；关闭时如实报告未落盘。
        let staged = match self.stage_with_retry(&events, &metadata).await {
            Some(staged) => staged,
            None => return,
        };
        self.counters
            .events_staged
            .fetch_add(staged.events as u64, Relaxed);

        // 3) 提交流程：可重试，绝不重复 stage。
        let started = Instant::now();
        let mut attempt = 0u32;
        let mut backoff = self.config.retry_backoff_ms;
        let outcome = loop {
            match self.sink.commit(&staged, &events).await {
                Ok(outcome) => break outcome,
                Err(error) => {
                    attempt += 1;
                    self.counters.persist_failures.fetch_add(1, Relaxed);
                    for lane in distinct_lanes(&metadata) {
                        self.lane_counters(lane).failures.fetch_add(1, Relaxed);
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
        };
        let elapsed = started.elapsed();
        self.counters.persist.record(elapsed);
        self.counters.batches.fetch_add(1, Relaxed);
        self.counters
            .events_persisted
            .fetch_add(outcome.persisted, Relaxed);
        self.counters
            .events_quarantined
            .fetch_add(outcome.quarantined, Relaxed);

        // 4) 逐 lane 记账（延迟以"入队 → 提交成功"计，含排队与组批等待）。
        for (lane, received_at) in &metadata {
            let counters = self.lane_counters(*lane);
            counters.persisted.fetch_add(1, Relaxed);
            counters.latency.record(received_at.elapsed());
        }
        info!(
            events = events.len(),
            persisted = outcome.persisted,
            duplicates = outcome.duplicates,
            quarantined = outcome.quarantined,
            attempt,
            elapsed_ms = elapsed.as_millis(),
            first_sequence = staged.first_sequence,
            last_sequence = staged.last_sequence,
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
                        self.counters.pending_batches.fetch_add(1, Relaxed);
                        error!(
                            code = error.code(),
                            events = events.len(),
                            "wal stage failed during shutdown; events not persisted"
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
        self.counters.snapshot(&self.lanes, self.running.load(Relaxed))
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
    pub async fn shutdown(&mut self, timeout: Duration) -> USPResult<()> {
        self.close.send_replace(true);
        let Some(mut handle) = self.handle.take() else {
            return Ok(());
        };
        let result = match tokio::time::timeout(timeout, &mut handle).await {
            Ok(Ok(())) if self.counters.pending_batches.load(Relaxed) > 0 => Err(
                USPError::Pipeline("persistence scheduler stopped with batches outside WAL".into()),
            ),
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(USPError::Pipeline(format!(
                "persistence scheduler task failed: {error}"
            ))),
            Err(_) => {
                handle.abort();
                let _ = handle.await;
                Err(USPError::Pipeline(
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
}

impl IsolatedPipeline {
    pub fn with_backpressure(
        isolation: IsolationConfig,
        backpressure: crate::backpressure::BackpressureConfig,
        preprocessor: Arc<dyn EventPreprocessor>,
        sink: Arc<dyn BatchEventSink>,
    ) -> USPResult<Self> {
        isolation.validate()?;
        let lanes = LaneSet::new(isolation.clone(), backpressure)?;
        Ok(Self {
            lanes,
            preprocessor,
            sink,
            isolation,
            handle: None,
            last_metrics: None,
        })
    }

    pub fn start(&mut self) -> USPResult<()> {
        if self.handle.is_some() {
            return Err(USPError::Pipeline(
                "isolated pipeline already started".to_string(),
            ));
        }
        let receivers = self.lanes.take_receivers();
        if receivers.is_empty() {
            return Err(USPError::Pipeline(
                "isolated pipeline has no collector lane".to_string(),
            ));
        }
        let scheduler = PersistenceScheduler::new(
            &self.isolation,
            receivers,
            self.preprocessor.clone(),
            self.sink.clone(),
            self.lanes.notifier(),
        )?;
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
            None => (
                None,
                Arc::new(AtomicBool::new(false)),
                Vec::new(),
            ),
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

    pub async fn shutdown(&mut self) -> USPResult<()> {
        let Some(mut handle) = self.handle.take() else {
            return Ok(());
        };
        let timeout = Duration::from_millis(self.isolation.scheduler.shutdown_timeout_ms);
        // 唤醒可能在等待通知的调度器，否则关闭信号要等到下一次超时才生效。
        self.lanes.notifier().notify_waiters();
        let result = handle.shutdown(timeout).await;
        let metrics = handle.metrics();
        self.last_metrics = Some(metrics.clone());
        if metrics.pending_batches > 0 {
            error!(
                pending = metrics.pending_batches,
                "persistence scheduler stopped with unpersisted batches; events never reached WAL"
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
    use usp_app_common::DeviceId;
    use usp_event_model::{EventType, Severity};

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
            }
        }

        fn persisted_count(&self) -> usize {
            self.persisted.lock().unwrap().len()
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
        async fn stage(&self, events: &[UnifiedEvent]) -> USPResult<StagedBatch> {
            self.stage_calls.fetch_add(1, SeqCst);
            if self.stage_failures.load(SeqCst) > 0 {
                self.stage_failures.fetch_sub(1, SeqCst);
                return Err(USPError::Database("wal unavailable".to_string()));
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
        ) -> USPResult<BatchPersistOutcome> {
            self.commit_calls.fetch_add(1, SeqCst);
            if self.commit_failures.load(SeqCst) > 0 {
                self.commit_failures.fetch_sub(1, SeqCst);
                return Err(USPError::Database("mysql unavailable".to_string()));
            }
            assert_eq!(staged.events, events.len());
            let mut guard = self.persisted.lock().unwrap();
            for (index, event) in events.iter().enumerate() {
                guard.push((
                    staged.first_sequence + index as u64,
                    event.event_id.to_string(),
                ));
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
        async fn prepare(&self, event: UnifiedEvent) -> USPResult<Option<UnifiedEvent>> {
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
        async fn prepare(&self, event: UnifiedEvent) -> USPResult<Option<UnifiedEvent>> {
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
                assert!(producer.send(event(EventType::File, seq)).await.is_accepted());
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
        wait_until(|| pipeline.metrics().is_some_and(|m| m.events_persisted == 150)).await;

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
        assert_eq!(metrics.pending_batches, 1);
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
}
