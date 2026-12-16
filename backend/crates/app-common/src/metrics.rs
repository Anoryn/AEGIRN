use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

const BUCKETS: usize = u64::BITS as usize + 1;

/// Cumulative duration histogram with logarithmic microsecond buckets.
#[derive(Debug)]
pub struct LatencyHistogram {
    buckets: [AtomicU64; BUCKETS],
    min: AtomicU64,
    max: AtomicU64,
    sum: AtomicU64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self {
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            min: AtomicU64::new(u64::MAX),
            max: AtomicU64::new(0),
            sum: AtomicU64::new(0),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencySnapshot {
    pub count: u64,
    pub min_us: u64,
    pub max_us: u64,
    pub average_us: f64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
}

impl LatencyHistogram {
    pub fn record(&self, duration: Duration) {
        let micros = duration.as_micros().min(u64::MAX as u128) as u64;
        let bucket = (u64::BITS - micros.leading_zeros()) as usize;
        self.min.fetch_min(micros, Relaxed);
        self.max.fetch_max(micros, Relaxed);
        self.sum.fetch_add(micros, Relaxed);
        self.buckets[bucket].fetch_add(1, std::sync::atomic::Ordering::Release);
    }

    /// Reads cumulative counters without holding a lock on writers.
    pub fn snapshot(&self) -> Option<LatencySnapshot> {
        let buckets = self
            .buckets
            .each_ref()
            .map(|bucket| bucket.load(std::sync::atomic::Ordering::Acquire));
        let count: u64 = buckets.iter().sum();
        if count == 0 {
            return None;
        }

        let min = self.min.load(Relaxed);
        let max = self.max.load(Relaxed);
        let percentile = |percent: u128| {
            let rank = (u128::from(count) * percent).div_ceil(100);
            let mut seen = 0;
            for (index, &entries) in buckets.iter().enumerate() {
                seen += u128::from(entries);
                if seen >= rank {
                    let upper = u64::MAX.checked_shr((64 - index) as u32).unwrap_or(0);
                    return upper.min(max);
                }
            }
            max
        };
        Some(LatencySnapshot {
            count,
            min_us: min,
            max_us: max,
            average_us: (self.sum.load(Relaxed) as f64 / count as f64)
                .clamp(min as f64, max as f64),
            p50_us: percentile(50),
            p95_us: percentile(95),
            p99_us: percentile(99),
        })
    }
}

/// 默认统计窗口：1 秒、60 秒、5 分钟（固定窗，按同一采样时刻对齐）。
pub const WINDOW_1S: Duration = Duration::from_secs(1);
pub const WINDOW_60S: Duration = Duration::from_secs(60);
pub const WINDOW_5MIN: Duration = Duration::from_secs(300);

/// 单个固定窗口内的观测摘要。分位数为最近秩（nearest-rank）口径。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WindowSummary {
    pub label: String,
    pub window_ms: u64,
    pub sample_count: usize,
    pub min: f64,
    pub max: f64,
    pub mean: f64,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
}

/// 多窗口统计器：同时维护 1s / 60s / 5min 的固定窗最大值与分位数。
///
/// 口径与边界：
/// - 窗口为左开右闭 `(now - window, now]`：恰好位于 `now - window` 的样本不计入，
///   恰好位于 `now` 的样本计入；
/// - 乱序观测（时间戳早于已接收样本）按时间戳有序插入，不会污染已有窗口；
///   乱序计数器采样（`now < previous_time`）被忽略，不产生负时间差或错误速率；
/// - 空窗口（没有任何样本）返回 `None`，不伪造 0；
/// - 重启边界：`restart()` 或计数器回退（`total < previous_total`）会开启新 epoch
///   并清空旧观测，重启后的首个采样只建立基线、不计算跨重启差值；
/// - 观测值必须有限，NaN/Inf 被忽略。
pub struct MultiWindowStats {
    windows: Vec<(String, Duration)>,
    observations: VecDeque<(Instant, f64)>,
    previous_counter: Option<(Instant, u64)>,
    previous_gauge: Option<(Instant, f64)>,
    epoch: u64,
    max_observations: usize,
}

impl Default for MultiWindowStats {
    fn default() -> Self {
        Self::new()
    }
}

impl MultiWindowStats {
    pub const DEFAULT_MAX_OBSERVATIONS: usize = 100_000;

    pub fn new() -> Self {
        Self::with_windows(vec![
            ("1s".to_string(), WINDOW_1S),
            ("60s".to_string(), WINDOW_60S),
            ("5min".to_string(), WINDOW_5MIN),
        ])
    }

    pub fn with_windows(windows: Vec<(String, Duration)>) -> Self {
        let windows = windows
            .into_iter()
            .filter(|(_, duration)| !duration.is_zero())
            .collect();
        Self {
            windows,
            observations: VecDeque::new(),
            previous_counter: None,
            previous_gauge: None,
            epoch: 0,
            max_observations: Self::DEFAULT_MAX_OBSERVATIONS,
        }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn len(&self) -> usize {
        self.observations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.observations.is_empty()
    }

    fn max_window(&self) -> Duration {
        self.windows
            .iter()
            .map(|(_, duration)| *duration)
            .max()
            .unwrap_or(WINDOW_5MIN)
    }

    fn clear_for_new_epoch(&mut self) {
        self.epoch += 1;
        self.observations.clear();
        self.previous_counter = None;
        self.previous_gauge = None;
    }

    /// 记录一次原始数值观测（例如每秒字节增量）。允许乱序时间戳。
    pub fn observe_value(&mut self, at: Instant, value: f64) {
        if !value.is_finite() {
            return;
        }
        self.push_observation(at, value);
    }

    /// 记录累计计数器并计算本次区间速率；返回 `None` 表示未产生速率样本
    /// （首次基线、同刻重复、乱序采样或计数器回退/重启边界）。
    pub fn observe_counter(&mut self, now: Instant, total: u64) -> Option<f64> {
        let (previous_time, previous_total) = match self.previous_counter {
            None => {
                self.previous_counter = Some((now, total));
                return None;
            }
            Some(previous) => previous,
        };
        if now <= previous_time {
            // 乱序或同刻重复：保持基线不变，不产生速率。
            return None;
        }
        if total < previous_total {
            // 计数器回退视为重启边界：清空旧样本，仅建立新基线。
            self.clear_for_new_epoch();
            self.previous_counter = Some((now, total));
            return None;
        }
        let elapsed = now.duration_since(previous_time).as_secs_f64();
        let delta = total - previous_total;
        self.previous_counter = Some((now, total));
        let rate = delta as f64 / elapsed;
        self.push_observation(now, rate);
        Some(rate)
    }

    /// 记录瞬时值（gauge）并计算相邻两次采样间的变化速率。
    /// 负变化是真实下降（例如 WAL 段回收），按有符号速率记录。
    pub fn observe_gauge(&mut self, now: Instant, value: f64) -> Option<f64> {
        if !value.is_finite() {
            return None;
        }
        let (previous_time, previous_value) = match self.previous_gauge {
            None => {
                self.previous_gauge = Some((now, value));
                return None;
            }
            Some(previous) => previous,
        };
        if now <= previous_time {
            return None;
        }
        let elapsed = now.duration_since(previous_time).as_secs_f64();
        self.previous_gauge = Some((now, value));
        let rate = (value - previous_value) / elapsed;
        self.push_observation(now, rate);
        Some(rate)
    }

    /// 显式重启边界：清空窗口样本并重置计数器/瞬时值基线。
    pub fn restart(&mut self, now: Instant, total: u64) {
        self.clear_for_new_epoch();
        self.previous_counter = Some((now, total));
    }

    fn push_observation(&mut self, at: Instant, value: f64) {
        // 按时间戳有序插入，乱序到达的观测不会打乱窗口过滤。
        let index = self
            .observations
            .partition_point(|(timestamp, _)| *timestamp <= at);
        self.observations.insert(index, (at, value));

        let max_window = self.max_window();
        if let Some(&(latest, _)) = self.observations.back() {
            while let Some(&(oldest, _)) = self.observations.front() {
                if latest.saturating_duration_since(oldest) >= max_window {
                    self.observations.pop_front();
                } else {
                    break;
                }
            }
        }
        while self.observations.len() > self.max_observations {
            self.observations.pop_front();
        }
    }

    /// 统计截至 `now`、左开右闭 `(now - window, now]` 的窗口摘要；空窗返回 `None`。
    pub fn stats_at(&self, now: Instant, window: Duration) -> Option<WindowSummary> {
        if window.is_zero() {
            return None;
        }
        let mut values: Vec<f64> = self
            .observations
            .iter()
            .filter(|(timestamp, _)| {
                *timestamp <= now && now.saturating_duration_since(*timestamp) < window
            })
            .map(|(_, value)| *value)
            .collect();
        if values.is_empty() {
            return None;
        }
        values.sort_by(|left, right| left.total_cmp(right));
        let count = values.len();
        let sum: f64 = values.iter().sum();
        let percentile = |percent: usize| {
            let rank = (count * percent).div_ceil(100).max(1);
            values[rank.min(count) - 1]
        };
        Some(WindowSummary {
            label: format!("{}ms", window.as_millis()),
            window_ms: window.as_millis().min(u64::MAX as u128) as u64,
            sample_count: count,
            min: values[0],
            max: values[count - 1],
            mean: sum / count as f64,
            p50: percentile(50),
            p95: percentile(95),
            p99: percentile(99),
        })
    }

    /// 在同一个 `now` 下输出全部已配置窗口的摘要（保证各窗口同窗、同采样点）。
    pub fn summaries_at(&self, now: Instant) -> Vec<WindowSummary> {
        self.windows
            .iter()
            .filter_map(|(label, window)| {
                self.stats_at(now, *window).map(|mut summary| {
                    summary.label = label.clone();
                    summary
                })
            })
            .collect()
    }

    /// 返回所有配置窗口的摘要；空窗口以 `None` 表示（不伪造 0）。
    pub fn all_windows_at(&self, now: Instant) -> Vec<(String, u64, Option<WindowSummary>)> {
        self.windows
            .iter()
            .map(|(label, window)| {
                (
                    label.clone(),
                    window.as_millis().min(u64::MAX as u128) as u64,
                    self.stats_at(now, *window).map(|mut summary| {
                        summary.label = label.clone();
                        summary
                    }),
                )
            })
            .collect()
    }
}

/// G5：单个进程运行（run_id）内的统计账本。
///
/// 所有计数都是真实累计计数器的区间增量；不使用估算值，也不把不同口径相加。
/// `closing = opening + added - deleted` 由 `snapshot()` 强制闭合；饱和/下溢时
/// `identity_ok=false`，绝不伪装恒等式成立。
///
/// 恒等式口径说明：`EtwEventsLost` 与 `CapacityGuardDropped` 是**损耗/保护事件计数**
/// 而非资产量——它们没有"删除"语义（`deleted` 恒为 0），`opening` 在单进程 run 内
/// 通常为 0（采集器与 CapacityGuard 随进程创建，重启即清零）。因此对这两类计数，
/// 恒等式退化为 `closing = added`，机械上依然闭合；它们不参与资产类
/// （Received/Persisted 等）的增删平衡语义，也不与 `Dropped`（队列/调度丢弃）混口径。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatKind {
    /// ETW 提供程序报告的丢缓冲事件总数（四条采集 lane 的累计之和）。
    EtwEventsLost,
    Received,
    Persisted,
    Filtered,
    Quarantined,
    Dropped,
    DropRecordFailures,
    GcDeleted,
    GcPausedCycles,
    GcFailures,
    /// CapacityGuard Protect 态下批量写入准入丢弃的普通事件总数
    /// （`CapacityGuard::dropped_ordinary`，独立于队列/调度侧的 `Dropped`）。
    CapacityGuardDropped,
    /// CapacityGuard 在 Strict 级/预留线口径下丢弃的普通事件总数
    /// （`CapacityGuard::dropped_reserve`）。**口径说明：它是
    /// `CapacityGuardDropped` 的子集**（同一批丢弃按是否硬保护归属），只用于
    /// 区分「严格级准入收紧」与「Protect 硬限」，绝不与 `CapacityGuardDropped`
    /// 或 `Dropped` 相加；同为保护事件计数，deleted 恒为 0。
    CapacityGuardDroppedReserve,
}

impl RunStatKind {
    fn index(self) -> usize {
        match self {
            Self::EtwEventsLost => 0,
            Self::Received => 1,
            Self::Persisted => 2,
            Self::Filtered => 3,
            Self::Quarantined => 4,
            Self::Dropped => 5,
            Self::DropRecordFailures => 6,
            Self::GcDeleted => 7,
            Self::GcPausedCycles => 8,
            Self::GcFailures => 9,
            Self::CapacityGuardDropped => 10,
            Self::CapacityGuardDroppedReserve => 11,
        }
    }
}

const RUN_STAT_KIND_COUNT: usize = 12;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct RunCounters {
    pub etw_events_lost: u64,
    pub received: u64,
    pub persisted: u64,
    pub filtered: u64,
    pub quarantined: u64,
    pub dropped: u64,
    pub drop_record_failures: u64,
    pub gc_deleted: u64,
    pub gc_paused_cycles: u64,
    pub gc_failures: u64,
    pub capacity_guard_dropped: u64,
    pub capacity_guard_dropped_reserve: u64,
}

impl RunCounters {
    fn get(self, kind: RunStatKind) -> u64 {
        match kind {
            RunStatKind::EtwEventsLost => self.etw_events_lost,
            RunStatKind::Received => self.received,
            RunStatKind::Persisted => self.persisted,
            RunStatKind::Filtered => self.filtered,
            RunStatKind::Quarantined => self.quarantined,
            RunStatKind::Dropped => self.dropped,
            RunStatKind::DropRecordFailures => self.drop_record_failures,
            RunStatKind::GcDeleted => self.gc_deleted,
            RunStatKind::GcPausedCycles => self.gc_paused_cycles,
            RunStatKind::GcFailures => self.gc_failures,
            RunStatKind::CapacityGuardDropped => self.capacity_guard_dropped,
            RunStatKind::CapacityGuardDroppedReserve => self.capacity_guard_dropped_reserve,
        }
    }

    fn set(&mut self, kind: RunStatKind, value: u64) {
        match kind {
            RunStatKind::EtwEventsLost => self.etw_events_lost = value,
            RunStatKind::Received => self.received = value,
            RunStatKind::Persisted => self.persisted = value,
            RunStatKind::Filtered => self.filtered = value,
            RunStatKind::Quarantined => self.quarantined = value,
            RunStatKind::Dropped => self.dropped = value,
            RunStatKind::DropRecordFailures => self.drop_record_failures = value,
            RunStatKind::GcDeleted => self.gc_deleted = value,
            RunStatKind::GcPausedCycles => self.gc_paused_cycles = value,
            RunStatKind::GcFailures => self.gc_failures = value,
            RunStatKind::CapacityGuardDropped => self.capacity_guard_dropped = value,
            RunStatKind::CapacityGuardDroppedReserve => self.capacity_guard_dropped_reserve = value,
        }
    }

    fn checked_closing(opening: &Self, added: &Self, deleted: &Self) -> (Self, bool) {
        let mut closing = Self::default();
        let mut ok = true;
        for kind in [
            RunStatKind::EtwEventsLost,
            RunStatKind::Received,
            RunStatKind::Persisted,
            RunStatKind::Filtered,
            RunStatKind::Quarantined,
            RunStatKind::Dropped,
            RunStatKind::DropRecordFailures,
            RunStatKind::GcDeleted,
            RunStatKind::GcPausedCycles,
            RunStatKind::GcFailures,
            RunStatKind::CapacityGuardDropped,
            RunStatKind::CapacityGuardDroppedReserve,
        ] {
            let open = opening.get(kind);
            let add = added.get(kind);
            let del = deleted.get(kind);
            let value = open.checked_add(add).and_then(|value| value.checked_sub(del));
            match value {
                Some(value) => closing.set(kind, value),
                None => {
                    ok = false;
                    closing.set(
                        kind,
                        open.saturating_add(add).saturating_sub(del),
                    );
                }
            }
        }
        (closing, ok)
    }
}

/// 单 run_id 账本快照。`opening` 是进程启动/重启边界观察到的真实累计值。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunLedgerSnapshot {
    pub run_id: String,
    pub opening: RunCounters,
    pub added: RunCounters,
    pub deleted: RunCounters,
    pub closing: RunCounters,
    pub identity_ok: bool,
    pub overflow_or_underflow: bool,
}

#[derive(Debug)]
pub struct RunLedger {
    run_id: String,
    opening: RunCounters,
    added: [std::sync::atomic::AtomicU64; RUN_STAT_KIND_COUNT],
    deleted: [std::sync::atomic::AtomicU64; RUN_STAT_KIND_COUNT],
    previous_totals: std::sync::Mutex<[u64; RUN_STAT_KIND_COUNT]>,
    previous_seen: std::sync::Mutex<[bool; RUN_STAT_KIND_COUNT]>,
}

impl RunLedger {
    pub fn new(run_id: impl Into<String>) -> Self {
        Self {
            run_id: run_id.into(),
            opening: RunCounters::default(),
            added: std::array::from_fn(|_| std::sync::atomic::AtomicU64::new(0)),
            deleted: std::array::from_fn(|_| std::sync::atomic::AtomicU64::new(0)),
            previous_totals: std::sync::Mutex::new([0; RUN_STAT_KIND_COUNT]),
            previous_seen: std::sync::Mutex::new([false; RUN_STAT_KIND_COUNT]),
        }
    }

    /// 显式重启/新 run_id：以观测到的真实累计值为期初，重置区间增量。
    pub fn restart(&mut self, run_id: impl Into<String>, observed: RunCounters) {
        *self = Self::new(run_id);
        self.opening = observed;
    }

    /// 按事件计数真实递增。
    pub fn add(&self, kind: RunStatKind, count: u64) {
        self.added[kind.index()].fetch_add(count, std::sync::atomic::Ordering::Relaxed);
    }

    /// 按删除计数真实递增。
    pub fn delete(&self, kind: RunStatKind, count: u64) {
        self.deleted[kind.index()].fetch_add(count, std::sync::atomic::Ordering::Relaxed);
    }

    /// 观察外部累计计数器：只记录与上次采样之间的真实增量。
    /// 首次采样只建立基线；计数器回退视为重启边界，不产生虚假增量。
    pub fn observe_total(&self, kind: RunStatKind, total: u64) {
        let index = kind.index();
        let mut previous_totals = self.previous_totals.lock().expect("run ledger totals");
        let mut previous_seen = self.previous_seen.lock().expect("run ledger seen");
        let previous = previous_totals[index];
        if !previous_seen[index] {
            previous_totals[index] = total;
            previous_seen[index] = true;
            return;
        }
        if total < previous {
            previous_totals[index] = total;
            return;
        }
        self.added[index].fetch_add(total - previous, std::sync::atomic::Ordering::Relaxed);
        previous_totals[index] = total;
    }

    pub fn snapshot(&self) -> RunLedgerSnapshot {
        let load = |values: &[std::sync::atomic::AtomicU64; RUN_STAT_KIND_COUNT]| RunCounters {
            etw_events_lost: values[0].load(std::sync::atomic::Ordering::Relaxed),
            received: values[1].load(std::sync::atomic::Ordering::Relaxed),
            persisted: values[2].load(std::sync::atomic::Ordering::Relaxed),
            filtered: values[3].load(std::sync::atomic::Ordering::Relaxed),
            quarantined: values[4].load(std::sync::atomic::Ordering::Relaxed),
            dropped: values[5].load(std::sync::atomic::Ordering::Relaxed),
            drop_record_failures: values[6].load(std::sync::atomic::Ordering::Relaxed),
            gc_deleted: values[7].load(std::sync::atomic::Ordering::Relaxed),
            gc_paused_cycles: values[8].load(std::sync::atomic::Ordering::Relaxed),
            gc_failures: values[9].load(std::sync::atomic::Ordering::Relaxed),
            capacity_guard_dropped: values[10].load(std::sync::atomic::Ordering::Relaxed),
            capacity_guard_dropped_reserve: values[11].load(std::sync::atomic::Ordering::Relaxed),
        };
        let added = load(&self.added);
        let deleted = load(&self.deleted);
        let (closing, identity_ok) =
            RunCounters::checked_closing(&self.opening, &added, &deleted);
        RunLedgerSnapshot {
            run_id: self.run_id.clone(),
            opening: self.opening,
            added,
            deleted,
            closing,
            identity_ok,
            overflow_or_underflow: !identity_ok,
        }
    }
}

/// State owned by one sampler. Snapshot readers consume published values.
pub struct SampleWindow<T> {
    capacity: usize,
    samples: VecDeque<T>,
    previous: Option<(Instant, u64)>,
}

impl<T> SampleWindow<T> {
    pub const MAX_SAMPLES: usize = 3600;

    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.min(Self::MAX_SAMPLES);
        Self {
            capacity,
            samples: VecDeque::with_capacity(capacity),
            previous: None,
        }
    }

    pub fn rate(&mut self, now: Instant, total: u64) -> Option<f64> {
        let (previous_time, previous_total) = self.previous.replace((now, total))?;
        let elapsed = now.checked_duration_since(previous_time)?.as_secs_f64();
        let delta = total.checked_sub(previous_total)?;
        (elapsed > 0.0).then(|| delta as f64 / elapsed)
    }

    pub fn push(&mut self, sample: T) {
        if self.capacity == 0 {
            return;
        }
        if self.samples.len() == self.capacity {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }

    pub fn samples(&self) -> &VecDeque<T> {
        &self.samples
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_is_bounded_and_counts_parallel_writers() {
        let histogram = LatencyHistogram::default();
        assert!(histogram.snapshot().is_none());
        std::thread::scope(|scope| {
            for micros in [0, 2, 4, 8] {
                let histogram = &histogram;
                scope.spawn(move || {
                    for _ in 0..10_000 {
                        histogram.record(Duration::from_micros(micros));
                        assert!(histogram.snapshot().is_some());
                    }
                });
            }
        });
        let sample = histogram.snapshot().unwrap();
        assert_eq!(sample.count, 40_000);
        assert_eq!(
            (sample.min_us, sample.max_us, sample.average_us),
            (0, 8, 3.5)
        );
        assert_eq!((sample.p50_us, sample.p95_us, sample.p99_us), (3, 8, 8));
        assert!(LatencyHistogram::default().snapshot().is_none());
    }

    #[test]
    fn sample_window_has_rate_boundaries_and_evicts_oldest() {
        let start = Instant::now();
        let mut window = SampleWindow::new(2);
        assert_eq!(window.rate(start, 10), None);
        assert_eq!(window.rate(start, 10), None);
        assert_eq!(
            window.rate(start + Duration::from_millis(500), 11),
            Some(2.0)
        );
        assert_eq!(window.rate(start + Duration::from_secs(1), 0), None);
        for value in 0..3 {
            window.push(value);
        }
        assert_eq!(window.samples(), &[1, 2]);
        assert!(SampleWindow::<u64>::new(2).samples().is_empty());
    }

    #[test]
    fn multi_window_stats_handle_out_of_order_boundary_and_empty_windows() {
        let start = Instant::now();
        let mut stats = MultiWindowStats::new();
        assert!(stats.summaries_at(start).is_empty(), "empty windows yield no summary");
        assert!(stats.stats_at(start, WINDOW_1S).is_none());

        // 乱序写入：先到 2s，再到 1s，最后 0s；按时间戳有序归位。
        stats.observe_value(start + Duration::from_secs(2), 20.0);
        stats.observe_value(start + Duration::from_secs(1), 15.0);
        stats.observe_value(start, 10.0);

        // 1s 窗口左开右闭 (start+1s, start+2s]：1s 边界样本被排除，只含 2s 的 20。
        let one_second = stats.stats_at(start + Duration::from_secs(2), WINDOW_1S).unwrap();
        assert_eq!(one_second.sample_count, 1);
        assert_eq!(one_second.max, 20.0);
        assert_eq!(one_second.p50, 20.0);

        // 60s 窗口包含全部 3 个样本，且分位数来自真实排序值。
        let sixty = stats.stats_at(start + Duration::from_secs(2), WINDOW_60S).unwrap();
        assert_eq!(sixty.sample_count, 3);
        assert_eq!((sixty.min, sixty.max), (10.0, 20.0));
        assert_eq!((sixty.p50, sixty.p95, sixty.p99), (15.0, 20.0, 20.0));
        assert_eq!(sixty.mean, 15.0);

        // 边界：恰好位于 now-window 的样本不计入。now=start+61s 时 start+1s 正好是边界，
        // 只剩 start+2s 的样本（start 也在窗口外）。
        let boundary = stats.stats_at(start + Duration::from_secs(61), WINDOW_60S).unwrap();
        assert_eq!(boundary.sample_count, 1, "start+1s at exact boundary is excluded");
        assert_eq!(boundary.min, 20.0);
        assert_eq!(boundary.max, 20.0);

        // 空窗口：远未来窗口内没有样本 -> None，不伪造 0。
        assert!(stats.stats_at(start + Duration::from_secs(1_000), WINDOW_1S).is_none());
        assert!(stats.stats_at(start + Duration::from_secs(1_000), WINDOW_60S).is_none());
        assert!(stats.stats_at(start + Duration::from_secs(1_000), WINDOW_5MIN).is_none());
        let labels: Vec<String> = stats
            .summaries_at(start + Duration::from_secs(2))
            .into_iter()
            .map(|summary| summary.label)
            .collect();
        assert_eq!(labels, vec!["1s", "60s", "5min"]);
        assert!(stats.observe_gauge(start + Duration::from_secs(1), f64::NAN).is_none());
    }

    #[test]
    fn multi_window_counter_rate_handles_restart_and_out_of_order_samples() {
        let start = Instant::now();
        let mut stats = MultiWindowStats::new();
        assert_eq!(stats.observe_counter(start, 100), None, "first sample is baseline only");
        assert_eq!(
            stats.observe_counter(start + Duration::from_secs(1), 110),
            Some(10.0)
        );
        // 乱序计数器采样（时间倒退）被忽略，不改变基线。
        assert_eq!(stats.observe_counter(start + Duration::from_millis(500), 200), None);
        assert_eq!(
            stats.observe_counter(start + Duration::from_secs(2), 130),
            Some(20.0)
        );

        // 显式重启边界：旧观测清空，重启后首个采样只建基线。
        stats.restart(start + Duration::from_secs(3), 0);
        assert_eq!(stats.epoch(), 1);
        assert!(stats.is_empty());
        assert!(stats.summaries_at(start + Duration::from_secs(3)).is_empty());
        assert_eq!(
            stats.observe_counter(start + Duration::from_secs(4), 7),
            Some(7.0),
            "no cross-restart delta"
        );

        // 计数器回退（未显式 restart）同样按重启边界处理，不产生负速率或巨大速率。
        assert_eq!(stats.observe_counter(start + Duration::from_secs(5), 2), None);
        assert_eq!(stats.epoch(), 2);
        assert!(stats.is_empty());
        assert_eq!(
            stats.observe_counter(start + Duration::from_secs(6), 5),
            Some(3.0)
        );
        let one_second = stats.stats_at(start + Duration::from_secs(6), WINDOW_1S).unwrap();
        assert_eq!(one_second.max, 3.0);
        assert_eq!(one_second.sample_count, 1, "old epoch samples were cleared");
    }

    #[test]
    fn run_ledger_closes_opening_added_deleted_equals_closing() {
        let mut ledger = RunLedger::new("run-1");
        ledger.restart(
            "run-1",
            RunCounters { received: 10, persisted: 7, ..Default::default() },
        );
        ledger.add(RunStatKind::Received, 30);
        ledger.add(RunStatKind::Persisted, 20);
        ledger.delete(RunStatKind::Received, 5);
        let snapshot = ledger.snapshot();
        assert_eq!(snapshot.opening.received, 10);
        assert_eq!(snapshot.added.received, 30);
        assert_eq!(snapshot.deleted.received, 5);
        assert_eq!(snapshot.closing.received, 35);
        assert_eq!(snapshot.closing.persisted, 27);
        assert!(snapshot.identity_ok);
        assert!(!snapshot.overflow_or_underflow);
    }

    #[test]
    fn run_ledger_restart_resets_deltas_and_uses_observed_baseline() {
        let mut ledger = RunLedger::new("run-1");
        ledger.add(RunStatKind::Received, 100);
        ledger.restart("run-2", RunCounters { received: 42, ..Default::default() });
        ledger.add(RunStatKind::Received, 8);
        let snapshot = ledger.snapshot();
        assert_eq!(snapshot.run_id, "run-2");
        assert_eq!(snapshot.opening.received, 42);
        assert_eq!(snapshot.added.received, 8);
        assert_eq!(snapshot.closing.received, 50);
        assert!(snapshot.identity_ok);
    }

    #[test]
    fn run_ledger_overflow_is_reported_not_hidden() {
        let mut ledger = RunLedger::new("overflow");
        ledger.restart("overflow", RunCounters { received: u64::MAX, ..Default::default() });
        ledger.add(RunStatKind::Received, 1);
        let snapshot = ledger.snapshot();
        assert!(!snapshot.identity_ok, "saturating arithmetic must invalidate identity");
        assert!(snapshot.overflow_or_underflow);
    }

    #[test]
    fn run_ledger_concurrent_adds_never_lose_counts() {
        let ledger = RunLedger::new("concurrent");
        std::thread::scope(|scope| {
            for _ in 0..4 {
                let ledger = &ledger;
                scope.spawn(move || {
                    for _ in 0..2_500 {
                        ledger.add(RunStatKind::Received, 1);
                    }
                });
            }
        });
        let snapshot = ledger.snapshot();
        assert_eq!(snapshot.added.received, 10_000);
        assert_eq!(snapshot.closing.received, 10_000);
        assert!(snapshot.identity_ok);
    }

    #[test]
    fn run_ledger_observe_total_records_real_deltas_and_ignores_regressions() {
        let ledger = RunLedger::new("observe");
        // 首次采样只建立基线，不产生虚假增量。
        ledger.observe_total(RunStatKind::Received, 100);
        assert_eq!(ledger.snapshot().added.received, 0);
        // 真实区间增量。
        ledger.observe_total(RunStatKind::Received, 140);
        assert_eq!(ledger.snapshot().added.received, 40);
        // 计数器回退（重启边界）：不产生负增量，也不清空已累积的真实增量。
        ledger.observe_total(RunStatKind::Received, 120);
        let snapshot = ledger.snapshot();
        assert_eq!(snapshot.added.received, 40, "regression must not create a delta");
        // 新基线之后继续累计真实增量。
        ledger.observe_total(RunStatKind::Received, 150);
        let snapshot = ledger.snapshot();
        assert_eq!(snapshot.added.received, 70);
        assert_eq!(snapshot.closing.received, 70);
        assert!(snapshot.identity_ok);
    }

    #[test]
    fn run_ledger_closes_identity_for_every_kind_including_failure_paths() {
        let kinds = [
            RunStatKind::EtwEventsLost,
            RunStatKind::Received,
            RunStatKind::Persisted,
            RunStatKind::Filtered,
            RunStatKind::Quarantined,
            RunStatKind::Dropped,
            RunStatKind::DropRecordFailures,
            RunStatKind::GcDeleted,
            RunStatKind::GcPausedCycles,
            RunStatKind::GcFailures,
            RunStatKind::CapacityGuardDropped,
            RunStatKind::CapacityGuardDroppedReserve,
        ];
        let ledger = RunLedger::new("all-kinds");
        for (index, kind) in kinds.iter().enumerate() {
            // 正常路径 + 失败路径（如 drop_record 写失败 / GC 失败）都按真实事件计数。
            ledger.add(*kind, (index as u64 + 1) * 7);
            if index % 2 == 0 {
                ledger.delete(*kind, 3);
            }
            ledger.observe_total(*kind, index as u64 * 11 + 5);
            ledger.observe_total(*kind, index as u64 * 11 + 9);
        }
        let snapshot = ledger.snapshot();
        for (index, kind) in kinds.iter().enumerate() {
            let expected = (index as u64 + 1) * 7 - if index % 2 == 0 { 3 } else { 0 } + 4;
            assert_eq!(
                snapshot.closing.get(*kind),
                expected,
                "closing = opening + added - deleted must hold for {kind:?}"
            );
            assert_eq!(snapshot.added.get(*kind), (index as u64 + 1) * 7 + 4);
            assert_eq!(snapshot.deleted.get(*kind), if index % 2 == 0 { 3 } else { 0 });
        }
        assert!(snapshot.identity_ok);
        assert!(!snapshot.overflow_or_underflow);
    }

    /// G5 接线口径：损耗/保护事件计数（EtwEventsLost / CapacityGuardDropped）是
    /// 外部累计计数器的区间增量，不属于资产增删平衡式（deleted 恒为 0，
    /// 对这两类恒等式退化为 closing = added 且机械闭合）。
    #[test]
    fn run_ledger_loss_counters_record_deltas_only_and_close_identity() {
        let mut ledger = RunLedger::new("loss-kinds");
        // 首次采样只建基线，不产生虚假增量。
        ledger.observe_total(RunStatKind::EtwEventsLost, 0);
        ledger.observe_total(RunStatKind::CapacityGuardDropped, 0);
        ledger.observe_total(RunStatKind::CapacityGuardDroppedReserve, 0);
        let snapshot = ledger.snapshot();
        assert_eq!(snapshot.added.etw_events_lost, 0);
        assert_eq!(snapshot.added.capacity_guard_dropped, 0);
        assert_eq!(snapshot.added.capacity_guard_dropped_reserve, 0);
        // 累计计数器增长后：只累计真实区间增量。
        ledger.observe_total(RunStatKind::EtwEventsLost, 6);
        ledger.observe_total(RunStatKind::CapacityGuardDropped, 3);
        ledger.observe_total(RunStatKind::CapacityGuardDroppedReserve, 1);
        // 同一累计值重复采样：不重复计数。
        ledger.observe_total(RunStatKind::EtwEventsLost, 6);
        ledger.observe_total(RunStatKind::CapacityGuardDropped, 3);
        ledger.observe_total(RunStatKind::CapacityGuardDroppedReserve, 1);
        let snapshot = ledger.snapshot();
        assert_eq!(snapshot.added.etw_events_lost, 6);
        assert_eq!(snapshot.added.capacity_guard_dropped, 3);
        assert_eq!(snapshot.added.capacity_guard_dropped_reserve, 1);
        assert_eq!(snapshot.deleted.etw_events_lost, 0);
        assert_eq!(snapshot.deleted.capacity_guard_dropped, 0);
        assert_eq!(snapshot.deleted.capacity_guard_dropped_reserve, 0);
        assert_eq!(snapshot.closing.etw_events_lost, 6);
        assert_eq!(snapshot.closing.capacity_guard_dropped, 3);
        assert_eq!(snapshot.closing.capacity_guard_dropped_reserve, 1);
        assert!(snapshot.identity_ok);
        // 重启边界：账本清零，新 run 从新基线开始。
        ledger.restart("loss-kinds-2", RunCounters::default());
        let snapshot = ledger.snapshot();
        assert_eq!(snapshot.run_id, "loss-kinds-2");
        assert_eq!(snapshot.added.etw_events_lost, 0);
        assert_eq!(snapshot.added.capacity_guard_dropped, 0);
        assert_eq!(snapshot.closing.etw_events_lost, 0);
        assert!(snapshot.identity_ok);
    }
}