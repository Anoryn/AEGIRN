//! M4-F 对比取证：同一台机器、同一份"每事件 200 µs 落盘成本"下，
//! 对比阶段 3 / M3 的共享队列与 M4 的隔离队列 + 批量调度。
//!
//! 两个场景使用**相同的下游成本模型**（每事件 200 µs），因此差异只来自队列拓扑，
//! 不是"新链路不做功"。所有数字均为本机实测，不接受外部输入、不写文件。
//!
//! 运行：`cargo run -p aegirn-event-pipeline --example m4_isolation_probe`

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use aegirn_app_common::{DeviceId, AEGIRNResult};
use aegirn_event_model::{ConsumeOutcome, EventSink, EventType, Severity, UnifiedEvent};
use aegirn_event_pipeline::{
    BatchEventSink, BatchPersistOutcome, CollectorLane, EventPreprocessor, IsolatedPipeline,
    IsolationConfig, PipelineConfig, PipelineManager, SchedulerMetrics, StagedBatch,
};

const FILE_BURST: usize = 20_000;
const SIDE_EVENTS: usize = 200;
/// 与 M4 默认 file lane 容量一致，用于和共享队列做等容量对照。
const M4_FILE_LANE: usize = 32_768;
const PER_EVENT_COST: Duration = Duration::from_micros(200);

/// 进程自身资源占用的实测值（Windows）。其他平台返回 `None`，报告中如实标注。
#[cfg(windows)]
mod usage {
    use std::time::Duration;

    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

    fn ticks(file_time: FILETIME) -> u64 {
        ((file_time.dwHighDateTime as u64) << 32) | file_time.dwLowDateTime as u64
    }

    /// 用户态 + 内核态 CPU 时间累计值。
    pub fn cpu_time() -> Option<Duration> {
        unsafe {
            let mut creation = std::mem::zeroed();
            let mut exit = std::mem::zeroed();
            let mut kernel = std::mem::zeroed();
            let mut user = std::mem::zeroed();
            let ok = GetProcessTimes(
                GetCurrentProcess(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            );
            if ok == 0 {
                return None;
            }
            // FILETIME 单位 100 ns。
            Some(Duration::from_nanos((ticks(kernel) + ticks(user)) * 100))
        }
    }

    /// 进程峰值工作集（字节）。单调不减，因此单独进程运行才可归因到场景。
    pub fn peak_working_set() -> Option<u64> {
        unsafe {
            let mut counters: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
            counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
            let ok = GetProcessMemoryInfo(
                GetCurrentProcess(),
                &mut counters,
                std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            );
            if ok == 0 {
                return None;
            }
            Some(counters.PeakWorkingSetSize as u64)
        }
    }
}

#[cfg(not(windows))]
mod usage {
    use std::time::Duration;

    pub fn cpu_time() -> Option<Duration> {
        None
    }
    pub fn peak_working_set() -> Option<u64> {
        None
    }
}

fn report_usage(label: &str, cpu_before: Option<Duration>) {
    let cpu = match (cpu_before, usage::cpu_time()) {
        (Some(before), Some(after)) => format!("{} ms", after.saturating_sub(before).as_millis()),
        _ => "n/a".to_string(),
    };
    let peak = usage::peak_working_set()
        .map(|bytes| format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0)))
        .unwrap_or_else(|| "n/a".to_string());
    println!("  {label}: cpu={cpu} peak_working_set={peak}");
}

fn event(kind: EventType, source: &str, seq: u64) -> UnifiedEvent {
    let mut event = UnifiedEvent::new(
        DeviceId::new(),
        kind,
        Utc::now(),
        source,
        Severity::Info,
        serde_json::json!({ "seq": seq }),
    );
    event.dedup_key = Some(format!("probe:{source}:{seq}"));
    event
}

// ---------- 场景 A：M3 共享队列（单一 100k 队列 + 4 消费者，逐事件持久化） ----------

struct SlowSink {
    consumed: Arc<AtomicU64>,
}

#[async_trait]
impl EventSink for SlowSink {
    async fn consume(&self, _event: UnifiedEvent) -> AEGIRNResult<ConsumeOutcome> {
        tokio::time::sleep(PER_EVENT_COST).await;
        self.consumed.fetch_add(1, Ordering::Relaxed);
        Ok(ConsumeOutcome::Success)
    }

    fn name(&self) -> &'static str {
        "slow-sink"
    }
}

/// 共享队列场景（M3 拓扑）。`capacity` 可调，用于把"缓冲变大了"与"隔离生效了"分开。
async fn scenario_shared(
    capacity: usize,
    file_burst: usize,
    side_events: usize,
    label: &str,
    tag: &str,
) {
    let cpu_before = usage::cpu_time();
    let consumed = Arc::new(AtomicU64::new(0));
    let sink = Arc::new(SlowSink {
        consumed: consumed.clone(),
    });
    let config = PipelineConfig {
        queue_capacity: capacity,
        consumer_count: 4,
        ..Default::default()
    };
    let mut manager = PipelineManager::new(config, sink).unwrap();
    let producer = manager.start().await.unwrap().producer;

    let started = Instant::now();
    let mut file_accepted = 0u64;
    let mut file_dropped = 0u64;
    for seq in 0..file_burst as u64 {
        if producer
            .send(event(EventType::File, "m3.file", seq))
            .await
            .is_accepted()
        {
            file_accepted += 1;
        } else {
            file_dropped += 1;
        }
    }
    // 洪峰尚未排空时，其他采集器投递自己的事件（模拟 M2/M3 并发）。
    let mut side = [0u64; 3];
    let mut side_dropped = [0u64; 3];
    let kinds = [EventType::Process, EventType::Network, EventType::Dns];
    for (index, kind) in kinds.iter().enumerate() {
        for seq in 0..side_events as u64 {
            if producer
                .send(event(*kind, "m3.side", seq))
                .await
                .is_accepted()
            {
                side[index] += 1;
            } else {
                side_dropped[index] += 1;
            }
        }
    }
    let elapsed = started.elapsed();
    let health = manager.health();
    println!("{label}");
    println!("  file sent={file_burst} accepted={file_accepted} dropped={file_dropped}");
    println!(
        "  process accepted={}/{}  network accepted={}/{}  dns accepted={}/{}",
        side[0], side_events, side[1], side_events, side[2], side_events
    );
    println!(
        "  side events dropped: process={} network={} dns={}",
        side_dropped[0], side_dropped[1], side_dropped[2]
    );
    println!(
        "  queue peak={} capacity={} watermark={} dropped={} elapsed_ms={} consumed={}",
        health.queue_len,
        health.queue_capacity,
        health.watermark,
        health.dropped,
        elapsed.as_millis(),
        consumed.load(Ordering::Relaxed)
    );
    report_usage(&format!("scenario {tag} usage"), cpu_before);
    let _ = manager.shutdown().await;
}

// ---------- 场景 B：M4 隔离队列 + 批量调度（同样的每事件成本） ----------

struct SlowBatchSink {
    persisted: Arc<AtomicU64>,
    batches: Arc<AtomicU64>,
}

#[async_trait]
impl BatchEventSink for SlowBatchSink {
    async fn stage(&self, events: &[UnifiedEvent]) -> AEGIRNResult<StagedBatch> {
        let n = events.len() as u64;
        Ok(StagedBatch {
            first_sequence: 1,
            last_sequence: n,
            events: events.len(),
        })
    }

    async fn commit(
        &self,
        staged: &StagedBatch,
        _events: &[UnifiedEvent],
    ) -> AEGIRNResult<BatchPersistOutcome> {
        // 与场景 A 同口径：每个事件 200 µs 的落盘成本。
        tokio::time::sleep(PER_EVENT_COST * staged.events as u32).await;
        self.persisted
            .fetch_add(staged.events as u64, Ordering::Relaxed);
        self.batches.fetch_add(1, Ordering::Relaxed);
        Ok(BatchPersistOutcome {
            persisted: staged.events as u64,
            duplicates: 0,
            quarantined: 0,
        })
    }

    fn name(&self) -> &'static str {
        "slow-batch-sink"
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

async fn scenario_isolated(file_burst: usize, side_events: usize, label: &str, tag: &str) {
    let cpu_before = usage::cpu_time();
    let capacity_bytes: usize = IsolationConfig::default().total_capacity();
    let persisted = Arc::new(AtomicU64::new(0));
    let batches = Arc::new(AtomicU64::new(0));
    let sink = Arc::new(SlowBatchSink {
        persisted: persisted.clone(),
        batches: batches.clone(),
    });
    let mut config = IsolationConfig::default();
    // 压力场景下缩短批次间隔，避免探针本身耗时过长；容量保持默认。
    config.scheduler.max_wait_ms = 20;
    let mut pipeline = IsolatedPipeline::with_backpressure(
        config,
        Default::default(),
        Arc::new(PassThrough),
        sink,
    )
    .unwrap();
    pipeline.start().unwrap();

    let started = Instant::now();
    let file = pipeline.producer(CollectorLane::File);
    let mut file_accepted = 0u64;
    let mut file_dropped = 0u64;
    for seq in 0..file_burst as u64 {
        if file
            .send(event(EventType::File, "m4.file", seq))
            .await
            .is_accepted()
        {
            file_accepted += 1;
        } else {
            file_dropped += 1;
        }
    }

    let kinds = [
        (CollectorLane::Process, EventType::Process),
        (CollectorLane::Network, EventType::Network),
        (CollectorLane::Dns, EventType::Dns),
    ];
    let mut side = [0u64; 3];
    let mut side_dropped = [0u64; 3];
    for (index, (lane, kind)) in kinds.iter().enumerate() {
        let producer = pipeline.producer(*lane);
        for seq in 0..side_events as u64 {
            if producer
                .send(event(*kind, "m4.side", seq))
                .await
                .is_accepted()
            {
                side[index] += 1;
            } else {
                side_dropped[index] += 1;
            }
        }
    }
    let send_elapsed = started.elapsed();
    pipeline.shutdown().await.unwrap();
    let metrics: SchedulerMetrics = pipeline.metrics().expect("scheduler metrics");
    let health = pipeline.health();
    println!("\n{label}");
    println!("  total lane capacity={capacity_bytes} events");
    println!("  file sent={file_burst} accepted={file_accepted} dropped={file_dropped}");
    println!(
        "  process accepted={}/{}  network accepted={}/{}  dns accepted={}/{}",
        side[0], side_events, side[1], side_events, side[2], side_events
    );
    println!(
        "  side events dropped: process={} network={} dns={}",
        side_dropped[0], side_dropped[1], side_dropped[2]
    );
    let peak = health
        .lanes
        .iter()
        .map(|lane| format!("{}={}/{}", lane.lane, lane.depth, lane.capacity))
        .collect::<Vec<_>>()
        .join(" ");
    println!("  lane depth after drain: {peak}");
    println!(
        "  send_elapsed_ms={} persisted={} batches={} avg_batch={:.1} pending={}",
        send_elapsed.as_millis(),
        metrics.events_persisted,
        metrics.batches,
        metrics.average_batch_size.unwrap_or(0.0),
        metrics.pending_batches
    );
    let wait = metrics.batch_wait.as_ref().map(|w| (w.p50_us, w.p99_us));
    let persist = metrics
        .persist_latency
        .as_ref()
        .map(|p| (p.p50_us, p.p99_us));
    println!("  scheduler_wait p50/p99={wait:?} us  persist_latency p50/p99={persist:?} us");
    println!(
        "  per-lane persist: {}",
        metrics
            .lanes
            .iter()
            .map(|lane| format!(
                "{}={}{}",
                lane.lane,
                lane.persisted,
                lane.persist_latency
                    .as_ref()
                    .map(|l| format!("(p99 {}us)", l.p99_us))
                    .unwrap_or_default()
            ))
            .collect::<Vec<_>>()
            .join(" ")
    );
    println!(
        "  declared batches={} (from sink)",
        batches.load(Ordering::Relaxed)
    );
    report_usage(&format!("scenario {tag} usage"), cpu_before);
}

#[tokio::main]
async fn main() {
    // 场景可用参数单独运行，使峰值工作集与 CPU 时间可归因到单个场景。
    let only = std::env::args().nth(1).unwrap_or_else(|| "all".to_string());
    println!("M4-F isolation comparison (per-event sink cost = 200us, matches M3 probe)");
    let m4_total = IsolationConfig::default().total_capacity();
    match only.as_str() {
        "all" => {
            scenario_shared(
                10_000,
                FILE_BURST,
                SIDE_EVENTS,
                "scenario A: shared queue, capacity=10000 (M3 default topology)",
                "A",
            )
            .await;
            scenario_shared(
                m4_total,
                FILE_BURST,
                SIDE_EVENTS,
                &format!("scenario C: shared queue, capacity={m4_total} (same total buffer as M4, isolation disabled)"),
                "C",
            )
            .await;
            scenario_shared(
                M4_FILE_LANE,
                40_000,
                SIDE_EVENTS,
                "scenario D: shared queue, capacity=32768 (= M4 file lane), 40000-event flood",
                "D",
            )
            .await;
            scenario_isolated(
                FILE_BURST,
                SIDE_EVENTS,
                "scenario B: isolated lanes + batched scheduler (M4)",
                "B",
            )
            .await;
            scenario_isolated(
                40_000,
                SIDE_EVENTS,
                "scenario E: isolated lanes, 40000-event file flood (counterpart of D)",
                "E",
            )
            .await;
        }
        "a" => {
            scenario_shared(
                10_000,
                FILE_BURST,
                SIDE_EVENTS,
                "scenario A: shared queue, capacity=10000 (M3 default topology)",
                "A",
            )
            .await
        }
        "c" => {
            scenario_shared(
                m4_total,
                FILE_BURST,
                SIDE_EVENTS,
                &format!("scenario C: shared queue, capacity={m4_total} (same total buffer as M4, isolation disabled)"),
                "C",
            )
            .await
        }
        "d" => {
            scenario_shared(
                M4_FILE_LANE,
                40_000,
                SIDE_EVENTS,
                "scenario D: shared queue, capacity=32768 (= M4 file lane), 40000-event flood",
                "D",
            )
            .await
        }
        "b" => {
            scenario_isolated(
                FILE_BURST,
                SIDE_EVENTS,
                "scenario B: isolated lanes + batched scheduler (M4)",
                "B",
            )
            .await
        }
        "e" => {
            scenario_isolated(
                40_000,
                SIDE_EVENTS,
                "scenario E: isolated lanes, 40000-event file flood (counterpart of D)",
                "E",
            )
            .await
        }
        other => {
            eprintln!("usage: m4_isolation_probe [all|a|b|c|d|e], got {other}");
            std::process::exit(2);
        }
    }
    println!("\nnote: every scenario pays the same per-event cost; A/C differ from B only in queue topology and buffer size.");
}
