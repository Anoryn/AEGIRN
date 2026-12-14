//! 阶段 3 / M4-H-D「持续压力浸泡」合成事件探针（独立可运行，内存 sink，不依赖 MySQL）。
//!
//! ## 这是什么 / 不是什么
//! - **是**：在隔离 pipeline（四 lane + 批量调度）上，用合成 `UnifiedEvent` 持续施压，
//!   按阶段分别统计「采集 / Lane 入队 / 调度等待 / WAL / MySQL / WAL 恢复」；
//!   可命令行控制运行时长与每秒事件数，Fiel lane 叠加周期性突发洪峰。
//! - **不是**：真实 ETW 采集、真实 WAL 落盘、真实 MySQL 持久化、真实服务重启。
//!   合成事件没有采集阶段，内存 sink 不经过 WAL/MySQL，因此这些阶段一律显式标注
//!   N/A / 未参与 / 未执行，绝不把 Lane 丢弃冒充 `pipeline_dropped` 或 WAL 故障。
//!
//! ## 运行
//! ```text
//! cargo build -p aegirn-event-pipeline --example m4h_soak_probe
//! cargo run   -p aegirn-event-pipeline --example m4h_soak_probe -- \
//!     --duration-secs 15 --rate 200 --burst-count 12000 --burst-interval-secs 5
//! ```
//! 参数：`--duration-secs N`（产出窗口秒数，默认 15）、`--rate N`（每 lane 每秒事件数，默认 200）、
//! `--burst-count N`（每次 File 洪峰额外事件数，默认 12000）、`--burst-interval-secs N`（默认 5）、
//! `--per-event-us N`（内存 sink 模拟下游成本，默认 200µs；用于制造可测背压）、
//! `--no-lifecycle`（跳过探针级 lifecycle 验证）。
//!
//! 本程序不写文件、不连数据库、不碰任何外部进程；正常退出后无残留。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use aegirn_app_common::{DeviceId, AEGIRNResult};
use aegirn_event_model::{EventType, Severity, UnifiedEvent};
use aegirn_event_pipeline::backpressure::DropReason;
use aegirn_event_pipeline::{
    BatchEventSink, BatchPersistOutcome, CollectorLane, EventPreprocessor, IsolatedPipeline,
    IsolationConfig, LaneConfig, LaneProducer, PipelineView, QueueFullPolicy, SchedulerConfig,
    SchedulerMetrics, StagedBatch,
};

// ---------------------------------------------------------------------------
// 命令行参数
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Args {
    duration_secs: u64,
    rate: u64,
    burst_count: u64,
    burst_interval_secs: u64,
    per_event_us: u64,
    lifecycle: bool,
}

fn arg_value(name: &str) -> Option<String> {
    let mut it = std::env::args();
    while let Some(a) = it.next() {
        if a == name {
            return it.next();
        }
    }
    None
}

fn parse_args() -> Args {
    let num = |name: &str, default: u64| -> u64 {
        match arg_value(name) {
            None => default,
            Some(v) => match v.parse::<u64>() {
                Ok(n) => n,
                Err(_) => {
                    eprintln!("invalid {name}: {v}");
                    std::process::exit(2);
                }
            },
        }
    };
    let args = Args {
        duration_secs: num("--duration-secs", 15),
        rate: num("--rate", 200),
        burst_count: num("--burst-count", 12_000),
        burst_interval_secs: num("--burst-interval-secs", 5),
        per_event_us: num("--per-event-us", 200),
        lifecycle: !std::env::args().any(|a| a == "--no-lifecycle"),
    };
    if args.duration_secs == 0 || args.rate == 0 {
        eprintln!("--duration-secs and --rate must be > 0");
        std::process::exit(2);
    }
    args
}

// ---------------------------------------------------------------------------
// 进程自身资源占用（Windows 实测；其他平台如实返回 None）
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod usage {
    use std::time::Duration;
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

    fn ticks(ft: FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64
    }

    pub fn cpu_time() -> Option<Duration> {
        unsafe {
            let mut creation = std::mem::zeroed();
            let mut exit = std::mem::zeroed();
            let mut kernel = std::mem::zeroed();
            let mut user = std::mem::zeroed();
            if GetProcessTimes(
                GetCurrentProcess(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            ) == 0
            {
                return None;
            }
            Some(Duration::from_nanos((ticks(kernel) + ticks(user)) * 100))
        }
    }

    pub fn peak_working_set_bytes() -> Option<u64> {
        unsafe {
            let mut c: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
            c.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
            if GetProcessMemoryInfo(
                GetCurrentProcess(),
                &mut c,
                std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ) == 0
            {
                return None;
            }
            Some(c.PeakWorkingSetSize as u64)
        }
    }
}

#[cfg(not(windows))]
mod usage {
    use std::time::Duration;
    pub fn cpu_time() -> Option<Duration> {
        None
    }
    pub fn peak_working_set_bytes() -> Option<u64> {
        None
    }
}

// ---------------------------------------------------------------------------
// 合成事件与内存 sink
// ---------------------------------------------------------------------------

fn synth_event(lane: CollectorLane, seq: u64) -> UnifiedEvent {
    let kind = match lane {
        CollectorLane::Process => EventType::Process,
        CollectorLane::File => EventType::File,
        CollectorLane::Network => EventType::Network,
        CollectorLane::Dns => EventType::Dns,
    };
    let source = match lane {
        CollectorLane::Process => "m4h.soak.process",
        CollectorLane::File => "m4h.soak.file",
        CollectorLane::Network => "m4h.soak.network",
        CollectorLane::Dns => "m4h.soak.dns",
    };
    let mut event = UnifiedEvent::new(
        DeviceId::new(),
        kind,
        Utc::now(),
        source,
        Severity::Info,
        serde_json::json!({ "seq": seq, "synthetic": true }),
    );
    event.dedup_key = Some(format!("m4h:{source}:{seq}"));
    event
}

struct MemorySink {
    persisted: Arc<AtomicU64>,
    batches: Arc<AtomicU64>,
    per_event_cost: Duration,
}

#[async_trait]
impl BatchEventSink for MemorySink {
    async fn stage(&self, events: &[UnifiedEvent]) -> AEGIRNResult<StagedBatch> {
        Ok(StagedBatch {
            first_sequence: 1,
            last_sequence: events.len() as u64,
            events: events.len(),
        })
    }

    async fn commit(
        &self,
        staged: &StagedBatch,
        _events: &[UnifiedEvent],
    ) -> AEGIRNResult<BatchPersistOutcome> {
        // 合成下游成本：只用于形成可测背压，不是真实 WAL/MySQL 写入耗时。
        if !self.per_event_cost.is_zero() {
            tokio::time::sleep(self.per_event_cost * staged.events as u32).await;
        }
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
        "m4h-memory-sink"
    }
}

struct PassThrough;

#[async_trait]
impl EventPreprocessor for PassThrough {
    async fn prepare(&self, event: UnifiedEvent) -> AEGIRNResult<Option<UnifiedEvent>> {
        Ok(Some(event))
    }
    fn name(&self) -> &'static str {
        "m4h-pass-through"
    }
}

// ---------------------------------------------------------------------------
// 逐 lane 投递统计（产生 / 成功入队 / 丢弃原因 / 保护失败 / 关闭）
// ---------------------------------------------------------------------------

#[derive(Default)]
struct LaneStats {
    produced: AtomicU64,
    accepted: AtomicU64,
    dropped_warning: AtomicU64,
    dropped_high: AtomicU64,
    dropped_queue_full_unprotected: AtomicU64,
    protection_failed: AtomicU64,
    closed: AtomicU64,
}

impl LaneStats {
    fn record(&self, outcome: aegirn_event_pipeline::backpressure::SendOutcome) {
        use aegirn_event_pipeline::backpressure::SendOutcome;
        match outcome {
            SendOutcome::Accepted => {
                self.accepted.fetch_add(1, Ordering::Relaxed);
            }
            SendOutcome::Dropped { reason } => match reason {
                DropReason::BackpressureWarning => {
                    self.dropped_warning.fetch_add(1, Ordering::Relaxed);
                }
                DropReason::BackpressureHigh => {
                    self.dropped_high.fetch_add(1, Ordering::Relaxed);
                }
                DropReason::QueueFullUnprotected => {
                    self.dropped_queue_full_unprotected
                        .fetch_add(1, Ordering::Relaxed);
                }
            },
            SendOutcome::ProtectionFailed => {
                self.protection_failed.fetch_add(1, Ordering::Relaxed);
            }
            SendOutcome::Closed => {
                self.closed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn dropped(&self) -> u64 {
        self.dropped_warning.load(Ordering::Relaxed)
            + self.dropped_high.load(Ordering::Relaxed)
            + self.dropped_queue_full_unprotected.load(Ordering::Relaxed)
    }
}

async fn lane_worker(
    lane: CollectorLane,
    producer: LaneProducer,
    stats: Arc<LaneStats>,
    deadline: Instant,
    rate: u64,
    burst_count: u64,
    burst_interval: Duration,
) {
    let tick = Duration::from_millis(100);
    let per_tick = std::cmp::max(1, (rate as f64 * tick.as_secs_f64()).round() as u64);
    let mut timer = tokio::time::interval(tick);
    let mut seq = 0u64;
    let mut next_burst = Instant::now() + burst_interval;

    loop {
        let _ = timer.tick().await;
        if Instant::now() >= deadline {
            break;
        }
        for _ in 0..per_tick {
            if Instant::now() >= deadline {
                break;
            }
            stats.produced.fetch_add(1, Ordering::Relaxed);
            let outcome = producer.send(synth_event(lane, seq)).await;
            seq += 1;
            stats.record(outcome);
        }
        // File lane 周期性洪峰：在常规负载之上额外无节流投递，制造 Lane 入队丢弃。
        if lane == CollectorLane::File && burst_count > 0 && Instant::now() >= next_burst {
            for _ in 0..burst_count {
                if Instant::now() >= deadline {
                    break;
                }
                stats.produced.fetch_add(1, Ordering::Relaxed);
                let outcome = producer.send(synth_event(lane, seq)).await;
                seq += 1;
                stats.record(outcome);
            }
            next_burst = Instant::now() + burst_interval;
        }
    }
}

// ---------------------------------------------------------------------------
// 周期采样（无锁 view）：Lane 深度趋势、峰值、调度等待分位数
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
struct Sample {
    t_sec: f64,
    depths: [usize; 4],
    persisted: u64,
    batches: u64,
    wait_p50_us: u64,
    wait_p99_us: u64,
}

async fn monitor(
    view: PipelineView,
    started: Instant,
    deadline: Instant,
    samples: Arc<Mutex<Vec<Sample>>>,
    peak: Arc<Mutex<[usize; 4]>>,
) {
    let mut timer = tokio::time::interval(Duration::from_millis(500));
    let mut tick = 0u64;
    loop {
        let _ = timer.tick().await;
        let health = view.health();
        let mut depths = [0usize; 4];
        for lane in CollectorLane::ALL {
            depths[lane.index()] = health.lane(lane).map(|h| h.depth).unwrap_or(0);
        }
        {
            let mut p = peak.lock().expect("peak lock");
            for i in 0..4 {
                if depths[i] > p[i] {
                    p[i] = depths[i];
                }
            }
        }
        let metrics: Option<SchedulerMetrics> = view.metrics();
        let (persisted, batches, w50, w99) = match &metrics {
            Some(m) => (
                m.events_persisted,
                m.batches,
                m.batch_wait.as_ref().map(|w| w.p50_us).unwrap_or(0),
                m.batch_wait.as_ref().map(|w| w.p99_us).unwrap_or(0),
            ),
            None => (0, 0, 0, 0),
        };
        let sample = Sample {
            t_sec: started.elapsed().as_secs_f64(),
            depths,
            persisted,
            batches,
            wait_p50_us: w50,
            wait_p99_us: w99,
        };
        samples.lock().expect("samples lock").push(sample);
        tick += 1;
        // 每 10 秒打印一次存活信号；长窗口日志保持可读。
        if tick % 20 == 0 {
            println!(
                "[progress] t={:.1}s depths(P/F/N/D)={}/{}/{}/{} persisted={} batches={} wait_p50/p99={}/{}us",
                sample.t_sec,
                depths[0],
                depths[1],
                depths[2],
                depths[3],
                persisted,
                batches,
                w50,
                w99
            );
        }
        if Instant::now() >= deadline {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// 配置与输出辅助
// ---------------------------------------------------------------------------

fn probe_config() -> IsolationConfig {
    IsolationConfig {
        // 有界小容量：让洪峰在浸泡窗口内产生可测入队丢弃（合成压力口径）。
        process: LaneConfig {
            capacity: 4_096,
            weight: 3,
        },
        file: LaneConfig {
            capacity: 8_192,
            weight: 2,
        },
        network: LaneConfig {
            capacity: 4_096,
            weight: 3,
        },
        dns: LaneConfig {
            capacity: 2_048,
            weight: 2,
        },
        scheduler: SchedulerConfig {
            batch_size: 500,
            max_wait_ms: 50,
            quantum: 64,
            retry_backoff_ms: 10,
            max_retry_backoff_ms: 20,
            shutdown_timeout_ms: 30_000,
        },
        // M4 调度语义测试：关闭检测，保持批次/序号断言与既有口径一致。
        detection: aegirn_event_pipeline::isolation::DetectionConfig {
            enabled: false,
            ..Default::default()
        },
        // 浸泡探针只压调度/吞吐：行为关联会引入额外状态与告警，会改变批次构成，
        // 因此显式关闭（字段缺失曾导致本 example 编译失败）。
        behavior: aegirn_event_pipeline::isolation::BehaviorStageConfig {
            enabled: false,
            ..Default::default()
        },
    }
}

fn fmt_latency(snapshot: Option<&aegirn_app_common::metrics::LatencySnapshot>) -> String {
    match snapshot {
        Some(l) => format!(
            "n={} p50={}us p95={}us p99={}us max={}us",
            l.count, l.p50_us, l.p95_us, l.p99_us, l.max_us
        ),
        None => "未测量".to_string(),
    }
}

fn policy_label() -> String {
    format!("{:?}", QueueFullPolicy::Reject)
}

// ---------------------------------------------------------------------------
// 主流程
// ---------------------------------------------------------------------------

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let args = parse_args();
    let started = Instant::now();
    let cpu_before = usage::cpu_time();

    println!("=== M4-H-D 合成事件浸泡探针（内存 sink；非真实 ETW/WAL/MySQL）===");
    println!(
        "params: duration_secs={} rate_per_lane={}/s burst_count={} burst_interval_secs={} per_event_cost_us={}",
        args.duration_secs,
        args.rate,
        args.burst_count,
        args.burst_interval_secs,
        args.per_event_us
    );
    println!(
        "queue_policy={} (LaneProducer::send 固定使用 Reject；丢弃原因逐条审计)",
        policy_label()
    );
    println!("stages: 采集=N/A(合成事件无采集阶段) | WAL=未参与(内存sink) | MySQL=未参与(内存sink) | WAL恢复=未执行");
    println!("external processes/services: NOT touched; no files written by this probe");

    let config = probe_config();
    let persisted = Arc::new(AtomicU64::new(0));
    let batches = Arc::new(AtomicU64::new(0));
    let sink = Arc::new(MemorySink {
        persisted: persisted.clone(),
        batches: batches.clone(),
        per_event_cost: Duration::from_micros(args.per_event_us),
    });
    let mut pipeline = IsolatedPipeline::with_backpressure(
        config,
        Default::default(),
        Arc::new(PassThrough),
        sink,
    )
    .expect("isolated pipeline init");
    pipeline.start().expect("pipeline start");
    let view = pipeline.view();

    let stats: [Arc<LaneStats>; 4] = std::array::from_fn(|_| Arc::new(LaneStats::default()));
    let deadline = started + Duration::from_secs(args.duration_secs);
    let samples = Arc::new(Mutex::new(Vec::<Sample>::new()));
    let peak = Arc::new(Mutex::new([0usize; 4]));

    let mut workers = Vec::new();
    for lane in CollectorLane::ALL {
        let producer = pipeline.producer(lane);
        let st = stats[lane.index()].clone();
        let d = deadline;
        let b = args.burst_count;
        let bi = Duration::from_secs(args.burst_interval_secs);
        let r = args.rate;
        workers.push(tokio::spawn(async move {
            lane_worker(lane, producer, st, d, r, b, bi).await;
        }));
    }
    let mon = {
        let v = view.clone();
        let s = samples.clone();
        let p = peak.clone();
        tokio::spawn(async move { monitor(v, started, deadline, s, p).await })
    };

    for w in workers {
        let _ = w.await;
    }
    let _ = mon.await;
    let produce_elapsed = started.elapsed();

    let shutdown_started = Instant::now();
    pipeline.shutdown().await.expect("graceful shutdown");
    let shutdown_elapsed = shutdown_started.elapsed();
    let total_elapsed = started.elapsed();

    let final_metrics = pipeline.metrics().expect("final scheduler metrics");
    let final_health = pipeline.health();
    let samples = samples.lock().expect("samples lock");
    let peak = peak.lock().expect("peak lock");

    println!("\n--- 1. 运行窗口 ---");
    println!(
        "produce_window_secs={:.3} shutdown_drain_secs={:.3} total_secs={:.3} (目标 {}s)",
        produce_elapsed.as_secs_f64(),
        shutdown_elapsed.as_secs_f64(),
        total_elapsed.as_secs_f64(),
        args.duration_secs
    );

    println!("\n--- 2. 四类事件产生 / 成功入队 / 丢弃（逐类，不混为 pipeline_dropped）---");
    let mut total_produced = 0u64;
    let mut total_accepted = 0u64;
    let mut total_dropped = 0u64;
    for lane in CollectorLane::ALL {
        let s = &stats[lane.index()];
        let produced = s.produced.load(Ordering::Relaxed);
        let accepted = s.accepted.load(Ordering::Relaxed);
        let dropped = s.dropped();
        total_produced += produced;
        total_accepted += accepted;
        total_dropped += dropped;
        let h = final_health.lane(lane);
        println!(
            "  {}: produced={} accepted={} dropped={} [warning={} high={} queue_full_unprotected={} protection_failed={} closed={}] lane_received={} lane_enqueued={} lane_dropped={} lane_watermark={}",
            lane.as_str(),
            produced,
            accepted,
            dropped,
            s.dropped_warning.load(Ordering::Relaxed),
            s.dropped_high.load(Ordering::Relaxed),
            s.dropped_queue_full_unprotected.load(Ordering::Relaxed),
            s.protection_failed.load(Ordering::Relaxed),
            s.closed.load(Ordering::Relaxed),
            h.map(|x| x.received).unwrap_or(0),
            h.map(|x| x.enqueued).unwrap_or(0),
            h.map(|x| x.dropped).unwrap_or(0),
            h.map(|x| x.watermark.as_str()).unwrap_or("n/a")
        );
    }
    println!(
        "  TOTAL: produced={} accepted={} dropped={} (accepted+dropped+protection_failed+closed 应等于 produced)",
        total_produced, total_accepted, total_dropped
    );

    println!("\n--- 3. Lane 当前与峰值深度 ---");
    for lane in CollectorLane::ALL {
        let h = final_health.lane(lane);
        println!(
            "  {}: current_depth={} peak_depth={} capacity={} utilization_pct={:.2}",
            lane.as_str(),
            h.map(|x| x.depth).unwrap_or(0),
            peak[lane.index()],
            h.map(|x| x.capacity).unwrap_or(0),
            h.map(|x| x.utilization_pct).unwrap_or(0.0)
        );
    }
    println!(
        "  total_current={} total_peak_sum={} total_capacity={}",
        final_health.total_depth,
        peak.iter().sum::<usize>(),
        final_health.total_capacity
    );

    println!("\n--- 4. 分阶段丢失与等待（不得混为一个 pipeline_dropped）---");
    println!("  采集阶段丢失: N/A（合成事件无采集阶段；无 ETW lost count）");
    println!(
        "  Lane 入队丢弃: total={} policy={} reasons: backpressure_warning={} backpressure_high={} queue_full_unprotected={}（按 lane 见第 2 节）",
        total_dropped,
        policy_label(),
        stats.iter().map(|s| s.dropped_warning.load(Ordering::Relaxed)).sum::<u64>(),
        stats.iter().map(|s| s.dropped_high.load(Ordering::Relaxed)).sum::<u64>(),
        stats.iter().map(|s| s.dropped_queue_full_unprotected.load(Ordering::Relaxed)).sum::<u64>()
    );
    println!(
        "  调度阶段等待: batch_wait={} ; 各 lane 从入队到提交延迟见下",
        fmt_latency(final_metrics.batch_wait.as_ref())
    );
    println!("  WAL 写入: 未参与（内存 sink，无 WAL 目录，无 WAL 写入量/Ack 数据）");
    println!("  MySQL 持久化: 未参与（内存 sink，无 MySQL 批次耗时/失败/重试）");
    println!("  WAL 恢复重放: 未执行（本轮未做崩溃/恢复用例）");

    println!("\n--- 5. 调度器 / 吞吐 / 等待分位数 ---");
    let wall = total_elapsed.as_secs_f64();
    println!(
        "  scheduler: running={} batches={} picked={} staged={} persisted={} filtered={} quarantined={} persist_failures={} pending_batches={} avg_batch={:.2}",
        final_metrics.running,
        final_metrics.batches,
        final_metrics.events_picked,
        final_metrics.events_staged,
        final_metrics.events_persisted,
        final_metrics.events_filtered,
        final_metrics.events_quarantined,
        final_metrics.persist_failures,
        final_metrics.pending_batches,
        final_metrics.average_batch_size.unwrap_or(0.0)
    );
    println!(
        "  throughput: produced={:.1}/s accepted={:.1}/s persisted(scheduler)={:.1}/s (按 total_secs={:.3}s)",
        total_produced as f64 / wall,
        total_accepted as f64 / wall,
        final_metrics.events_persisted as f64 / wall,
        wall
    );
    println!(
        "  wait p50/p95/p99: batch_wait={} ; stage+commit={}",
        fmt_latency(final_metrics.batch_wait.as_ref()),
        fmt_latency(final_metrics.persist_latency.as_ref())
    );
    for lane in &final_metrics.lanes {
        println!(
            "  lane {} persisted={} persist_failures={} enqueue->commit latency={}",
            lane.lane,
            lane.persisted,
            lane.persist_failures,
            fmt_latency(lane.persist_latency.as_ref())
        );
    }
    println!(
        "  sink declared: persisted={} batches={} (与 scheduler 对齐)",
        persisted.load(Ordering::Relaxed),
        batches.load(Ordering::Relaxed)
    );
    println!(
        "  samples={} (每 500ms 一次); 首个样本 t={:.3}s 末个样本 t={:.3}s",
        samples.len(),
        samples.first().map(|s| s.t_sec).unwrap_or(0.0),
        samples.last().map(|s| s.t_sec).unwrap_or(0.0)
    );
    // 分位时刻快照：用于观察长窗口内深度/吞吐是否稳定（非聚合为一个数字）。
    let window = produce_elapsed.as_secs_f64();
    for frac in [0.25_f64, 0.5, 0.75, 1.0] {
        if let Some(s) = samples.iter().min_by(|a, b| {
            ((a.t_sec - window * frac).abs())
                .partial_cmp(&(b.t_sec - window * frac).abs())
                .unwrap_or(std::cmp::Ordering::Equal)
        }) {
            println!(
                "  t={:.1}s ({:.0}%): depths(P/F/N/D)={}/{}/{}/{} persisted={} batches={} wait_p50/p99={}/{}us",
                s.t_sec,
                frac * 100.0,
                s.depths[0],
                s.depths[1],
                s.depths[2],
                s.depths[3],
                s.persisted,
                s.batches,
                s.wait_p50_us,
                s.wait_p99_us
            );
        }
    }

    println!("\n--- 6. 进程资源 ---");
    let cpu_delta = match (cpu_before, usage::cpu_time()) {
        (Some(b), Some(a)) => format!("{:.3}s (kernel+user)", a.saturating_sub(b).as_secs_f64()),
        _ => "未采集（当前平台不支持）".to_string(),
    };
    let peak_ws = match usage::peak_working_set_bytes() {
        Some(b) => format!("{:.1} MB", b as f64 / (1024.0 * 1024.0)),
        None => "未采集（当前平台不支持）".to_string(),
    };
    println!("  probe cpu_time={cpu_delta}");
    println!("  probe peak_working_set={peak_ws}");
    println!(
        "  system CPU/memory/disk trend: 未采集（Windows 标准库无便捷接口；未引入额外采集依赖）"
    );

    if args.lifecycle {
        println!("\n--- 7. 探针级生命周期（不是服务级停止/启动）---");
        run_lifecycle_probe().await;
        println!("  说明：以上仅为探针内新建 pipeline 实例的启停；未触碰 aegirn-service.exe，不属于服务级重启验证。");
    }

    println!("\n--- 8. 边界声明 ---");
    println!("  本探针为合成压力测试，与真实 ETW 采集的区别：无内核事件源、无采集丢失、无 dedup/过滤链路的真实负载、无 WAL/MySQL I/O。");
    println!("  内存 sink 下所有持久化数字均为内存提交计数，不得表述为 WAL 或 MySQL 数据。");
    println!("  探针进程即将正常退出，不创建 WAL 目录、日志文件、数据库记录或后台进程。");
}

/// 探针级优雅关闭 + 新实例重启验证（明确不是服务级重启）。
async fn run_lifecycle_probe() {
    let persisted = Arc::new(AtomicU64::new(0));
    let sink = Arc::new(MemorySink {
        persisted: persisted.clone(),
        batches: Arc::new(AtomicU64::new(0)),
        per_event_cost: Duration::ZERO,
    });
    let mut first = IsolatedPipeline::with_backpressure(
        probe_config(),
        Default::default(),
        Arc::new(PassThrough),
        sink,
    )
    .expect("lifecycle first init");
    first.start().expect("lifecycle first start");
    let p = first.producer(CollectorLane::Process);
    for seq in 0..100u64 {
        p.send(synth_event(CollectorLane::Process, seq)).await;
    }
    first.shutdown().await.expect("lifecycle first shutdown");
    let first_metrics = first.metrics().expect("lifecycle first metrics");
    println!(
        "  first instance: running={} persisted={} pending_batches={}",
        first_metrics.running, first_metrics.events_persisted, first_metrics.pending_batches
    );

    let mut second = IsolatedPipeline::with_backpressure(
        probe_config(),
        Default::default(),
        Arc::new(PassThrough),
        Arc::new(MemorySink {
            persisted: Arc::new(AtomicU64::new(0)),
            batches: Arc::new(AtomicU64::new(0)),
            per_event_cost: Duration::ZERO,
        }),
    )
    .expect("lifecycle second init");
    second.start().expect("lifecycle second start");
    let p2 = second.producer(CollectorLane::Dns);
    for seq in 0..10u64 {
        p2.send(synth_event(CollectorLane::Dns, seq)).await;
    }
    second.shutdown().await.expect("lifecycle second shutdown");
    let second_metrics = second.metrics().expect("lifecycle second metrics");
    println!(
        "  restarted instance: running={} persisted={} pending_batches={}",
        second_metrics.running, second_metrics.events_persisted, second_metrics.pending_batches
    );
}
