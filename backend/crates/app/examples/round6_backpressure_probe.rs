//! AEGIRN V2 第六轮：生产规模 SQLite 保留清理与 ETW 持久化隔离回归探针。
//!
//! 运行：
//!   cargo run -p aegirn-app --release --example round6_backpressure_probe --offline
//!
//! 环境变量：
//!   AEGIRN_ROUND6_SRC_DB  生产规模源库（默认 E:\Anoryn\AEGIRN\data\round6\prod_before.db）
//!   AEGIRN_ROUND6_OUT     结果 JSON 路径（默认 E:\Anoryn\AEGIRN\data\round6\probe_results.json）
//!
//! 每个场景在独立拷贝的生产规模库上运行，通过**真实** IsolatedPipeline → WAL →
//! BatchWriter → SQLite 链路投递合成 ETW 负载，并与真实 `run_cycle_with_control`
//! 保留清理并发。合成负载在报告中如实标注，不冒充真实内核 ETW 采集。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aegirn_app_common::{AEGIRNResult, DeviceId};
use aegirn_event_model::{EventType, Severity, UnifiedEvent};
use aegirn_event_pipeline::backpressure::BackpressureConfig;
use aegirn_event_pipeline::{
    BatchEventSink, CollectorLane, EventPreprocessor, IsolationConfig, PipelineView,
    SchedulerMetrics,
};
use aegirn_storage::retention::{
    run_cycle_with_control, CapacityGuard, CycleReport, FailureCounters, RetentionControl,
    RetentionParams,
};
use aegirn_storage::wal::wal_sink::WalBatchSink;
use aegirn_storage::wal::{FlushPolicy, WalConfig, WalManager};
use aegirn_storage::{BatchWriter, BatchWriterConfig, Database, EvidencePinSet};
use serde::Serialize;

const SCENARIO_SECONDS: u64 = 10;
const SRC_DEFAULT: &str = r"E:\Anoryn\AEGIRN\data\round6\prod_before.db";
const OUT_DEFAULT: &str = r"E:\Anoryn\AEGIRN\data\round6\probe_results.json";
const TMP_DEFAULT: &str = r"E:\Anoryn\AEGIRN\data\round6\tmp";

/// 项目临时文件一律落在 E 盘项目目录内，禁止写到系统 TEMP / 其他盘。
fn round6_tmp_dir() -> AEGIRNResult<std::path::PathBuf> {
    let dir = std::path::PathBuf::from(
        std::env::var("AEGIRN_ROUND6_TMP").unwrap_or_else(|_| TMP_DEFAULT.to_string()),
    );
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

struct PassThrough;

#[async_trait::async_trait]
impl EventPreprocessor for PassThrough {
    async fn prepare(&self, event: UnifiedEvent) -> AEGIRNResult<Option<UnifiedEvent>> {
        Ok(Some(event))
    }
    fn name(&self) -> &'static str {
        "round6-pass-through"
    }
}

fn synthetic_event(kind: EventType, severity: Severity, seq: u64) -> UnifiedEvent {
    let source = match kind {
        EventType::File => "round6.etw.file",
        EventType::Network => "round6.etw.network",
        EventType::Process => "round6.etw.process",
        EventType::Dns => "round6.etw.dns",
        _ => "round6.etw.other",
    };
    UnifiedEvent::new(
        DeviceId::new(),
        kind,
        chrono::Utc::now(),
        source,
        severity,
        serde_json::json!({
            "seq": seq,
            "path": format!("C:\\round6\\probe-{seq}.tmp"),
            "remote_addr": "10.0.0.1",
            "remote_port": 443,
        }),
    )
}

/// 受控速率投递合成 ETW 事件，返回 (尝试数, 入队数, 入队丢弃数)。
async fn produce(
    producer: aegirn_event_pipeline::LaneProducer,
    kind: EventType,
    severity: Severity,
    rate_per_sec: u64,
    duration: Duration,
    seq_offset: u64,
) -> (u64, u64, u64) {
    let burst = 10u64.max(rate_per_sec / 100);
    let period = Duration::from_millis((burst * 1000 / rate_per_sec.max(1)).max(1));
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let end = Instant::now() + duration;
    let mut seq = seq_offset;
    let mut accepted = 0u64;
    let mut dropped = 0u64;
    while Instant::now() < end {
        ticker.tick().await;
        for _ in 0..burst {
            let outcome = producer.send(synthetic_event(kind, severity, seq)).await;
            if outcome.is_accepted() {
                accepted += 1;
            } else {
                dropped += 1;
            }
            seq += 1;
        }
    }
    (seq - seq_offset, accepted, dropped)
}

#[derive(Debug, Clone, Serialize)]
struct LaneSummary {
    lane: String,
    received: u64,
    enqueued: u64,
    dequeued: u64,
    persisted: u64,
    dropped: u64,
    protection_failures: u64,
    current_depth: usize,
    peak_depth: usize,
    enqueue_rate: Option<f64>,
    dequeue_rate: Option<f64>,
    oldest_event_age_ms: Option<u64>,
    consume_latency_p50_ms: Option<u64>,
    consume_latency_p95_ms: Option<u64>,
    consume_latency_p99_ms: Option<u64>,
    write_lock_wait_p95_ms: Option<u64>,
    write_lock_wait_max_ms: Option<u64>,
    persist_failures: u64,
}

#[derive(Debug, Clone, Serialize)]
struct SamplePoint {
    at_ms: u64,
    lanes: Vec<LaneSummary>,
}

#[derive(Debug, Clone, Serialize)]
struct IntegritySummary {
    integrity_check: String,
    foreign_key_violations: usize,
    evidence_map_rows: i64,
    evidence_index_rows: i64,
    referenced_evidence_without_source_event: i64,
    protected_events: i64,
    total_events: i64,
}

async fn integrity(db: &Database) -> AEGIRNResult<IntegritySummary> {
    let pool = db.sqlite_pool().unwrap();
    let check: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(pool)
        .await
        .unwrap();
    let fk: Vec<(i64,)> = sqlx::query_as("PRAGMA foreign_key_check")
        .fetch_all(pool)
        .await
        .unwrap();
    let map_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM evidence_id_map")
        .fetch_one(pool)
        .await
        .unwrap();
    let index_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alert_evidence_index")
        .fetch_one(pool)
        .await
        .unwrap();
    let dangling: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM alert_evidence_index i \
         JOIN evidence_id_map m ON m.pin_id = i.pin_id \
         LEFT JOIN security_event e ON e.event_id = m.evidence_id \
         WHERE e.event_id IS NULL",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let protected: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM security_event \
         WHERE event_type NOT IN ('process','file','network','dns') OR severity >= 3",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_event")
        .fetch_one(pool)
        .await
        .unwrap();
    Ok(IntegritySummary {
        integrity_check: check,
        foreign_key_violations: fk.len(),
        evidence_map_rows: map_rows,
        evidence_index_rows: index_rows,
        referenced_evidence_without_source_event: dangling,
        protected_events: protected,
        total_events: total,
    })
}

fn summarize(view: &PipelineView, metrics: &Option<SchedulerMetrics>) -> Vec<LaneSummary> {
    let health = view.health();
    health
        .lanes
        .into_iter()
        .map(|lane| {
            let persist = metrics
                .as_ref()
                .and_then(|m| m.lanes.iter().find(|entry| entry.lane == lane.lane));
            LaneSummary {
                lane: lane.lane,
                received: lane.received,
                enqueued: lane.enqueued,
                dequeued: lane.dequeued,
                persisted: persist.map(|p| p.persisted).unwrap_or(0),
                dropped: lane.dropped,
                protection_failures: lane.protection_failures,
                current_depth: lane.depth,
                peak_depth: lane.peak_depth,
                enqueue_rate: None,
                dequeue_rate: None,
                oldest_event_age_ms: lane.oldest_event_age_ms,
                consume_latency_p50_ms: persist
                    .and_then(|p| p.persist_latency.as_ref())
                    .map(|l| l.p50_us / 1_000),
                consume_latency_p95_ms: persist
                    .and_then(|p| p.persist_latency.as_ref())
                    .map(|l| l.p95_us / 1_000),
                consume_latency_p99_ms: persist
                    .and_then(|p| p.persist_latency.as_ref())
                    .map(|l| l.p99_us / 1_000),
                write_lock_wait_p95_ms: persist
                    .and_then(|p| p.write_lock_wait.as_ref())
                    .map(|l| l.p95_us / 1_000),
                write_lock_wait_max_ms: persist
                    .and_then(|p| p.write_lock_wait.as_ref())
                    .map(|l| l.max_us / 1_000),
                persist_failures: persist.map(|p| p.persist_failures).unwrap_or(0),
            }
        })
        .collect()
}

fn compute_rates(points: &mut [SamplePoint]) {
    for index in 1..points.len() {
        let elapsed = (points[index].at_ms - points[index - 1].at_ms) as f64 / 1_000.0;
        if elapsed <= 0.0 {
            continue;
        }
        let prev_lanes = points[index - 1].lanes.clone();
        for lane in &mut points[index].lanes {
            if let Some(prev) = prev_lanes.iter().find(|entry| entry.lane == lane.lane) {
                lane.enqueue_rate =
                    Some(lane.enqueued.saturating_sub(prev.enqueued) as f64 / elapsed);
                lane.dequeue_rate =
                    Some(lane.dequeued.saturating_sub(prev.dequeued) as f64 / elapsed);
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct ScenarioResult {
    name: String,
    description: String,
    duration_sec: u64,
    offered: u64,
    accepted: u64,
    ingress_dropped: u64,
    received: u64,
    persisted: u64,
    dropped: u64,
    protection_failures: u64,
    peak_depth_total: usize,
    peak_lane_depths: std::collections::BTreeMap<String, usize>,
    consume_latency_p99_ms_max: Option<u64>,
    write_lock_wait_p95_ms_max: Option<u64>,
    write_lock_wait_max_ms: Option<u64>,
    oldest_event_age_ms_max: Option<u64>,
    cleanup: Option<CycleReport>,
    extra_cleanups: Vec<CycleReport>,
    paused_extra_batches: Option<u64>,
    integrity_before: IntegritySummary,
    integrity_after: IntegritySummary,
    samples: Vec<LaneSummary>,
}

struct Harness {
    db: Arc<Database>,
    wal: Arc<WalManager>,
    pipeline: aegirn_event_pipeline::IsolatedPipeline,
    view: PipelineView,
    dir: tempfile::TempDir,
}

impl Harness {
    async fn open(db_path: &std::path::Path) -> AEGIRNResult<Self> {
        let dir = tempfile::tempdir_in(round6_tmp_dir()?)?;
        let wal_config = WalConfig {
            dir: dir.path().to_path_buf(),
            max_segment_size: 4 * 1024 * 1024,
            total_quota_bytes: 128 * 1024 * 1024,
            min_free_disk_bytes: 0,
            flush: FlushPolicy::EveryRecord,
            ..Default::default()
        };
        let (wal, _) = WalManager::open(wal_config)?;
        let wal = Arc::new(wal);
        let db = Arc::new(Database::connect_sqlite(db_path, 10_000).await?);
        let mut isolation = IsolationConfig::default();
        isolation.detection.enabled = false;
        isolation.behavior.enabled = false;
        isolation.scheduler.max_wait_ms = 100;
        let writer = Arc::new(
            BatchWriter::new(BatchWriterConfig {
                batch_size: isolation.batch_hard_limit(),
                ..Default::default()
            })?
            .with_capacity_guard(Arc::new(CapacityGuard::new(0, 80)))
            .with_evidence_pins(Arc::new(EvidencePinSet::default())),
        );
        let sink: Arc<dyn BatchEventSink> = Arc::new(WalBatchSink::new(
            db.clone(),
            writer,
            wal.clone(),
        ));
        let mut pipeline = aegirn_event_pipeline::IsolatedPipeline::with_backpressure(
            isolation,
            BackpressureConfig::default(),
            Arc::new(PassThrough),
            sink,
        )?;
        pipeline.start()?;
        let view = pipeline.view();
        Ok(Self {
            db,
            wal,
            pipeline,
            view,
            dir,
        })
    }

    async fn close(mut self) -> AEGIRNResult<()> {
        self.pipeline.shutdown().await?;
        self.wal.shutdown().await?;
        self.db.close().await;
        drop(self.dir);
        Ok(())
    }
}

fn retention_params(max_rows: u64) -> RetentionParams {
    RetentionParams {
        // 故意超过 MAX_DELETE_TX_ROWS，验证生产旧配置 2000 也被硬限制在单批 500 行。
        delete_batch_size: 2_000,
        max_batches_per_cycle: 400,
        event_retention_hours: Some(1),
        event_retention_days: 1,
        protected_retention_days: 90,
        process_retention_days: 1,
        stat_retention_days: 1,
        cleanup_time_budget_ms: 120_000,
        max_rows_per_cycle: max_rows,
        reconcile_interval_rounds: 100,
        evidence_gc_interval_rounds: 100,
        ..Default::default()
    }
}

fn temp_work_db(name: &str, src_db: &std::path::Path) -> AEGIRNResult<std::path::PathBuf> {
    let work = round6_tmp_dir()?.join(format!(
        "aegirn-round6-{}-{}.db",
        name,
        std::process::id()
    ));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", work.display()));
    }
    std::fs::copy(src_db, &work)?;
    Ok(work)
}

fn cleanup_work_db(work: &std::path::Path) {
    let _ = std::fs::remove_file(work);
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", work.display()));
    }
}

async fn run_cleanup(
    db: &Arc<Database>,
    max_rows: u64,
    control: Option<Arc<RetentionControl>>,
) -> CycleReport {
    let params = retention_params(max_rows);
    let guard = Arc::new(CapacityGuard::new(0, 80));
    run_cycle_with_control(
        db,
        &guard,
        &params,
        &mut FailureCounters::default(),
        None,
        None,
        Ok(0),
        control.as_deref(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_scenario(
    name: &str,
    description: &str,
    src_db: &std::path::Path,
    rates: &[(CollectorLane, EventType, Severity, u64)],
    max_cleanup_rows: Option<u64>,
    pause_resume: bool,
) -> AEGIRNResult<ScenarioResult> {
    let work = temp_work_db(name, src_db)?;
    eprintln!("[{name}] copied production-scale DB to {}", work.display());
    let harness = Harness::open(&work).await?;
    let before = integrity(&harness.db).await?;

    let stop = Arc::new(AtomicBool::new(false));
    let samples = Arc::new(Mutex::new(Vec::<SamplePoint>::new()));
    let view = harness.view.clone();
    let stop_flag = stop.clone();
    let sample_store = samples.clone();
    let sampler = tokio::spawn(async move {
        let start = Instant::now();
        while !stop_flag.load(Ordering::Relaxed) {
            let metrics = view.metrics();
            let lanes = summarize(&view, &metrics);
            sample_store.lock().unwrap().push(SamplePoint {
                at_ms: start.elapsed().as_millis() as u64,
                lanes,
            });
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });

    let duration = Duration::from_secs(SCENARIO_SECONDS);
    let mut tasks = Vec::new();
    for (index, (lane, kind, severity, rate)) in rates.iter().enumerate() {
        let producer = harness.pipeline.producer(*lane);
        let rate = *rate;
        let kind = *kind;
        let severity = *severity;
        let duration = duration;
        tasks.push(tokio::spawn(async move {
            produce(
                producer,
                kind,
                severity,
                rate,
                duration,
                1_000_000 + index as u64 * 1_000_000,
            )
            .await
        }));
    }
    let mut cleanup_task = None;
    let mut paused_extra_batches = None;
    if let Some(max_rows) = max_cleanup_rows {
        let c = Arc::new(RetentionControl::new());
        let db = harness.db.clone();
        cleanup_task = Some(tokio::spawn({
            let c = c.clone();
            async move { run_cleanup(&db, max_rows, Some(c)).await }
        }));
        if pause_resume {
            tokio::time::sleep(Duration::from_millis(1_500)).await;
            c.pause();
            tokio::time::sleep(Duration::from_millis(300)).await;
            let at_pause = c.snapshot().batches;
            tokio::time::sleep(Duration::from_millis(1_500)).await;
            paused_extra_batches = Some(c.snapshot().batches - at_pause);
            c.resume();
        }
    }
    let mut offered = 0u64;
    let mut accepted = 0u64;
    let mut ingress_dropped = 0u64;
    for task in tasks {
        let (o, a, d) = task
            .await
            .map_err(|error| aegirn_app_common::AEGIRNError::Pipeline(error.to_string()))?;
        offered += o;
        accepted += a;
        ingress_dropped += d;
    }
    let cleanup = if let Some(task) = cleanup_task.take() {
        Some(
            task.await
                .map_err(|error| aegirn_app_common::AEGIRNError::Pipeline(error.to_string()))?,
        )
    } else {
        None
    };

    let drain_start = Instant::now();
    while harness.view.health().total_depth > 0
        && drain_start.elapsed() < Duration::from_secs(15)
    {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    stop.store(true, Ordering::Relaxed);
    sampler
        .await
        .map_err(|error| aegirn_app_common::AEGIRNError::Pipeline(error.to_string()))?;
    let mut points = std::mem::take(&mut *samples.lock().unwrap());
    compute_rates(&mut points);

    let final_metrics = harness.view.metrics();
    let final_lanes = summarize(&harness.view, &final_metrics);
    let received: u64 = final_lanes.iter().map(|l| l.received).sum();
    let persisted: u64 = final_lanes.iter().map(|l| l.persisted).sum();
    let dropped: u64 = final_lanes.iter().map(|l| l.dropped).sum();
    let protection_failures: u64 = final_lanes.iter().map(|l| l.protection_failures).sum();
    let peak_depth_total = final_lanes.iter().map(|l| l.peak_depth).sum();
    let peak_lane_depths = final_lanes
        .iter()
        .map(|l| (l.lane.clone(), l.peak_depth))
        .collect();
    let after = integrity(&harness.db).await?;
    harness.close().await?;
    cleanup_work_db(&work);
    Ok(ScenarioResult {
        name: name.to_string(),
        description: description.to_string(),
        duration_sec: SCENARIO_SECONDS,
        offered,
        accepted,
        ingress_dropped,
        received,
        persisted,
        dropped,
        protection_failures,
        peak_depth_total,
        peak_lane_depths,
        consume_latency_p99_ms_max: final_lanes
            .iter()
            .filter_map(|l| l.consume_latency_p99_ms)
            .max(),
        write_lock_wait_p95_ms_max: final_lanes
            .iter()
            .filter_map(|l| l.write_lock_wait_p95_ms)
            .max(),
        write_lock_wait_max_ms: final_lanes
            .iter()
            .filter_map(|l| l.write_lock_wait_max_ms)
            .max(),
        oldest_event_age_ms_max: final_lanes
            .iter()
            .filter_map(|l| l.oldest_event_age_ms)
            .max(),
        cleanup,
        extra_cleanups: Vec::new(),
        paused_extra_batches,
        integrity_before: before,
        integrity_after: after,
        samples: final_lanes,
    })
}

/// 场景 6：清理中途数据库重启后清理续跑（无 ETL 负载，验证游标重置与幂等续删）。
async fn run_restart_scenario(src_db: &std::path::Path) -> AEGIRNResult<ScenarioResult> {
    let name = "06_db_restart_cleanup";
    let work = temp_work_db(name, src_db)?;
    let before = {
        let db = Database::connect_sqlite(&work, 10_000).await?;
        let summary = integrity(&db).await?;
        db.close().await;
        summary
    };
    let first = {
        let db = Arc::new(Database::connect_sqlite(&work, 10_000).await?);
        let report = run_cleanup(&db, 5_000, None).await;
        db.close().await;
        report
    };
    // 重启：新连接池、新控制块、游标从头开始（幂等继续删除尚未清理的过期行）。
    let second = {
        let db = Arc::new(Database::connect_sqlite(&work, 10_000).await?);
        let report = run_cleanup(&db, 5_000, None).await;
        db.close().await;
        report
    };
    let after = {
        let db = Database::connect_sqlite(&work, 10_000).await?;
        let summary = integrity(&db).await?;
        db.close().await;
        summary
    };
    cleanup_work_db(&work);
    Ok(ScenarioResult {
        name: name.to_string(),
        description: "清理中途关闭并重启数据库连接后再次执行清理（新游标续删）".to_string(),
        duration_sec: 0,
        offered: 0,
        accepted: 0,
        ingress_dropped: 0,
        received: 0,
        persisted: 0,
        dropped: 0,
        protection_failures: 0,
        peak_depth_total: 0,
        peak_lane_depths: Default::default(),
        consume_latency_p99_ms_max: None,
        write_lock_wait_p95_ms_max: None,
        write_lock_wait_max_ms: None,
        oldest_event_age_ms_max: None,
        cleanup: Some(first),
        extra_cleanups: vec![second],
        paused_extra_batches: None,
        integrity_before: before,
        integrity_after: after,
        samples: Vec::new(),
    })
}

#[tokio::main]
async fn main() -> AEGIRNResult<()> {
    let src = std::path::PathBuf::from(
        std::env::var("AEGIRN_ROUND6_SRC_DB").unwrap_or_else(|_| SRC_DEFAULT.to_string()),
    );
    let out = std::path::PathBuf::from(
        std::env::var("AEGIRN_ROUND6_OUT").unwrap_or_else(|_| OUT_DEFAULT.to_string()),
    );
    assert!(src.exists(), "source production-scale DB not found: {}", src.display());

    let low = Severity::Info;
    let high = Severity::High;
    let mut results = Vec::new();

    results.push(
        run_scenario(
            "01_baseline_no_cleanup",
            "无保留清理时持续合成 ETW 写入（file 300/s, network 300/s, process 20/s, dns 20/s）",
            &src,
            &[
                (CollectorLane::File, EventType::File, low, 300),
                (CollectorLane::Network, EventType::Network, low, 300),
                (CollectorLane::Process, EventType::Process, low, 20),
                (CollectorLane::Dns, EventType::Dns, low, 20),
            ],
            None,
            false,
        )
        .await?,
    );
    results.push(
        run_scenario(
            "02_cleanup_concurrent",
            "保留清理期间持续合成 ETW 写入（同 01 负载，清理上限 20k 行）",
            &src,
            &[
                (CollectorLane::File, EventType::File, low, 300),
                (CollectorLane::Network, EventType::Network, low, 300),
                (CollectorLane::Process, EventType::Process, low, 20),
                (CollectorLane::Dns, EventType::Dns, low, 20),
            ],
            Some(20_000),
            false,
        )
        .await?,
    );
    results.push(
        run_scenario(
            "03_protected_evidence_heavy",
            "生产库已有 311k 受保护证据与 29 万+ 含证据过期普通事件时清理",
            &src,
            &[
                (CollectorLane::File, EventType::File, low, 200),
                (CollectorLane::Network, EventType::Network, low, 200),
                (CollectorLane::Process, EventType::Process, low, 10),
                (CollectorLane::Dns, EventType::Dns, low, 10),
            ],
            Some(20_000),
            false,
        )
        .await?,
    );
    results.push(
        run_scenario(
            "04_high_rate_file_network",
            "高速 File/Network 并发 + 清理（file 1200/s, network 1200/s）",
            &src,
            &[
                (CollectorLane::File, EventType::File, low, 1_200),
                (CollectorLane::Network, EventType::Network, low, 1_200),
            ],
            Some(20_000),
            false,
        )
        .await?,
    );
    results.push(
        run_scenario(
            "05_pause_resume",
            "清理中途暂停 1.5s 并恢复（持续 file/network 各 300/s）",
            &src,
            &[
                (CollectorLane::File, EventType::File, low, 300),
                (CollectorLane::Network, EventType::Network, low, 300),
            ],
            Some(20_000),
            true,
        )
        .await?,
    );
    results.push(run_restart_scenario(&src).await?);
    results.push(
        run_scenario(
            "07_priority_concurrency",
            "高优先级安全事件（High 级 process 100/s）与低优先级清理/文件网络洪峰并发",
            &src,
            &[
                (CollectorLane::File, EventType::File, low, 600),
                (CollectorLane::Network, EventType::Network, low, 600),
                (CollectorLane::Process, EventType::Process, high, 100),
            ],
            Some(20_000),
            false,
        )
        .await?,
    );

    for result in &results {
        let dropped_pct = if result.received > 0 {
            result.dropped as f64 * 100.0 / result.received as f64
        } else {
            0.0
        };
        println!(
            "{}: offered={} received={} persisted={} dropped={} ({:.2}%) peak={} p99={:?}ms tx_max={:?}ms cleanup={:?}",
            result.name,
            result.offered,
            result.received,
            result.persisted,
            result.dropped,
            dropped_pct,
            result.peak_depth_total,
            result.consume_latency_p99_ms_max,
            result.cleanup.as_ref().map(|c| c.cleanup_tx_max_ms),
            result.cleanup.as_ref().map(|c| c.ordinary_events_deleted),
        );
    }
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let encoded = serde_json::to_vec_pretty(&results)
        .map_err(|error| aegirn_app_common::AEGIRNError::Database(error.to_string()))?;
    std::fs::write(&out, encoded)?;
    println!("results written to {}", out.display());
    Ok(())
}
