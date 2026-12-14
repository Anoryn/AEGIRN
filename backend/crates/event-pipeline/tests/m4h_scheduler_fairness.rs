//! 阶段 3 / M4-H-C：调度公平性与 WAL Ack 顺序审计回归测试。
//!
//! 运行：
//! ```text
//! cargo test -p aegirn-event-pipeline --test m4h_scheduler_fairness
//! ```
//!
//! 设计约束：
//! - 全部使用内存 sink，不依赖 MySQL / WAL 文件；
//! - 只通过 `aegirn_event_pipeline` 的公开 API 驱动 `IsolatedPipeline`；
//! - 断言结构性事实（公平性、sequence 连续性、commit 不跨前缀、stage 不重复），
//!   不依赖固定吞吐数字。

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use aegirn_app_common::{DeviceId, AEGIRNError, AEGIRNResult};
use aegirn_event_model::{EventType, Severity, UnifiedEvent};
use aegirn_event_pipeline::{
    BatchEventSink, BatchPersistOutcome, CollectorLane, EventPreprocessor, IsolatedPipeline,
    IsolationConfig, LaneConfig, SchedulerConfig, SchedulerMetrics, StagedBatch,
};

const SEQ: Ordering = Ordering::SeqCst;

/// 内存审计 sink：模拟 WAL stage（分配连续 sequence）+ MySQL commit（可注入失败）。
/// 记录 stage / commit 区间、提交顺序与各 lane 的 stage 次数，供公平性与 Ack 前缀断言。
struct AuditSink {
    stage_calls: AtomicU64,
    commit_calls: AtomicU64,
    stage_failures: AtomicU64,
    commit_failures: AtomicU64,
    next_sequence: AtomicU64,
    delay_per_event: Duration,
    staged_ranges: Mutex<Vec<(u64, u64)>>,
    committed_ranges: Mutex<Vec<(u64, u64)>>,
    staged_by_lane: Mutex<BTreeMap<&'static str, u64>>,
    committed_ids: Mutex<Vec<String>>,
    /// 模拟 WalManager 的连续前缀：只有 first == acked + 1 才推进。
    acked_prefix: AtomicU64,
}

impl AuditSink {
    fn new() -> Self {
        Self::with_options(Duration::ZERO, 0, 0)
    }

    fn with_delay(delay_per_event: Duration) -> Self {
        Self::with_options(delay_per_event, 0, 0)
    }

    fn with_failures(stage_failures: u64, commit_failures: u64) -> Self {
        Self::with_options(Duration::ZERO, stage_failures, commit_failures)
    }

    fn with_options(delay_per_event: Duration, stage_failures: u64, commit_failures: u64) -> Self {
        Self {
            stage_calls: AtomicU64::new(0),
            commit_calls: AtomicU64::new(0),
            stage_failures: AtomicU64::new(stage_failures),
            commit_failures: AtomicU64::new(commit_failures),
            next_sequence: AtomicU64::new(0),
            delay_per_event,
            staged_ranges: Mutex::new(Vec::new()),
            committed_ranges: Mutex::new(Vec::new()),
            staged_by_lane: Mutex::new(BTreeMap::new()),
            committed_ids: Mutex::new(Vec::new()),
            acked_prefix: AtomicU64::new(0),
        }
    }

    fn stage_calls(&self) -> u64 {
        self.stage_calls.load(SEQ)
    }

    fn commit_calls(&self) -> u64 {
        self.commit_calls.load(SEQ)
    }

    fn staged_ranges(&self) -> Vec<(u64, u64)> {
        self.staged_ranges.lock().unwrap().clone()
    }

    fn committed_ranges(&self) -> Vec<(u64, u64)> {
        self.committed_ranges.lock().unwrap().clone()
    }

    fn staged_by_lane(&self) -> BTreeMap<&'static str, u64> {
        self.staged_by_lane.lock().unwrap().clone()
    }

    fn committed_ids(&self) -> Vec<String> {
        self.committed_ids.lock().unwrap().clone()
    }

    fn acked_prefix(&self) -> u64 {
        self.acked_prefix.load(SEQ)
    }
}

#[async_trait]
impl BatchEventSink for AuditSink {
    async fn stage(&self, events: &[UnifiedEvent]) -> AEGIRNResult<StagedBatch> {
        self.stage_calls.fetch_add(1, SEQ);
        if self.stage_failures.load(SEQ) > 0 {
            self.stage_failures.fetch_sub(1, SEQ);
            return Err(AEGIRNError::Database("in-memory WAL unavailable".to_string()));
        }
        assert!(
            !events.is_empty(),
            "scheduler must not stage an empty batch"
        );
        let n = events.len() as u64;
        let first = self.next_sequence.fetch_add(n, SEQ) + 1;
        let last = first + n - 1;
        let mut staged = self.staged_ranges.lock().unwrap();
        staged.push((first, last));
        drop(staged);
        let mut by_lane = self.staged_by_lane.lock().unwrap();
        for event in events {
            *by_lane.entry(event.event_type.as_str()).or_insert(0) += 1;
        }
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
        self.commit_calls.fetch_add(1, SEQ);
        if self.commit_failures.load(SEQ) > 0 {
            self.commit_failures.fetch_sub(1, SEQ);
            return Err(AEGIRNError::Database(
                "in-memory MySQL unavailable".to_string(),
            ));
        }
        // 与生产 WalBatchSink::check_staged 同口径：批次句柄与事件切片必须一致。
        assert_eq!(staged.events, events.len(), "staged/events count mismatch");
        if !self.delay_per_event.is_zero() {
            tokio::time::sleep(self.delay_per_event * events.len() as u32).await;
        }
        let mut ranges = self.committed_ranges.lock().unwrap();
        ranges.push((staged.first_sequence, staged.last_sequence));
        if staged.first_sequence == self.acked_prefix.load(SEQ) + 1 {
            self.acked_prefix.store(staged.last_sequence, SEQ);
        }
        drop(ranges);
        let mut ids = self.committed_ids.lock().unwrap();
        ids.extend(events.iter().map(|event| event.event_id.to_string()));
        Ok(BatchPersistOutcome {
            persisted: events.len() as u64,
            duplicates: 0,
            quarantined: 0,
        })
    }

    fn name(&self) -> &'static str {
        "m4h-audit-sink"
    }
}

#[derive(Default)]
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

/// 模拟某条 lane 的事件在预处理阶段持续报错（相当于该 lane 局部异常）。
struct RejectFile;

#[async_trait]
impl EventPreprocessor for RejectFile {
    async fn prepare(&self, event: UnifiedEvent) -> AEGIRNResult<Option<UnifiedEvent>> {
        if event.event_type == EventType::File {
            return Err(AEGIRNError::InvalidInput("lane poison".to_string()));
        }
        Ok(Some(event))
    }

    fn name(&self) -> &'static str {
        "m4h-reject-file"
    }
}

fn config(process_capacity: usize, batch_size: usize, quantum: u32) -> IsolationConfig {
    IsolationConfig {
        process: LaneConfig {
            capacity: process_capacity,
            weight: 3,
        },
        file: LaneConfig {
            capacity: process_capacity * 2,
            weight: 2,
        },
        network: LaneConfig {
            capacity: process_capacity,
            weight: 3,
        },
        dns: LaneConfig {
            capacity: process_capacity / 2,
            weight: 2,
        },
        scheduler: SchedulerConfig {
            batch_size,
            max_wait_ms: 10,
            quantum,
            retry_backoff_ms: 10,
            max_retry_backoff_ms: 20,
            shutdown_timeout_ms: 5_000,
        },
        // M4 调度语义测试：关闭检测，保持批次/序号断言与既有口径一致。
        detection: aegirn_event_pipeline::isolation::DetectionConfig {
            enabled: false,
            ..Default::default()
        },
        behavior: Default::default(),
    }
}

fn event_type(lane: CollectorLane) -> EventType {
    match lane {
        CollectorLane::Process => EventType::Process,
        CollectorLane::File => EventType::File,
        CollectorLane::Network => EventType::Network,
        CollectorLane::Dns => EventType::Dns,
    }
}

fn event(lane: CollectorLane, seq: u64) -> UnifiedEvent {
    UnifiedEvent::new(
        DeviceId::new(),
        event_type(lane),
        Utc::now(),
        "m4h-audit",
        Severity::Info,
        serde_json::json!({"lane": lane.as_str(), "seq": seq}),
    )
}

fn lane_persisted(metrics: &SchedulerMetrics, lane: CollectorLane) -> u64 {
    metrics
        .lanes
        .iter()
        .find(|entry| entry.lane == lane.as_str())
        .unwrap_or_else(|| panic!("missing lane metrics for {}", lane.as_str()))
        .persisted
}

async fn wait_until<F: Fn() -> bool>(timeout: Duration, condition: F) {
    let deadline = Instant::now() + timeout;
    loop {
        if condition() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "condition not met within {timeout:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// 审计点 2/3：File lane 持续洪峰时，Process/Network/Dns 仍被调度并落盘。
#[tokio::test]
async fn file_flood_does_not_starve_other_lanes() {
    let sink = Arc::new(AuditSink::with_delay(Duration::from_micros(50)));
    let mut pipeline = IsolatedPipeline::with_backpressure(
        config(512, 64, 8),
        Default::default(),
        Arc::new(PassThrough),
        sink.clone(),
    )
    .unwrap();
    pipeline.start().unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let file = pipeline.producer(CollectorLane::File);
    let flood_stop = stop.clone();
    let flood = tokio::spawn(async move {
        let mut accepted = 0u64;
        for seq in 0..100_000u64 {
            if flood_stop.load(Ordering::Relaxed) {
                break;
            }
            if file
                .send(event(CollectorLane::File, seq))
                .await
                .is_accepted()
            {
                accepted += 1;
            }
        }
        accepted
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    const SIDE: u64 = 40;
    for lane in [
        CollectorLane::Process,
        CollectorLane::Network,
        CollectorLane::Dns,
    ] {
        let producer = pipeline.producer(lane);
        for seq in 0..SIDE {
            assert!(
                producer.send(event(lane, seq)).await.is_accepted(),
                "side lane {} must accept its own events during file flood",
                lane.as_str()
            );
        }
    }

    // 关键断言：在洪峰仍在运行时，三条 side lane 已被消费并持久化。
    wait_until(Duration::from_secs(8), || {
        let Some(metrics) = pipeline.metrics() else {
            return false;
        };
        [
            CollectorLane::Process,
            CollectorLane::Network,
            CollectorLane::Dns,
        ]
        .iter()
        .all(|lane| lane_persisted(&metrics, *lane) >= SIDE)
    })
    .await;

    stop.store(true, Ordering::Relaxed);
    let file_accepted = flood.await.unwrap();
    pipeline.shutdown().await.unwrap();
    let metrics = pipeline.metrics().unwrap();

    assert!(file_accepted > 0, "file flood must contribute events");
    assert!(
        lane_persisted(&metrics, CollectorLane::File) > 0,
        "file lane must also reach persistence"
    );
    for lane in [
        CollectorLane::Process,
        CollectorLane::Network,
        CollectorLane::Dns,
    ] {
        assert_eq!(
            lane_persisted(&metrics, lane),
            SIDE,
            "lane {} must persist all side events under file flood",
            lane.as_str()
        );
    }
    assert_eq!(metrics.events_persisted, file_accepted + SIDE * 3);
    assert_eq!(metrics.pending_batches, 0, "shutdown must drain all lanes");
    assert_eq!(metrics.events_quarantined, 0);
    println!(
        "file flood: file_accepted={file_accepted}, side lanes persisted 40 each, total={}",
        metrics.events_persisted
    );
}

/// 审计点 1/3：四 lane 同时满载时，每条 lane 都获得 WAL stage 与持久化机会，
/// 且没有单条 lane 长期独占（份额落在权重对应的合理区间内）。
#[tokio::test]
async fn every_lane_gets_wal_and_persist_opportunity() {
    let sink = Arc::new(AuditSink::with_delay(Duration::from_micros(20)));
    let mut pipeline = IsolatedPipeline::with_backpressure(
        config(1024, 64, 8),
        Default::default(),
        Arc::new(PassThrough),
        sink.clone(),
    )
    .unwrap();
    pipeline.start().unwrap();

    const PER_LANE: u64 = 240;
    let mut floods = Vec::new();
    for lane in CollectorLane::ALL {
        let producer = pipeline.producer(lane);
        floods.push(tokio::spawn(async move {
            let mut accepted = 0u64;
            for seq in 0..PER_LANE {
                if producer.send(event(lane, seq)).await.is_accepted() {
                    accepted += 1;
                }
            }
            accepted
        }));
    }
    for flood in floods {
        assert_eq!(
            flood.await.unwrap(),
            PER_LANE,
            "all lanes must accept their events"
        );
    }
    pipeline.shutdown().await.unwrap();
    let metrics = pipeline.metrics().unwrap();
    let staged = sink.staged_by_lane();

    assert_eq!(metrics.events_persisted, PER_LANE * 4);
    assert_eq!(metrics.pending_batches, 0);
    for lane in CollectorLane::ALL {
        let persisted = lane_persisted(&metrics, lane);
        assert_eq!(persisted, PER_LANE, "lane {} lost events", lane.as_str());
        assert_eq!(
            staged.get(lane.as_str()).copied().unwrap_or(0),
            PER_LANE,
            "lane {} never reached WAL stage",
            lane.as_str()
        );
        let share = persisted as f64 / (PER_LANE * 4) as f64;
        println!(
            "lane {} staged={} persisted={} share={:.1}%",
            lane.as_str(),
            staged.get(lane.as_str()).copied().unwrap_or(0),
            persisted,
            share * 100.0
        );
        assert!(
            (0.10..0.45).contains(&share),
            "lane {} share {:.1}% is outside fair range (weights 3/2/3/2)",
            lane.as_str(),
            share * 100.0
        );
    }
}

/// 审计点 5/6：sequence 连续严格递增；commit 按 stage 区间顺序推进，不越过未确认前缀。
#[tokio::test]
async fn sequences_contiguous_and_commits_never_skip_prefix() {
    let sink = Arc::new(AuditSink::new());
    let mut pipeline = IsolatedPipeline::with_backpressure(
        config(512, 32, 8),
        Default::default(),
        Arc::new(PassThrough),
        sink.clone(),
    )
    .unwrap();
    pipeline.start().unwrap();

    for lane in CollectorLane::ALL {
        let producer = pipeline.producer(lane);
        for seq in 0..60u64 {
            assert!(producer.send(event(lane, seq)).await.is_accepted());
        }
    }
    pipeline.shutdown().await.unwrap();
    let metrics = pipeline.metrics().unwrap();

    let staged = sink.staged_ranges();
    let committed = sink.committed_ranges();
    assert_eq!(
        staged.len(),
        committed.len(),
        "every staged batch must be committed exactly once"
    );

    // stage 侧：区间首尾相接，严格递增无空洞。
    let mut next = 1u64;
    for (first, last) in &staged {
        assert_eq!(*first, next, "stage sequence gap before {first}");
        assert!(last >= first);
        next = *last + 1;
    }
    assert_eq!(next - 1, metrics.events_staged);

    // commit 侧：必须按同一顺序推进，高 sequence 不得越过缺口被确认。
    let mut prefix_end = 0u64;
    for (first, last) in &committed {
        assert_eq!(
            *first,
            prefix_end + 1,
            "commit jumped from {prefix_end} to {first}; unconfirmed prefix would be skipped"
        );
        prefix_end = *last;
    }
    assert_eq!(sink.acked_prefix(), prefix_end);
    assert_eq!(prefix_end, metrics.events_persisted);

    let ids = sink.committed_ids();
    assert_eq!(ids.len(), 240);
    let unique: HashSet<String> = ids.into_iter().collect();
    assert_eq!(unique.len(), 240, "no event may be committed twice");
}

/// 审计点 8：commit 失败重试只重做 commit，不重复 stage，也不产生重复 sequence。
#[tokio::test]
async fn commit_retry_never_restages_or_duplicates_sequences() {
    let sink = Arc::new(AuditSink::with_failures(0, 3));
    let mut cfg = config(512, 64, 8);
    // 等待关闭信号组批，确保 50 条事件形成一个批次，便于精确计数。
    cfg.scheduler.max_wait_ms = 1_000;
    let mut pipeline = IsolatedPipeline::with_backpressure(
        cfg,
        Default::default(),
        Arc::new(PassThrough),
        sink.clone(),
    )
    .unwrap();
    pipeline.start().unwrap();

    let producer = pipeline.producer(CollectorLane::Process);
    for seq in 0..50u64 {
        assert!(producer
            .send(event(CollectorLane::Process, seq))
            .await
            .is_accepted());
    }
    pipeline.shutdown().await.unwrap();
    let metrics = pipeline.metrics().unwrap();

    assert_eq!(metrics.persist_failures, 3);
    assert_eq!(metrics.events_persisted, 50);
    assert_eq!(
        sink.stage_calls(),
        1,
        "commit retries must not call stage again"
    );
    assert_eq!(sink.commit_calls(), 4, "3 failures + 1 success");
    assert_eq!(sink.staged_ranges().len(), 1);
    assert_eq!(sink.committed_ranges().len(), 1);

    let ids = sink.committed_ids();
    let unique: HashSet<String> = ids.iter().cloned().collect();
    assert_eq!(ids.len(), 50);
    assert_eq!(unique.len(), 50, "retry must not duplicate any event");
    assert_eq!(metrics.pending_batches, 0);
}

/// 审计点 9：某条 lane 的事件持续预处理失败，不会让整个调度器停摆。
#[tokio::test]
async fn poisoned_lane_does_not_stall_other_lanes() {
    let sink = Arc::new(AuditSink::new());
    let mut pipeline = IsolatedPipeline::with_backpressure(
        config(512, 32, 8),
        Default::default(),
        Arc::new(RejectFile),
        sink.clone(),
    )
    .unwrap();
    pipeline.start().unwrap();

    for lane in CollectorLane::ALL {
        let producer = pipeline.producer(lane);
        for seq in 0..30u64 {
            assert!(producer.send(event(lane, seq)).await.is_accepted());
        }
    }
    pipeline.shutdown().await.unwrap();
    let metrics = pipeline.metrics().unwrap();

    assert_eq!(
        metrics.events_filtered, 30,
        "file lane events are rejected by preprocessor"
    );
    assert_eq!(lane_persisted(&metrics, CollectorLane::File), 0);
    for lane in [
        CollectorLane::Process,
        CollectorLane::Network,
        CollectorLane::Dns,
    ] {
        assert_eq!(
            lane_persisted(&metrics, lane),
            30,
            "lane {} must continue persisting despite file lane poison",
            lane.as_str()
        );
    }
    assert_eq!(metrics.events_persisted, 90);
    assert_eq!(metrics.pending_batches, 0);
}

/// 审计点 4：shutdown 排空所有已接收事件，无待处理批次、无静默丢失。
#[tokio::test]
async fn shutdown_drains_every_accepted_event() {
    let sink = Arc::new(AuditSink::with_delay(Duration::from_micros(10)));
    let mut pipeline = IsolatedPipeline::with_backpressure(
        config(512, 32, 8),
        Default::default(),
        Arc::new(PassThrough),
        sink.clone(),
    )
    .unwrap();
    pipeline.start().unwrap();

    for lane in CollectorLane::ALL {
        let producer = pipeline.producer(lane);
        for seq in 0..25u64 {
            assert!(producer.send(event(lane, seq)).await.is_accepted());
        }
    }
    // 不等待自然组批，立即关闭：调度器必须排空四条 lane。
    pipeline.shutdown().await.unwrap();
    let metrics = pipeline.metrics().unwrap();

    assert!(!pipeline.is_running());
    assert_eq!(metrics.pending_batches, 0);
    assert_eq!(metrics.events_persisted, 100);
    assert_eq!(sink.committed_ids().len(), 100);
    for lane in CollectorLane::ALL {
        assert_eq!(lane_persisted(&metrics, lane), 25);
    }
}
