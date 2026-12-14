//! M4-F 压力与隔离测试（默认 `#[ignore]`，需显式运行）。
//!
//! 运行：
//! ```text
//! cargo test -p aegirn-event-pipeline --test m4_stress -- --ignored --test-threads=1 --nocapture
//! ```
//!
//! 这些用例使用**有界小容量**制造真实背压，不依赖 ETW 与数据库，因此结果可重复：
//! 断言的是"隔离与有界"这两个结构性事实，而不是某个固定吞吐数字。
//! 吞吐数字由 `examples/m4_isolation_probe.rs` 单独测量，避免把性能断言写成易碎测试。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use aegirn_app_common::{DeviceId, AEGIRNResult};
use aegirn_event_model::{EventType, Severity, UnifiedEvent};
use aegirn_event_pipeline::{
    BatchEventSink, BatchPersistOutcome, CollectorLane, EventPreprocessor, IsolatedPipeline,
    IsolationConfig, LaneConfig, SchedulerConfig, StagedBatch,
};

/// 每个事件 5 µs 的固定成本：足以在洪峰下形成积压，又不让测试变慢。
const PER_EVENT: Duration = Duration::from_micros(5);

struct CountingSink {
    persisted: Arc<AtomicU64>,
    batches: Arc<AtomicU64>,
    max_batch: Arc<AtomicU64>,
}

#[async_trait]
impl BatchEventSink for CountingSink {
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
        tokio::time::sleep(PER_EVENT * staged.events as u32).await;
        self.persisted
            .fetch_add(staged.events as u64, Ordering::Relaxed);
        self.batches.fetch_add(1, Ordering::Relaxed);
        self.max_batch
            .fetch_max(staged.events as u64, Ordering::Relaxed);
        Ok(BatchPersistOutcome {
            persisted: staged.events as u64,
            ..Default::default()
        })
    }

    fn name(&self) -> &'static str {
        "counting-sink"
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

fn event(kind: EventType, seq: u64) -> UnifiedEvent {
    let mut event = UnifiedEvent::new(
        DeviceId::new(),
        kind,
        Utc::now(),
        "m4.stress",
        Severity::Info,
        serde_json::json!({ "seq": seq }),
    );
    event.dedup_key = Some(format!("stress:{seq}:{}", event.event_id));
    event
}

fn config(
    process: usize,
    file: usize,
    network: usize,
    dns: usize,
    batch_size: usize,
) -> IsolationConfig {
    IsolationConfig {
        process: LaneConfig {
            capacity: process,
            weight: 3,
        },
        file: LaneConfig {
            capacity: file,
            weight: 2,
        },
        network: LaneConfig {
            capacity: network,
            weight: 3,
        },
        dns: LaneConfig {
            capacity: dns,
            weight: 2,
        },
        scheduler: SchedulerConfig {
            batch_size,
            max_wait_ms: 10,
            quantum: 16,
            retry_backoff_ms: 10,
            max_retry_backoff_ms: 20,
            shutdown_timeout_ms: 30_000,
        },
        // M4 调度语义测试：关闭检测，保持批次/序号断言与既有口径一致。
        detection: aegirn_event_pipeline::isolation::DetectionConfig {
            enabled: false,
            ..Default::default()
        },
        behavior: Default::default(),
    }
}

fn build(
    isolation: IsolationConfig,
) -> (
    IsolatedPipeline,
    Arc<AtomicU64>,
    Arc<AtomicU64>,
    Arc<AtomicU64>,
) {
    let persisted = Arc::new(AtomicU64::new(0));
    let batches = Arc::new(AtomicU64::new(0));
    let max_batch = Arc::new(AtomicU64::new(0));
    let sink = Arc::new(CountingSink {
        persisted: persisted.clone(),
        batches: batches.clone(),
        max_batch: max_batch.clone(),
    });
    let pipeline = IsolatedPipeline::with_backpressure(
        isolation,
        Default::default(),
        Arc::new(PassThrough),
        sink,
    )
    .unwrap();
    (pipeline, persisted, batches, max_batch)
}

/// 测试一：文件洪峰不挤占其他三类采集器。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "stress test; run explicitly with --ignored"]
async fn file_flood_does_not_displace_other_collectors() {
    const FLOOD: u64 = 40_000;
    const SIDE: u64 = 500;

    let (mut pipeline, persisted, _, max_batch) = build(config(2_048, 4_096, 2_048, 1_024, 256));
    pipeline.start().unwrap();

    let file = pipeline.producer(CollectorLane::File);
    let flood = tokio::spawn(async move {
        let mut accepted = 0u64;
        for seq in 0..FLOOD {
            if file.send(event(EventType::File, seq)).await.is_accepted() {
                accepted += 1;
            }
        }
        accepted
    });

    // 让文件洪峰先填满自己的 lane，再让其他采集器投递。
    tokio::time::sleep(Duration::from_millis(30)).await;
    let mut side_accepted = [0u64; 3];
    for (index, lane) in [
        CollectorLane::Process,
        CollectorLane::Network,
        CollectorLane::Dns,
    ]
    .into_iter()
    .enumerate()
    {
        let producer = pipeline.producer(lane);
        for seq in 0..SIDE {
            if producer
                .send(event(EventType::File, seq))
                .await
                .is_accepted()
            {
                side_accepted[index] += 1;
            }
        }
    }
    let file_accepted = flood.await.unwrap();
    pipeline.shutdown().await.unwrap();
    let metrics = pipeline.metrics().unwrap();

    println!(
        "file flood: accepted={file_accepted}/{FLOOD} dropped={} ; side accepted={side_accepted:?}",
        FLOOD - file_accepted
    );
    println!(
        "batches={} persisted={} avg_batch={:.1} max_batch={} pending={}",
        metrics.batches,
        metrics.events_persisted,
        metrics.average_batch_size.unwrap_or(0.0),
        max_batch.load(Ordering::Relaxed),
        metrics.pending_batches
    );

    // 结构性断言：文件 lane 有界（必丢），其他三条 lane 一条不丢。
    assert!(
        file_accepted < FLOOD,
        "bounded file lane must reject under flood"
    );
    assert_eq!(
        side_accepted,
        [SIDE, SIDE, SIDE],
        "process/network/dns must not be displaced by the file flood"
    );
    assert_eq!(metrics.events_quarantined, 0);
    assert_eq!(metrics.pending_batches, 0, "shutdown must drain every lane");
    // 已接受的每一条都必须落盘（接受 = 进入队列，不等于已持久化，但不得静默消失）。
    assert_eq!(
        metrics.events_persisted,
        file_accepted + SIDE * 3,
        "accepted events must all reach persistence"
    );
    assert_eq!(persisted.load(Ordering::Relaxed), metrics.events_persisted);
    assert!(
        max_batch.load(Ordering::Relaxed) <= 256,
        "batch cap enforced"
    );
}

/// 测试二：网络洪峰不直接挤占其他采集器。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "stress test; run explicitly with --ignored"]
async fn network_flood_does_not_displace_other_collectors() {
    const FLOOD: u64 = 30_000;
    const SIDE: u64 = 300;

    let (mut pipeline, _, _, _) = build(config(2_048, 4_096, 2_048, 1_024, 256));
    pipeline.start().unwrap();

    let network = pipeline.producer(CollectorLane::Network);
    let flood = tokio::spawn(async move {
        let mut accepted = 0u64;
        for seq in 0..FLOOD {
            if network
                .send(event(EventType::Network, seq))
                .await
                .is_accepted()
            {
                accepted += 1;
            }
        }
        accepted
    });
    tokio::time::sleep(Duration::from_millis(30)).await;

    let mut side_accepted = [0u64; 3];
    for (index, lane) in [
        CollectorLane::Process,
        CollectorLane::File,
        CollectorLane::Dns,
    ]
    .into_iter()
    .enumerate()
    {
        let producer = pipeline.producer(lane);
        for seq in 0..SIDE {
            if producer
                .send(event(EventType::Dns, seq))
                .await
                .is_accepted()
            {
                side_accepted[index] += 1;
            }
        }
    }
    let network_accepted = flood.await.unwrap();
    pipeline.shutdown().await.unwrap();
    let metrics = pipeline.metrics().unwrap();

    println!(
        "network flood: accepted={network_accepted}/{FLOOD} dropped={} ; side accepted={side_accepted:?}",
        FLOOD - network_accepted
    );
    assert!(network_accepted < FLOOD, "bounded network lane must reject");
    assert_eq!(side_accepted, [SIDE, SIDE, SIDE]);
    assert_eq!(metrics.pending_batches, 0);
    assert_eq!(metrics.events_persisted, network_accepted + SIDE * 3);
}

/// 测试三：四条 lane 同时满载时的公平性、落盘完整性与资源边界。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "stress test; run explicitly with --ignored"]
async fn all_lanes_saturated_stay_fair_and_complete() {
    const PER_LANE: u64 = 6_000;

    let (mut pipeline, _, _, max_batch) = build(config(1_024, 1_024, 1_024, 1_024, 128));
    pipeline.start().unwrap();

    let mut floods = Vec::new();
    for lane in CollectorLane::ALL {
        let producer = pipeline.producer(lane);
        floods.push(tokio::spawn(async move {
            let mut accepted = 0u64;
            for seq in 0..PER_LANE {
                if producer
                    .send(event(EventType::File, seq))
                    .await
                    .is_accepted()
                {
                    accepted += 1;
                }
            }
            accepted
        }));
    }
    let mut accepted = Vec::new();
    for flood in floods {
        accepted.push(flood.await.unwrap());
    }
    pipeline.shutdown().await.unwrap();
    let metrics = pipeline.metrics().unwrap();

    println!(
        "all lanes: accepted={accepted:?} persisted={} batches={} avg_batch={:.1} max_batch={}",
        metrics.events_persisted,
        metrics.batches,
        metrics.average_batch_size.unwrap_or(0.0),
        max_batch.load(Ordering::Relaxed)
    );
    for lane in &metrics.lanes {
        println!("  lane {} persisted={}", lane.lane, lane.persisted);
    }

    let total_accepted: u64 = accepted.iter().sum();
    assert_eq!(
        metrics.events_persisted, total_accepted,
        "every accepted event must be persisted"
    );
    assert_eq!(metrics.pending_batches, 0);
    // 公平性：每条 lane 都拿到了持久化机会（无饥饿）。
    for lane in &metrics.lanes {
        assert!(
            lane.persisted > 0,
            "lane {} was starved under simultaneous saturation",
            lane.lane
        );
    }
    // 资源边界：单批不超过配置上限，队列容量未被突破。
    assert!(max_batch.load(Ordering::Relaxed) <= 128);
    let health = pipeline.health();
    for lane in &health.lanes {
        assert!(
            lane.depth <= lane.capacity,
            "lane {} exceeded capacity",
            lane.lane
        );
    }
    // 公平性：没有哪条 lane 占到已落盘事件的 60% 以上（权重 3/2/3/2，理论份额约 30%）。
    for lane in &metrics.lanes {
        let share = lane.persisted as f64 / metrics.events_persisted as f64;
        assert!(
            share < 0.6,
            "lane {} took {:.1}% of persistence, scheduler is not fair",
            lane.lane,
            share * 100.0
        );
    }
}

/// 测试五：服务生命周期等价检查（流水线启停 + 队列正确关闭）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "stress test; run explicitly with --ignored"]
async fn lifecycle_start_stop_restart_leaves_no_pending_work() {
    let (mut pipeline, _, _, _) = build(config(512, 512, 512, 512, 64));
    pipeline.start().unwrap();
    let producer = pipeline.producer(CollectorLane::Process);
    for seq in 0..1_000u64 {
        producer.send(event(EventType::Process, seq)).await;
    }
    assert!(pipeline.is_running());
    pipeline.shutdown().await.unwrap();
    let first = pipeline.metrics().unwrap();
    assert_eq!(first.pending_batches, 0);
    assert!(!pipeline.is_running());

    // 重启：新建实例，确认不会继承上一轮的待处理状态。
    let (mut restarted, _, _, _) = build(config(512, 512, 512, 512, 64));
    restarted.start().unwrap();
    let producer = restarted.producer(CollectorLane::Dns);
    for seq in 0..10u64 {
        producer.send(event(EventType::Dns, seq)).await;
    }
    restarted.shutdown().await.unwrap();
    let second = restarted.metrics().unwrap();
    assert_eq!(second.pending_batches, 0);
    assert_eq!(second.events_persisted, 10);
    println!(
        "lifecycle: first persisted={} second persisted={}",
        first.events_persisted, second.events_persisted
    );
}
