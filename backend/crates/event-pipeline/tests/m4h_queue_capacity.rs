//! M4-H-B：四类 Lane 队列容量、深度计数与内存边界回归测试。
//!
//! 这些用例只使用公开 API：入队深度用 `LaneSet`/`IsolatedPipeline` 的
//! `health()`，出队深度通过启动调度器后观察 `health()` 归零来验证。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use aegirn_app_common::{DeviceId, AEGIRNResult};
use aegirn_event_model::{EventType, Severity, UnifiedEvent};
use aegirn_event_pipeline::backpressure::{BackpressureConfig, DropReason, SendOutcome};
use aegirn_event_pipeline::{
    BatchEventSink, BatchPersistOutcome, CollectorLane, EventPreprocessor, IsolatedPipeline,
    IsolationConfig, IsolationHealth, LaneConfig, LaneSet, SchedulerConfig, StagedBatch,
};

const SMALL_CAPACITY: usize = 64;
const EXPECTED_DEFAULT_CAPACITY: usize = 73_728;

struct CountingSink {
    persisted: Arc<AtomicU64>,
}

#[async_trait]
impl BatchEventSink for CountingSink {
    async fn stage(&self, events: &[UnifiedEvent]) -> AEGIRNResult<StagedBatch> {
        let count = events.len() as u64;
        Ok(StagedBatch {
            first_sequence: 1,
            last_sequence: count,
            events: events.len(),
        })
    }

    async fn commit(
        &self,
        staged: &StagedBatch,
        events: &[UnifiedEvent],
    ) -> AEGIRNResult<BatchPersistOutcome> {
        assert_eq!(staged.events, events.len());
        self.persisted
            .fetch_add(events.len() as u64, Ordering::Relaxed);
        Ok(BatchPersistOutcome {
            persisted: events.len() as u64,
            duplicates: 0,
            quarantined: 0,
        })
    }

    fn name(&self) -> &'static str {
        "m4h-capacity-sink"
    }
}

struct PassThrough;

#[async_trait]
impl EventPreprocessor for PassThrough {
    async fn prepare(&self, event: UnifiedEvent) -> AEGIRNResult<Option<UnifiedEvent>> {
        Ok(Some(event))
    }

    fn name(&self) -> &'static str {
        "m4h-capacity-passthrough"
    }
}

fn small_config() -> IsolationConfig {
    let lane = LaneConfig {
        capacity: SMALL_CAPACITY,
        weight: 1,
    };
    IsolationConfig {
        process: lane,
        file: lane,
        network: lane,
        dns: lane,
        scheduler: SchedulerConfig {
            batch_size: 16,
            max_wait_ms: 10,
            quantum: 8,
            retry_backoff_ms: 10,
            max_retry_backoff_ms: 20,
            shutdown_timeout_ms: 10_000,
        },
        // M4 调度语义测试：关闭检测，保持批次/序号断言与既有口径一致。
        detection: aegirn_event_pipeline::isolation::DetectionConfig {
            enabled: false,
            ..Default::default()
        },
        behavior: Default::default(),
    }
}

fn lane_event_type(lane: CollectorLane) -> EventType {
    match lane {
        CollectorLane::Process => EventType::Process,
        CollectorLane::File => EventType::File,
        CollectorLane::Network => EventType::Network,
        CollectorLane::Dns => EventType::Dns,
    }
}

fn event(kind: EventType, seq: u64, severity: Severity) -> UnifiedEvent {
    let mut event = UnifiedEvent::new(
        DeviceId::new(),
        kind,
        Utc::now(),
        "m4h.capacity.test",
        severity,
        serde_json::json!({ "seq": seq }),
    );
    event.dedup_key = Some(format!("m4h-capacity:{kind:?}:{seq}"));
    event
}

fn build_pipeline() -> (IsolatedPipeline, Arc<AtomicU64>) {
    let persisted = Arc::new(AtomicU64::new(0));
    let pipeline = IsolatedPipeline::with_backpressure(
        small_config(),
        BackpressureConfig::default(),
        Arc::new(PassThrough),
        Arc::new(CountingSink {
            persisted: persisted.clone(),
        }),
    )
    .unwrap();
    (pipeline, persisted)
}

fn assert_health_consistent(health: &IsolationHealth) {
    let depth_sum: usize = health.lanes.iter().map(|lane| lane.depth).sum();
    let capacity_sum: usize = health.lanes.iter().map(|lane| lane.capacity).sum();
    assert_eq!(
        health.total_depth, depth_sum,
        "total_depth must equal the sum of per-lane depths"
    );
    assert_eq!(
        health.total_capacity, capacity_sum,
        "total_capacity must equal the sum of per-lane capacities"
    );
    assert_eq!(health.lanes.len(), CollectorLane::ALL.len());
    for lane in &health.lanes {
        assert!(
            lane.depth <= lane.capacity,
            "lane {} depth {} exceeded capacity {}",
            lane.lane,
            lane.depth,
            lane.capacity
        );
    }
}

fn depths_by_index(health: &IsolationHealth) -> [usize; 4] {
    let mut depths = [0usize; 4];
    for lane in &health.lanes {
        let index = CollectorLane::ALL
            .iter()
            .find(|candidate| candidate.as_str() == lane.lane)
            .map(|candidate| candidate.index())
            .expect("health contains a known collector lane");
        depths[index] = lane.depth;
    }
    depths
}

async fn wait_until(mut condition: impl FnMut() -> bool) {
    for _ in 0..600 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("condition not reached within 6s");
}

#[test]
fn default_capacity_is_73728_and_health_totals_are_consistent() {
    let config = IsolationConfig::default();
    config.validate().unwrap();
    assert_eq!(config.total_capacity(), EXPECTED_DEFAULT_CAPACITY);

    let expected = [
        ("process", 16_384usize, 3u32),
        ("file", 32_768, 2),
        ("network", 16_384, 3),
        ("dns", 8_192, 2),
    ];
    for (lane, (name, capacity, weight)) in CollectorLane::ALL.into_iter().zip(expected) {
        let configured = config.lane(lane);
        assert_eq!(lane.as_str(), name);
        assert_eq!(configured.capacity, capacity);
        assert_eq!(configured.weight, weight);
    }

    let lanes = LaneSet::new(config, BackpressureConfig::default()).unwrap();
    let health = lanes.health();
    assert_eq!(health.total_capacity, EXPECTED_DEFAULT_CAPACITY);
    assert_eq!(health.total_depth, 0);
    assert_health_consistent(&health);
}

#[tokio::test]
async fn lane_depths_follow_enqueue_and_scheduler_dequeue() {
    let (mut pipeline, persisted) = build_pipeline();
    let expected_depths = [10usize, 20, 30, 40];

    for (lane, count) in CollectorLane::ALL.into_iter().zip(expected_depths) {
        let producer = pipeline.producer(lane);
        for seq in 0..count as u64 {
            assert!(producer
                .send(event(lane_event_type(lane), seq, Severity::Info))
                .await
                .is_accepted());
        }
    }

    let before = pipeline.health();
    assert_eq!(depths_by_index(&before), expected_depths);
    assert_eq!(before.total_depth, expected_depths.iter().sum::<usize>());
    assert_eq!(before.total_capacity, SMALL_CAPACITY * 4);
    assert_health_consistent(&before);
    for lane in CollectorLane::ALL {
        let expected = expected_depths[lane.index()] as u64;
        let snapshot = before.lane(lane).unwrap();
        assert_eq!(snapshot.depth, expected as usize);
        assert_eq!(snapshot.enqueued, expected);
        assert_eq!(snapshot.dropped, 0);
        assert_eq!(snapshot.protection_failures, 0);
    }

    let expected_total = expected_depths.iter().sum::<usize>() as u64;
    pipeline.start().unwrap();
    wait_until(|| {
        let metrics = pipeline.metrics();
        pipeline.health().total_depth == 0
            && metrics
                .as_ref()
                .is_some_and(|m| m.events_picked == expected_total)
            && metrics
                .as_ref()
                .is_some_and(|m| m.events_persisted == expected_total)
    })
    .await;

    let after = pipeline.health();
    assert_eq!(depths_by_index(&after), [0usize; 4]);
    assert_eq!(after.total_depth, 0);
    assert_health_consistent(&after);

    let metrics = pipeline.metrics().unwrap();
    assert_eq!(
        metrics.events_picked,
        expected_depths.iter().sum::<usize>() as u64
    );
    assert_eq!(
        metrics.events_persisted,
        expected_depths.iter().sum::<usize>() as u64
    );
    assert_eq!(persisted.load(Ordering::Relaxed), metrics.events_persisted);

    pipeline.shutdown().await.unwrap();
    assert_eq!(pipeline.health().total_depth, 0);
}

#[tokio::test]
async fn full_lane_drops_and_protection_failures_stay_bounded() {
    let bp = BackpressureConfig {
        audit_capacity: 8,
        ..BackpressureConfig::default()
    };
    let lanes = LaneSet::new(small_config(), bp).unwrap();
    let producer = lanes.producer(CollectorLane::File);

    // 用受保护事件填满队列，填充过程本身不产生丢弃。
    for seq in 0..SMALL_CAPACITY as u64 {
        assert!(producer
            .send(event(EventType::File, seq, Severity::Critical))
            .await
            .is_accepted());
    }

    let filled = lanes.health();
    let filled_lane = filled.lane(CollectorLane::File).unwrap();
    assert_eq!(filled_lane.depth, SMALL_CAPACITY);
    assert_eq!(filled_lane.enqueued, SMALL_CAPACITY as u64);
    assert_eq!(filled_lane.dropped, 0);
    assert_eq!(filled_lane.protection_failures, 0);
    assert_health_consistent(&filled);

    // 满载时低级别事件降级为丢弃；高级别事件无法入队时显式保护失败。
    for seq in SMALL_CAPACITY as u64..SMALL_CAPACITY as u64 + 100 {
        assert_eq!(
            producer
                .send(event(EventType::File, seq, Severity::Info))
                .await,
            SendOutcome::Dropped {
                reason: DropReason::QueueFullUnprotected
            }
        );
    }
    assert_eq!(
        producer
            .send(event(
                EventType::File,
                SMALL_CAPACITY as u64 + 100,
                Severity::Critical
            ))
            .await,
        SendOutcome::ProtectionFailed
    );

    let after = lanes.health();
    let lane = after.lane(CollectorLane::File).unwrap();
    assert_eq!(
        lane.depth, SMALL_CAPACITY,
        "failed sends must not raise depth"
    );
    assert_eq!(lane.capacity, SMALL_CAPACITY);
    assert!(lane.depth <= lane.capacity);
    assert_eq!(lane.enqueued, SMALL_CAPACITY as u64);
    assert_eq!(lane.dropped, 100);
    assert_eq!(lane.protection_failures, 1);
    assert_eq!(lane.received, SMALL_CAPACITY as u64 + 101);
    assert!(lane.has_loss());
    assert_health_consistent(&after);

    let totals = producer.drop_totals();
    assert_eq!(
        totals.by_reason[&DropReason::QueueFullUnprotected],
        100,
        "audit totals must match dropped counter"
    );
    let snapshot = producer.audit().snapshot();
    assert_eq!(snapshot.total_dropped, 100);
    assert_eq!(snapshot.total_protection_failures, 1);
    assert_eq!(
        snapshot.recent.len(),
        8,
        "audit ring buffer must stay bounded by audit_capacity"
    );
}

#[tokio::test]
async fn shutdown_and_restart_reset_queue_depth_without_growth() {
    let (mut first, persisted) = build_pipeline();
    first.start().unwrap();
    let producer = first.producer(CollectorLane::Dns);
    for seq in 0..50u64 {
        assert!(producer
            .send(event(EventType::Dns, seq, Severity::Critical))
            .await
            .is_accepted());
    }
    first.shutdown().await.unwrap();

    let first_health = first.health();
    assert_eq!(first_health.total_depth, 0);
    assert_eq!(depths_by_index(&first_health), [0usize; 4]);
    assert_health_consistent(&first_health);
    let first_metrics = first.metrics().unwrap();
    assert_eq!(first_metrics.pending_batches, 0);
    assert_eq!(first_metrics.events_persisted, 50);
    assert_eq!(persisted.load(Ordering::Relaxed), 50);

    let (mut restarted, _) = build_pipeline();
    let fresh = restarted.health();
    assert_eq!(fresh.total_depth, 0);
    for lane in CollectorLane::ALL {
        let snapshot = fresh.lane(lane).unwrap();
        assert_eq!(snapshot.depth, 0);
        assert_eq!(snapshot.received, 0);
        assert_eq!(snapshot.enqueued, 0);
        assert_eq!(snapshot.dropped, 0);
        assert_eq!(snapshot.protection_failures, 0);
    }

    restarted.start().unwrap();
    restarted.shutdown().await.unwrap();
    let after = restarted.health();
    assert_eq!(after.total_depth, 0);
    assert_eq!(depths_by_index(&after), [0usize; 4]);
    assert_health_consistent(&after);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_small_batches_do_not_drift() {
    const ROUNDS: usize = 300;
    const PER_ROUND: usize = CollectorLane::ALL.len();

    let (mut pipeline, persisted) = build_pipeline();
    pipeline.start().unwrap();
    let producers: Vec<_> = CollectorLane::ALL
        .into_iter()
        .map(|lane| pipeline.producer(lane))
        .collect();

    let mut accepted = 0u64;
    for round in 0..ROUNDS {
        for (index, producer) in producers.iter().enumerate() {
            let lane = producer.lane();
            let seq = (round * PER_ROUND + index) as u64;
            assert!(producer
                .send(event(lane_event_type(lane), seq, Severity::Info))
                .await
                .is_accepted());
            accepted += 1;
        }
        if (round + 1) % 10 == 0 {
            wait_until(|| {
                let health = pipeline.health();
                health.total_depth == 0
                    && pipeline
                        .metrics()
                        .is_some_and(|metrics| metrics.events_picked >= accepted)
            })
            .await;
            let health = pipeline.health();
            assert_eq!(health.total_depth, 0, "depth drifted at round {round}");
            assert_health_consistent(&health);
        }
    }

    wait_until(|| {
        pipeline.health().total_depth == 0
            && pipeline
                .metrics()
                .is_some_and(|metrics| metrics.events_picked == accepted)
    })
    .await;

    let health = pipeline.health();
    assert_eq!(health.total_depth, 0);
    assert_eq!(depths_by_index(&health), [0usize; 4]);
    assert_health_consistent(&health);

    let metrics = pipeline.metrics().unwrap();
    assert_eq!(metrics.events_picked, accepted);
    assert_eq!(metrics.events_persisted, accepted);
    assert_eq!(persisted.load(Ordering::Relaxed), accepted);
    assert_eq!(metrics.pending_batches, 0);

    pipeline.shutdown().await.unwrap();
    assert_eq!(pipeline.health().total_depth, 0);
}
