use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use tokio::runtime::Runtime;
use aegirn_app_common::metrics::LatencyHistogram;
use aegirn_app_common::{DeviceId, AEGIRNResult};
use aegirn_event_model::{ConsumeOutcome, EventSink, EventType, Severity, UnifiedEvent};
use aegirn_event_pipeline::backpressure::{BackpressureConfig, WatermarkState};
use aegirn_event_pipeline::{DedupEngine, FilterEngine, Normalizer, PipelineConfig, PipelineManager};

fn event() -> UnifiedEvent {
    UnifiedEvent::new(
        DeviceId::new(),
        EventType::Dns,
        Utc::now(),
        "criterion",
        Severity::Medium,
        serde_json::json!({"measurement": true}),
    )
}

#[derive(Default)]
struct Counter {
    completed: AtomicU64,
    changed: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl EventSink for Counter {
    async fn consume(&self, _: UnifiedEvent) -> AEGIRNResult<ConsumeOutcome> {
        self.completed.fetch_add(1, Relaxed);
        self.changed.notify_one();
        Ok(ConsumeOutcome::Success)
    }
}

impl Counter {
    async fn wait_for(&self, count: u64) {
        loop {
            let notification = self.changed.notified();
            if self.completed.load(Relaxed) >= count {
                return;
            }
            notification.await;
        }
    }
}

fn stages(criterion: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let fixture = event();
    let filter = FilterEngine::new(Default::default()).unwrap();
    let normalize = Normalizer::new(Default::default()).unwrap();
    let dedup = DedupEngine::new(Default::default()).unwrap();
    let watermark = WatermarkState::default();
    let config = BackpressureConfig::default();
    let latency = LatencyHistogram::default();
    let mut group = criterion.benchmark_group("pipeline/stages");
    group.throughput(Throughput::Elements(1));
    group.bench_function("filter", |bench| {
        bench.iter(|| rt.block_on(filter.evaluate(black_box(&fixture))));
    });
    group.bench_function("normalize", |bench| {
        bench.iter(|| normalize.normalize(black_box(fixture.clone())).unwrap());
    });
    group.bench_function("dedup", |bench| {
        bench.iter(|| rt.block_on(dedup.check(black_box(&fixture))));
    });
    group.bench_function("backpressure", |bench| {
        bench.iter(|| {
            watermark.update(black_box(96.0), &config);
            watermark.update(black_box(10.0), &config)
        });
    });
    group.bench_function("metric_update", |bench| {
        bench.iter(|| latency.record(black_box(Duration::from_micros(13))));
    });
    group.bench_function("metric_snapshot", |bench| {
        bench.iter(|| black_box(latency.snapshot()));
    });
    group.finish();
}

fn queue(criterion: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let counter = Arc::new(Counter::default());
    let mut manager = PipelineManager::new(PipelineConfig::default(), counter.clone()).unwrap();
    let producer = rt.block_on(manager.start()).unwrap().producer;
    let fixture = event();
    let mut group = criterion.benchmark_group("pipeline/queue");
    group.throughput(Throughput::Elements(1));
    let mut total = 0;
    group.bench_function("round_trip", |bench| {
        bench.iter(|| {
            rt.block_on(async {
                total += 1;
                assert!(producer.send(fixture.clone()).await.is_accepted());
                counter.wait_for(total).await;
            })
        });
    });
    group.bench_function("snapshot", |bench| {
        bench.iter(|| black_box(manager.health()))
    });
    group.finish();

    let mut group = criterion.benchmark_group("pipeline/paced_100ms");
    for rate in [100, 500, 1000, 5000] {
        let per_tick = rate / 100;
        group.throughput(Throughput::Elements(rate / 10));
        group.bench_with_input(BenchmarkId::from_parameter(rate), &per_tick, |bench, per_tick| {
            bench.iter_custom(|iterations| rt.block_on(async {
                let start = Instant::now();
                let mut timer = tokio::time::interval(Duration::from_millis(10));
                timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let mut high_water = 0;
                for _ in 0..iterations {
                    for _ in 0..10 {
                        timer.tick().await;
                        for _ in 0..*per_tick {
                            assert!(producer.send(fixture.clone()).await.is_accepted());
                            total += 1;
                            high_water = high_water.max(producer.len());
                        }
                    }
                }
                counter.wait_for(total).await;
                timer.tick().await;
                let elapsed = start.elapsed();
                eprintln!("rate target {rate}/s: {} submitted in {:?}, peak sampled queue length {high_water}, end length {}", iterations * rate / 10, elapsed, producer.len());
                elapsed
            }));
        });
    }
    group.finish();
    rt.block_on(manager.shutdown()).unwrap();
}

criterion_group! {
    name = pipeline_benches;
    config = Criterion::default().sample_size(10).warm_up_time(Duration::from_millis(300)).measurement_time(Duration::from_millis(700));
    targets = stages, queue
}
criterion_main!(pipeline_benches);
