use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use criterion::{criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion, Throughput};
use tokio::runtime::Runtime;
use aegirn_app_common::DeviceId;
use aegirn_event_model::{EventType, Severity, UnifiedEvent};
use aegirn_storage::wal::recovery::recover;
use aegirn_storage::wal::segment::{encode_event_record, scan_segment, SegmentWriter};
use aegirn_storage::wal::{BatchSink, WalManager};
use aegirn_storage::{BatchWriter, Database, FlushPolicy, WalConfig};

fn config(dir: &tempfile::TempDir) -> WalConfig {
    WalConfig {
        dir: dir.path().to_owned(),
        min_free_disk_bytes: 0,
        flush: FlushPolicy::Manual,
        ..Default::default()
    }
}

fn event() -> UnifiedEvent {
    UnifiedEvent::new(
        DeviceId::new(),
        EventType::System,
        Utc::now(),
        "criterion",
        Severity::Medium,
        serde_json::json!({"measurement": true}),
    )
}

fn append(criterion: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let sample = event();
    let mut group = criterion.benchmark_group("wal/append");
    for (name, policy) in [
        ("buffered", FlushPolicy::Manual),
        ("synced", FlushPolicy::EveryRecord),
    ] {
        for size in [1, 100] {
            group.throughput(Throughput::Elements(size));
            let events = vec![sample.clone(); size as usize];
            group.bench_with_input(BenchmarkId::new(name, size), &events, |bench, events| {
                bench.iter_batched(
                    || {
                        let dir = tempfile::tempdir().unwrap();
                        let mut cfg = config(&dir);
                        cfg.flush = policy.clone();
                        let (manager, _) = WalManager::open(cfg).unwrap();
                        (manager, dir)
                    },
                    |(manager, dir)| {
                        if size == 1 {
                            rt.block_on(manager.append(&events[0])).unwrap();
                        } else {
                            rt.block_on(manager.append_batch(events)).unwrap();
                        }
                        (manager, dir)
                    },
                    BatchSize::PerIteration,
                );
            });
        }
    }
    group.throughput(Throughput::Elements(1));
    group.bench_function("os_cached/1", |bench| {
        bench.iter_batched(
            || {
                let dir = tempfile::tempdir().unwrap();
                let cfg = config(&dir);
                let writer = SegmentWriter::create(&cfg, 1).unwrap();
                let bytes = encode_event_record(&sample, 1, cfg.max_record_payload).unwrap();
                (writer, bytes, dir)
            },
            |(mut writer, bytes, dir)| {
                writer.append_encoded(&bytes).unwrap();
                writer.flush_to_os().unwrap();
                (writer, dir)
            },
            BatchSize::PerIteration,
        );
    });
    group.finish();
}

fn confirm_and_recover(criterion: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let mut group = criterion.benchmark_group("wal/confirm");
    for size in [1, 100] {
        group.throughput(Throughput::Elements(size));
        let events: Vec<_> = (0..size).map(|_| event()).collect();
        group.bench_with_input(
            BenchmarkId::from_parameter(size),
            &events,
            |bench, events| {
                bench.iter_batched(
                    || {
                        let dir = tempfile::tempdir().unwrap();
                        let (wal, _) = WalManager::open(config(&dir)).unwrap();
                        let (_, sequence) = rt.block_on(wal.append_batch(events)).unwrap();
                        (wal, sequence, dir)
                    },
                    |(wal, sequence, dir)| {
                        if size == 1 {
                            rt.block_on(wal.ack(sequence)).unwrap();
                        } else {
                            rt.block_on(wal.ack_prefix(sequence)).unwrap();
                        }
                        (wal, dir)
                    },
                    BatchSize::PerIteration,
                );
            },
        );
    }
    group.finish();

    let dir = tempfile::tempdir().unwrap();
    let cfg = config(&dir);
    let events: Vec<_> = (0..500).map(|_| event()).collect();
    let (wal, _) = WalManager::open(cfg.clone()).unwrap();
    rt.block_on(wal.append_batch(&events)).unwrap();
    rt.block_on(wal.shutdown()).unwrap();
    let space = wal.space_usage().unwrap();
    eprintln!(
        "WAL fixture: {} events, {} bytes, {} segments",
        events.len(),
        space.wal_bytes,
        space.segments
    );
    let segment = cfg.dir.join(cfg.segment_file_name(1));
    let mut group = criterion.benchmark_group("wal/read");
    group.throughput(Throughput::Elements(events.len() as u64));
    group.bench_function("segment", |bench| {
        bench.iter(|| scan_segment(&segment, cfg.max_record_payload).unwrap());
    });
    group.bench_function("recover", |bench| {
        bench.iter(|| recover(&cfg.dir, cfg.max_record_payload).unwrap());
    });
    group.finish();

    if let Ok(url) = std::env::var("AEGIRN_DATABASE_URL") {
        let db = Arc::new(
            rt.block_on(Database::connect(&url, 4, Duration::from_secs(5)))
                .unwrap(),
        );
        let writer = Arc::new(BatchWriter::new(Default::default()).unwrap());
        let mut group = criterion.benchmark_group("wal/mysql");
        group.throughput(Throughput::Elements(events.len() as u64));
        group.bench_function("replay_idempotent", |bench| {
            bench.iter_batched(
                || {
                    let replay_dir = tempfile::tempdir().unwrap();
                    std::fs::copy(&segment, replay_dir.path().join(cfg.segment_file_name(1)))
                        .unwrap();
                    let (wal, report) = WalManager::open(config(&replay_dir)).unwrap();
                    let batch = BatchSink::new(db.clone(), writer.clone(), Arc::new(wal));
                    (batch, report, replay_dir)
                },
                |(batch, report, dir)| {
                    rt.block_on(batch.replay(&report)).unwrap();
                    (batch, dir)
                },
                BatchSize::PerIteration,
            );
        });
        group.finish();
        let metrics = writer.metrics();
        eprintln!(
            "MySQL fixture totals: {} inserted, {} idempotent duplicates",
            metrics.event_persisted, metrics.duplicate_rows
        );
        rt.block_on(db.close());
    } else {
        eprintln!("MySQL replay omitted because AEGIRN_DATABASE_URL is unavailable");
    }
}

criterion_group! {
    name = wal_benches;
    config = Criterion::default().sample_size(10).warm_up_time(Duration::from_millis(300)).measurement_time(Duration::from_millis(700));
    targets = append, confirm_and_recover
}
criterion_main!(wal_benches);
