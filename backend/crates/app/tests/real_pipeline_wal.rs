//! 流水线落库与 WAL 故障处理（不依赖 ETW）集成测试。
//!
//! 拆分自 `src/monitoring.rs`。这组用例只依赖 MySQL 与 WAL，不需要管理员权限，
//! 因此单独成篇：无 ETW 环境下也能快速验证落库与损坏 WAL 的故障路径。

#![allow(unused_imports, dead_code)]

use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use aegirn_app::monitoring::RuntimeMonitor;
use aegirn_app_api::monitoring::{
    MetricHistoryPoint, MonitoringReceiver, MonitoringSnapshot, PipelineHealthSnapshot,
    PipelineMetrics, RuntimeStatus,
};
use aegirn_app_common::metrics::SampleWindow;
use aegirn_app_common::{DeviceId, AEGIRNResult};
use aegirn_config::{model::MetricsConfig, AppConfig, ResolvedPaths};
use aegirn_event_model::{EventType, Severity, UnifiedEvent};
use aegirn_event_pipeline::processing::ProcessingSink;
use aegirn_event_pipeline::{
    BatchEventSink, CollectorLane, DedupConfig, DedupPolicy, Intake, IsolatedPipeline,
    PipelineConfig, PipelineView,
};
use aegirn_storage::wal::{
    BatchSink, BatchSinkMetrics, WalBatchSink, WalManager, WalMetrics, WalOnlyBatchSink,
};
use aegirn_storage::{
    BatchWriter, BatchWriterConfig, Database, DatabaseMetrics, FlushPolicy, WalConfig,
};

/// 真实 ETW 用例的串行闸门：同一测试二进制内的多个真实采集用例必须串行，
/// 否则多个 ETW 会话会把整机事件复制多份、压垮共享流水线并造成假失败。
static HOT_PATH_TEST_GATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn real_pipeline_commits_to_mysql_and_faults_on_unreadable_wal() {
    let Ok(url) = std::env::var("AEGIRN_DATABASE_URL") else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let mut config = AppConfig::default();
    config.collection.wal_dir = temp.path().to_string_lossy().into_owned();
    config.metrics.sample_interval_ms = 250;
    config.metrics.probe_timeout_ms = 200;
    let db = Database::connect(&url, 2, Duration::from_secs(5))
        .await
        .unwrap();
    // 该用例直接启动运行时监控，不经过 bootstrap，因此必须自行建表，
    // 否则在全新数据库上会因缺少 security_event 而超时失败。
    aegirn_storage::run_migrations(&db)
        .await
        .expect("test schema migrations");
    let paths = config.resolve_storage_paths(false).unwrap();
    let (monitor, mut snapshots) = RuntimeMonitor::start(&config, &paths, Some(db.clone()))
        .await
        .unwrap();
    let event = UnifiedEvent::new(
        DeviceId::new(),
        EventType::System,
        Utc::now(),
        "metric-test",
        Severity::High,
        serde_json::json!({}),
    );
    let producer = monitor
        .intake(CollectorLane::Process)
        .expect("process lane intake");
    assert!(producer.send(event).await.is_accepted());
    let snapshot = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            snapshots.changed().await.unwrap();
            let snapshot = snapshots.borrow_and_update().clone().unwrap();
            if snapshot
                .metrics
                .wal
                .as_ref()
                .is_some_and(|wal| wal.acked_events == 1)
            {
                break snapshot;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(snapshot.health.status, RuntimeStatus::Healthy);
    assert!(snapshot.health.last_persisted_at.is_some());
    assert_eq!(
        snapshot
            .metrics
            .batch_writer
            .as_ref()
            .unwrap()
            .event_persisted,
        1
    );
    // M4-C：在线持久化走批量调度器，单事件路径的延迟直方图不再被写入。
    // 这里断言批量链路的真实事实：调度器落盘 1 条、批量适配器写入 1 行。
    let scheduler = snapshot.metrics.scheduler.as_ref().unwrap();
    assert_eq!(scheduler.events_persisted, 1);
    assert_eq!(scheduler.batches, 1);
    assert!(scheduler.persist_latency.is_some(), "batch latency recorded");
    assert_eq!(snapshot.metrics.batch.as_ref().unwrap().persisted, 1);
    let isolation = snapshot.metrics.isolation.as_ref().unwrap();
    assert_eq!(isolation.lanes.len(), 4);
    assert_eq!(isolation.total_depth, 0, "queue drained after persist");
    let process_lane = scheduler
        .lanes
        .iter()
        .find(|lane| lane.lane == "process")
        .expect("process lane metrics");
    assert_eq!(process_lane.persisted, 1);

    db.close().await;
    let unavailable = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            snapshots.changed().await.unwrap();
            let snapshot = snapshots.borrow_and_update().clone().unwrap();
            if snapshot.metrics.database.connected == Some(false) {
                break snapshot;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(unavailable.health.status, RuntimeStatus::Degraded);
    assert!(unavailable.health.last_error_at.is_some());
    monitor.shutdown().await;

    let bad_dir = tempfile::tempdir().unwrap();
    config.collection.wal_dir = bad_dir.path().to_string_lossy().into_owned();
    let bad_segment = bad_dir
        .path()
        .join(WalConfig::default().segment_file_name(1));
    std::fs::write(bad_segment, b"unsalvageable header").unwrap();
    let paths = config.resolve_storage_paths(false).unwrap();
    let (monitor, mut snapshots) = RuntimeMonitor::start(&config, &paths, None).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), snapshots.changed())
        .await
        .unwrap()
        .unwrap();
    let snapshot = snapshots.borrow().clone().unwrap();
    assert_eq!(snapshot.health.status, RuntimeStatus::Failed);
    assert!(snapshot.health.critical_faults.contains(&"wal_open_failed"));
    assert!(snapshot.metrics.wal.is_none());
    monitor.shutdown().await;
}

#[tokio::test]
async fn publishes_real_wal_only_pipeline_and_stops() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = AppConfig::default();
    config.collection.wal_dir = temp.path().to_string_lossy().into_owned();
    config.metrics = MetricsConfig {
        sample_interval_ms: 250,
        history_samples: 2,
        probe_timeout_ms: 200,
    };
    let paths = config.resolve_storage_paths(false).unwrap();
    let (monitor, mut snapshots) = RuntimeMonitor::start(&config, &paths, None).await.unwrap();
    let event = UnifiedEvent::new(
        DeviceId::new(),
        EventType::System,
        Utc::now(),
        "test",
        Severity::High,
        serde_json::json!({}),
    );
    let producer = monitor
        .intake(CollectorLane::Process)
        .expect("process lane intake");
    assert!(producer.send(event).await.is_accepted());
    let snapshot = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            snapshots.changed().await.unwrap();
            let snapshot = snapshots.borrow_and_update().clone().unwrap();
            if snapshot.history.len() == 2
                && snapshot
                    .metrics
                    .wal
                    .as_ref()
                    .is_some_and(|wal| wal.appended_events == 1)
            {
                break snapshot;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(snapshot.health.status, RuntimeStatus::Degraded);
    assert_eq!(snapshot.health.mysql, None);
    assert_eq!(snapshot.metrics.queue.as_ref().unwrap().received, 1);
    assert!(snapshot.metrics.event_received_per_second.is_some());
    assert_eq!(snapshot.metrics.wal.as_ref().unwrap().unacked_events, 1);
    assert!(snapshot.metrics.batch_writer.is_none());

    monitor.shutdown().await;
    let snapshot = snapshots.borrow().clone().unwrap();
    assert_eq!(snapshot.health.status, RuntimeStatus::Stopping);
}
