//! 真实文件读写事件的路径关联与去重语义集成测试。
//!
//! 拆分自 `src/monitoring.rs`，原因见 `tests/real_process_events.rs`。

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

/// 阶段 3 / M2-A / M2-B：默认不订阅高频 `Read`/`Write`；显式开启后必须能采集到，
/// 且路径来自文件对象关联（`path_source` + 事件本身无路径），而非事件自带字段。
///
/// 说明：Kernel-File 是整机范围提供程序，开启读写关键字会同时记录其它进程的读写，
/// 因此本用例把采集窗口压到最短，事件查询一律按隔离目录前缀收敛。
#[tokio::test]
async fn real_file_read_write_events_resolve_paths_by_association() {
    // 与其他真实采集用例串行：单机会话会复制整机事件洪峰。
    let _gate = HOT_PATH_TEST_GATE.lock().await;
    use std::io::Write as _;

    use aegirn_collector_core::{FileEventNormalizer, FilePipelineEventSink};
    use aegirn_collector_windows::WindowsFileCollector;
    use aegirn_event_model::FilePayload;
    use aegirn_storage::repositories::{EventOrder, EventWindow, FileEventFilter};


    #[derive(Debug)]
    struct Captured {
        payload: FilePayload,
    }

    async fn load_rows(db: &Database, device: DeviceId, prefix: &str) -> Vec<Captured> {
        let end = Utc::now();
        let window = EventWindow {
            start: end - chrono::Duration::hours(1),
            end,
            event_type: Some(EventType::File),
            severity: None,
            device_id: Some(device.as_uuid()),
            process_instance_id: None,
            event_id: None,
            payload_pid: None,
            process_action: None,
            file: FileEventFilter {
                operation: None,
                path: None,
                path_prefix: Some(prefix.to_string()),
            },
            order: EventOrder::Asc,
            limit: 100,
            after: None,
        };
        let Ok(summaries) = aegirn_storage::EventRepository::page(db, &window).await else {
            return Vec::new();
        };
        let mut rows = Vec::new();
        for summary in summaries.into_iter().take(100) {
            let Ok(Some(detail)) = aegirn_storage::EventRepository::detail(
                db,
                uuid::Uuid::parse_str(&summary.event_id).unwrap_or_default(),
                summary.event_time,
            )
            .await
            else {
                continue;
            };
            let Some(json) = detail.payload else { continue };
            let Ok(payload) = serde_json::from_value::<FilePayload>(json.0) else {
                continue;
            };
            rows.push(Captured { payload });
        }
        rows
    }

    async fn wait_for_read_rows(
        db: &Database,
        device: DeviceId,
        prefix: &str,
        name: &str,
    ) -> Vec<Captured> {
        let name = name.to_string();
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        loop {
            let rows = load_rows(db, device, prefix).await;
            let has_read = rows.iter().any(|row| {
                row.payload.operation.as_str() == "read"
                    && row
                        .payload
                        .path
                        .to_lowercase()
                        .ends_with(&name.to_lowercase())
            });
            if has_read {
                return rows;
            }
            if std::time::Instant::now() > deadline {
                return rows;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }

    // 隔离测试目录：只放一个探针文件，操作仅限该目录。
    let ops = tempfile::tempdir().unwrap();
    let ops_dir = ops.path();
    let prefix = format!("{}", ops_dir.display());
    let probe = ops_dir.join("rw-probe.txt");

    let temp = tempfile::tempdir().unwrap();
    let mut config = AppConfig::default();
    config.paths.data_root = Some(temp.path().to_string_lossy().into_owned());
    config.metrics.sample_interval_ms = 250;
    config.metrics.probe_timeout_ms = 200;
    config.file_collector.session_name = format!("AEGIRN-FileRwIntegration-{}", std::process::id());
    config.file_collector.enabled = true;
    config.file_collector.include_read_write = true;

    let db = Database::connect_sqlite(&temp.path().join("events.db"), 5_000)
        .await
        .unwrap();
    aegirn_storage::run_migrations(&db).await.expect("schema");
    let paths = config.resolve_storage_paths(false).unwrap();
    std::fs::create_dir_all(&paths.wal_dir).unwrap();

    let device = DeviceId::new();
    let (monitor, _snapshots) = RuntimeMonitor::start(&config, &paths, Some(db.clone()))
        .await
        .unwrap();
    let intake = monitor
        .intake(CollectorLane::Process)
        .expect("process lane intake");
    let file_sink = Arc::new(FilePipelineEventSink::with_intake(
        intake,
        FileEventNormalizer::new(device),
    ));
    let mut collector = WindowsFileCollector::new(config.file_collector.clone(), file_sink, None);
    if let Err(error) = collector.start_with_device(device).await {
        eprintln!(
            "SKIP: file ETW capture unavailable in this session ({}: {})",
            error.code(),
            error
        );
        monitor.shutdown().await;
        db.close().await;
        return;
    }
    assert!(collector.status().include_read_write, "必须订阅读写事件");

    // 真实读写：写入 → 读回。
    std::fs::write(&probe, b"first").unwrap();
    let mut handle = std::fs::OpenOptions::new()
        .append(true)
        .open(&probe)
        .expect("open probe for append");
    handle.write_all(b" second").expect("append probe");
    handle.flush().expect("flush probe");
    drop(handle);
    let content = std::fs::read_to_string(&probe).expect("read probe back");
    assert_eq!(content, "first second");

    let rows = wait_for_read_rows(&db, device, &prefix, "rw-probe.txt").await;
    let read = rows
        .iter()
        .find(|row| {
            row.payload.operation.as_str() == "read"
                && row.payload.path.to_lowercase().ends_with("rw-probe.txt")
        })
        .unwrap_or_else(|| {
            panic!(
                "缺少 read 事件: {:?}",
                rows.iter()
                    .map(|r| r.payload.operation.as_str())
                    .collect::<Vec<_>>()
            )
        });

    // 读写事件本身不带路径：Read 路径必须来自文件对象/文件键关联。
    // （契约：Write 在分发层进入大文件聚合状态机，不逐条落库，因此这里只验收 Read。）
    assert!(
        read.payload.raw_path.is_none(),
        "读事件不得声称自带路径: {read:?}"
    );
    assert!(
        read.payload.path.to_lowercase().ends_with("rw-probe.txt"),
        "关联出的路径必须是真实文件: {read:?}"
    );
    let source = read
        .payload
        .collector
        .as_ref()
        .and_then(|meta| meta.path_source.as_deref())
        .unwrap_or_default();
    assert!(
        matches!(source, "file_object" | "file_key"),
        "路径必须来自关联缓存而非事件字段: {read:?}"
    );
    // 小体量 Write 不得逐条落库（大文件阈值告警由采集器单测覆盖）。
    assert!(
        !rows
            .iter()
            .any(|row| row.payload.operation.as_str() == "write"),
        "Write 应按当前契约聚合而非逐条落库: {:?}",
        rows.iter()
            .map(|r| r.payload.operation.as_str())
            .collect::<Vec<_>>()
    );

    eprintln!(
        "M2-B 路径关联: rows={} ops={:?} 指标={}",
        rows.len(),
        rows.iter()
            .map(|r| r.payload.operation.as_str())
            .collect::<Vec<_>>(),
        collector.status().metrics.summary()
    );
    collector.stop_collector().await.unwrap();
    assert!(
        !aegirn_collector_windows::session_exists_named(&config.file_collector.session_name),
        "停止后存在遗留文件 ETW 会话"
    );
    monitor.shutdown().await;
    db.close().await;
}
