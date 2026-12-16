//! 真实进程事件端到端（ETW → 采集器 → 流水线 → WAL → SQLite）集成测试。
//!
//! 从 `src/monitoring.rs` 的 `#[cfg(test)] mod tests` 拆出：原实现让 9 个真实 ETW/SQLite
//! 用例共享同一个测试二进制，`cargo test -p aegirn-app` 需要 50 秒以上；拆成独立目标后
//! 每条命令各自成篇，互不累积。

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

/// 真实进程事件端到端验收：ETW → 采集器 → 标准化 → 流水线 → WAL → SQLite，
/// 并验证会话停止后无残留、重启后恢复采集。
///
/// 需要：管理员/`LocalSystem`（ETW）。权限不足时打印 SKIP 并返回，
/// 由 test-report 记录为"未执行"，不视为通过。
#[tokio::test]
async fn real_process_events_reach_wal_sqlite_and_recover_after_restart() {
    // 与其他真实采集用例串行：单机会话会复制整机事件洪峰。
    let _gate = HOT_PATH_TEST_GATE.lock().await;
    use std::process::{Command, Stdio};

    use aegirn_collector_core::{PipelineEventSink, ProcessEventNormalizer};
    use aegirn_collector_windows::WindowsProcessCollector;
    use aegirn_event_model::ProcessPayload;
    use aegirn_storage::repositories::{EventOrder, EventWindow};


    /// 通过既有仓储查询到的进程事件（摘要 + 详情载荷）。
    #[derive(Debug)]
    struct Captured {
        event_id: String,
        action: String,
        pid: u32,
        image_path: String,
        instance_id: Option<uuid::Uuid>,
        payload: ProcessPayload,
    }

    async fn load_rows(db: &Database, device: DeviceId, pid: u32) -> Vec<Captured> {
        let end = Utc::now();
        let window = EventWindow {
            start: end - chrono::Duration::hours(1),
            end,
            event_type: Some(EventType::Process),
            severity: None,
            device_id: Some(device.as_uuid()),
            process_instance_id: None,
            event_id: None,
            payload_pid: Some(pid),
            process_action: None,
            file: Default::default(),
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
            let payload: ProcessPayload = match serde_json::from_value(json.0) {
                Ok(payload) => payload,
                Err(_) => continue,
            };
            rows.push(Captured {
                event_id: summary.event_id.clone(),
                action: match payload.action {
                    aegirn_event_model::ProcessAction::Start => "start".to_string(),
                    aegirn_event_model::ProcessAction::Exit => "exit".to_string(),
                },
                pid: payload.pid,
                image_path: payload.image_path.clone(),
                instance_id: summary.process_instance_id.uuid(),
                payload,
            });
        }
        rows
    }

    async fn wait_for_pair(db: &Database, device: DeviceId, pid: u32) -> Vec<Captured> {
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            let rows = load_rows(db, device, pid).await;
            let start = rows.iter().any(|row| row.action == "start");
            let exit = rows.iter().any(|row| row.action == "exit");
            if start && exit {
                return rows;
            }
            if std::time::Instant::now() > deadline {
                return rows;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    let temp = tempfile::tempdir().unwrap();
    let mut config = AppConfig::default();
    config.paths.data_root = Some(temp.path().to_string_lossy().into_owned());
    config.metrics.sample_interval_ms = 250;
    config.metrics.probe_timeout_ms = 200;
    // 唯一会话名：避免与正在运行的 Windows 服务（AEGIRN-ProcessCollector）抢同名会话。
    config.collector.session_name = format!("AEGIRN-Integration-{}", std::process::id());

    let db = Database::connect_sqlite(&temp.path().join("events.db"), 5_000)
        .await
        .unwrap();
    aegirn_storage::run_migrations(&db).await.expect("schema");
    let paths = config.resolve_storage_paths(false).unwrap();
    std::fs::create_dir_all(&paths.wal_dir).unwrap();

    let device = DeviceId::new();
    let (monitor, mut snapshots) = RuntimeMonitor::start(&config, &paths, Some(db.clone()))
        .await
        .unwrap();
    let intake = monitor
        .intake(CollectorLane::Process)
        .expect("process lane intake");

    let sink = Arc::new(PipelineEventSink::with_intake(
        intake.clone(),
        ProcessEventNormalizer::new(device),
    ));
    let mut collector = WindowsProcessCollector::new(config.collector.clone(), sink);
    if let Err(error) = collector.start_with_device(device).await {
        eprintln!(
            "SKIP: ETW capture unavailable in this session ({}: {})",
            error.code(),
            error
        );
        monitor.shutdown().await;
        db.close().await;
        return;
    }
    assert!(
        aegirn_collector_windows::session_exists_named(&config.collector.session_name),
        "ETW 会话应处于活动状态"
    );

    // 1) 真实子进程：ping.exe（短命、无害、可确定退出码）。
    let mut child = Command::new("ping")
        .args(["-n", "2", "127.0.0.1"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn test child");
    let pid = child.id();
    let status = child.wait().expect("wait test child");
    assert!(status.success(), "测试子进程应正常退出");

    // 2) 创建 + 退出事件必须进入 SQLite。
    let rows = wait_for_pair(&db, device, pid).await;
    eprintln!(
        "M1 进程事件: rows={} actions={:?} 指标={}",
        rows.len(),
        rows.iter().map(|row| row.action.as_str()).collect::<Vec<_>>(),
        collector.status().metrics.summary()
    );
    assert!(
        rows.iter().any(|row| row.action == "start"),
        "未捕获创建事件: {rows:?}"
    );
    assert!(
        rows.iter().any(|row| row.action == "exit"),
        "未捕获退出事件: {rows:?}"
    );
    let start = rows.iter().find(|row| row.action == "start").unwrap();
    let exit = rows.iter().find(|row| row.action == "exit").unwrap();
    assert_ne!(start.event_id, exit.event_id, "创建与退出必须是不同事件");
    assert_eq!(start.instance_id, exit.instance_id, "必须关联到同一进程实例");
    assert_eq!(start.pid, pid);
    let name = start
        .payload
        .process_name
        .clone()
        .unwrap_or_default()
        .to_lowercase();
    assert_eq!(name, "ping.exe", "进程名必须真实");
    let path = start.image_path.clone();
    assert!(
        path.to_lowercase().ends_with("ping.exe") && path.contains(":\\"),
        "可执行文件路径必须是真实绝对路径: {path}"
    );
    // 命令行不可得时必须显式标记，且不是伪造值。
    assert_eq!(exit.pid, pid);
    assert_eq!(
        start.payload.action,
        aegirn_event_model::ProcessAction::Start
    );
    assert!(
        start
            .payload
            .completeness
            .iter()
            .any(|field| field == "command_line"),
        "命令行不可得时必须显式标记: {:?}",
        start.payload.completeness
    );
    assert!(start.payload.command_line.is_none());

    // 3) WAL 与批量持久化指标真实前进。监控快照按固定节奏采样，
    //    必须等待到"已包含 WAL 与批量写入指标"的那一帧，避免依赖时序。
    let snapshot = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if snapshots.changed().await.is_err() {
                return None;
            }
            let current = snapshots.borrow_and_update().clone();
            let Some(current) = current else { continue };
            let wal_ready = current
                .metrics
                .wal
                .as_ref()
                .is_some_and(|wal| wal.appended_events >= 2);
            let writer_ready = current
                .metrics
                .batch_writer
                .as_ref()
                .is_some_and(|writer| writer.event_persisted >= 2);
            if wal_ready && writer_ready {
                return Some((*current).clone());
            }
        }
    })
    .await
    .expect("等待 WAL/持久化指标超时")
    .expect("监控通道已关闭");

    let wal = snapshot.metrics.wal.as_ref().expect("wal metrics");
    assert!(wal.appended_events >= 2, "WAL 应已追加事件: {wal:?}");
    let writer = snapshot
        .metrics
        .batch_writer
        .as_ref()
        .expect("batch writer metrics");
    assert!(
        writer.event_persisted >= 2,
        "SQLite 批量写入应已提交事件: {writer:?}"
    );
    let wal_files = std::fs::read_dir(&paths.wal_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "seg"))
        .count();
    assert!(wal_files >= 1, "WAL 段文件必须存在");

    // 4) 停止后不得遗留 ETW 会话。
    collector.stop_collector().await.unwrap();
    assert!(
        !aegirn_collector_windows::session_exists_named(&config.collector.session_name),
        "停止后存在遗留 ETW 会话"
    );

    // 5) 重启（同一会话名、同一设备标识）后重新采集。
    let sink = Arc::new(PipelineEventSink::with_intake(
        intake,
        ProcessEventNormalizer::new(device),
    ));
    let mut restarted = WindowsProcessCollector::new(config.collector.clone(), sink);
    restarted.start_with_device(device).await.unwrap();
    assert!(aegirn_collector_windows::session_exists_named(
        &config.collector.session_name
    ));
    let mut child = Command::new("ping")
        .args(["-n", "2", "127.0.0.1"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn second child");
    let second_pid = child.id();
    let _ = child.wait();
    let rows = wait_for_pair(&db, device, second_pid).await;
    assert!(
        rows.iter().any(|row| row.action == "start"),
        "重启后未能恢复采集"
    );
    assert_ne!(
        rows.iter()
            .find(|row| row.action == "start")
            .and_then(|row| row.instance_id.clone()),
        start.instance_id,
        "不同进程实例必须使用不同 InstanceId"
    );

    restarted.stop_collector().await.unwrap();
    assert!(!aegirn_collector_windows::session_exists_named(
        &config.collector.session_name
    ));
    monitor.shutdown().await;
    db.close().await;
}
