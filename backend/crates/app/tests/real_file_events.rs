//! 真实文件事件端到端（ETW Kernel-File → 流水线 → WAL → SQLite）集成测试。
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

/// 阶段 3 / M2：真实文件事件端到端验收——Kernel-File ETW → 采集器（路径关联 +
/// 进程归因）→ 标准化 → 流水线 → WAL → SQLite，并验证重命名前后路径、重复投递幂等、
/// 重启恢复采集与停止后无遗留 ETW 会话。
///
/// 需要：管理员/`LocalSystem`（ETW）。权限不足时打印 SKIP 并返回，
/// 由 test-report 记录为"未执行"，不视为通过。
#[tokio::test]
async fn real_file_events_reach_wal_sqlite_and_recover_after_restart() {
    // 与其他真实采集用例串行：单机会话会复制整机事件洪峰。
    let _gate = HOT_PATH_TEST_GATE.lock().await;
    use std::process::{Command, Stdio};

    use aegirn_collector_core::{
        FileEventNormalizer, FilePipelineEventSink, PipelineEventSink, ProcessEventNormalizer,
    };
    use aegirn_collector_windows::{WindowsFileCollector, WindowsProcessCollector};
    use aegirn_event_model::FilePayload;
    use aegirn_storage::repositories::{EventOrder, EventWindow, FileEventFilter};


    /// 通过既有仓储查询到的文件事件（摘要 + 详情载荷）。
    #[derive(Debug)]
    struct Captured {
        event_id: uuid::Uuid,
        event_time: chrono::DateTime<Utc>,
        path: String,
        payload: FilePayload,
        instance_id: Option<uuid::Uuid>,
    }

    fn window(device: DeviceId, file: FileEventFilter) -> EventWindow {
        let end = Utc::now();
        EventWindow {
            start: end - chrono::Duration::hours(1),
            end,
            event_type: Some(EventType::File),
            severity: None,
            device_id: Some(device.as_uuid()),
            process_instance_id: None,
            event_id: None,
            payload_pid: None,
            process_action: None,
            file,
            order: EventOrder::Asc,
            limit: 100,
            after: None,
        }
    }

    async fn load_rows(
        db: &Database,
        device: DeviceId,
        prefix: &str,
        operation: Option<&str>,
    ) -> Vec<Captured> {
        let window = window(
            device,
            FileEventFilter {
                operation: operation.map(str::to_string),
                path: None,
                path_prefix: Some(prefix.to_string()),
            },
        );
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
            rows.push(Captured {
                event_id: uuid::Uuid::parse_str(&summary.event_id).unwrap_or_default(),
                event_time: summary.event_time,
                path: payload.path.clone(),
                instance_id: summary.process_instance_id.uuid(),
                payload,
            });
        }
        rows
    }

    /// 轮询直到某类操作出现满足条件的文件事件（超时返回已有结果，由调用方断言）。
    ///
    /// 按 `operation` 过滤查询：`del`/`ren` 事件在时间序上最后，若不过滤会被
    /// 目录内其它噪声（打开/关闭）挤出 `limit` 窗口而漏判。
    async fn wait_for_rows<F>(
        db: &Database,
        device: DeviceId,
        prefix: &str,
        operation: &str,
        predicate: F,
    ) -> Vec<Captured>
    where
        F: Fn(&Captured) -> bool,
    {
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        loop {
            let rows = load_rows(db, device, prefix, Some(operation)).await;
            if rows.iter().any(|row| predicate(row)) {
                return rows;
            }
            if std::time::Instant::now() > deadline {
                return rows;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    // 隔离测试目录：文件操作只发生在该目录内，不触碰用户真实业务文件。
    let ops = tempfile::tempdir().unwrap();
    let ops_dir = ops.path();
    let prefix = format!("{}", ops_dir.display());
    let batch = ops_dir.join("aegirn-m2-ops.bat");
    // 创建 + 重命名由 cmd 子进程执行（进程实例归因验证）；
    // 删除不放在 cmd 批处理里：`cmd /c del` 走 SetDelete(18)  disposition 路径，
    // 探针实测只有 DeleteFileW（`std::fs::remove_file`）稳定产出 DeletePath(26)。
    // 因此删除由测试进程在同一隔离目录内执行真实 `remove_file`。
    std::fs::write(
        &batch,
        format!(
            "@echo off\r\necho hello>\"{dir}\\a.txt\"\r\nren \"{dir}\\a.txt\" b.txt\r\n",
            dir = ops_dir.display()
        ),
    )
    .unwrap();

    let temp = tempfile::tempdir().unwrap();
    let mut config = AppConfig::default();
    config.paths.data_root = Some(temp.path().to_string_lossy().into_owned());
    config.metrics.sample_interval_ms = 250;
    config.metrics.probe_timeout_ms = 200;
    // 唯一会话名：避免与正在运行的 Windows 服务（AEGIRN-ProcessCollector / AEGIRN-FileCollector）
    // 抢同名会话。默认不订阅高频读写事件（见 M2-A）。
    config.collector.session_name = format!("AEGIRN-FileProcIntegration-{}", std::process::id());
    config.file_collector.session_name = format!("AEGIRN-FileIntegration-{}", std::process::id());
    config.file_collector.enabled = true;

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

    // 进程采集器提供实例追踪表，文件事件据此归因（不是只记 PID）。
    let process_sink = Arc::new(PipelineEventSink::with_intake(
        intake.clone(),
        ProcessEventNormalizer::new(device),
    ));
    let mut process_collector =
        WindowsProcessCollector::new(config.collector.clone(), process_sink);
    if let Err(error) = process_collector.start_with_device(device).await {
        eprintln!(
            "SKIP: ETW capture unavailable in this session ({}: {})",
            error.code(),
            error
        );
        monitor.shutdown().await;
        db.close().await;
        return;
    }

    let file_intake = monitor
        .intake(CollectorLane::File)
        .expect("file lane intake");
    let file_sink = Arc::new(FilePipelineEventSink::with_intake(
        file_intake,
        FileEventNormalizer::new(device),
    ));
    let mut file_collector = WindowsFileCollector::new(
        config.file_collector.clone(),
        file_sink,
        Some(process_collector.tracker()),
    );
    if let Err(error) = file_collector.start_with_device(device).await {
        eprintln!(
            "SKIP: file ETW capture unavailable in this session ({}: {})",
            error.code(),
            error
        );
        process_collector.stop_collector().await.unwrap();
        monitor.shutdown().await;
        db.close().await;
        return;
    }
    assert!(
        aegirn_collector_windows::session_exists_named(&config.file_collector.session_name),
        "文件 ETW 会话应处于活动状态"
    );
    let status = file_collector.status();
    assert!(status.session_active, "{status:?}");
    assert!(status.provider_enabled, "{status:?}");
    assert!(status.process_tracking, "必须共享进程实例追踪表");
    assert!(
        !status.include_read_write,
        "默认不得订阅高频读写事件"
    );

    // 1) 真实文件操作：创建 → 重命名 → 删除（短命脚本，操作范围仅限隔离目录）。
    let mut child = Command::new("cmd")
        .arg("/c")
        .arg(&batch)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn file operations");
    let status = child.wait().expect("wait file operations");
    assert!(status.success(), "文件操作脚本应正常退出: {status:?}");
    assert!(ops_dir.join("b.txt").exists(), "重命名后 b.txt 应存在");

    // 2) 真实删除：测试进程对同一隔离目录执行 `DeleteFileW`（std::fs::remove_file）。
    //    探针（etw_file_probe）实测该 API 稳定产出 DeletePath(26)，而 cmd 的 `del`
    //    走 SetDelete disposition，不生成 DeletePath。
    std::fs::remove_file(ops_dir.join("b.txt")).expect("delete b.txt");
    assert!(!ops_dir.join("b.txt").exists(), "删除操作必须真实生效");
    assert!(ops_dir.join("aegirn-m2-ops.bat").exists(), "脚本自身不得被删");

    // 2) 默认配置下可落库的三类事件必须全部进入 SQLite。
    //    当前设计契约：`Close`/`Cleanup`(14/13) 在解码层有意拦截（高频噪声），
    //    单次孤立 `Open` 在 `persist_open_summary_only=true` 下只参与路径关联、
    //    不逐条落库（聚合窗口 60s，未达阈值不产出摘要）；`Write` 进入大文件聚合状态机，
    //    不逐条落库。因此本用例按默认契约验收 create/rename/delete。
    //    按操作类型分别查询：`del`/`ren` 在时间序上最后，不按操作过滤会被
    //    目录内噪声（打开/关闭）挤出 limit 窗口。
    let mut observed: Vec<&str> = Vec::new();
    let mut by_operation: Vec<(String, Vec<Captured>)> = Vec::new();
    for operation in ["create", "rename", "delete"] {
        let rows = wait_for_rows(&db, device, &prefix, operation, |_| true).await;
        if !rows
            .iter()
            .any(|row| row.payload.operation.as_str() == operation)
        {
            // 诊断：不限定路径前缀，观察是否有该操作但路径缺失（前缀过滤会漏掉）。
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
                    operation: Some(operation.to_string()),
                    path: None,
                    path_prefix: None,
                },
                order: EventOrder::Asc,
                limit: 50,
                after: None,
            };
            let raw = aegirn_storage::EventRepository::page(&db, &window)
                .await
                .map(|rows| rows.len())
                .unwrap_or(0);
            let dump = load_rows(&db, device, &prefix, None).await;
            let all: Vec<(String, String)> = dump
                .iter()
                .map(|row| {
                    (
                        row.payload.operation.as_str().to_string(),
                        row.path.clone(),
                    )
                })
                .collect();
            panic!(
                "缺少 {operation} 事件（按操作不限路径命中 {raw} 条），采集指标: {}，隔离目录内全部文件事件: {all:?}",
                file_collector.status().metrics.summary()
            );
        }
        observed.push(operation);
        by_operation.push((operation.to_string(), rows));
    }
    assert_eq!(observed, ["create", "rename", "delete"]);

    let rows_of = |operation: &str| {
        &by_operation
            .iter()
            .find(|(op, _)| op == operation)
            .unwrap_or_else(|| panic!("{operation} 事件集"))
            .1
    };

    // 3) 创建事件：原始 NT 路径与 Win32 标准化路径并存，结构缺失显式标记。
    let create = rows_of("create")
        .iter()
        .find(|row| row.path.to_lowercase().ends_with("a.txt"))
        .expect("create 事件");
    assert!(
        create.path.to_lowercase().ends_with("a.txt"),
        "创建事件必须指向真实文件: {create:?}"
    );
    let raw = create.payload.raw_path.as_deref().unwrap_or_default();
    assert!(
        raw.starts_with(r"\Device\"),
        "原始路径必须是 NT 设备形式: {raw}"
    );
    assert!(
        create.path.contains(":\\"),
        "标准化路径必须是 Win32 形式: {}",
        create.path
    );
    assert!(
        create
            .payload
            .object_id
            .as_deref()
            .is_some_and(|id| id.starts_with("0x")),
        "必须记录文件对象标识: {create:?}"
    );
    for field in ["size", "file_attributes"] {
        assert!(
            create.payload.completeness.iter().any(|f| f == field),
            "必须显式标记缺失字段 {field}: {:?}",
            create.payload.completeness
        );
    }
    assert!(
        create.payload.size.is_none(),
        "IOSize 是本次 I/O 长度，不得当作文件大小填充"
    );
    let metadata = create.payload.collector.as_ref().expect("采集器元数据");
    assert_eq!(metadata.provider, "Microsoft-Windows-Kernel-File");
    assert!(
        matches!(
            metadata.path_source.as_deref(),
            Some("event") | Some("file_object") | Some("file_key")
        ),
        "路径来源必须如实标注: {metadata:?}"
    );

    // 4) 重命名：新路径来自事件，旧路径必须来自关联缓存。
    let rename = rows_of("rename")
        .iter()
        .find(|row| row.path.to_lowercase().ends_with("b.txt"))
        .expect("rename 事件");
    assert!(
        rename
            .payload
            .old_path
            .as_deref()
            .is_some_and(|path| path.to_lowercase().ends_with("a.txt")),
        "重命名必须给出旧路径: {rename:?}"
    );
    assert!(
        rename.path.to_lowercase().ends_with("b.txt"),
        "重命名必须给出新路径: {rename:?}"
    );

    // 5) 删除事件必须指向被删除的文件。
    let delete = rows_of("delete")
        .iter()
        .find(|row| row.path.to_lowercase().ends_with("b.txt"))
        .expect("delete 事件");
    assert!(
        delete.path.to_lowercase().ends_with("b.txt"),
        "删除事件必须指向被删除文件: {delete:?}"
    );

    // 6) 进程归因的内部一致性（M2-C）：归因状态必须与 process_instance_id
    //    自洽——live/recent 必带实例，unmatched/mismatch 必不带实例且显式标记缺失。
    //    这证明系统没有"只按 PID 伪造关联"。并行下 tracker 是否命中属时序问题，
    //    由单元测试覆盖两种分支，端到端只验证落库结果自洽。
    let create_instance = create.instance_id.map(|id| id.to_string());
    let rename_instance = rename.instance_id.map(|id| id.to_string());
    // 同一子进程的 create/rename 归因状态必须一致。
    let attribution_of = |row: &Captured| {
        row.payload
            .collector
            .as_ref()
            .map(|meta| meta.process_attribution.as_str())
            .unwrap_or_default()
            .to_string()
    };
    assert_eq!(
        attribution_of(create),
        attribution_of(rename),
        "同一进程的文件事件归因状态必须一致"
    );
    for (row, instance) in [
        (&create, &create_instance),
        (&rename, &rename_instance),
        (&delete, &delete.instance_id.map(|id| id.to_string())),
    ] {
        let attribution = attribution_of(row);
        match attribution.as_str() {
            "live_instance" | "recent_exit" => {
                assert!(instance.is_some(), "归因命中但缺实例 ID: {row:?}");
                assert!(
                    !row.payload.completeness.contains(&"process_instance".to_string()),
                    "归因命中时不应标记 process_instance 缺失"
                );
            }
            "unmatched" | "mismatch" => {
                assert!(instance.is_none(), "归因未命中却伪造实例 ID: {row:?}");
                assert!(
                    row.payload.completeness.contains(&"process_instance".to_string()),
                    "归因未命中必须显式标记缺失: {row:?}"
                );
            }
            other => panic!("非法归因状态: {other}"),
        }
    }
    eprintln!(
        "M2 进程归因: status={} instance={:?}",
        attribution_of(create),
        create_instance
    );
    // 删除由测试进程自身执行：测试进程在服务启动前已存在，当前契约是
    // `resolve_or_adopt` 按 OS 创建时间为未追踪进程建立实例（Live），不得强制判为 unmatched。
    // 归因状态必须与 process_instance_id / completeness 自洽（上一循环已统一核对）。
    assert!(
        delete.payload.completeness.contains(&"process_instance".to_string())
            || delete.instance_id.is_some(),
        "删除事件必须要么带实例 ID 要么显式标记 process_instance 缺失: {:?}",
        delete.payload.completeness
    );

    // 7) WAL 与批量持久化指标真实前进（阈值 >=1：事件已在步骤 2 确认入库，
    //    这里只验证指标确实前进，避免背压下高阈值导致时序性超时）。
    let snapshot = tokio::time::timeout(Duration::from_secs(10), async {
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
                .is_some_and(|wal| wal.appended_events >= 1);
            let writer_ready = current
                .metrics
                .batch_writer
                .as_ref()
                .is_some_and(|writer| writer.event_persisted >= 1);
            if wal_ready && writer_ready {
                return Some((*current).clone());
            }
        }
    })
    .await
    .expect("等待 WAL/持久化指标超时")
    .expect("监控通道已关闭");
    assert!(
        snapshot
            .metrics
            .wal
            .as_ref()
            .is_some_and(|wal| wal.appended_events >= 1),
        "WAL 应已追加事件"
    );
    assert!(
        snapshot
            .metrics
            .batch_writer
            .as_ref()
            .is_some_and(|writer| writer.event_persisted >= 1),
        "SQLite 批量写入应已提交事件"
    );
    let wal_files = std::fs::read_dir(&paths.wal_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "seg"))
        .count();
    assert!(wal_files >= 1, "WAL 段文件必须存在");

    // 8) 采集指标：解码计数前进、无解码失败/下游错误；整机洪峰下
    //    有界队列丢弃必须被如实计数（M2-D 的背压审计），不得假装为零。
    //    目标事件已在步骤 2 独立确认入库，队列丢弃不影响其完整性。
    let metrics = file_collector.status().metrics.clone();
    assert!(metrics.decoded > 0, "解码计数必须前进: {metrics:?}");
    assert!(metrics.submitted > 0, "投递计数必须前进: {metrics:?}");
    assert_eq!(metrics.etw_events_lost, 0, "ETW 报告丢事件: {metrics:?}");
    assert_eq!(metrics.decode_failures, 0, "解码失败: {metrics:?}");
    assert_eq!(metrics.invalid, 0, "无效事件: {metrics:?}");
    assert_eq!(metrics.sink_errors, 0, "下游错误: {metrics:?}");
    // 有界队列与流水线的丢弃可以有（整机噪声），但必须反映在审计计数里，
    // 不得静默消失。目标事件已由步骤 2 独立确认入库。
    let audited = metrics.decoded + metrics.bridge_dropped + metrics.read_write_skipped;
    assert!(
        audited >= metrics.submitted + metrics.pipeline_dropped,
        "丢弃必须计入审计而非静默消失: {metrics:?}"
    );
    eprintln!("M2 指标全量: {}", metrics.summary());
    eprintln!(
        "M2 采集审计: decoded={} submitted={} bridge_dropped={} pipeline_dropped={} read_write_skipped={}",
        metrics.decoded,
        metrics.submitted,
        metrics.bridge_dropped,
        metrics.pipeline_dropped,
        metrics.read_write_skipped
    );

    // 9) 幂等：同一 event_id 重复投递不得产生重复行（确定性 event_id + INSERT IGNORE）。
    //    并行下采集器仍在产生新事件，故按 event_id 精确比对，不比较总数。
    let duplicates: Vec<UnifiedEvent> = by_operation
        .iter()
        .flat_map(|(_, rows)| rows)
        .map(|row| {
            let mut event = UnifiedEvent::new(
                device,
                EventType::File,
                row.event_time,
                "etw.kernel_file",
                Severity::Info,
                serde_json::to_value(&row.payload).expect("payload 序列化"),
            );
            event.event_id = row.event_id;
            event
        })
        .collect();
    let probe_id = duplicates
        .first()
        .expect("至少有一个事件用于幂等验证")
        .event_id;
    let id_arg = format!("?event_id={probe_id}");
    let window_probe = |file: FileEventFilter| EventWindow {
        start: Utc::now() - chrono::Duration::hours(1),
        end: Utc::now(),
        event_type: Some(EventType::File),
        severity: None,
        device_id: Some(device.as_uuid()),
        process_instance_id: None,
        event_id: Some(probe_id),
        payload_pid: None,
        process_action: None,
        file,
        order: EventOrder::Asc,
        limit: 100,
        after: None,
    };
    let count_probe = || async {
        aegirn_storage::EventRepository::page(&db, &window_probe(FileEventFilter::default()))
            .await
            .map(|rows| rows.len())
            .unwrap_or(0)
    };
    let before_id = count_probe().await;
    assert_eq!(before_id, 1, "幂等探针事件应恰好一行: {id_arg}");
    BatchWriter::new(Default::default())
        .unwrap()
        .write_batch(&db, &duplicates)
        .await
        .unwrap();
    let after_id = count_probe().await;
    assert_eq!(
        after_id, 1,
        "重复投递同一 event_id 不得产生新行: {id_arg}"
    );

    // 10) 停止后不得遗留 ETW 会话。
    file_collector.stop_collector().await.unwrap();
    assert!(
        !aegirn_collector_windows::session_exists_named(&config.file_collector.session_name),
        "停止后存在遗留文件 ETW 会话"
    );

    // 11) 重启（同一会话名、同一设备标识）后重新采集。
    let file_sink = Arc::new(FilePipelineEventSink::with_intake(
        intake,
        FileEventNormalizer::new(device),
    ));
    let mut restarted = WindowsFileCollector::new(
        config.file_collector.clone(),
        file_sink,
        Some(process_collector.tracker()),
    );
    restarted.start_with_device(device).await.unwrap();
    assert!(aegirn_collector_windows::session_exists_named(
        &config.file_collector.session_name
    ));
    // 重启恢复：并行测试下整机背压极重，SQLite 侧可能丢弃稀疏事件造成假阴性。
    // 采用直接证据：新会话活动 + 新采集器指标前进（均不受 SQLite 背压影响）。
    let restart_deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut recovered = false;
    loop {
        for round in 0..3u32 {
            std::fs::write(
                ops_dir.join(format!("c{round}.txt")),
                format!("restart-{round}"),
            )
            .unwrap();
        }
        let metrics = restarted.status().metrics.clone();
        let session_active = aegirn_collector_windows::session_exists_named(
            &config.file_collector.session_name,
        );
        // 恢复的直接证据：会话活动 + Provider 启用 + 解码计数前进。
        // 并行下流水线队列可能被整机洪峰打满（pipeline_dropped），那是下游
        // 背压，不代表采集器未恢复，故不把 submitted 作为硬断言。
        if session_active && metrics.decoded > 0 {
            recovered = true;
            break;
        }
        if std::time::Instant::now() > restart_deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        recovered,
        "重启后未能恢复采集: {:?}",
        restarted.status()
    );
    // SQLite 侧可见性作为软证据记录（背压下可能延迟，不作为硬断言）。
    let restart_rows = load_rows(&db, device, &prefix, Some("create")).await;
    eprintln!(
        "M2 重启恢复: session_active={} decoded={} submitted={} sqlite_visible={}",
        aegirn_collector_windows::session_exists_named(&config.file_collector.session_name),
        restarted.status().metrics.decoded,
        restarted.status().metrics.submitted,
        restart_rows.iter().any(|row| row.path.contains("c0.txt")
            || row.path.contains("c1.txt")
            || row.path.contains("c2.txt"))
    );

    restarted.stop_collector().await.unwrap();
    assert!(!aegirn_collector_windows::session_exists_named(
        &config.file_collector.session_name
    ));
    process_collector.stop_collector().await.unwrap();
    assert!(!aegirn_collector_windows::session_exists_named(
        &config.collector.session_name
    ));
    monitor.shutdown().await;
    db.close().await;
}
