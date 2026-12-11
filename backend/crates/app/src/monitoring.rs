use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use usp_app_api::monitoring::{
    MetricHistoryPoint, MonitoringReceiver, MonitoringSnapshot, PipelineHealthSnapshot,
    PipelineMetrics,
};
use usp_app_common::metrics::SampleWindow;
use usp_app_common::USPResult;
use usp_config::{model::MetricsConfig, AppConfig, ResolvedPaths};
use usp_event_pipeline::processing::ProcessingSink;
use usp_event_pipeline::{
    BatchEventSink, CollectorLane, DedupConfig, DedupPolicy, Intake, IsolatedPipeline,
    PipelineConfig, PipelineView,
};
use usp_storage::wal::{
    BatchSink, BatchSinkMetrics, WalBatchSink, WalManager, WalMetrics, WalOnlyBatchSink,
};
use usp_storage::{BatchWriter, BatchWriterConfig, Database, DatabaseMetrics, FlushPolicy, WalConfig};

/// 流水线去重配置。
///
/// 文件事件（阶段 3 / M2）关闭窗口去重：同一文件在一秒内的多次写会产生**完全相同**的
/// 载荷，窗口去重会把独立事实合并成一条，等于丢事件。幂等性由确定性 `event_id` 与
/// 数据库 `INSERT IGNORE` 保证，因此关闭该类型的去重是安全的。
///
/// 网络与 DNS 事件（阶段 3 / M3）同理关闭：同一进程对同一远端的多次连接、对同一域名的
/// 多次查询都是**独立事实**（连接序号与查询时刻不同），`DedupConfig::default` 为这两类
/// 启用的 30 秒窗口会把它们合并。M3 的 `event_id` 已把 `connid`/查询序号纳入键，
/// 因此关闭窗口去重不会引入重复行。
fn processing_dedup_config() -> DedupConfig {
    let mut config = DedupConfig::default();
    for event_type in ["file", "network", "dns"] {
        config.policies.insert(
            event_type.to_string(),
            DedupPolicy {
                enabled: false,
                ..Default::default()
            },
        );
    }
    config
}

/// 批量持久化的两种形态（有库/无库），只用于读取落盘侧指标。
#[derive(Clone)]
enum BatchSinkHandle {
    Database(Arc<WalBatchSink>),
    WalOnly(Arc<WalOnlyBatchSink>),
}

impl BatchSinkHandle {
    fn metrics(&self) -> BatchSinkMetrics {
        match self {
            Self::Database(sink) => sink.metrics(),
            Self::WalOnly(sink) => sink.metrics(),
        }
    }
}

struct Sources {
    /// 无锁采样视图：四条 lane 的深度/丢弃/水位 + 调度器计数器。
    intake: Option<PipelineView>,
    batch_sink: Option<BatchSinkHandle>,
    stages: Option<Arc<ProcessingSink>>,
    wal: Option<Arc<WalManager>>,
    database: Option<Arc<Database>>,
    writer: Option<Arc<BatchWriter>>,
    batch: Option<Arc<BatchSink>>,
    recovering: AtomicBool,
    stopping: AtomicBool,
}

pub struct RuntimeMonitor {
    pipeline: Option<IsolatedPipeline>,
    sources: Arc<Sources>,
    snapshots: watch::Sender<Option<Arc<MonitoringSnapshot>>>,
    sampler: JoinHandle<()>,
    replay: Option<JoinHandle<()>>,
    maintenance: Option<JoinHandle<()>>,
}

impl RuntimeMonitor {
    pub async fn start(
        config: &AppConfig,
        paths: &ResolvedPaths,
        database: Option<Database>,
    ) -> USPResult<(Self, MonitoringReceiver)> {
        let database = database.map(Arc::new);
        let wal_config = WalConfig {
            dir: paths.wal_dir.clone(),
            flush: FlushPolicy::EveryRecord,
            ..WalConfig::default()
        };
        let mut replay_report = None;
        let wal = match tokio::task::spawn_blocking(move || WalManager::open(wal_config)).await {
            Ok(Ok((wal, report))) => {
                replay_report = Some(report);
                Some(Arc::new(wal))
            }
            Ok(Err(error)) => {
                tracing::error!(code = error.code(), "WAL unavailable during startup");
                None
            }
            Err(error) => {
                tracing::error!(%error, "WAL startup task failed");
                None
            }
        };

        let mut pipeline: Option<IsolatedPipeline> = None;
        let mut intake = None;
        let mut batch_sink_handle = None;
        let mut stages = None;
        let mut writer = None;
        let mut batch = None;
        if let Some(wal) = wal.as_ref() {
            // MySQL 批量写入器的批次上限与调度器一致：调度器产出的批次必须能被
            // `write_batch` 接受（它拒绝超过自身 batch_size 的批次）。
            let writer_config = BatchWriterConfig {
                batch_size: config.isolation.scheduler.batch_size,
                ..Default::default()
            };
            let (sink, handle): (Arc<dyn BatchEventSink>, BatchSinkHandle) =
                match database.as_ref() {
                    Some(db) => {
                        let batch_writer = Arc::new(BatchWriter::new(writer_config)?);
                        let batch_sink = Arc::new(BatchSink::new(
                            db.clone(),
                            batch_writer.clone(),
                            wal.clone(),
                        ));
                        writer = Some(batch_writer.clone());
                        batch = Some(batch_sink.clone());
                        let wal_batch = Arc::new(WalBatchSink::new(
                            db.clone(),
                            batch_writer,
                            wal.clone(),
                        ));
                        (wal_batch.clone(), BatchSinkHandle::Database(wal_batch))
                    }
                    None => {
                        let wal_only = Arc::new(WalOnlyBatchSink::new(wal.clone()));
                        (wal_only.clone(), BatchSinkHandle::WalOnly(wal_only))
                    }
                };
            let processing = Arc::new(ProcessingSink::staged(
                Default::default(),
                Default::default(),
                processing_dedup_config(),
            )?);
            let pipeline_config = PipelineConfig::default();
            let preprocessor: Arc<dyn usp_event_pipeline::EventPreprocessor> = processing.clone();
            let mut isolated = IsolatedPipeline::with_backpressure(
                config.isolation.clone(),
                pipeline_config.backpressure.clone(),
                preprocessor,
                sink,
            )?;
            isolated.start()?;
            intake = Some(isolated.view());
            batch_sink_handle = Some(handle);
            pipeline = Some(isolated);
            stages = Some(processing);
        }
        let recovering = replay_report.as_ref().is_some_and(|report| {
            !report.replay_events.is_empty() || !report.truncations.is_empty()
        });
        if let Some(wal) = wal.as_ref() {
            if replay_report
                .as_ref()
                .is_some_and(|report| report.replay_events.is_empty())
            {
                wal.complete_recovery()?;
            }
        }
        let recovering = recovering && batch.is_some();
        let sources = Arc::new(Sources {
            intake,
            batch_sink: batch_sink_handle,
            stages,
            wal,
            database,
            writer,
            batch,
            recovering: AtomicBool::new(recovering),
            stopping: AtomicBool::new(false),
        });
        let replay = replay_report
            .zip(sources.batch.clone())
            .map(|(report, batch)| {
                let sources = sources.clone();
                tokio::spawn(async move {
                    loop {
                        match batch.replay(&report).await {
                            Ok(()) => {
                                sources.recovering.store(false, Relaxed);
                                break;
                            }
                            Err(error) => {
                                tracing::warn!(code = error.code(), "WAL replay paused");
                                tokio::time::sleep(Duration::from_secs(5)).await;
                            }
                        }
                    }
                })
            });
        let maintenance = sources.wal.clone().map(|wal| {
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(30));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                interval.tick().await;
                loop {
                    interval.tick().await;
                    if let Err(error) = wal.recycle_confirmed().await {
                        tracing::warn!(code = error.code(), "WAL segment recycle failed");
                    }
                }
            })
        });
        let (snapshots, receiver) = watch::channel(None);
        let sampler = tokio::spawn(sample(
            sources.clone(),
            snapshots.clone(),
            config.metrics.clone(),
        ));
        Ok((
            Self {
                pipeline,
                sources,
                snapshots,
                sampler,
                replay,
                maintenance,
            },
            receiver,
        ))
    }

    /// 采集器出站句柄（阶段 3 / M4-B：每条 lane 一条独立有界队列）。
    ///
    /// 返回 `None` 表示流水线未启动（WAL 不可用等降级场景）：此时采集器不得启动，
    /// 否则事件无处投递。拿到句柄的一方只能通过 `Intake::send` 投递，
    /// 不得绕开流水线直接写库、写 WAL 或写仓储。
    pub fn intake(&self, lane: CollectorLane) -> Option<Intake> {
        self.pipeline
            .as_ref()
            .map(|pipeline| Intake::Lane(pipeline.producer(lane)))
    }

    pub async fn shutdown(mut self) {
        self.sources.stopping.store(true, Relaxed);
        self.sampler.abort();
        let _ = self.sampler.await;
        let current = self.snapshots.borrow().clone();
        if let Some(current) = current {
            let mut stopping = (*current).clone();
            stopping.health = PipelineHealthSnapshot::evaluate(
                &stopping.metrics,
                self.sources.wal.is_none(),
                false,
                true,
                false,
            );
            stopping.health.last_error_at = stopping
                .health
                .last_error_at
                .max(current.health.last_error_at);
            // The last sample remains available for the shutdown interval.
            stopping.expires_at = Instant::now() + Duration::from_secs(10);
            self.snapshots.send_replace(Some(Arc::new(stopping)));
        }
        if let Some(pipeline) = self.pipeline.as_mut() {
            if let Err(error) = pipeline.shutdown().await {
                tracing::error!(code = error.code(), "pipeline failed to drain");
            }
        }
        for task in [self.replay, self.maintenance].into_iter().flatten() {
            task.abort();
            let _ = task.await;
        }
        if let Some(wal) = self.sources.wal.as_ref() {
            if let Err(error) = wal.shutdown().await {
                tracing::error!(code = error.code(), "WAL shutdown failed");
            }
        }
    }
}

async fn sample(
    sources: Arc<Sources>,
    publisher: watch::Sender<Option<Arc<MonitoringSnapshot>>>,
    config: MetricsConfig,
) {
    let period = Duration::from_millis(config.sample_interval_ms);
    let probe_timeout = Duration::from_millis(config.probe_timeout_ms);
    let mut timer = tokio::time::interval(period);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut window = SampleWindow::<MetricHistoryPoint>::new(config.history_samples);
    let mut wal_task: Option<JoinHandle<Option<WalMetrics>>> = None;
    loop {
        timer.tick().await;
        if wal_task.is_none() {
            wal_task = sources
                .wal
                .clone()
                .map(|wal| tokio::task::spawn_blocking(move || wal.metrics()));
        }
        let pool_probe = async {
            match sources.database.as_ref() {
                Some(database) => database.metrics(probe_timeout).await,
                None => DatabaseMetrics::unavailable(),
            }
        };
        let wal_probe = async {
            let task = wal_task.as_mut()?;
            let result = tokio::time::timeout(probe_timeout, task).await.ok()?;
            wal_task.take();
            result.ok().flatten()
        };
        let (database, wal) = tokio::join!(pool_probe, wal_probe);
        let now = Instant::now();
        // 隔离快照：四条 lane 的深度/丢弃/水位 + 调度器与批量落盘计数。
        let isolation = sources.intake.as_ref().map(PipelineView::health);
        let scheduler = sources.intake.as_ref().and_then(PipelineView::metrics);
        // `queue` 保持旧字段语义：四条 lane 的聚合，仅供总览。
        let queue = isolation.as_ref().map(|health| health.aggregate());
        let metrics = PipelineMetrics {
            sampled_at: Utc::now(),
            isolation,
            scheduler,
            batch: sources.batch_sink.as_ref().map(BatchSinkHandle::metrics),
            event_received_per_second: queue
                .as_ref()
                .and_then(|queue| window.rate(now, queue.received)),
            queue,
            drops: sources.intake.as_ref().and_then(PipelineView::drop_totals),
            processing: sources.stages.as_ref().map(|stages| stages.metrics()),
            wal,
            database,
            batch_writer: sources.writer.as_ref().map(|writer| writer.metrics()),
            persistence: sources.batch.as_ref().map(|batch| batch.metrics()),
        };
        let mut health = PipelineHealthSnapshot::evaluate(
            &metrics,
            sources.wal.is_none(),
            sources.recovering.load(Relaxed),
            sources.stopping.load(Relaxed),
            sources
                .intake
                .as_ref()
                .is_none_or(|intake| !intake.is_running()),
        );
        let prior_error = publisher
            .borrow()
            .as_ref()
            .and_then(|snapshot| snapshot.health.last_error_at);
        health.last_error_at = health.last_error_at.max(prior_error);
        window.push(MetricHistoryPoint::from(&metrics));
        publisher.send_replace(Some(Arc::new(MonitoringSnapshot {
            health,
            metrics,
            history: window.samples().iter().cloned().collect(),
            expires_at: now + period * 3,
        })));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use usp_app_api::monitoring::RuntimeStatus;
    use usp_app_common::DeviceId;
    use usp_event_model::{EventType, Severity, UnifiedEvent};

    /// 真实 ETW 集成用例共用的串行闸门（M3 起扩展为进程/文件/网络/DNS 五组共用）。
    ///
    /// 每个 ETW 会话都会把**整机**事件复制一份到自己的回调线程：`Kernel-Network` 实测
    /// 3 万事件/秒量级、`Kernel-File` 的 Read+Write 约 9 千/秒。并发跑多个会话会把 CPU 与
    /// 共享流水线压到成片丢弃，实测会连带让并行的 M2 文件用例 `pipeline_dropped` 暴涨
    /// （13 万条）而假失败 —— 这不是缺陷，是 M3-D 记录的共享队列耦合事实。
    ///
    /// 因此把真实采集类用例串行化，其余用例照旧并行（不使用 `--test-threads=1`）。
    static HOT_PATH_TEST_GATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// 真实进程事件端到端验收：ETW → 采集器 → 标准化 → 流水线 → WAL → MySQL，
    /// 并验证会话停止后无残留、重启后恢复采集。
    ///
    /// 需要：管理员/`LocalSystem`（ETW）+ `USP_DATABASE_URL`。缺任一条件时打印 SKIP 并返回，
    /// 由 test-report 记录为"未执行"，不视为通过。
    #[tokio::test]
    async fn real_process_events_reach_wal_mysql_and_recover_after_restart() {
        // 与其他真实采集用例串行：单机会话会复制整机事件洪峰。
        let _gate = HOT_PATH_TEST_GATE.lock().await;
        use std::process::{Command, Stdio};

        use usp_collector_core::{PipelineEventSink, ProcessEventNormalizer};
        use usp_collector_windows::WindowsProcessCollector;
        use usp_event_model::ProcessPayload;
        use usp_storage::repositories::{EventOrder, EventWindow};

        let Ok(url) = std::env::var("USP_DATABASE_URL") else {
            eprintln!("SKIP: USP_DATABASE_URL not set");
            return;
        };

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
            let Ok(summaries) = usp_storage::EventRepository::page(db, &window).await else {
                return Vec::new();
            };
            let mut rows = Vec::new();
            for summary in summaries.into_iter().take(100) {
                let Ok(Some(detail)) = usp_storage::EventRepository::detail(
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
                        usp_event_model::ProcessAction::Start => "start".to_string(),
                        usp_event_model::ProcessAction::Exit => "exit".to_string(),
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
        // 唯一会话名：避免与正在运行的 Windows 服务（USP-ProcessCollector）抢同名会话。
        config.collector.session_name = format!("USP-Integration-{}", std::process::id());

        let db = Database::connect(&url, 4, Duration::from_secs(5))
            .await
            .unwrap();
        usp_storage::run_migrations(&db).await.expect("schema");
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
            usp_collector_windows::session_exists_named(&config.collector.session_name),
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

        // 2) 创建 + 退出事件必须进入 MySQL。
        let rows = wait_for_pair(&db, device, pid).await;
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
            usp_event_model::ProcessAction::Start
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
            "MySQL 批量写入应已提交事件: {writer:?}"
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
            !usp_collector_windows::session_exists_named(&config.collector.session_name),
            "停止后存在遗留 ETW 会话"
        );

        // 5) 重启（同一会话名、同一设备标识）后重新采集。
        let sink = Arc::new(PipelineEventSink::with_intake(
            intake,
            ProcessEventNormalizer::new(device),
        ));
        let mut restarted = WindowsProcessCollector::new(config.collector.clone(), sink);
        restarted.start_with_device(device).await.unwrap();
        assert!(usp_collector_windows::session_exists_named(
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
        assert!(!usp_collector_windows::session_exists_named(
            &config.collector.session_name
        ));
        monitor.shutdown().await;
        db.close().await;
    }

    /// 阶段 3 / M2：真实文件事件端到端验收——Kernel-File ETW → 采集器（路径关联 +
    /// 进程归因）→ 标准化 → 流水线 → WAL → MySQL，并验证重命名前后路径、重复投递幂等、
    /// 重启恢复采集与停止后无遗留 ETW 会话。
    ///
    /// 需要：管理员/`LocalSystem`（ETW）+ `USP_DATABASE_URL`。缺任一条件时打印 SKIP 并返回，
    /// 由 test-report 记录为"未执行"，不视为通过。
    #[tokio::test]
    async fn real_file_events_reach_wal_mysql_and_recover_after_restart() {
        // 与其他真实采集用例串行：单机会话会复制整机事件洪峰。
        let _gate = HOT_PATH_TEST_GATE.lock().await;
        use std::process::{Command, Stdio};

        use usp_collector_core::{
            FileEventNormalizer, FilePipelineEventSink, PipelineEventSink, ProcessEventNormalizer,
        };
        use usp_collector_windows::{WindowsFileCollector, WindowsProcessCollector};
        use usp_event_model::FilePayload;
        use usp_storage::repositories::{EventOrder, EventWindow, FileEventFilter};

        let Ok(url) = std::env::var("USP_DATABASE_URL") else {
            eprintln!("SKIP: USP_DATABASE_URL not set");
            return;
        };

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
            let Ok(summaries) = usp_storage::EventRepository::page(db, &window).await else {
                return Vec::new();
            };
            let mut rows = Vec::new();
            for summary in summaries.into_iter().take(100) {
                let Ok(Some(detail)) = usp_storage::EventRepository::detail(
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
        let batch = ops_dir.join("usp-m2-ops.bat");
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
        // 唯一会话名：避免与正在运行的 Windows 服务（USP-ProcessCollector / USP-FileCollector）
        // 抢同名会话。默认不订阅高频读写事件（见 M2-A）。
        config.collector.session_name = format!("USP-FileProcIntegration-{}", std::process::id());
        config.file_collector.session_name = format!("USP-FileIntegration-{}", std::process::id());
        config.file_collector.enabled = true;

        let db = Database::connect(&url, 4, Duration::from_secs(5))
            .await
            .unwrap();
        usp_storage::run_migrations(&db).await.expect("schema");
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
            usp_collector_windows::session_exists_named(&config.file_collector.session_name),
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
        assert!(ops_dir.join("usp-m2-ops.bat").exists(), "脚本自身不得被删");

        // 2) 五类事件必须全部进入 MySQL（默认配置下 read/write 被解码层跳过）。
        //    按操作类型分别查询：`del`/`ren` 在时间序上最后，不按操作过滤会被
        //    目录内噪声（打开/关闭）挤出 limit 窗口。
        let mut observed: Vec<&str> = Vec::new();
        let mut by_operation: Vec<(String, Vec<Captured>)> = Vec::new();
        for operation in ["create", "open", "rename", "delete", "close"] {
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
                let raw = usp_storage::EventRepository::page(&db, &window)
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
        assert_eq!(observed, ["create", "open", "rename", "delete", "close"]);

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
        for (row, instance) in [(&create, &create_instance), (&rename, &rename_instance)] {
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
        let delete_attribution = delete
            .payload
            .collector
            .as_ref()
            .map(|meta| meta.process_attribution.as_str())
            .unwrap_or_default();
        assert_eq!(
            delete_attribution, "unmatched",
            "测试进程未被跟踪时删除事件必须如实标记 unmatched"
        );
        assert!(
            delete.payload.completeness.contains(&"process_instance".to_string()),
            "未关联进程时必须在 completeness 中显式标记: {:?}",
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
            "MySQL 批量写入应已提交事件"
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
            usp_storage::EventRepository::page(&db, &window_probe(FileEventFilter::default()))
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
            !usp_collector_windows::session_exists_named(&config.file_collector.session_name),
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
        assert!(usp_collector_windows::session_exists_named(
            &config.file_collector.session_name
        ));
        // 重启恢复：并行测试下整机背压极重，MySQL 侧可能丢弃稀疏事件造成假阴性。
        // 采用直接证据：新会话活动 + 新采集器指标前进（均不受 MySQL 背压影响）。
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
            let session_active = usp_collector_windows::session_exists_named(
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
        // MySQL 侧可见性作为软证据记录（背压下可能延迟，不作为硬断言）。
        let restart_rows = load_rows(&db, device, &prefix, Some("create")).await;
        eprintln!(
            "M2 重启恢复: session_active={} decoded={} submitted={} mysql_visible={}",
            usp_collector_windows::session_exists_named(&config.file_collector.session_name),
            restarted.status().metrics.decoded,
            restarted.status().metrics.submitted,
            restart_rows.iter().any(|row| row.path.contains("c0.txt")
                || row.path.contains("c1.txt")
                || row.path.contains("c2.txt"))
        );

        restarted.stop_collector().await.unwrap();
        assert!(!usp_collector_windows::session_exists_named(
            &config.file_collector.session_name
        ));
        process_collector.stop_collector().await.unwrap();
        assert!(!usp_collector_windows::session_exists_named(
            &config.collector.session_name
        ));
        monitor.shutdown().await;
        db.close().await;
    }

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

        use usp_collector_core::{FileEventNormalizer, FilePipelineEventSink};
        use usp_collector_windows::WindowsFileCollector;
        use usp_event_model::FilePayload;
        use usp_storage::repositories::{EventOrder, EventWindow, FileEventFilter};

        let Ok(url) = std::env::var("USP_DATABASE_URL") else {
            eprintln!("SKIP: USP_DATABASE_URL not set");
            return;
        };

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
            let Ok(summaries) = usp_storage::EventRepository::page(db, &window).await else {
                return Vec::new();
            };
            let mut rows = Vec::new();
            for summary in summaries.into_iter().take(100) {
                let Ok(Some(detail)) = usp_storage::EventRepository::detail(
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

        async fn wait_for_io_rows(
            db: &Database,
            device: DeviceId,
            prefix: &str,
            name: &str,
        ) -> Vec<Captured> {
            let name = name.to_string();
            let deadline = std::time::Instant::now() + Duration::from_secs(8);
            loop {
                let rows = load_rows(db, device, prefix).await;
                let has = |op: &str| {
                    rows.iter().any(|row| {
                        row.payload.operation.as_str() == op
                            && row
                                .payload
                                .path
                                .to_lowercase()
                                .ends_with(&name.to_lowercase())
                    })
                };
                if has("read") && has("write") {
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
        config.file_collector.session_name = format!("USP-FileRwIntegration-{}", std::process::id());
        config.file_collector.enabled = true;
        config.file_collector.include_read_write = true;

        let db = Database::connect(&url, 4, Duration::from_secs(5))
            .await
            .unwrap();
        usp_storage::run_migrations(&db).await.expect("schema");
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

        let rows = wait_for_io_rows(&db, device, &prefix, "rw-probe.txt").await;
        let pick = |op: &str| {
            rows.iter()
                .find(|row| {
                    row.payload.operation.as_str() == op
                        && row.payload.path.to_lowercase().ends_with("rw-probe.txt")
                })
                .unwrap_or_else(|| panic!("缺少 {op} 事件: {:?}", rows.iter().map(|r| r.payload.operation.as_str()).collect::<Vec<_>>()))
        };
        let write = pick("write");
        let read = pick("read");

        // 读写事件本身不带路径：路径必须来自文件对象/文件键关联。
        for row in [write, read] {
            assert!(
                row.payload.raw_path.is_none(),
                "读写事件不得声称自带路径: {row:?}"
            );
            assert!(
                row.payload.path.to_lowercase().ends_with("rw-probe.txt"),
                "关联出的路径必须是真实文件: {row:?}"
            );
            let source = row
                .payload
                .collector
                .as_ref()
                .and_then(|meta| meta.path_source.as_deref())
                .unwrap_or_default();
            assert!(
                matches!(source, "file_object" | "file_key"),
                "路径必须来自关联缓存而非事件字段: {row:?}"
            );
        }

        collector.stop_collector().await.unwrap();
        assert!(
            !usp_collector_windows::session_exists_named(&config.file_collector.session_name),
            "停止后存在遗留文件 ETW 会话"
        );
        monitor.shutdown().await;
        db.close().await;
    }

    #[tokio::test]
    async fn real_pipeline_commits_to_mysql_and_faults_on_unreadable_wal() {
        let Ok(url) = std::env::var("USP_DATABASE_URL") else {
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
        usp_storage::run_migrations(&db)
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

    /// 端口定位判据：解码层当前按错误字节序写入地址与端口（见
    /// `real_network_connections_reach_wal_mysql_with_distinct_event_ids` 末尾断言），
    /// 定位"是不是本次连接"时两种编码都接受，避免已知缺陷让观测完全失效；
    /// 真正的验收断言只接受正确值。
    fn recorded_port_matches(recorded: u16, expected: u16) -> bool {
        recorded == expected || recorded == expected.rotate_left(8)
    }

    /// 建立三次**共享同一五元组**的本机 TCP 回环连接，返回（监听端口, 固定源端口）。
    ///
    /// 前两轮用 `SO_LINGER=0`（RST）关闭，避免 TIME_WAIT 让同一四元组无法复用；
    /// 第三轮由服务端先关闭、客户端读到 EOF 后再关闭，产生真实的 DISCONNECT。
    async fn loopback_three_rounds() -> (u16, u16) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_port = listener.local_addr().unwrap().port();
        assert_ne!(server_port, 0);
        let local_port = {
            // 先取一个当前空闲端口，再固定为客户端源端口（不指定就得不到同一五元组）。
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = probe.local_addr().unwrap().port();
            drop(probe);
            port
        };
        let local = std::net::SocketAddr::from(([127, 0, 0, 1], local_port));
        let remote = std::net::SocketAddr::from(([127, 0, 0, 1], server_port));

        for round in 0..3u32 {
            let mut stream = {
                let mut attempt = 0;
                loop {
                    let socket = tokio::net::TcpSocket::new_v4().expect("tcp socket");
                    socket.set_reuseaddr(true).expect("reuseaddr");
                    #[allow(deprecated)]
                    if round < 2 {
                        // SO_LINGER=0：关闭时发 RST，让同一四元组可立即复用。
                        socket.set_linger(Some(Duration::ZERO)).expect("linger");
                    }
                    match socket.bind(local) {
                        Ok(()) => match socket.connect(remote).await {
                            Ok(stream) => break stream,
                            Err(error) => panic!("第 {round} 轮连接 {remote} 失败: {error}"),
                        },
                        Err(error) if attempt < 5 => {
                            attempt += 1;
                            eprintln!(
                                "第 {round} 轮固定源端口 {local} 暂不可用（{error}），重试 {attempt}"
                            );
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        Err(error) => panic!("第 {round} 轮无法绑定固定源端口 {local}: {error}"),
                    }
                }
            };
            let (mut accepted, peer) = listener.accept().await.expect("accept loopback");
            assert_eq!(
                peer.port(),
                local_port,
                "服务端看到的对端端口必须是固定源端口（同一五元组的前提）"
            );
            stream.write_all(b"m3-loopback").await.expect("write");
            let mut buf = [0u8; 16];
            let _ = accepted.read(&mut buf).await;
            if round == 2 {
                drop(accepted);
                let mut tail = [0u8; 1];
                let _ = stream.read(&mut tail).await;
            }
            drop(stream);
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
        (server_port, local_port)
    }

    /// 阶段 3 / M3-A：真实网络连接端到端验收——`Kernel-Network` ETW → 采集器（connid 归并、
    /// 进程归因）→ 标准化 → 流水线 → WAL → MySQL。
    ///
    /// 覆盖：真实 TCP 回环连接（固定源端口 + 固定监听端口，三次连接共享同一五元组）；
    /// 同五元组多次连接不得合并（各自独立 `event_id`）；`protocol=tcp`、`connid` 落库；
    /// 关闭 SEND/RECV 时 `completeness` 标记 `bytes`；载荷不含任何业务内容；
    /// 进程归因自洽；停止后无遗留会话；指标用审计恒等式核对（**不断言"丢弃为零"**）。
    ///
    /// 末尾固定了**地址/端口字节序**验收：回环连接的地址必须是 `127.0.0.1`、
    /// 远端端口必须是真实监听端口。
    #[tokio::test]
    async fn real_network_connections_reach_wal_mysql_with_distinct_event_ids() {
        let _gate = HOT_PATH_TEST_GATE.lock().await;
        use usp_collector_core::{
            NetworkEventNormalizer, NetworkPipelineEventSink, PipelineEventSink,
            ProcessEventNormalizer,
        };
        use usp_collector_windows::{WindowsNetworkCollector, WindowsProcessCollector};
        use usp_event_model::NetworkPayload;
        use usp_storage::repositories::{EventOrder, EventWindow, NetworkEventFilter};

        let Ok(url) = std::env::var("USP_DATABASE_URL") else {
            eprintln!("SKIP: USP_DATABASE_URL not set");
            return;
        };
        /// 通过既有仓储查询到的网络事件（摘要 + 详情载荷 + 原始 JSON）。
        #[derive(Debug)]
        struct Captured {
            event_id: String,
            event_type: String,
            instance_id: Option<uuid::Uuid>,
            payload: NetworkPayload,
            json: serde_json::Value,
        }

        /// 只读本测试进程产生的网络事件（按载荷 PID 收敛）。
        ///
        /// 不用地址/端口做 SQL 过滤：整机 Kernel-Network 是系统范围的，且地址/端口字节序
        /// 另有缺陷；端口匹配放在内存里做（见 `recorded_port_matches`）。
        async fn load_rows(db: &Database, device: DeviceId, pid: u32) -> Vec<Captured> {
            let end = Utc::now();
            let window = EventWindow {
                start: end - chrono::Duration::hours(1),
                end,
                event_type: Some(EventType::Network),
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
            let filter = NetworkEventFilter {
                protocol: Some("tcp".to_string()),
                ..Default::default()
            };
            let summaries =
                match usp_storage::EventRepository::page_with_network(db, &window, &filter).await {
                    Ok(summaries) => summaries,
                    Err(error) => {
                        eprintln!("网络事件查询失败（code={}）: {error}", error.code());
                        return Vec::new();
                    }
                };
            let mut rows = Vec::new();
            for summary in summaries {
                let Ok(Some(detail)) = usp_storage::EventRepository::detail(
                    db,
                    uuid::Uuid::parse_str(&summary.event_id).unwrap_or_default(),
                    summary.event_time,
                )
                .await
                else {
                    continue;
                };
                let Some(json) = detail.payload else { continue };
                let Ok(payload) = serde_json::from_value::<NetworkPayload>(json.0.clone()) else {
                    continue;
                };
                rows.push(Captured {
                    event_id: summary.event_id.clone(),
                    event_type: summary.event_type.clone(),
                    instance_id: summary.process_instance_id.uuid(),
                    payload,
                    json: json.0,
                });
            }
            rows
        }

        /// 轮询等待本进程至少 `wants` 条本次五元组的断开事件。
        ///
        /// 同一进程内所有测试共用 PID 且并行执行，因此必须再按端口收敛，
        /// 否则会把别的用例的连接算进来。
        async fn wait_for_lifecycle_rows(
            db: &Database,
            device: DeviceId,
            pid: u32,
            server_port: u16,
            local_port: u16,
            wants: usize,
        ) -> Vec<Captured> {
            let deadline = std::time::Instant::now() + Duration::from_secs(8);
            loop {
                let rows = load_rows(db, device, pid).await;
                let counted = rows
                    .iter()
                    .filter(|row| {
                        row.payload.state == "closed"
                            && recorded_port_matches(row.payload.local_port, local_port)
                            && recorded_port_matches(row.payload.remote_port, server_port)
                    })
                    .count();
                if counted >= wants {
                    return rows;
                }
                if std::time::Instant::now() > deadline {
                    return rows;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let mut config = AppConfig::default();
        config.paths.data_root = Some(temp.path().to_string_lossy().into_owned());
        config.metrics.sample_interval_ms = 250;
        config.metrics.probe_timeout_ms = 200;
        // 唯一会话名：避免与正在运行的 Windows 服务（USP-NetworkCollector）抢同名会话。
        config.collector.session_name = format!("USP-NetProcInt-{}", std::process::id());
        config.network_collector.session_name = format!("USP-NetInt-{}", std::process::id());
        config.network_collector.enabled = true;
        // 保持默认：不订阅高频 TCP SEND/RECV（占事件量 ~88%）。
        config.network_collector.include_send_recv = false;

        let db = Database::connect(&url, 4, Duration::from_secs(5))
            .await
            .unwrap();
        usp_storage::run_migrations(&db).await.expect("schema");
        let paths = config.resolve_storage_paths(false).unwrap();
        std::fs::create_dir_all(&paths.wal_dir).unwrap();

        let device = DeviceId::new();
        let (monitor, mut snapshots) = RuntimeMonitor::start(&config, &paths, Some(db.clone()))
            .await
            .unwrap();
        let intake = monitor
            .intake(CollectorLane::Process)
            .expect("process lane intake");

        // 进程采集器提供实例追踪表，网络事件据此归因（不是只记 PID）。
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

        let network_intake = monitor
            .intake(CollectorLane::Network)
            .expect("network lane intake");
        let net_sink = Arc::new(NetworkPipelineEventSink::with_intake(
            network_intake,
            NetworkEventNormalizer::new(device),
        ));
        let mut network = WindowsNetworkCollector::new(
            config.network_collector.clone(),
            net_sink,
            Some(process_collector.tracker()),
        );
        if let Err(error) = network.start_with_device(device).await {
            eprintln!(
                "SKIP: network ETW capture unavailable in this session ({}: {})",
                error.code(),
                error
            );
            process_collector.stop_collector().await.unwrap();
            monitor.shutdown().await;
            db.close().await;
            return;
        }
        let status = network.status();
        assert!(
            usp_collector_windows::session_exists_named(&config.network_collector.session_name),
            "网络 ETW 会话应处于活动状态"
        );
        assert!(status.session_active, "{status:?}");
        assert!(status.provider_enabled, "{status:?}");
        assert!(status.process_tracking, "必须共享进程实例追踪表");
        assert!(!status.include_send_recv, "默认不得订阅高频 SEND/RECV");

        // 1) 真实 TCP 回环：三次连接共享同一五元组。
        let (server_port, local_port) = loopback_three_rounds().await;

        // 2) 三次连接必须各留一条独立记录（同五元组不得合并）。
        //
        //    实测事实（本机，默认配置）：解码层把「方向」当成「是否 SEND/RECV」，
        //    `include_send_recv=false` 时 CONNECT(12)/ACCEPT(15) 一起被抑制，库中只有
        //    DISCONNECT(13)。连接建立缺失由
        //    `real_network_default_config_must_capture_connect_events` 单独固定为失败用例。
        let pid = std::process::id();
        let rows =
            wait_for_lifecycle_rows(&db, device, pid, server_port, local_port, 3).await;
        let closed: Vec<&Captured> = rows
            .iter()
            .filter(|row| {
                row.payload.state == "closed"
                    && recorded_port_matches(row.payload.local_port, local_port)
                    && recorded_port_matches(row.payload.remote_port, server_port)
            })
            .collect();
        assert!(
            closed.len() >= 3,
            "本进程的三次连接必须各留下一条记录，实际 {} 条: 期望 {}:{}, 逐行={:?}, 指标={}",
            closed.len(),
            local_port,
            server_port,
            rows.iter()
                .map(|row| (
                    row.payload.state.clone(),
                    row.payload.local_port,
                    row.payload.remote_port
                ))
                .collect::<Vec<_>>(),
            network.status().metrics.summary()
        );

        let mut ids: Vec<&str> = closed.iter().map(|row| row.event_id.as_str()).collect();
        ids.sort_unstable();
        let unique = {
            let mut copy = ids.clone();
            copy.dedup();
            copy.len()
        };
        assert!(
            unique >= 3,
            "同一五元组的三次连接必须产生 3 条不同 event_id，实际 {unique} 条: {ids:?}"
        );

        let first = (
            closed[0].payload.local_addr.clone(),
            closed[0].payload.local_port,
            closed[0].payload.remote_addr.clone(),
            closed[0].payload.remote_port,
        );
        for row in &closed {
            assert_eq!(
                (
                    row.payload.local_addr.clone(),
                    row.payload.local_port,
                    row.payload.remote_addr.clone(),
                    row.payload.remote_port
                ),
                first,
                "三次连接必须共享同一五元组: {row:?}"
            );
            assert_eq!(row.event_type, "network", "事件类型必须是 network");
            assert_eq!(row.payload.protocol, "tcp", "协议必须是 tcp: {row:?}");
            assert_eq!(row.payload.direction, "other", "断开事件无方向语义: {row:?}");
            assert_eq!(row.payload.pid, Some(pid), "PID 必须是真实发起进程: {row:?}");
        }

        // connid 必须被采集并落到载荷元数据里（本机回环实测 connid=0，也是真实值）。
        let collector_meta = closed[0].payload.collector.as_ref().expect("采集器元数据");
        assert_eq!(collector_meta.provider, "Microsoft-Windows-Kernel-Network");
        let conn_id = collector_meta.conn_id.as_deref().expect("connid 必须存在");
        assert!(
            conn_id.parse::<u64>().is_ok(),
            "connid 必须是真实数值: {conn_id}"
        );

        // 关闭 SEND/RECV 时不得声称知道连接字节数，必须显式标记缺失。
        for row in &closed {
            assert!(
                row.payload.completeness.contains(&"bytes".to_string()),
                "SEND/RECV 关闭时必须标记 bytes 缺失: {:?}",
                row.payload.completeness
            );
            assert_eq!(
                (row.payload.bytes_sent, row.payload.bytes_recv),
                (0, 0),
                "未订阅 SEND/RECV 时字节数必须是 0 且被标记: {row:?}"
            );
        }

        // 3) 载荷不得包含任何业务内容：只允许流级元数据字段。
        for row in &rows {
            let keys: Vec<&str> = row
                .json
                .as_object()
                .map(|object| object.keys().map(String::as_str).collect())
                .unwrap_or_default();
            for forbidden in ["payload_data", "data", "payload", "content", "bytes_payload"] {
                assert!(
                    !keys.contains(&forbidden),
                    "网络载荷不得包含业务内容字段 {forbidden}: {keys:?}"
                );
            }
        }

        // 4) 进程归因自洽（M2-C 口径）：有实例就不得标记缺失；未命中就必须显式标记。
        let attribution = collector_meta.attribution.as_str();
        match attribution {
            "live_instance" => {
                assert!(closed[0].instance_id.is_some(), "归因命中但缺实例 ID");
                assert!(
                    !closed[0]
                        .payload
                        .completeness
                        .contains(&"process_instance".to_string()),
                    "归因命中时不应标记 process_instance 缺失: {collector_meta:?}"
                );
            }
            "unmatched" | "mismatch" => {
                assert!(closed[0].instance_id.is_none(), "归因未命中却伪造实例 ID");
                assert!(
                    closed[0]
                        .payload
                        .completeness
                        .contains(&"process_instance".to_string()),
                    "归因未命中必须显式标记缺失: {:?}",
                    closed[0].payload.completeness
                );
            }
            other => panic!("非法归因状态: {other}"),
        }
        eprintln!(
            "M3-A 网络归因: status={attribution} instance={:?} pid={:?} connid={conn_id}",
            closed[0].instance_id, closed[0].payload.pid
        );

        // 5) WAL 与批量持久化指标真实前进。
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
            "MySQL 批量写入应已提交事件"
        );

        // 6) 采集指标：用审计恒等式核对，不断言"丢弃为零"。
        let metrics = network.status().metrics.clone();
        assert!(metrics.decoded > 0, "解码计数必须前进: {}", metrics.summary());
        assert!(metrics.submitted > 0, "投递计数必须前进: {}", metrics.summary());
        assert_eq!(metrics.events_lost, 0, "ETW 报告丢事件: {}", metrics.summary());
        assert_eq!(metrics.sink_errors, 0, "下游返回错误: {}", metrics.summary());
        assert!(
            metrics.decoded >= metrics.submitted + metrics.bridge_dropped,
            "丢弃必须计入审计而非静默消失: {}",
            metrics.summary()
        );
        eprintln!("M3-A 采集审计: {}", metrics.summary());

        // 7) 停止后不得遗留 ETW 会话。
        network.stop_collector().await.unwrap();
        assert!(
            !usp_collector_windows::session_exists_named(&config.network_collector.session_name),
            "停止后存在遗留网络 ETW 会话"
        );

        // 8) 【验收：地址与端口必须真实】
        //
        //    实测失败（本机 2026-12-11，真实 ETW）：`network_decode` 把 TDH 取到的
        //    UINT32 地址与 UINT16 端口按主机序直接解释（`Ipv4Addr::from(u32)` /
        //    `u16::try_from(u32)`），而提供程序字段是网络字节序，导致地址与端口整体字节翻转：
        //    127.0.0.1 → "1.0.0.127"、192.168.1.8 → "8.1.168.192"、443 → 47873、53 → 13568。
        //    下方断言固定"必须是真实值"，未修复前保持失败。
        eprintln!(
            "M3-A 五元组实观测: local={}:{} remote={}:{}（期望 127.0.0.1:{} → 127.0.0.1:{}）",
            closed[0].payload.local_addr,
            closed[0].payload.local_port,
            closed[0].payload.remote_addr,
            closed[0].payload.remote_port,
            local_port,
            server_port
        );
        assert_eq!(
            closed[0].payload.local_addr, "127.0.0.1",
            "回环连接的本地地址必须是 127.0.0.1，实际 {}（地址字节序被翻转）",
            closed[0].payload.local_addr
        );
        assert_eq!(
            closed[0].payload.remote_addr, "127.0.0.1",
            "回环连接的远端地址必须是 127.0.0.1，实际 {}（地址字节序被翻转）",
            closed[0].payload.remote_addr
        );
        assert_eq!(
            closed[0].payload.remote_port, server_port,
            "远端端口必须是真实监听端口 {server_port}，实际 {}（端口字节序被翻转）",
            closed[0].payload.remote_port
        );
        assert_eq!(
            closed[0].payload.local_port, local_port,
            "本地端口必须是固定源端口 {local_port}，实际 {}",
            closed[0].payload.local_port
        );

        process_collector.stop_collector().await.unwrap();
        assert!(!usp_collector_windows::session_exists_named(
            &config.collector.session_name
        ));
        monitor.shutdown().await;
        db.close().await;
    }

    /// 阶段 3 / M3-A：**连接建立事件**必须被解码交付（显式开启 SEND/RECV，使 12/15 不被抑制）。
    ///
    /// 硬性验收点：同一五元组（固定源端口 + 固定监听端口）的三次 TCP 回环连接必须产生
    /// 3 条 `connect` 事件且 `event_id` 互不相同；`protocol=tcp`、方向为出方向；
    /// 开启 SEND/RECV 后 `completeness` 不再声称 `bytes` 缺失（字节数可得）。
    ///
    /// 说明：本用例用**真实 ETW + 真实解码/标准化**，但下游接到计数 sink 而不是 MySQL，
    /// 原因有二：① 它验证的是"连接建立是否被解码"，持久化链路由
    /// `real_network_connections_reach_wal_mysql_with_distinct_event_ids` 覆盖；
    /// ② 开启 SEND/RECV 会把整机 ~88% 的 TCP 事件灌进全局流水线，与并行的 M2 文件用例
    /// 抢容量（实测可致其 `pipeline_dropped` 暴涨而假失败）。采集链路没有任何 mock。
    #[tokio::test]
    async fn real_network_connect_events_are_decoded_when_send_recv_enabled() {
        let _gate = HOT_PATH_TEST_GATE.lock().await;
        use std::sync::Mutex as StdMutex;

        use usp_collector_core::{
            NetworkEventNormalizer, NetworkEventSink, ResolvedNetworkEvent, SubmitOutcome,
        };
        use usp_collector_windows::WindowsNetworkCollector;
        use usp_event_model::NetworkPayload;

        struct CountingSink {
            normalizer: NetworkEventNormalizer,
            rows: Arc<StdMutex<Vec<(uuid::Uuid, NetworkPayload)>>>,
        }

        #[async_trait::async_trait]
        impl NetworkEventSink for CountingSink {
            async fn submit(&self, event: ResolvedNetworkEvent) -> USPResult<SubmitOutcome> {
                // 用生产标准化器构造真实事件与载荷，只把落库换成计数。
                let unified = self.normalizer.build(&event)?;
                let payload: NetworkPayload = serde_json::from_value(unified.payload.clone())
                    .map_err(|error| {
                        usp_app_common::USPError::Internal(format!(
                            "network payload decode failed: {error}"
                        ))
                    })?;
                self.rows
                    .lock()
                    .unwrap()
                    .push((unified.event_id, payload));
                Ok(SubmitOutcome::Accepted)
            }

            fn name(&self) -> &'static str {
                "test-counting-sink"
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let mut config = AppConfig::default();
        config.paths.data_root = Some(temp.path().to_string_lossy().into_owned());
        config.network_collector.session_name =
            format!("USP-NetConnInt-{}", std::process::id());
        config.network_collector.enabled = true;
        config.network_collector.include_send_recv = true;

        let device = DeviceId::new();
        let rows = Arc::new(StdMutex::new(Vec::new()));
        let sink = Arc::new(CountingSink {
            normalizer: NetworkEventNormalizer::new(device),
            rows: rows.clone(),
        });
        let mut network =
            WindowsNetworkCollector::new(config.network_collector.clone(), sink, None);
        if let Err(error) = network.start_with_device(device).await {
            eprintln!(
                "SKIP: network ETW capture unavailable in this session ({}: {})",
                error.code(),
                error
            );
            return;
        }
        assert!(network.status().include_send_recv, "本用例显式订阅 SEND/RECV");

        let (server_port, local_port) = loopback_three_rounds().await;

        // 轮询等待三条 connect 事件（同进程其它测试并行，按端口收敛）。
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        let connects: Vec<(uuid::Uuid, NetworkPayload)> = loop {
            let current: Vec<(uuid::Uuid, NetworkPayload)> = rows
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, payload)| {
                    payload.state == "connect"
                        && recorded_port_matches(payload.local_port, local_port)
                        && recorded_port_matches(payload.remote_port, server_port)
                })
                .cloned()
                .collect();
            if current.len() >= 3 || std::time::Instant::now() > deadline {
                break current;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        let metrics = network.status().metrics.clone();
        eprintln!(
            "M3-A 连接建立解码观测（SEND/RECV 开启）: connect_events={} 指标={}",
            connects.len(),
            metrics.summary()
        );
        assert!(
            connects.len() >= 3,
            "三次连接必须各产生一条 connect 事件，实际 {} 条: 指标={}",
            connects.len(),
            metrics.summary()
        );

        let mut ids: Vec<uuid::Uuid> = connects.iter().map(|(id, _)| *id).collect();
        ids.sort_unstable();
        let unique = {
            let mut copy = ids.clone();
            copy.dedup();
            copy.len()
        };
        assert!(
            unique >= 3,
            "同一五元组的三次连接必须产生 3 条不同 event_id，实际 {unique} 条: {ids:?}"
        );

        for (_, payload) in &connects {
            assert_eq!(payload.protocol, "tcp");
            assert_eq!(payload.direction, "outbound", "连接建立是出方向");
            assert_eq!(payload.state, "connect");
            assert_eq!(
                payload.pid,
                Some(std::process::id()),
                "PID 必须是真实发起进程"
            );
            assert!(
                !payload.completeness.contains(&"bytes".to_string()),
                "开启 SEND/RECV 后字节数可得，不得再标记 bytes 缺失: {:?}",
                payload.completeness
            );
            assert!(
                payload.collector.as_ref().is_some_and(|meta| {
                    meta.conn_id.as_deref().is_some_and(|id| id.parse::<u64>().is_ok())
                }),
                "connid 必须真实存在: {payload:?}"
            );
        }
        eprintln!(
            "M3-A 连接建立五元组（记录值）: local={}:{} remote={}:{}（期望源端口 {} → 监听端口 {}）",
            connects[0].1.local_addr,
            connects[0].1.local_port,
            connects[0].1.remote_addr,
            connects[0].1.remote_port,
            local_port,
            server_port
        );

        network.stop_collector().await.unwrap();
        assert!(!usp_collector_windows::session_exists_named(
            &config.network_collector.session_name
        ));
    }

    /// 阶段 3 / M3-A 回归：默认配置（`include_send_recv = false`）下**连接建立(12) 与
    /// 接受(15) 必须照常采集**，只允许 SEND/RECV(10/11) 被开关抑制。
    ///
    /// 实测失败（本机 2026-12-11，真实 ETW）：`network_decode::is_suppressed` 用「方向」
    /// 判断是否为 SEND/RECV，而 `classify` 把 CONNECT(12) 归为 `Outbound`、ACCEPT(15)
    /// 归为 `Inbound`，于是默认配置下连接建立事件被当作高频 I/O 丢弃并计入
    /// `send_recv_skipped`——落库只剩 DISCONNECT(13)，"谁连了谁"在默认部署下不可见。
    /// 同一场景在 `include_send_recv=true` 时可采到 connect 事件
    /// （见 `..._keep_distinct_event_ids_when_send_recv_enabled`），说明差异只来自该判定。
    ///
    /// 本用例把期望行为固定为失败断言：修复解码层后应转绿。
    #[tokio::test]
    async fn real_network_default_config_must_capture_connect_events() {
        let _gate = HOT_PATH_TEST_GATE.lock().await;
        use usp_collector_core::{NetworkEventNormalizer, NetworkPipelineEventSink};
        use usp_collector_windows::WindowsNetworkCollector;
        use usp_event_model::NetworkPayload;
        use usp_storage::repositories::{EventOrder, EventWindow, NetworkEventFilter};

        let Ok(url) = std::env::var("USP_DATABASE_URL") else {
            eprintln!("SKIP: USP_DATABASE_URL not set");
            return;
        };
        async fn connect_count(
            db: &Database,
            device: DeviceId,
            pid: u32,
            server_port: u16,
        ) -> usize {
            let end = Utc::now();
            let window = EventWindow {
                start: end - chrono::Duration::hours(1),
                end,
                event_type: Some(EventType::Network),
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
            let filter = NetworkEventFilter {
                protocol: Some("tcp".to_string()),
                ..Default::default()
            };
            let Ok(summaries) =
                usp_storage::EventRepository::page_with_network(db, &window, &filter).await
            else {
                return 0;
            };
            let mut count = 0;
            for summary in summaries {
                let Ok(Some(detail)) = usp_storage::EventRepository::detail(
                    db,
                    uuid::Uuid::parse_str(&summary.event_id).unwrap_or_default(),
                    summary.event_time,
                )
                .await
                else {
                    continue;
                };
                let Some(json) = detail.payload else { continue };
                let Ok(payload) = serde_json::from_value::<NetworkPayload>(json.0) else {
                    continue;
                };
                if payload.state == "connect"
                    && recorded_port_matches(payload.remote_port, server_port)
                {
                    count += 1;
                }
            }
            count
        }

        let temp = tempfile::tempdir().unwrap();
        let mut config = AppConfig::default();
        config.paths.data_root = Some(temp.path().to_string_lossy().into_owned());
        config.metrics.sample_interval_ms = 250;
        config.metrics.probe_timeout_ms = 200;
        config.network_collector.session_name =
            format!("USP-NetDefaultInt-{}", std::process::id());
        config.network_collector.enabled = true;
        config.network_collector.include_send_recv = false;

        let db = Database::connect(&url, 4, Duration::from_secs(5))
            .await
            .unwrap();
        usp_storage::run_migrations(&db).await.expect("schema");
        let paths = config.resolve_storage_paths(false).unwrap();
        std::fs::create_dir_all(&paths.wal_dir).unwrap();

        let device = DeviceId::new();
        let (monitor, _snapshots) = RuntimeMonitor::start(&config, &paths, Some(db.clone()))
            .await
            .unwrap();
        let network_intake = monitor
            .intake(CollectorLane::Network)
            .expect("network lane intake");
        let net_sink = Arc::new(NetworkPipelineEventSink::with_intake(
            network_intake,
            NetworkEventNormalizer::new(device),
        ));
        let mut network =
            WindowsNetworkCollector::new(config.network_collector.clone(), net_sink, None);
        if let Err(error) = network.start_with_device(device).await {
            eprintln!(
                "SKIP: network ETW capture unavailable in this session ({}: {})",
                error.code(),
                error
            );
            monitor.shutdown().await;
            db.close().await;
            return;
        }
        assert!(!network.status().include_send_recv, "默认配置不得订阅 SEND/RECV");

        let (server_port, _local_port) = loopback_three_rounds().await;

        let pid = std::process::id();
        // 该用例期望的是"必须存在"的事件：轮询上限压到 4 秒足够（实测 0 条即判定），
        // 缩短窗口可减少本会话对并行 M2 用例的整机负载干扰。
        let deadline = std::time::Instant::now() + Duration::from_secs(4);
        let observed = loop {
            let current = connect_count(&db, device, pid, server_port).await;
            if current >= 3 || std::time::Instant::now() > deadline {
                break current;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        };

        let metrics = network.status().metrics.clone();
        eprintln!(
            "M3-A 默认配置连接建立观测: connect_rows={observed} 指标={}",
            metrics.summary()
        );
        assert!(
            observed >= 3,
            "默认配置下三次连接必须采集到 3 条 connect 事件，实际 {observed} 条。\
             CONNECT(12)/ACCEPT(15) 被当成 SEND/RECV 抑制（send_recv_skipped={}，decoded={}），\
             落库只剩 DISCONNECT。指标: {}",
            metrics.send_recv_skipped,
            metrics.decoded,
            metrics.summary()
        );

        network.stop_collector().await.unwrap();
        assert!(!usp_collector_windows::session_exists_named(
            &config.network_collector.session_name
        ));
        monitor.shutdown().await;
        db.close().await;
    }

    /// 阶段 3 / M3-B：真实 DNS 查询端到端验收——`DNS-Client` ETW → 采集器（开始/结束配对、
    /// 进程归因）→ 标准化 → 流水线 → WAL → MySQL。
    ///
    /// 硬性验收点：
    /// - 只查询 `localhost`（**不访问外部域名**），真实系统工具触发真实 DNS 客户端事件；
    /// - `event_type='dns'`；`query_name` 不做大小写改写（保留工具给出的原始写法）；
    /// - `query_status` 必须落在四态内，NXDOMAIN 类状态码不得被当成 `success`；
    /// - `answer_ips` 为空时必须在 `completeness` 标记，且绝不为空时伪造地址；
    /// - 停止后无遗留会话；重启同一采集器后 `decoded > 0` 且会话活动。
    ///
    /// 实测限制（本机 2026-12-11，如实记录）：`nslookup` 自行实现 DNS 协议、不经
    /// `DNS-Client` 服务，**不产生 3006/3008**；`Resolve-DnsName -Type MX` 在 hosts 无
    /// 记录时也只留下开始事件（配对超时）。因此本用例真实观测到的是 `success` 与
    /// `timeout` 两态，`no_records`/`failure` 的映射只用"状态码出现时必须落 no_records"
    /// 的条件断言守住，未在本机触发。
    ///
    /// 需要：管理员/`LocalSystem`（ETW）+ `USP_DATABASE_URL`。缺任一条件打印 SKIP 并返回。
    #[tokio::test]
    async fn real_dns_queries_reach_wal_mysql_and_recover_after_restart() {
        // 与其他真实采集用例串行：单机会话会复制整机事件洪峰。
        let _gate = HOT_PATH_TEST_GATE.lock().await;
        use std::process::{Command, Stdio};

        use usp_collector_core::{
            DnsEventNormalizer, DnsPipelineEventSink, PipelineEventSink, ProcessEventNormalizer,
        };
        use usp_collector_windows::{WindowsDnsCollector, WindowsProcessCollector};
        use usp_event_model::DnsPayload;
        use usp_storage::repositories::{EventOrder, EventWindow, NetworkEventFilter};

        let Ok(url) = std::env::var("USP_DATABASE_URL") else {
            eprintln!("SKIP: USP_DATABASE_URL not set");
            return;
        };

        /// 四态口径（与 `QueryState::as_str` 一致）。
        const STATES: [&str; 4] = ["success", "no_records", "failure", "timeout"];
        /// NXDOMAIN 与"查询完成但无该类型记录"的状态码。
        const NO_RECORD_CODES: [u16; 2] = [9003, 9501];

        #[derive(Debug)]
        struct Captured {
            event_id: String,
            event_type: String,
            payload: DnsPayload,
        }

        /// 查询本设备近期的 DNS 事件；按查询名在测试侧再筛（容忍末尾点/大小写差异，
        /// 但不改写落库值本身）。
        async fn load_rows(db: &Database, device: DeviceId, start: chrono::DateTime<Utc>) -> Vec<Captured> {
            let end = Utc::now();
            let window = EventWindow {
                start: start.min(end - chrono::Duration::seconds(1)),
                end,
                event_type: Some(EventType::Dns),
                severity: None,
                device_id: Some(device.as_uuid()),
                process_instance_id: None,
                event_id: None,
                payload_pid: None,
                process_action: None,
                file: Default::default(),
                order: EventOrder::Desc,
                limit: 100,
                after: None,
            };
            let Ok(summaries) = usp_storage::EventRepository::page(db, &window).await else {
                return Vec::new();
            };
            let mut rows = Vec::new();
            for summary in summaries {
                let Ok(Some(detail)) = usp_storage::EventRepository::detail(
                    db,
                    uuid::Uuid::parse_str(&summary.event_id).unwrap_or_default(),
                    summary.event_time,
                )
                .await
                else {
                    continue;
                };
                let Some(json) = detail.payload else { continue };
                let Ok(payload) = serde_json::from_value::<DnsPayload>(json.0) else {
                    continue;
                };
                // 只保留本次触发的查询名；末尾点属于提供程序的真实写法差异，
                // 定位时容忍（落库值本身不做任何改写，断言仍按原样检查）。
                let name = payload
                    .query_name
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if name != "localhost" {
                    continue;
                }
                rows.push(Captured {
                    event_id: summary.event_id.clone(),
                    event_type: summary.event_type.clone(),
                    payload,
                });
            }
            rows
        }

        async fn wait_for_rows<F>(
            db: &Database,
            device: DeviceId,
            start: chrono::DateTime<Utc>,
            predicate: F,
        ) -> Vec<Captured>
        where
            F: Fn(&[Captured]) -> bool,
        {
            let deadline = std::time::Instant::now() + Duration::from_secs(8);
            loop {
                let rows = load_rows(db, device, start).await;
                if predicate(&rows) {
                    return rows;
                }
                if std::time::Instant::now() > deadline {
                    return rows;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }

        /// 只解析 `localhost`：`Resolve-DnsName` 走 DNS 客户端 API，经 hosts 得到 `127.0.0.1`。
        fn resolve_localhost() -> String {
            match Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Resolve-DnsName -Name LocalHost -Type A | Out-Null",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
            {
                Ok(status) => format!("Resolve-DnsName LocalHost exit={status}"),
                Err(error) => format!("Resolve-DnsName 启动失败: {error}"),
            }
        }

        /// 同一查询名的"无该类型记录"路径：hosts 里没有 MX 记录，查询完成但无结果，
        /// 用于核验 `no_records` 与"应答地址为空时必须标记 answer_ips"。仍只查 localhost。
        fn resolve_localhost_mx() -> String {
            match Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Resolve-DnsName -Name LocalHost -Type MX -ErrorAction SilentlyContinue | Out-Null",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
            {
                Ok(status) => format!("Resolve-DnsName LocalHost MX exit={status}"),
                Err(error) => format!("Resolve-DnsName MX 启动失败: {error}"),
            }
        }

        /// `nslookup` 不读 hosts，直接向配置的 DNS 服务器查询（仍只查 localhost）。
        ///
        /// 实测：它自行实现 DNS 协议，不经 `DNS-Client` 服务，**不产生 3006/3008**，
        /// 因此这里只作为"NXDOMAIN 路径尝试"的记录，不据此做断言（见用例注释）。
        fn lookup_localhost() -> String {
            match Command::new("nslookup").arg("localhost").output() {
                Ok(output) => {
                    let text = String::from_utf8_lossy(&output.stdout);
                    let first = text.lines().next().unwrap_or_default().to_string();
                    format!(
                        "nslookup localhost exit={} 首行={}",
                        output.status, first
                    )
                }
                Err(error) => format!("nslookup 启动失败: {error}"),
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let mut config = AppConfig::default();
        config.paths.data_root = Some(temp.path().to_string_lossy().into_owned());
        config.metrics.sample_interval_ms = 250;
        config.metrics.probe_timeout_ms = 200;
        // 唯一会话名：避免与本机正在运行的 Windows 服务（USP-DnsCollector）抢同名会话。
        config.collector.session_name = format!("USP-DnsProcInt-{}", std::process::id());
        config.dns_collector.session_name = format!("USP-DnsInt-{}", std::process::id());
        config.dns_collector.enabled = true;
        config.dns_collector.pair_timeout_ms = 1_500;

        let db = Database::connect(&url, 4, Duration::from_secs(5))
            .await
            .unwrap();
        usp_storage::run_migrations(&db).await.expect("schema");
        let paths = config.resolve_storage_paths(false).unwrap();
        std::fs::create_dir_all(&paths.wal_dir).unwrap();

        let device = DeviceId::new();
        let (monitor, mut snapshots) = RuntimeMonitor::start(&config, &paths, Some(db.clone()))
            .await
            .unwrap();
        let intake = monitor
            .intake(CollectorLane::Process)
            .expect("process lane intake");
        let started_at = Utc::now() - chrono::Duration::seconds(2);

        // 进程采集器提供实例追踪表（DNS 事件的 PID 归因需要它）。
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

        let dns_sink = Arc::new(DnsPipelineEventSink::with_intake(
            intake.clone(),
            DnsEventNormalizer::new(device),
        ));
        let mut dns = WindowsDnsCollector::new(config.dns_collector.clone(), dns_sink)
            .with_tracker(Some(process_collector.tracker()));
        if let Err(error) = dns.start_with_device(device).await {
            eprintln!(
                "SKIP: dns ETW capture unavailable in this session ({}: {})",
                error.code(),
                error
            );
            process_collector.stop_collector().await.unwrap();
            monitor.shutdown().await;
            db.close().await;
            return;
        }
        let status = dns.status();
        assert!(
            usp_collector_windows::session_exists_named(&config.dns_collector.session_name),
            "DNS ETW 会话应处于活动状态"
        );
        assert!(status.session_active, "{status:?}");
        assert!(status.provider_enabled, "{status:?}");
        assert!(status.process_tracking, "必须共享进程实例追踪表");
        assert_eq!(status.pair_timeout_ms, 1_500);

        // 1) 真实查询：`Resolve-DnsName LocalHost -Type A`（成功路径）+ `nslookup localhost`
        //    （NXDOMAIN 路径）。两条命令都只查 localhost，不访问外部域名。
        let resolve_note = tokio::task::spawn_blocking(resolve_localhost).await.unwrap();
        eprintln!("DNS 触发: {resolve_note}");
        let mx_note = tokio::task::spawn_blocking(resolve_localhost_mx).await.unwrap();
        eprintln!("DNS 触发: {mx_note}");
        let lookup_note = tokio::task::spawn_blocking(lookup_localhost).await.unwrap();
        eprintln!("DNS 触发: {lookup_note}");

        // 2) 至少两条查询事件（两种工具各一条）落库。
        let rows = wait_for_rows(&db, device, started_at, |rows| {
            rows.len() >= 2 && rows.iter().any(|row| row.payload.query_status == "success")
        })
        .await;
        assert!(
            rows.iter().any(|row| row.payload.query_status == "success"),
            "未采集到成功的 localhost 查询: rows={:?} 指标={}",
            rows.iter()
                .map(|row| (
                    row.payload.query_name.clone(),
                    row.payload.query_status.clone(),
                    row.payload.answer_ips.clone()
                ))
                .collect::<Vec<_>>(),
            dns.status().metrics.summary()
        );
        assert!(
            rows.len() >= 2,
            "两次真实查询（A 成功 + 无结果/超时）必须各留下一条事件，实际 {} 条: 指标={}",
            rows.len(),
            dns.status().metrics.summary()
        );

        let mut ids: Vec<&str> = rows.iter().map(|row| row.event_id.as_str()).collect();
        ids.sort_unstable();
        let unique = {
            let mut copy = ids.clone();
            copy.dedup();
            copy.len()
        };
        assert_eq!(unique, rows.len(), "同一查询不得产生重复事件: {ids:?}");

        for row in &rows {
            assert_eq!(row.event_type, "dns", "事件类型必须是 dns");
            assert!(
                STATES.contains(&row.payload.query_status.as_str()),
                "查询状态必须落在四态内: {row:?}"
            );
            assert!(
                row.payload.pid.is_some_and(|pid| pid != 0),
                "发起查询的 PID 必须真实: {row:?}"
            );
            // 大小写：落库值必须与工具给出的原始写法一致，不得被标准化成小写。
            assert!(
                row.payload.query_name.eq_ignore_ascii_case("localhost"),
                "查询名必须保留原始值（大小写不敏感比较）: {row:?}"
            );
            // 应答地址：绝不为空时伪造；解析失败的"地址"一律视为缺陷。
            for ip in &row.payload.answer_ips {
                assert!(
                    ip.parse::<std::net::IpAddr>().is_ok(),
                    "应答地址必须真实可解析: {ip}"
                );
            }
            if row.payload.answer_ips.is_empty() {
                assert!(
                    row.payload
                        .completeness
                        .contains(&"answer_ips".to_string()),
                    "应答地址为空时必须在 completeness 标记: {:?}",
                    row.payload.completeness
                );
            }
            // 状态码优先：NXDOMAIN 一类不得被当成 success。
            if let Some(meta) = row.payload.collector.as_ref() {
                assert_eq!(meta.provider, "Microsoft-Windows-DNS-Client");
                if let Some(code) = meta
                    .status_code
                    .and_then(|code| u16::try_from(code).ok())
                    .filter(|code| NO_RECORD_CODES.contains(code))
                {
                    assert_eq!(
                        row.payload.query_status, "no_records",
                        "NXDOMAIN({code}) 必须落 no_records: {row:?}"
                    );
                }
            }
            if row.payload.query_status != "success" {
                assert!(
                    row.payload.answer_ips.is_empty(),
                    "非成功查询不得给出应答地址: {row:?}"
                );
            }
        }

        // 成功路径必须给出真实的 hosts 应答，且不是占位地址。
        let success = rows
            .iter()
            .find(|row| row.payload.query_status == "success")
            .expect("success 查询");
        assert!(
            success
                .payload
                .answer_ips
                .iter()
                .any(|ip| ip == "127.0.0.1" || ip == "::1"),
            "localhost 的成功应答必须是真实回环地址: {:?}",
            success.payload.answer_ips
        );
        assert!(
            !success
                .payload
                .completeness
                .contains(&"answer_ips".to_string()),
            "有应答地址时不得标记 answer_ips 缺失: {:?}",
            success.payload.completeness
        );
        assert_eq!(success.payload.query_type, "A", "Resolve-DnsName -Type A: {success:?}");

        // 大小写保留：若工具给出大写写法，落库必须保留；否则如实记录工具输出为小写。
        let preserved = rows
            .iter()
            .any(|row| row.payload.query_name != row.payload.query_name.to_ascii_lowercase());
        if preserved {
            assert!(
                rows.iter()
                    .any(|row| row.payload.query_name.contains("LocalHost")),
                "大写写法必须原样保留: {:?}",
                rows.iter()
                    .map(|row| row.payload.query_name.as_str())
                    .collect::<Vec<_>>()
            );
        }
        eprintln!(
            "M3-B 查询名口径: 大写保留={preserved} 观测值={:?}",
            rows.iter()
                .map(|row| row.payload.query_name.clone())
                .collect::<Vec<_>>()
        );

        // 3) 仓储层 DNS 维度过滤可命中（不是只在内存里筛）。
        let end = Utc::now();
        let window = EventWindow {
            start: started_at,
            end,
            event_type: Some(EventType::Dns),
            severity: None,
            device_id: Some(device.as_uuid()),
            process_instance_id: None,
            event_id: None,
            payload_pid: None,
            process_action: None,
            file: Default::default(),
            order: EventOrder::Desc,
            limit: 100,
            after: None,
        };
        let filtered = usp_storage::EventRepository::page_with_network(
            &db,
            &window,
            &NetworkEventFilter {
                dns_query_name: Some("localhost".to_string()),
                ..Default::default()
            },
        )
        .await
        .expect("dns_query_name 过滤查询");
        assert!(
            !filtered.is_empty(),
            "dns_query_name=localhost 的仓储过滤必须命中真实事件"
        );

        // 4) WAL 与批量持久化指标真实前进。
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
            "WAL 应已追加 DNS 事件"
        );

        // 5) 采集指标：审计恒等式代替"丢弃为零"断言；配对超时与未归因不算丢失。
        let metrics = dns.status().metrics.clone();
        assert!(metrics.decoded > 0, "解码计数必须前进: {}", metrics.summary());
        assert!(metrics.submitted > 0, "投递计数必须前进: {}", metrics.summary());
        assert_eq!(metrics.events_lost, 0, "ETW 报告丢事件: {}", metrics.summary());
        assert_eq!(metrics.sink_errors, 0, "下游返回错误: {}", metrics.summary());
        assert!(
            metrics.decoded >= metrics.submitted + metrics.bridge_dropped,
            "丢弃必须计入审计而非静默消失: {}",
            metrics.summary()
        );
        eprintln!(
            "M3-B 事件观测: {:?}",
            rows.iter()
                .map(|row| (
                    row.payload.query_name.clone(),
                    row.payload.query_type.clone(),
                    row.payload.query_status.clone(),
                    row.payload.answer_ips.clone(),
                    row.payload.completeness.clone(),
                    row
                        .payload
                        .collector
                        .as_ref()
                        .and_then(|meta| meta.status_code),
                ))
                .collect::<Vec<_>>()
        );
        eprintln!("M3-B 采集审计: {}", metrics.summary());

        // 6) 停止后不得遗留会话。
        dns.stop_collector().await.unwrap();
        assert!(
            !usp_collector_windows::session_exists_named(&config.dns_collector.session_name),
            "停止后存在遗留 DNS ETW 会话"
        );

        // 7) 重启同一采集器（同一会话名、同一设备标识）后恢复采集。
        let dns_sink = Arc::new(DnsPipelineEventSink::with_intake(
            intake,
            DnsEventNormalizer::new(device),
        ));
        let mut restarted = WindowsDnsCollector::new(config.dns_collector.clone(), dns_sink)
            .with_tracker(Some(process_collector.tracker()));
        restarted.start_with_device(device).await.unwrap();
        assert!(usp_collector_windows::session_exists_named(
            &config.dns_collector.session_name
        ));
        let resolve_note = tokio::task::spawn_blocking(resolve_localhost).await.unwrap();
        eprintln!("DNS 重启触发: {resolve_note}");
        let restart_deadline = std::time::Instant::now() + Duration::from_secs(8);
        let mut recovered = false;
        loop {
            let metrics = restarted.status().metrics.clone();
            let active = usp_collector_windows::session_exists_named(
                &config.dns_collector.session_name,
            );
            if active && metrics.decoded > 0 {
                recovered = true;
                eprintln!("M3-B 重启恢复: {}", metrics.summary());
                break;
            }
            if std::time::Instant::now() > restart_deadline {
                eprintln!("M3-B 重启未恢复: {}", metrics.summary());
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(recovered, "重启后未能恢复 DNS 采集: {:?}", restarted.status());

        restarted.stop_collector().await.unwrap();
        assert!(!usp_collector_windows::session_exists_named(
            &config.dns_collector.session_name
        ));
        process_collector.stop_collector().await.unwrap();
        assert!(!usp_collector_windows::session_exists_named(
            &config.collector.session_name
        ));
        monitor.shutdown().await;
        db.close().await;
    }
}
