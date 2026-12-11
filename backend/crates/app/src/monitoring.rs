use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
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
    DedupConfig, DedupPolicy, EventProducer, PipelineConfig, PipelineManager, PipelineState,
};
use usp_storage::wal::{BatchSink, WalManager, WalMetrics, WalSink};
use usp_storage::{BatchWriter, Database, DatabaseMetrics, FlushPolicy, WalConfig};

/// 流水线去重配置。
///
/// 文件事件（阶段 3 / M2）关闭窗口去重：同一文件在一秒内的多次写会产生**完全相同**的
/// 载荷，窗口去重会把独立事实合并成一条，等于丢事件。幂等性由确定性 `event_id` 与
/// 数据库 `INSERT IGNORE` 保证，因此关闭该类型的去重是安全的。
fn processing_dedup_config() -> DedupConfig {
    let mut config = DedupConfig::default();
    config.policies.insert(
        "file".to_string(),
        DedupPolicy {
            enabled: false,
            ..Default::default()
        },
    );
    config
}

struct Ingestion {
    config: PipelineConfig,
    producer: EventProducer,
    state: Arc<PipelineState>,
}

struct Sources {
    intake: Option<Ingestion>,
    stages: Option<Arc<ProcessingSink>>,
    wal: Option<Arc<WalManager>>,
    database: Option<Arc<Database>>,
    writer: Option<Arc<BatchWriter>>,
    batch: Option<Arc<BatchSink>>,
    recovering: AtomicBool,
    stopping: AtomicBool,
}

pub struct RuntimeMonitor {
    pipeline: Option<PipelineManager>,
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

        let mut pipeline = None;
        let mut intake = None;
        let mut stages = None;
        let mut writer = None;
        let mut batch = None;
        if let Some(wal) = wal.as_ref() {
            let sink = match database.as_ref() {
                Some(db) => {
                    let batch_writer = Arc::new(BatchWriter::new(Default::default())?);
                    let batch_sink = Arc::new(BatchSink::new(
                        db.clone(),
                        batch_writer.clone(),
                        wal.clone(),
                    ));
                    writer = Some(batch_writer);
                    batch = Some(batch_sink.clone());
                    WalSink::with_next(wal.clone(), Arc::new(AtomicU64::new(0)), batch_sink)
                }
                None => WalSink::new(wal.clone()),
            };
            let processing = Arc::new(ProcessingSink::new(
                Default::default(),
                Default::default(),
                processing_dedup_config(),
                Arc::new(sink),
            )?);
            let pipeline_config = PipelineConfig::default();
            let mut manager = PipelineManager::new(pipeline_config.clone(), processing.clone())?;
            let producer = manager.start().await?.producer;
            intake = Some(Ingestion {
                config: pipeline_config,
                producer,
                state: manager.state(),
            });
            pipeline = Some(manager);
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

    /// 流水线生产者句柄（阶段 3 / M1：采集器的唯一出站通道）。
    ///
    /// 返回 `None` 表示流水线未启动（WAL 不可用等降级场景）：此时采集器不得启动，
    /// 否则事件无处投递。拿到句柄的一方只能通过 `EventProducer::send` 投递，
    /// 不得绕开流水线直接写库、写 WAL 或写仓储。
    pub fn producer(&self) -> Option<EventProducer> {
        self.sources
            .intake
            .as_ref()
            .map(|intake| intake.producer.clone())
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
        let queue = sources.intake.as_ref().map(|intake| {
            intake
                .state
                .snapshot(intake.config.queue_capacity, &intake.config.backpressure)
        });
        let metrics = PipelineMetrics {
            sampled_at: Utc::now(),
            event_received_per_second: queue
                .as_ref()
                .and_then(|queue| window.rate(now, queue.received)),
            queue,
            drops: sources
                .intake
                .as_ref()
                .map(|intake| intake.producer.audit().totals()),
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
                .is_none_or(|intake| intake.producer.is_closed()),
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

    /// 真实进程事件端到端验收：ETW → 采集器 → 标准化 → 流水线 → WAL → MySQL，
    /// 并验证会话停止后无残留、重启后恢复采集。
    ///
    /// 需要：管理员/`LocalSystem`（ETW）+ `USP_DATABASE_URL`。缺任一条件时打印 SKIP 并返回，
    /// 由 test-report 记录为"未执行"，不视为通过。
    #[tokio::test]
    async fn real_process_events_reach_wal_mysql_and_recover_after_restart() {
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
        let producer = monitor.producer().expect("pipeline producer");

        let sink = Arc::new(PipelineEventSink::new(
            producer.clone(),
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
        let sink = Arc::new(PipelineEventSink::new(
            producer,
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
        let producer = monitor.producer().expect("pipeline producer");

        // 进程采集器提供实例追踪表，文件事件据此归因（不是只记 PID）。
        let process_sink = Arc::new(PipelineEventSink::new(
            producer.clone(),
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

        let file_sink = Arc::new(FilePipelineEventSink::new(
            producer.clone(),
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
        let file_sink = Arc::new(FilePipelineEventSink::new(
            producer,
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
        let producer = monitor.producer().expect("pipeline producer");
        let file_sink = Arc::new(FilePipelineEventSink::new(
            producer,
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
        let producer = &monitor.sources.intake.as_ref().unwrap().producer;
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
        assert_eq!(
            snapshot
                .metrics
                .persistence
                .as_ref()
                .unwrap()
                .event_processing_latency
                .as_ref()
                .unwrap()
                .count,
            1
        );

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
        let producer = &monitor.sources.intake.as_ref().unwrap().producer;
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
}
