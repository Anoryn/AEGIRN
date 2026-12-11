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
