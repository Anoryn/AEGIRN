use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use aegirn_app_api::monitoring::{
    CapacityMetrics, MetricHistoryPoint, MonitoringReceiver, MonitoringSnapshot,
    PipelineHealthSnapshot, PipelineMetrics,
};
use aegirn_app_common::metrics::SampleWindow;
use aegirn_app_common::AEGIRNResult;
use aegirn_config::{model::MetricsConfig, AppConfig, MaintenanceConfig, ResolvedPaths};
use aegirn_event_pipeline::processing::ProcessingSink;
use aegirn_event_pipeline::{
    BatchEventSink, CollectorLane, DedupConfig, DedupPolicy, Intake, IsolatedPipeline,
    PipelineConfig, PipelineView,
};
use aegirn_storage::wal::{
    BatchSink, BatchSinkMetrics, WalBatchSink, WalManager, WalMetrics, WalOnlyBatchSink,
};
use aegirn_storage::{
    retention, BatchWriter, BatchWriterConfig, CapacityGuard, Database, DatabaseMetrics,
    FailureCounters, FlushPolicy, RetentionParams, WalConfig,
};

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
    /// 容量写入保护状态（四态 + 丢弃计数），用于可观测性。
    capacity: Arc<CapacityGuard>,
    /// 告警证据固定集合指标。
    evidence_pins: Arc<aegirn_storage::EvidencePinSet>,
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
    retention: Option<JoinHandle<()>>,
    alert_evidence_backfill: Option<JoinHandle<()>>,
}

impl RuntimeMonitor {
    pub async fn start(
        config: &AppConfig,
        paths: &ResolvedPaths,
        database: Option<Database>,
    ) -> AEGIRNResult<(Self, MonitoringReceiver)> {
        let database = database.map(Arc::new);
        let wal_config = WalConfig {
            dir: paths.wal_dir.clone(),
            // 应用级 WAL 只承担落库前的短暂缓冲：16 MiB 段 + 128 MiB 总配额，
            // 与 2 GiB 总容量预算相容；确认写入后由 WalManager 回收段文件。
            max_segment_size: 16 * 1024 * 1024,
            total_quota_bytes: 128 * 1024 * 1024,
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
        // 容量写入保护：Protect 态下批量写入只保留重要安全数据行与告警证据。
        let capacity_guard = Arc::new(CapacityGuard::new(
            config.maintenance.db_capacity_bytes,
            config.maintenance.db_warning_pct,
        ));
        // 告警证据固定集合：写入路径与清理路径共享同一实例。
        let evidence_pins = Arc::new(aegirn_storage::EvidencePinSet::default());
        // 跨重启补种（P3.2）：证据固定集合是进程内状态，重启即清空；这里用已持久化的
        // 告警载荷（source_event_ids）在启动时重建，避免重启后旧证据先于告警被清理。
        // 只读、有界（时间窗口 + 行数上限），失败不阻断启动，但如实告警。
        if let Some(db) = database.as_ref() {
            match aegirn_storage::hydrate_from_database(db, evidence_pins.as_ref()).await {
                Ok(report) => {
                    if report.truncated {
                        tracing::warn!(
                            alerts = report.alerts_scanned,
                            pinned = report.references_pinned,
                            "alert evidence hydration hit the row limit; older references are not pinned"
                        );
                    } else {
                        tracing::info!(
                            alerts = report.alerts_scanned,
                            pinned = report.references_pinned,
                            "alert evidence pins hydrated from stored alerts"
                        );
                    }
                }
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        "alert evidence hydration failed; pins start empty (evidence gaps stay visible)"
                    );
                }
            }
        }
        if let Some(wal) = wal.as_ref() {
            // MySQL 批量写入器的批次上限与调度器一致：调度器产出的批次必须能被
            // `write_batch` 接受（它拒绝超过自身 batch_size 的批次）。
            // 批次上限必须与调度器的**硬上限**一致：调度器在 `batch_size` 之外为
            // 检测/行为告警追加事件（同批 stage），写入器按同一上限接收，否则满批告警被拒。
            let writer_config = BatchWriterConfig {
                batch_size: config.isolation.batch_hard_limit(),
                ..Default::default()
            };
            let (sink, handle): (Arc<dyn BatchEventSink>, BatchSinkHandle) = match database.as_ref()
            {
                Some(db) => {
                    let batch_writer = Arc::new(
                        BatchWriter::new(writer_config)?
                            .with_capacity_guard(capacity_guard.clone())
                            .with_evidence_pins(evidence_pins.clone()),
                    );
                    let batch_sink = Arc::new(BatchSink::new(
                        db.clone(),
                        batch_writer.clone(),
                        wal.clone(),
                    ));
                    writer = Some(batch_writer.clone());
                    batch = Some(batch_sink.clone());
                    let wal_batch =
                        Arc::new(WalBatchSink::new(db.clone(), batch_writer, wal.clone()));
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
            let preprocessor: Arc<dyn aegirn_event_pipeline::EventPreprocessor> = processing.clone();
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
        let db_for_retention = database.clone();
        let sources = Arc::new(Sources {
            intake,
            batch_sink: batch_sink_handle,
            stages,
            wal,
            database,
            writer,
            batch,
            capacity: capacity_guard.clone(),
            evidence_pins: evidence_pins.clone(),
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
        // 数据保留清理与容量治理（阶段 3）：周期刷新容量状态、分批清理过期数据、
        // 回收过期日志。随 RuntimeMonitor::shutdown 一起停止，不影响退出。
        let retention_task = spawn_retention_task(
            db_for_retention,
            capacity_guard,
            evidence_pins,
            config.maintenance.clone(),
            paths.clone(),
        );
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
                retention: retention_task,
                alert_evidence_backfill: None,
            },
            receiver,
        ))
    }

    pub fn start_alert_evidence_backfill(&mut self) {
        self.alert_evidence_backfill = self.sources.database.clone().map(|db| {
            tokio::spawn(async move {
                match aegirn_storage::alert_evidence::backfill(&db).await {
                    Ok(report) => {
                        tracing::info!(
                            complete = report.complete,
                            scanned = report.alerts_scanned,
                            inserted = report.references_inserted,
                            missing = report.missing_count,
                            "alert evidence history backfill completed"
                        );
                    }
                    Err(error) => {
                        tracing::error!(%error, "alert evidence history backfill failed");
                    }
                }
            })
        });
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
        if let Some(task) = self.alert_evidence_backfill.take() {
            task.abort();
            let _ = task.await;
        }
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
        for task in [self.replay, self.maintenance, self.retention]
            .into_iter()
            .flatten()
        {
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

/// 容量治理快照：把四态与丢弃计数暴露给监控 API，
/// 使「普通事件被丢弃」不再只存在于日志里。
fn capacity_metrics(guard: &CapacityGuard) -> CapacityMetrics {
    CapacityMetrics {
        state: guard.state(),
        capacity_bytes: guard.capacity_bytes(),
        used_bytes: guard.used_bytes(),
        percent_used: guard.percent_used(),
        dropped_ordinary: guard.dropped_ordinary(),
        dropped_process: guard.dropped_of("process"),
        dropped_file: guard.dropped_of("file"),
        dropped_network: guard.dropped_of("network"),
        dropped_dns: guard.dropped_of("dns"),
        transitions: guard.transitions(),
        protect_entries: guard.protect_entries(),
        last_change_at: guard.last_change_at(),
        disk_pressure: guard.disk_pressure(),
        binlog_pressure: guard.binlog_pressure(),
        protecting: guard.protecting(),
        binlog_bytes: guard.binlog_bytes(),
    }
}

fn storage_directory_bytes(path: &std::path::Path) -> std::io::Result<u64> {
    let entries = match std::fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
    };
    let mut total = 0u64;
    for entry in entries {
        let entry = entry?;
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let bytes = if metadata.is_dir() && !metadata.file_type().is_symlink() {
            storage_directory_bytes(&entry.path())?
        } else if metadata.is_file() {
            metadata.len()
        } else {
            0
        };
        total = total.saturating_add(bytes);
    }
    Ok(total)
}

/// 启动数据保留清理与容量治理任务。
///
/// 周期执行：容量刷新 → 分批清理过期数据（普通事件/重要数据/进程实例/统计）
/// → 日志保留清理。失败计入连续失败次数，超过上限后本会话暂停对应目标
/// （不允许无限重试）；abort 即随生命周期停止，不影响正常退出。
fn spawn_retention_task(
    database: Option<Arc<Database>>,
    guard: Arc<CapacityGuard>,
    pins: Arc<aegirn_storage::EvidencePinSet>,
    config: MaintenanceConfig,
    paths: ResolvedPaths,
) -> Option<JoinHandle<()>> {
    if !config.enabled {
        return None;
    }
    let params = RetentionParams {
        delete_batch_size: config.delete_batch_size,
        max_batches_per_cycle: config.max_batches_per_cycle,
        event_retention_days: config.event_retention_days,
        event_retention_hours: config.event_retention_hours,
        protected_retention_days: config.protected_retention_days,
        process_retention_days: config.process_retention_days,
        stat_retention_days: config.stat_retention_days,
        max_consecutive_failures: config.max_consecutive_failures,
        disk_free_floor_bytes: config.disk_free_floor_bytes,
        cleanup_time_budget_ms: config.cleanup_time_budget_ms,
    };
    let interval = Duration::from_secs(config.interval_sec);
    let log_retention_days = config.log_retention_days;
    let log_max_total_bytes = config.log_max_total_bytes;
    Some(tokio::spawn(async move {
        let mut failures = FailureCounters::default();
        // 启动后稍作延迟，避免与 WAL 恢复重放和预热竞争；随后按间隔循环。
        let startup_delay = Duration::from_secs(30);
        tokio::time::sleep(startup_delay).await;
        loop {
            let mut next_cycle = interval;
            if let Some(db) = database.as_ref() {
                // 物理磁盘保护：探测数据库真实落盘卷（含 binlog/undo/redo）的剩余空间。
                // 探测失败不伪造数值（None），此时仅按逻辑预算判定。
                let disk_free = match db.data_volume_free_bytes().await {
                    Ok(free) => Some(free),
                    Err(error) => {
                        tracing::warn!(%error, "disk free-space probe failed; logical budget only");
                        None
                    }
                };
                let other_bytes = storage_directory_bytes(&paths.wal_dir)
                    .and_then(|wal| storage_directory_bytes(&paths.log_dir).map(|logs| wal.saturating_add(logs)))
                    .and_then(|bytes| storage_directory_bytes(&paths.data_root.join("quarantine"))
                        .map(|quarantine| bytes.saturating_add(quarantine)))
                    .map_err(|error| format!("storage directory size: {error}"));
                let report = retention::run_cycle(
                    db,
                    &guard,
                    &params,
                    &mut failures,
                    Some(pins.as_ref()),
                    disk_free,
                    other_bytes,
                )
                .await;
                if !report.evidence_index_complete {
                    next_cycle = interval.min(startup_delay);
                }
                if !report.errors.is_empty() {
                    tracing::warn!(errors = ?report.errors, "retention cycle completed with errors");
                }
                tracing::info!(
                    ordinary = report.ordinary_events_deleted,
                    protected = report.protected_events_deleted,
                    processes = report.processes_deleted,
                    stats = report.stats_deleted,
                    evidence_exempted = report.evidence_exempted,
                    evidence_exempt_truncated = report.evidence_exempt_truncated,
                    evidence_index_complete = report.evidence_index_complete,
                    disk_free_bytes = ?report.disk_free_bytes,
                    disk_pressure = report.disk_pressure,
                    elapsed_ms = report.elapsed_ms,
                    reclaimed_bytes = report.reclaimed_bytes,
                    capacity_bytes = ?report.capacity_bytes,
                    capacity_percent = ?report.capacity_percent,
                    capacity_state = ?report.capacity_state,
                    "retention cycle done"
                );
            }
            let logs =
                aegirn_diagnostics::cleanup_logs(&paths.log_dir, log_retention_days, log_max_total_bytes);
            if !logs.errors.is_empty() {
                tracing::warn!(errors = ?logs.errors, "log cleanup completed with errors");
            } else if logs.deleted_files > 0 {
                tracing::info!(
                    deleted = logs.deleted_files,
                    freed_bytes = logs.freed_bytes,
                    "expired logs cleaned"
                );
            }
            tokio::time::sleep(next_cycle).await;
        }
    }))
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
            capacity: Some(capacity_metrics(&sources.capacity)),
            evidence_pins: Some(sources.evidence_pins.metrics()),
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
