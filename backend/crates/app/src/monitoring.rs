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
