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
use usp_event_pipeline::{EventProducer, PipelineConfig, PipelineManager, PipelineState};
use usp_storage::wal::{BatchSink, WalManager, WalMetrics, WalSink};
use usp_storage::{BatchWriter, Database, DatabaseMetrics, FlushPolicy, WalConfig};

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
                Default::default(),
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
