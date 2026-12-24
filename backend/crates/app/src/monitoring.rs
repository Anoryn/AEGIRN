use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use aegirn_app_api::monitoring::{
    CapacityMetrics, MetricHistoryPoint, MonitoringReceiver, MonitoringSnapshot,
    PipelineHealthSnapshot, PipelineMetrics, RateWindowSnapshot, TierByteCounter, WalQuotaReport,
};
use aegirn_app_common::metrics::{MultiWindowStats, RunLedger, RunStatKind, SampleWindow};
use aegirn_app_common::{AEGIRNResult, RuntimePolicy};
use aegirn_collector_core::{
    CollectorMetrics, DnsCollectorMetrics, FileCollectorMetrics, NetworkCollectorMetrics,
};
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
    retention, BatchWriter, BatchWriterConfig, CapacityGuard, CapacityState, Database,
    DatabaseMetrics, FailureCounters, FlushPolicy, RetentionControl, RetentionParams, WalConfig,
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

/// 批量持久化适配器的测量包装：只在 stage/commit 边界喂入真实事件，
/// 不改变持久化语义，也不丢弃/改写任何事件（F3 字节分解）。
struct TierObservingSink {
    inner: Arc<dyn BatchEventSink>,
    counter: Arc<TierByteCounter>,
}

impl TierObservingSink {
    fn new(inner: Arc<dyn BatchEventSink>, counter: Arc<TierByteCounter>) -> Self {
        Self { inner, counter }
    }
}

#[async_trait::async_trait]
impl BatchEventSink for TierObservingSink {
    async fn stage(
        &self,
        events: &[aegirn_event_model::UnifiedEvent],
    ) -> AEGIRNResult<aegirn_event_pipeline::StagedBatch> {
        for event in events {
            self.counter.record_staged(event);
        }
        self.inner.stage(events).await
    }

    async fn commit(
        &self,
        staged: &aegirn_event_pipeline::StagedBatch,
        events: &[aegirn_event_model::UnifiedEvent],
    ) -> AEGIRNResult<aegirn_event_pipeline::BatchPersistOutcome> {
        let outcome = self.inner.commit(staged, events).await?;
        self.counter.record_commit(events, &outcome);
        Ok(outcome)
    }

    async fn record_drop(
        &self,
        source: &str,
        reason: &str,
        count: u64,
        detail: &str,
    ) -> AEGIRNResult<()> {
        self.inner.record_drop(source, reason, count, detail).await
    }

    fn take_write_lock_wait(&self) -> Option<std::time::Duration> {
        self.inner.take_write_lock_wait()
    }

    fn name(&self) -> &'static str {
        self.inner.name()
    }
}

/// G5：四条采集 lane（process/file/network/dns）的 ETW EventsLost 累计计数句柄。
///
/// - 数据来源是各采集器持有的真实 `*CollectorMetrics`（collector-windows 在
///   `on_events_lost` 回调中喂入，`fetch_max` 语义，单调不减）；registry lane
///   的 ETW 会话没有丢事件上报（`registry_decode.rs` 为空实现），不参与合计。
/// - 句柄是 collector 内部同一份原子计数器的 `Arc` 克隆：采样无需拿采集器锁，
///   计数器随采集器存活，重启进程即清零（与 run 账本的重启边界一致）。
/// - 口径：EventsLost 是"损耗事件计数"，**不属于** `closing = opening + added -
///   deleted` 的资产平衡式；`observe_total` 只累计两次采样之间的真实增量，
///   不会因采样周期重复累加。
#[derive(Clone, Default)]
pub(crate) struct CollectorEtwTotals {
    pub process: Option<Arc<CollectorMetrics>>,
    pub file: Option<Arc<FileCollectorMetrics>>,
    pub network: Option<Arc<NetworkCollectorMetrics>>,
    pub dns: Option<Arc<DnsCollectorMetrics>>,
}

impl CollectorEtwTotals {
    /// 四条 lane 当前 EventsLost 累计总数（未启用的 lane 计 0）。
    ///
    /// 每条 lane 的计数器都是单调不减的（`fetch_max` 上报），在 lane 句柄集合
    /// 固定的前提下合计值也单调不减；合计值偶发回退（如未来采集器重建）时，
    /// `RunLedger::observe_total` 会把它按重启边界处理，不产生虚假增量。
    fn etw_events_lost_total(&self) -> u64 {
        self.process.as_ref().map(|m| m.etw_events_lost.load(Relaxed)).unwrap_or(0)
            + self.file.as_ref().map(|m| m.etw_events_lost.load(Relaxed)).unwrap_or(0)
            + self.network.as_ref().map(|m| m.events_lost.load(Relaxed)).unwrap_or(0)
            + self.dns.as_ref().map(|m| m.events_lost.load(Relaxed)).unwrap_or(0)
    }
}

/// G5：把四条 lane 的 ETW EventsLost 累计总数喂入 run 账本（区间增量语义）。
fn observe_etw_events_lost(ledger: &RunLedger, totals: &CollectorEtwTotals) -> u64 {
    let total = totals.etw_events_lost_total();
    ledger.observe_total(RunStatKind::EtwEventsLost, total);
    total
}

/// G5：把 CapacityGuard 保护丢弃的普通事件累计总数喂入 run 账本。
///
/// 口径：来源是批量写入器实际使用的同一 `CapacityGuard` 实例
/// （`admit()` 在 Protect 态下逐事件递增 `dropped_ordinary`，进程内单调累计），
/// 不是 retention `CycleReport`（guard 丢弃发生在写入路径，与清理周期无关）；
/// 独立 `RunStatKind::CapacityGuardDropped`，不与队列/调度侧 `Dropped` 混口径；
/// 属保护事件计数，不属于资产平衡式。
fn observe_capacity_guard_drops(ledger: &RunLedger, guard: &CapacityGuard) -> u64 {
    let total = guard.dropped_ordinary();
    ledger.observe_total(RunStatKind::CapacityGuardDropped, total);
    total
}

/// G5：把 CapacityGuard 严格级/预留线口径的丢弃累计总数喂入 run 账本。
///
/// 口径：来源是同一 `CapacityGuard` 实例的 `dropped_reserve()`（Strict 态或普通
/// 事件越过预留硬限线时的准入丢弃，非硬保护归属），**是 `dropped_ordinary` 的
/// 子集**：独立 `RunStatKind::CapacityGuardDroppedReserve`，用于区分「严格级准入
/// 收紧生效」与「Protect 硬限丢弃」，绝不与 `CapacityGuardDropped` / `Dropped`
/// 相加；同为保护事件计数（`observe_total` 区间增量），不属于资产平衡式。
fn observe_capacity_guard_reserve_drops(ledger: &RunLedger, guard: &CapacityGuard) -> u64 {
    let total = guard.dropped_reserve();
    ledger.observe_total(RunStatKind::CapacityGuardDroppedReserve, total);
    total
}

struct Sources {
    /// 无锁采样视图：四条 lane 的深度/丢弃/水位 + 调度器计数器。
    intake: Option<PipelineView>,
    /// G5：本进程 run_id 的真实计数账本（期初+新增-删除=期末）。
    run_ledger: Arc<RunLedger>,
    batch_sink: Option<BatchSinkHandle>,
    stages: Option<Arc<ProcessingSink>>,
    wal: Option<Arc<WalManager>>,
    /// 实际生效的 WAL 配置（用于 R2-5 可复算报告；不修改配额）。
    wal_config: Option<WalConfig>,
    wal_dir: std::path::PathBuf,
    database: Option<Arc<Database>>,
    writer: Option<Arc<BatchWriter>>,
    batch: Option<Arc<BatchSink>>,
    /// F3：按分支的真实编码字节与提交计数。
    tier: Arc<TierByteCounter>,
    /// 容量写入保护状态（四级水位 + 丢弃计数），用于可观测性。
    capacity: Arc<CapacityGuard>,
    /// 实际生效的维护配置：决定 CapacityMetrics 的 auto_cleanup_enabled /
    /// protect_no_auto_recovery 等部署事实字段。
    maintenance: MaintenanceConfig,
    /// G5：四条采集 lane 的 ETW EventsLost 句柄；采集器在 bootstrap 启动后
    /// 通过 `register_collector_metrics` 一次性登记（RwLock 只在登记与读取
    /// 快照的瞬时持锁，绝不跨 await）。
    etw_totals: RwLock<CollectorEtwTotals>,
    /// 告警证据固定集合指标。
    evidence_pins: Arc<aegirn_storage::EvidencePinSet>,
    /// 自动/人工保留清理共享的暂停恢复与批次统计控制块。
    retention_control: Arc<RetentionControl>,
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
    /// 独立容量观测任务：与 Retention 删除完全解耦，无论 maintenance.enabled
    /// 与否都持续刷新容量状态。随 shutdown 一起停止。
    capacity_observer: Option<JoinHandle<()>>,
    /// 独立日志维护任务：始终运行（不受 `maintenance.enabled` 与数据库连接影响），
    /// 按 `log_retention_days` / `log_max_total_bytes` 清理归档并裁剪超限的当前日志。
    log_maintenance: Option<JoinHandle<()>>,
    alert_evidence_backfill: Option<JoinHandle<()>>,
}

impl RuntimeMonitor {
    pub async fn start(
        config: &AppConfig,
        paths: &ResolvedPaths,
        database: Option<Database>,
    ) -> AEGIRNResult<(Self, MonitoringReceiver)> {
        // 独立调用方（测试/探针）：按当前配置构造策略实例。
        let protection = Arc::new(RuntimePolicy::new(config.protection));
        Self::start_with_protection(config, paths, database, protection).await
    }

    /// 与 `start` 相同，但注入与 API、Windows 采集器共享的运行时防护策略实例。
    pub async fn start_with_protection(
        config: &AppConfig,
        paths: &ResolvedPaths,
        database: Option<Database>,
        protection: Arc<RuntimePolicy>,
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
        let wal_config_for_report = wal_config.clone();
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
        let tier = Arc::new(TierByteCounter::default());
        let wal_dir = paths.wal_dir.clone();
        let effective_wal_config = wal.as_ref().map(|_| wal_config_for_report);
        // 容量写入保护：多级水位（Warning/Pressure/Strict/Protect + Recovery 滞回）
        // 与高危事件预留预算。普通事件硬限触发点 = capacity * (1 - reserve)，
        // 高严重度/告警/pinned 证据事件可用到预算全额。
        //
        // 可观测性接线（已完成）：
        // - `CapacityMetrics` 新增 pressure_pct / strict_pct / critical_reserve_pct /
        //   ordinary_hard_limit_bytes / capacity_state / dropped_reserve /
        //   protect_no_auto_recovery（maintenance.enabled=false 且处于 Strict/Protect
        //   时为 true） / auto_cleanup_enabled，来源均为 CapacityGuard getter 与生效配置；
        // - `RunStatKind::CapacityGuardDroppedReserve` 接入 run 账本
        //   （`observe_capacity_guard_reserve_drops`，区间增量，不与既有口径相加）；
        // - `maintenance.auto_cleanup_on_pressure=true` 时 spawn_capacity_observer_task
        //   改调 aegirn_storage::observe_capacity_and_respond（边沿触发有界清理轮，
        //   结果计入 run 账本 GcDeleted/GcFailures 并落日志）；默认 false 时保持纯观测。
        let capacity_guard = Arc::new(CapacityGuard::with_levels(
            config.maintenance.db_capacity_bytes,
            config.maintenance.db_warning_pct,
            config.maintenance.db_pressure_pct,
            config.maintenance.db_strict_pct,
            aegirn_storage::DEFAULT_RECOVERY_PCT,
            config.maintenance.db_critical_reserve_pct,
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
                suppress_low_value_on_pressure: config.maintenance.suppress_low_value_on_pressure,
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
            let sink: Arc<dyn BatchEventSink> = Arc::new(TierObservingSink::new(
                sink,
                tier.clone(),
            ));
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
            )?
            .with_protection(protection.clone());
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
        let run_id = format!(
            "pid-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|value| value.as_nanos())
                .unwrap_or_default()
        );
        let run_ledger = Arc::new(RunLedger::new(run_id));
        let retention_control = Arc::new(RetentionControl::new());
        let sources = Arc::new(Sources {
            run_ledger: run_ledger.clone(),
            intake,
            batch_sink: batch_sink_handle,
            stages,
            wal,
            wal_config: effective_wal_config,
            wal_dir,
            database,
            writer,
            batch,
            tier,
            capacity: capacity_guard.clone(),
            maintenance: config.maintenance.clone(),
            etw_totals: RwLock::new(CollectorEtwTotals::default()),
            evidence_pins: evidence_pins.clone(),
            retention_control: retention_control.clone(),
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
        // 注意：该任务只在 maintenance.enabled=true 时启动；容量观测由下方
        // 独立的 capacity_observer 任务承担，两者共享同一 CapacityGuard 口径。
        let retention_task = spawn_retention_task(
            db_for_retention.clone(),
            capacity_guard.clone(),
            evidence_pins.clone(),
            config.maintenance.clone(),
            paths.clone(),
            run_ledger.clone(),
            retention_control,
        );
        // 独立容量观测：默认只测量、只刷新，绝不删除。与 Retention 是否启用无关；
        // `auto_cleanup_on_pressure` 启用时在进入加压区的边沿上执行一次有界清理轮。
        let capacity_observer = spawn_capacity_observer_task(
            db_for_retention,
            capacity_guard,
            evidence_pins,
            config.maintenance.clone(),
            paths.clone(),
            run_ledger.clone(),
        );
        // 日志容量治理必须独立于 maintenance.enabled：实际部署常见 enabled=false，
        // 若挂在 Retention 任务下，运行中的 aegirn-service.log 会无限增长。
        let log_maintenance = Some(spawn_log_maintenance_task(
            paths.log_dir.clone(),
            config.maintenance.log_retention_days,
            config.maintenance.log_max_total_bytes,
        ));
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
                capacity_observer,
                log_maintenance,
                alert_evidence_backfill: None,
            },
            receiver,
        ))
    }

    /// 容量写入保护守卫（手动 Retention 触发入口需要同一实例）。
    pub fn capacity_guard(&self) -> Arc<CapacityGuard> {
        self.sources.capacity.clone()
    }

    /// G5：登记四条采集 lane 的 ETW EventsLost 句柄。
    ///
    /// bootstrap 在各采集器 `start_with_device` 成功后调用一次（启动顺序：
    /// RuntimeMonitor::start → 采集器启动 → 本登记 → API 服务）。登记前的采样
    /// 只观察到合计 0 的基线；登记后计数器增量按区间如实进入账本。
    pub(crate) fn register_collector_metrics(&self, totals: CollectorEtwTotals) {
        *self
            .sources
            .etw_totals
            .write()
            .expect("collector etw totals lock") = totals;
    }

    /// 告警证据固定集合（手动 Retention 触发入口需要同一实例）。
    pub fn evidence_pins(&self) -> Arc<aegirn_storage::EvidencePinSet> {
        self.sources.evidence_pins.clone()
    }

    /// 数据库连接（手动 Retention 触发入口需要同一实例）。
    pub fn database(&self) -> Option<Arc<Database>> {
        self.sources.database.clone()
    }

    /// 保留清理暂停/恢复控制块（自动与人工入口共享同一实例）。
    pub fn retention_control(&self) -> Arc<RetentionControl> {
        self.sources.retention_control.clone()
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
        for task in [
            self.replay,
            self.maintenance,
            self.retention,
            self.capacity_observer,
            self.log_maintenance,
        ]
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

/// 容量治理快照：把四级水位、阈值、预留硬限与丢弃计数暴露给监控 API，
/// 使「普通事件被丢弃」「严格级准入收紧」「保护态无自动回落」不再只存在于日志里。
///
/// 所有字段均来自真实 `CapacityGuard` getter 与生效配置，无估算值。
/// `protect_no_auto_recovery` 语义：`maintenance.enabled=false` 且当前处于
/// Strict/Protect 时为 true —— 容量观测任务只测量不清理，退出该级只能靠
/// 人工清理或重启，这是部署事实的如实呈现（运维告警规则可据此升级）。
fn capacity_metrics(guard: &CapacityGuard, maintenance: &MaintenanceConfig) -> CapacityMetrics {
    let state = guard.state();
    let capacity_state = match state {
        CapacityState::Normal => "normal",
        CapacityState::Warning => "warning",
        CapacityState::Pressure => "pressure",
        CapacityState::Strict => "strict",
        CapacityState::Protect => "protect",
        CapacityState::Recovery => "recovery",
    };
    CapacityMetrics {
        state,
        capacity_state: capacity_state.to_string(),
        pressure_pct: guard.pressure_pct(),
        strict_pct: guard.strict_pct(),
        critical_reserve_pct: guard.critical_reserve_pct(),
        ordinary_hard_limit_bytes: guard.ordinary_hard_limit_bytes(),
        protect_no_auto_recovery: !maintenance.enabled
            && matches!(state, CapacityState::Strict | CapacityState::Protect),
        auto_cleanup_enabled: maintenance.auto_cleanup_on_pressure,
        capacity_bytes: guard.capacity_bytes(),
        used_bytes: guard.used_bytes(),
        percent_used: guard.percent_used(),
        dropped_ordinary: guard.dropped_ordinary(),
        dropped_reserve: guard.dropped_reserve(),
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
        last_observed_at: guard.last_observed_at(),
        observation_failures: guard.observation_failures(),
        observation_stale: guard.observation_stale(),
    }
}

/// 递归统计目录总字节数（容量预算的“其他存储”口径，供 bootstrap 与观测任务共用）。
///
/// `exclude_files` 中的文件（SQLite 主库/WAL/SHM）不重复计入目录口径。
fn storage_directory_bytes_excluding(
    path: &std::path::Path,
    exclude_files: &[std::path::PathBuf],
) -> std::io::Result<u64> {
    let entries = match std::fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
    };
    let mut total = 0u64;
    for entry in entries {
        let entry = entry?;
        let entry_path = entry.path();
        if exclude_files.iter().any(|excluded| excluded == &entry_path) {
            continue;
        }
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let bytes = if metadata.is_dir() && !metadata.file_type().is_symlink() {
            storage_directory_bytes_excluding(&entry_path, exclude_files)?
        } else if metadata.is_file() {
            metadata.len()
        } else {
            0
        };
        total = total.saturating_add(bytes);
    }
    Ok(total)
}

/// 容量预算中除 SQLite 主库/WAL/SHM 之外的实际占用：
/// WAL 应用日志 + 运行日志 + 隔离区。
///
/// 去重规则：
/// - 三个根目录若相同或存在嵌套，只统计最外层一次（避免重复计算）；
/// - SQLite 主库及 `-wal`/`-shm` 侧车文件从目录口径中排除（由
///   `sqlite_file_bytes` 单独统计），即使它们恰好位于 WAL/日志目录内。
pub(crate) fn other_storage_bytes(paths: &ResolvedPaths) -> Result<u64, String> {
    let mut roots: Vec<std::path::PathBuf> = vec![
        paths.wal_dir.clone(),
        paths.log_dir.clone(),
        paths.data_root.join("quarantine"),
    ];
    // 规范化已存在目录用于去重；不存在的目录直接丢弃（占用为 0）。
    roots.retain(|path| path.is_dir());
    let mut canonical: Vec<std::path::PathBuf> = Vec::new();
    for root in roots {
        let resolved = std::fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
        if canonical.iter().any(|existing| resolved.starts_with(existing)) {
            continue;
        }
        canonical.retain(|existing| !existing.starts_with(&resolved));
        canonical.push(resolved);
    }
    let sqlite = &paths.sqlite_path;
    let mut exclude = vec![sqlite.clone()];
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = sqlite.as_os_str().to_os_string();
        sidecar.push(suffix);
        exclude.push(std::path::PathBuf::from(sidecar));
    }
    // Windows 下 canonicalize 会带 `\\?\` 前缀；统一规范化后再比较，
    // 避免因路径表示差异导致 SQLite 侧车文件被目录口径重复计入。
    let exclude: Vec<std::path::PathBuf> = exclude
        .into_iter()
        .map(|path| std::fs::canonicalize(&path).unwrap_or(path))
        .collect();
    let mut total = 0u64;
    for root in canonical {
        let bytes = storage_directory_bytes_excluding(&root, &exclude)
            .map_err(|error| format!("storage directory size ({}): {error}", root.display()))?;
        total = total.saturating_add(bytes);
    }
    Ok(total)
}

/// 由维护配置映射清理参数（周期清理、加压边沿清理与人工触发共用同一口径）。
pub(crate) fn retention_params_from(config: &MaintenanceConfig) -> RetentionParams {
    RetentionParams {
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
        // 周期总行数硬预算：任何配置组合下单周期删除不超过 100,000 行。
        max_rows_per_cycle: aegirn_storage::MAX_ROWS_PER_CYCLE,
        reconcile_interval_rounds: config.reconcile_interval_rounds,
        evidence_gc_interval_rounds: config.evidence_gc_interval_rounds,
    }
}

/// 启动独立容量观测任务。
///
/// 设计约束（与 Retention 彻底解耦）：
/// - **无条件启动**（只要有数据库连接），不受 `maintenance.enabled` 影响；
///   `maintenance.enabled=false` 时这是容量状态与 Protect 判定的唯一刷新来源；
/// - 默认只测量、只刷新：绝不执行删除、Retention、VACUUM 或 WAL 强制清理；
/// - `maintenance.auto_cleanup_on_pressure=true` 时改调
///   `observe_capacity_and_respond`：进入加压区（Pressure/Strict/Protect）的
///   **边沿**上执行一次有界保留清理轮（同人工触发口径：不删重要安全数据、不做
///   证据 GC，受 MAX_ROWS_PER_CYCLE/批次/时间预算硬约束，证据保护完整生效）；
///   清理结果（触发/删除行数/错误）计入 run 账本 GcDeleted/GcFailures 并落日志；
/// - 采样间隔 `maintenance.capacity_interval_sec`（默认 30s，校验 5..=3600）；
/// - 启动延迟 10s，避开 WAL 恢复重放与预热窗口；
/// - 探测失败时保留最近一次有效值（不重置 used_bytes、不伪造 Normal），
///   guard 标记失联并由 health 如实暴露；观测持续失败按间隔重试（自带恢复）；
/// - 资源上限：单次观测只做几次文件 stat 与一次卷剩余空间查询，无连接/事务，
///   与 SQLite 写入及 checkpoint 无锁竞争；abort 随生命周期停止。
#[allow(clippy::too_many_arguments)]
fn spawn_capacity_observer_task(
    database: Option<Arc<Database>>,
    guard: Arc<CapacityGuard>,
    pins: Arc<aegirn_storage::EvidencePinSet>,
    config: MaintenanceConfig,
    paths: ResolvedPaths,
    run_ledger: Arc<RunLedger>,
) -> Option<JoinHandle<()>> {
    let database = database?;
    let interval = Duration::from_secs(config.capacity_interval_sec.clamp(5, 3600));
    let disk_floor = config.disk_free_floor_bytes;
    // 仅当显式启用激进行为时才传入清理参数；否则保持纯观测（None 即 observe_capacity）。
    let pressure_cleanup_params = if config.auto_cleanup_on_pressure {
        Some(retention_params_from(&config))
    } else {
        None
    };
    Some(tokio::spawn(async move {
        // 启动延迟：等 WAL 恢复与首轮写入稳定后再开始测量。
        tokio::time::sleep(Duration::from_secs(10)).await;
        let mut failures = 0u64;
        loop {
            // 物理磁盘探测：失败不伪造数值（None），只按逻辑预算判定。
            let mut disk_probe_failed = false;
            let disk_free = match database.data_volume_free_bytes().await {
                Ok(free) => Some(free),
                Err(error) => {
                    disk_probe_failed = true;
                    tracing::warn!(%error, "capacity observer: disk free-space probe failed");
                    None
                }
            };
            let other_bytes = other_storage_bytes(&paths);
            let observation = match pressure_cleanup_params.as_ref() {
                Some(params) => {
                    retention::observe_capacity_and_respond(
                        &database,
                        &guard,
                        other_bytes.clone(),
                        disk_free,
                        disk_floor,
                        Some(pins.as_ref()),
                        Some(params),
                    )
                    .await
                }
                None => {
                    retention::observe_capacity(
                        &database,
                        &guard,
                        other_bytes,
                        disk_free,
                        disk_floor,
                    )
                    .await
                }
            };
            if disk_probe_failed && observation.errors.is_empty() {
                // 卷剩余空间探测失败同样属于观测不完整：保留已测得的 used_bytes，
                // 但标记 stale，避免把旧/不完整观测当作 Normal 实时状态。
                guard.observe_failed();
                failures += 1;
                tracing::warn!(
                    consecutive_failures = failures,
                    "capacity observer: disk probe failed; observation marked stale"
                );
            } else if observation.errors.is_empty() {
                if failures > 0 {
                    tracing::info!(recovered_after = failures, "capacity observer recovered");
                }
                failures = 0;
            } else {
                failures += 1;
                tracing::warn!(
                    errors = ?observation.errors,
                    consecutive_failures = failures,
                    "capacity observation failed; last known values kept"
                );
            }
            // 加压边沿清理轮（仅 auto_cleanup_on_pressure=true 且本次有进入边沿时非空）：
            // 真实删除行数/失败进入 run 账本（与周期 Retention 同一 Gc 口径，真实事件计数）。
            if let Some(cleanup) = observation.pressure_cleanup.as_ref() {
                if cleanup.triggered {
                    if cleanup.deleted_rows > 0 {
                        run_ledger.delete(RunStatKind::GcDeleted, cleanup.deleted_rows);
                    }
                    if !cleanup.errors.is_empty() {
                        run_ledger.add(RunStatKind::GcFailures, cleanup.errors.len() as u64);
                    }
                    tracing::info!(
                        deleted_rows = cleanup.deleted_rows,
                        errors = cleanup.errors.len(),
                        "pressure-edge bounded cleanup completed"
                    );
                }
            }
            tokio::time::sleep(interval).await;
        }
    }))
}

/// 启动数据保留清理与容量治理任务。
///
/// 周期执行：容量刷新 → 分批清理过期数据（普通事件/重要数据/进程实例/统计）。
/// 日志容量治理已移交给始终运行的 `spawn_log_maintenance_task`，不再依赖本任务
/// 的 `maintenance.enabled` 开关。失败计入连续失败次数，超过上限后本会话暂停
/// 对应目标（不允许无限重试）；abort 即随生命周期停止，不影响正常退出。
fn spawn_retention_task(
    database: Option<Arc<Database>>,
    guard: Arc<CapacityGuard>,
    pins: Arc<aegirn_storage::EvidencePinSet>,
    config: MaintenanceConfig,
    paths: ResolvedPaths,
    run_ledger: Arc<RunLedger>,
    control: Arc<RetentionControl>,
) -> Option<JoinHandle<()>> {
    if !config.enabled {
        return None;
    }
    let params = retention_params_from(&config);
    let interval = Duration::from_secs(config.interval_sec);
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
                let other_bytes = other_storage_bytes(&paths);
                let report = retention::run_cycle_with_control(
                    db,
                    &guard,
                    &params,
                    &mut failures,
                    Some(pins.as_ref()),
                    disk_free,
                    other_bytes,
                    Some(control.as_ref()),
                )
                .await;
                if !report.evidence_index_complete {
                    next_cycle = interval.min(startup_delay);
                }
                // G5：保留清理的真实删除/暂停/失败计数进入 run 账本。
                let deleted_total = report.ordinary_events_deleted
                    + report.protected_events_deleted
                    + report.processes_deleted
                    + report.stats_deleted;
                run_ledger.delete(RunStatKind::GcDeleted, deleted_total);
                if report.evidence_deletes_blocked {
                    run_ledger.add(RunStatKind::GcPausedCycles, 1);
                }
                if !report.errors.is_empty() {
                    run_ledger.add(RunStatKind::GcFailures, report.errors.len() as u64);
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
                    evidence_deletes_blocked = report.evidence_deletes_blocked,
                    missing_source_events = report.missing_source_events,
                    legacy_orphan_alerts = report.legacy_orphan_alerts,
                    legacy_missing_events = report.legacy_missing_events,
                    legacy_newly_marked = report.legacy_newly_marked,
                    alert_version_mismatches = report.alert_version_mismatches,
                    alert_payload_ref_mismatches = report.alert_payload_ref_mismatches,
                    disk_free_bytes = ?report.disk_free_bytes,
                    disk_pressure = report.disk_pressure,
                    elapsed_ms = report.elapsed_ms,
                    cleanup_batches = report.cleanup_batches,
                    cleanup_tx_max_ms = report.cleanup_tx_max_ms,
                    cleanup_scan_max_ms = report.cleanup_scan_max_ms,
                    reclaimed_bytes = report.reclaimed_bytes,
                    capacity_bytes = ?report.capacity_bytes,
                    capacity_percent = ?report.capacity_percent,
                    capacity_state = ?report.capacity_state,
                    "retention cycle done"
                );
            }
            tokio::time::sleep(next_cycle).await;
        }
    }))
}

/// 始终运行的日志容量维护：周期调用 `cleanup_logs` 按生效配置清理过期归档，
/// 并在服务日志主文件单独超过 `log_max_total_bytes` 时安全裁剪（保留最近日志）。
///
/// 与 `maintenance.enabled` 和数据库连接彻底解耦：即使关闭数据保留清理，运行中
/// 的 `aegirn-service.log` 也不会无限增长；裁剪/删除结果如实落日志，便于审计。
fn spawn_log_maintenance_task(
    log_dir: std::path::PathBuf,
    log_retention_days: u32,
    log_max_total_bytes: u64,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        // 启动延迟：避开 bootstrap 启动时的首轮清理与 WAL 恢复预热。
        tokio::time::sleep(Duration::from_secs(10)).await;
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let logs = aegirn_diagnostics::cleanup_logs(
                &log_dir,
                log_retention_days,
                log_max_total_bytes,
            );
            if !logs.errors.is_empty() {
                tracing::warn!(errors = ?logs.errors, "log maintenance completed with errors");
            }
            if logs.trimmed_bytes > 0 {
                tracing::warn!(
                    trimmed_bytes = logs.trimmed_bytes,
                    freed_bytes = logs.freed_bytes,
                    "active service log trimmed to enforce log_max_total_bytes"
                );
            } else if logs.deleted_files > 0 {
                tracing::info!(
                    deleted = logs.deleted_files,
                    freed_bytes = logs.freed_bytes,
                    "expired logs cleaned"
                );
            }
        }
    })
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
    // B4：同一采样时刻对齐的 1s/60s/5min 窗口统计（事件速率与字节变化）。
    let mut received_windows = MultiWindowStats::new();
    let mut persisted_windows = MultiWindowStats::new();
    let mut wal_windows = MultiWindowStats::new();
    let mut sqlite_windows = MultiWindowStats::new();
    // 每 lane 上一采样点的落盘计数与时刻，用于计算区间吞吐（事件/秒）。
    let mut lane_throughput: std::collections::HashMap<String, (u64, Instant)> =
        std::collections::HashMap::new();
    // 每 lane 的入队/出队速率（事件/秒，采样区间增量）。
    let mut lane_rates: std::collections::HashMap<String, (u64, u64, Instant)> =
        std::collections::HashMap::new();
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
        let storage_probe = async {
            let database = sources.database.as_ref()?;
            aegirn_storage::measure_database(database, &sources.wal_dir)
                .await
                .ok()
        };
        let (database, wal, storage) = tokio::join!(pool_probe, wal_probe, storage_probe);
        let now = Instant::now();
        // 隔离快照：四条 lane 的深度/丢弃/水位 + 调度器与批量落盘计数。
        let isolation = sources.intake.as_ref().map(PipelineView::health);
        let scheduler = sources.intake.as_ref().and_then(PipelineView::metrics);
        // `queue` 保持旧字段语义：四条 lane 的聚合，仅供总览。
        let queue = isolation.as_ref().map(|health| health.aggregate());
        let batch_sink_metrics = sources.batch_sink.as_ref().map(BatchSinkHandle::metrics);
        let processing_metrics = sources.stages.as_ref().map(|stages| stages.metrics());
        let batch_writer_metrics = sources.writer.as_ref().map(|writer| writer.metrics());
        let persistence_metrics = sources.batch.as_ref().map(|batch| batch.metrics());
        let event_received_per_second =
            queue.as_ref().and_then(|queue| window.rate(now, queue.received));

        // B4：在同一个 `now` 上推进全部窗口，空窗口不产生摘要。
        if let Some(queue) = queue.as_ref() {
            received_windows.observe_counter(now, queue.received);
        }
        if let Some(batch_writer) = batch_writer_metrics.as_ref() {
            persisted_windows.observe_counter(now, batch_writer.event_persisted);
        }
        if let Some(wal_bytes) = wal
            .as_ref()
            .and_then(|metrics| metrics.space.as_ref())
            .map(|space| space.wal_bytes)
        {
            wal_windows.observe_gauge(now, wal_bytes as f64);
        }
        if let Some(storage) = storage.as_ref() {
            sqlite_windows.observe_gauge(now, storage.physical.total_bytes as f64);
        }
        let rate_windows = Some(RateWindowSnapshot::new(
            received_windows.summaries_at(now),
            persisted_windows.summaries_at(now),
            wal_windows.summaries_at(now),
            sqlite_windows.summaries_at(now),
        ));
        // G5：用外部真实累计计数器的区间增量更新 run 账本。
        if let Some(queue) = queue.as_ref() {
            sources.run_ledger.observe_total(RunStatKind::Received, queue.received);
        }
        if let Some(batch_writer) = batch_writer_metrics.as_ref() {
            sources.run_ledger.observe_total(RunStatKind::Persisted, batch_writer.event_persisted);
        }
        if let Some(scheduler) = scheduler.as_ref() {
            sources.run_ledger.observe_total(RunStatKind::Filtered, scheduler.events_filtered);
            sources.run_ledger.observe_total(RunStatKind::Quarantined, scheduler.events_quarantined);
            sources.run_ledger.observe_total(
                RunStatKind::DropRecordFailures,
                scheduler.drop_record_failures,
            );
        }
        if let Some(drops) = sources.intake.as_ref().and_then(PipelineView::drop_totals) {
            let dropped: u64 = drops.by_reason.values().sum();
            sources.run_ledger.observe_total(RunStatKind::Dropped, dropped);
        }
        // G5：损耗/保护事件计数——ETW EventsLost（四条 lane 合计）与 CapacityGuard
        // 保护丢弃。两者是外部累计计数器的区间增量（observe_total 防重复计数、
        // 回退按重启边界处理），不属于 `closing=opening+added-deleted` 资产平衡式。
        let etw_totals = sources
            .etw_totals
            .read()
            .expect("collector etw totals lock")
            .clone();
        observe_etw_events_lost(&sources.run_ledger, &etw_totals);
        observe_capacity_guard_drops(&sources.run_ledger, &sources.capacity);
        observe_capacity_guard_reserve_drops(&sources.run_ledger, &sources.capacity);
        let run_ledger = Some(sources.run_ledger.snapshot());
        let tier_breakdown = Some(sources.tier.snapshot());
        let wal_quota = sources.wal_config.as_ref().map(|config| {
            WalQuotaReport::from_parts(
                config,
                wal.as_ref().map(|metrics| metrics.peak_wal_bytes),
                wal.as_ref().and_then(|metrics| metrics.space.as_ref()),
                storage.as_ref(),
            )
        });
        let metrics = PipelineMetrics {
            sampled_at: Utc::now(),
            isolation,
            scheduler,
            batch: batch_sink_metrics,
            event_received_per_second,
            queue,
            drops: sources.intake.as_ref().and_then(PipelineView::drop_totals),
            processing: processing_metrics,
            wal,
            database,
            batch_writer: batch_writer_metrics,
            persistence: persistence_metrics,
            capacity: Some(capacity_metrics(&sources.capacity, &sources.maintenance)),
            evidence_pins: Some(sources.evidence_pins.metrics()),
            rate_windows,
            run_ledger,
            tier_breakdown,
            storage,
            wal_quota,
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
        // 逐 lane 吞吐：用同一采样循环的区间增量计算（事件/秒）。
        let throughput_now = Instant::now();
        for collector in &mut health.collectors {
            if let Some((previous_persisted, previous_at)) = lane_throughput.get(&collector.lane).copied() {
                let elapsed = throughput_now.duration_since(previous_at).as_secs_f64();
                if elapsed > 0.0 {
                    let delta = collector.persisted.saturating_sub(previous_persisted);
                    collector.throughput_events_per_sec = Some(delta as f64 / elapsed);
                }
            }
            lane_throughput.insert(collector.lane.clone(), (collector.persisted, throughput_now));
        }
        // 逐 lane 入队/出队速率：真实累计计数器的区间增量，与吞吐同源同时刻。
        for collector in &mut health.collectors {
            if let Some((previous_enqueued, previous_dequeued, previous_at)) =
                lane_rates.get(&collector.lane).copied()
            {
                let elapsed = throughput_now.duration_since(previous_at).as_secs_f64();
                if elapsed > 0.0 {
                    collector.enqueue_rate = Some(
                        collector.enqueued.saturating_sub(previous_enqueued) as f64 / elapsed,
                    );
                    collector.dequeue_rate = Some(
                        collector.dequeued.saturating_sub(previous_dequeued) as f64 / elapsed,
                    );
                }
            }
            lane_rates.insert(
                collector.lane.clone(),
                (collector.enqueued, collector.dequeued, throughput_now),
            );
        }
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
    use aegirn_app_common::metrics::RunCounters;

    /// 存储治理可观测性：`capacity_metrics` 快照必须来自真实 `CapacityGuard`
    /// 与生效配置（无估算值）：四级水位字符串、阈值/预留硬限、
    /// `protect_no_auto_recovery`（maintenance.enabled=false 且 Strict/Protect）、
    /// `auto_cleanup_enabled`。
    #[test]
    fn capacity_metrics_snapshot_reflects_real_guard_states_and_config() {
        // 真实四级水位 guard：预算 1000，warning=50/pressure=85/strict=95/recovery=90/预留=5。
        let guard = Arc::new(CapacityGuard::with_levels(1_000, 50, 85, 95, 90, 5));
        let maintenance_off = MaintenanceConfig {
            enabled: false,
            auto_cleanup_on_pressure: false,
            ..Default::default()
        };
        let maintenance_on = MaintenanceConfig {
            enabled: true,
            auto_cleanup_on_pressure: true,
            ..Default::default()
        };

        // Normal：四级字符串如实呈现，无回落路径缺口。
        let metrics = capacity_metrics(&guard, &maintenance_off);
        assert_eq!(metrics.capacity_state, "normal");
        assert_eq!(metrics.state, CapacityState::Normal);
        assert!(!metrics.protect_no_auto_recovery);
        assert_eq!(metrics.auto_cleanup_enabled, false);
        assert_eq!(metrics.pressure_pct, 85);
        assert_eq!(metrics.strict_pct, 95);
        assert_eq!(metrics.critical_reserve_pct, 5);
        assert_eq!(metrics.ordinary_hard_limit_bytes, Some(950));

        // 达到 100% 硬限 → Protect；maintenance.enabled=false → 无自动回落路径。
        guard.observe(1_000);
        assert_eq!(guard.state(), CapacityState::Protect);
        let metrics = capacity_metrics(&guard, &maintenance_off);
        assert_eq!(metrics.capacity_state, "protect");
        assert!(metrics.protect_no_auto_recovery, "enabled=false 的 Protect 必须暴露无回落路径");

        // 同一 Protect 态 + maintenance.enabled=true：回落路径存在，不再置位。
        let metrics = capacity_metrics(&guard, &maintenance_on);
        assert!(!metrics.protect_no_auto_recovery);
        assert!(metrics.auto_cleanup_enabled);

        // Strict 级（95%）：语义收紧必须可从快照看出。
        let strict_guard = CapacityGuard::with_levels(1_000, 50, 0, 95, 90, 5);
        strict_guard.observe(950);
        assert_eq!(strict_guard.state(), CapacityState::Strict);
        let metrics = capacity_metrics(&strict_guard, &maintenance_off);
        assert_eq!(metrics.capacity_state, "strict");
        assert!(metrics.protect_no_auto_recovery);
        assert_eq!(metrics.dropped_reserve, 0);
    }

    /// G5 接线：真实 CapacityGuard 在预留线口径（非硬保护）下准入丢弃普通事件，
    /// `dropped_reserve` 经 `observe_capacity_guard_reserve_drops` 进入 run 账本：
    /// 首次采样建基线、区间增量如实累计、重复采样不重复计数；且该计数是
    /// `CapacityGuardDropped` 的子集口径（独立 kind，不混账）。
    #[test]
    fn capacity_guard_reserve_drops_feed_run_ledger_without_double_counting() {
        use aegirn_event_model::{EventType, Severity, UnifiedEvent};

        // 预算 1000、预留 5%：普通事件硬限线 950；pressure/strict 关闭时
        // 越过预留线 → restricting()=true 且非硬保护 → 丢弃归属 reserve 口径。
        let guard = CapacityGuard::with_levels(1_000, 50, 0, 0, 90, 5);
        guard.observe(950);
        assert_ne!(guard.state(), CapacityState::Protect, "非硬保护场景");
        let ledger = RunLedger::new("reserve-wiring");

        // 首次采样：只建基线。
        observe_capacity_guard_drops(&ledger, &guard);
        observe_capacity_guard_reserve_drops(&ledger, &guard);
        assert_eq!(ledger.snapshot().added.capacity_guard_dropped_reserve, 0);

        // 真实准入链路：Strict/预留线收紧下 admit() 丢弃普通（Info file）事件。
        let events: Vec<UnifiedEvent> = (0..3)
            .map(|_| {
                UnifiedEvent::new(
                    aegirn_app_common::DeviceId::new(),
                    EventType::File,
                    chrono::Utc::now(),
                    "reserve-wiring-source",
                    Severity::Info,
                    serde_json::json!({ "path": "C:\\tmp\\a.txt" }),
                )
            })
            .collect();
        let (kept, dropped) = guard.admit(events, None);
        assert_eq!((kept.len(), dropped), (0, 3));
        assert_eq!(guard.dropped_reserve(), 3);
        assert_eq!(guard.dropped_ordinary(), 3, "reserve 计数是 ordinary 的子集");

        // 第二次采样：区间增量如实入账。
        observe_capacity_guard_drops(&ledger, &guard);
        observe_capacity_guard_reserve_drops(&ledger, &guard);
        let snapshot = ledger.snapshot();
        assert_eq!(snapshot.added.capacity_guard_dropped, 3);
        assert_eq!(snapshot.added.capacity_guard_dropped_reserve, 3);

        // 同值重复采样：不重复计数；保护计数 deleted 恒为 0，恒等式闭合。
        observe_capacity_guard_drops(&ledger, &guard);
        observe_capacity_guard_reserve_drops(&ledger, &guard);
        let snapshot = ledger.snapshot();
        assert_eq!(snapshot.added.capacity_guard_dropped_reserve, 3, "same total must not add again");
        assert_eq!(snapshot.deleted.capacity_guard_dropped_reserve, 0);
        assert_eq!(snapshot.closing.capacity_guard_dropped_reserve, 3);
        assert!(snapshot.identity_ok);
    }

    /// G5 接线真实链路：真实采集器指标结构（`*CollectorMetrics`，经
    /// `observe_events_lost` fetch_max 入口喂入）与真实 CapacityGuard（Protect 态
    /// `admit()` 丢弃普通事件）喂入 run 账本，验证：
    /// 首次采样只建基线、增量如实累计、重复采样不重复计数、重启清零、恒等式闭合。
    /// 口径：EtwEventsLost / CapacityGuardDropped 是损耗/保护事件计数，deleted 恒为 0，
    /// 不属于资产增删平衡式（closing = opening + added 仍然机械闭合）。
    #[test]
    fn etw_loss_and_capacity_guard_drops_feed_run_ledger_without_double_counting() {
        use aegirn_event_model::{EventType, Severity, UnifiedEvent};

        let process = Arc::new(CollectorMetrics::default());
        let file = Arc::new(FileCollectorMetrics::default());
        let network = Arc::new(NetworkCollectorMetrics::default());
        let dns = Arc::new(DnsCollectorMetrics::default());
        let totals = CollectorEtwTotals {
            process: Some(process.clone()),
            file: Some(file.clone()),
            network: Some(network.clone()),
            dns: Some(dns.clone()),
        };
        // 真实 CapacityGuard：预算 1000 字节，占用达到预算即进入 Protect。
        let guard = CapacityGuard::new(1_000, 50);
        let ledger = RunLedger::new("wiring-test");

        // 首次采样：只建立基线，不产生虚假增量。
        observe_etw_events_lost(&ledger, &totals);
        observe_capacity_guard_drops(&ledger, &guard);
        let snapshot = ledger.snapshot();
        assert_eq!(snapshot.added.etw_events_lost, 0, "first sample is baseline only");
        assert_eq!(snapshot.added.capacity_guard_dropped, 0);

        // 真实采集器指标链路：ETW on_events_lost 回调入口（fetch_max 语义，单调不减）。
        process.observe_events_lost(4);
        process.observe_events_lost(2);
        assert_eq!(process.etw_events_lost.load(std::sync::atomic::Ordering::Relaxed), 4);
        dns.observe_events_lost(3);
        // 真实保护丢弃链路：Protect 态下 admit() 丢弃普通事件（Info 级 file 事件）。
        guard.observe(1_000);
        assert_eq!(guard.state(), retention::CapacityState::Protect);
        let events: Vec<UnifiedEvent> = (0..3)
            .map(|_| {
                UnifiedEvent::new(
                    aegirn_app_common::DeviceId::new(),
                    EventType::File,
                    chrono::Utc::now(),
                    "wiring-test-source",
                    Severity::Info,
                    serde_json::json!({ "path": "C:\\tmp\\a.txt" }),
                )
            })
            .collect();
        let (kept, dropped) = guard.admit(events, None);
        assert_eq!((kept.len(), dropped), (0, 3), "ordinary events must be dropped while protecting");

        // 第二次采样：区间增量如实入账（ETW 合计 4+3=7；guard 丢弃 3）。
        observe_etw_events_lost(&ledger, &totals);
        observe_capacity_guard_drops(&ledger, &guard);
        let snapshot = ledger.snapshot();
        assert_eq!(snapshot.added.etw_events_lost, 7);
        assert_eq!(snapshot.added.capacity_guard_dropped, 3);

        // 计数器未变化时重复采样：不重复计数。
        observe_etw_events_lost(&ledger, &totals);
        observe_capacity_guard_drops(&ledger, &guard);
        let snapshot = ledger.snapshot();
        assert_eq!(snapshot.added.etw_events_lost, 7, "same total must not add again");
        assert_eq!(snapshot.added.capacity_guard_dropped, 3, "same total must not add again");

        // 损耗/保护计数口径：deleted 恒为 0，恒等式退化为 closing = opening + added。
        assert_eq!(snapshot.deleted.etw_events_lost, 0);
        assert_eq!(snapshot.deleted.capacity_guard_dropped, 0);
        assert_eq!(snapshot.closing.etw_events_lost, 7);
        assert_eq!(snapshot.closing.capacity_guard_dropped, 3);
        assert!(snapshot.identity_ok);
        assert!(!snapshot.overflow_or_underflow);

        // 重启边界：新 run_id 的账本清零（生产上每次进程重启都新建 RunLedger）。
        let mut ledger = ledger;
        ledger.restart("wiring-test-2", RunCounters::default());
        let snapshot = ledger.snapshot();
        assert_eq!(snapshot.run_id, "wiring-test-2");
        assert_eq!(snapshot.added.etw_events_lost, 0);
        assert_eq!(snapshot.added.capacity_guard_dropped, 0);
        assert_eq!(snapshot.closing.etw_events_lost, 0);
        assert!(snapshot.identity_ok);
    }

    #[test]
    fn other_storage_bytes_excludes_sqlite_and_deduplicates_overlapping_roots() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let var = root.join("var");
        let log = var.join("log");
        let quarantine = root.join("quarantine");
        std::fs::create_dir_all(&log).unwrap();
        std::fs::create_dir_all(&quarantine).unwrap();
        let sqlite = var.join("aegirn.db");
        std::fs::write(&sqlite, vec![0u8; 100]).unwrap();
        std::fs::write(var.join("aegirn.db-wal"), vec![0u8; 20]).unwrap();
        std::fs::write(var.join("aegirn.db-shm"), vec![0u8; 10]).unwrap();
        std::fs::write(var.join("segment-1.wal"), vec![0u8; 30]).unwrap();
        std::fs::write(log.join("service.log"), vec![0u8; 40]).unwrap();
        std::fs::write(quarantine.join("quarantined.bin"), vec![0u8; 50]).unwrap();

        let paths = ResolvedPaths {
            data_root: root,
            // wal_dir 与 SQLite 主库同目录，且 log_dir 嵌套其中：必须去重并排除 db 侧车。
            wal_dir: var,
            log_dir: log,
            sqlite_path: sqlite,
        };
        let other = other_storage_bytes(&paths).unwrap();
        assert_eq!(other, 30 + 40 + 50, "no double counting and no SQLite duplication");
    }

    /// N8 容量组成：目录口径必须递归计入子目录（如 wal_dir 下的 `dead_letter/`），
    /// 不存在的根目录按 0 处理（不报错、不伪造占用）；SQLite 三件套仍被排除。
    #[test]
    fn other_storage_bytes_counts_subdirectories_and_skips_missing_roots() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let var = root.join("var");
        let wal = var.join("wal");
        let log = var.join("log"); // 故意不创建：缺失根目录应跳过
        let quarantine = root.join("quarantine");
        std::fs::create_dir_all(wal.join("dead_letter")).unwrap();
        std::fs::create_dir_all(&quarantine).unwrap();
        let sqlite = var.join("aegirn.db");
        std::fs::write(&sqlite, vec![0u8; 100]).unwrap();
        std::fs::write(var.join("aegirn.db-wal"), vec![0u8; 20]).unwrap();
        std::fs::write(wal.join("wal-0001.seg"), vec![0u8; 128]).unwrap();
        std::fs::write(wal.join(".wal.lock"), vec![0u8; 8]).unwrap();
        std::fs::write(wal.join("dead_letter").join("dead.seg"), vec![0u8; 32]).unwrap();
        std::fs::write(quarantine.join("q.bin"), vec![0u8; 50]).unwrap();

        let paths = ResolvedPaths {
            data_root: root,
            wal_dir: wal,
            log_dir: log,
            sqlite_path: sqlite,
        };
        let other = other_storage_bytes(&paths).unwrap();
        assert_eq!(
            other,
            128 + 8 + 32 + 50,
            "子目录递归计入、缺失目录跳过、SQLite 三件套排除"
        );
    }
}
