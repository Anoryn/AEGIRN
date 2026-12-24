use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{broadcast, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};
use aegirn_app_api::{serve, AppState, ServerHandle};
use aegirn_app_common::{DeviceId, RuntimePolicy, AEGIRNError, AEGIRNResult};
use aegirn_app_core::{Module, ModuleHealth};
use aegirn_auth::{generate_token, TokenVerifier};
use aegirn_collector_core::{
    DnsEventNormalizer, DnsPipelineEventSink, FileEventNormalizer, FilePipelineEventSink,
    NetworkEventNormalizer, NetworkPipelineEventSink, PersistencePipelineEventSink,
    PipelineEventSink, ProcessEventNormalizer,
};
use aegirn_collector_core::file_sink::ResolvedFileEventSink;
use aegirn_event_pipeline::CollectorLane;
use aegirn_collector_windows::{
    WindowsDnsCollector, WindowsFileCollector, WindowsNetworkCollector, WindowsProcessCollector,
    WindowsRegistryCollector,
};
use aegirn_config::{
    config_path_from_env, ensure_storage_dir, load_from_path, load_or_create_device_id,
    write_default_template, AppConfig, ResolvedPaths,
};
use aegirn_diagnostics::{
    init_service_tracing, init_tracing, HealthAggregator, HealthStatus, TracingGuard,
};
use aegirn_storage::Database;

use crate::monitoring::RuntimeMonitor;

/// 采集器健康刷新周期。采集指标变化快于数据库/流水线采样，单独用一个较轻的节奏。
const COLLECTOR_HEALTH_INTERVAL: Duration = Duration::from_secs(10);

/// 运行时句柄。持有日志 guard 与服务器句柄，保证资源生命周期正确。
pub struct Runtime {
    pub config: AppConfig,
    pub server: ServerHandle,
    pub health: Arc<HealthAggregator>,
    pub shutdown_tx: broadcast::Sender<()>,
    pub database: Option<Database>,
    pub monitor: RuntimeMonitor,
    /// 设备标识（`<data_root>/var/device.id`，进程内唯一来源）。
    pub device_id: DeviceId,
    /// 进程采集器。`None` 表示未启用或启动失败（服务以降级状态继续运行）。
    pub collector: Option<Arc<Mutex<WindowsProcessCollector>>>,
    collector_health: Option<JoinHandle<()>>,
    /// 文件采集器。`None` 表示未启用或启动失败（服务以降级状态继续运行）。
    pub file_collector: Option<Arc<Mutex<WindowsFileCollector>>>,
    file_collector_health: Option<JoinHandle<()>>,
    /// 网络连接采集器（阶段 3 / M3-A）。`None` 表示未启用或启动失败。
    pub network_collector: Option<Arc<Mutex<WindowsNetworkCollector>>>,
    network_collector_health: Option<JoinHandle<()>>,
    /// DNS 查询采集器（阶段 3 / M3-B）。`None` 表示未启用或启动失败。
    pub dns_collector: Option<Arc<Mutex<WindowsDnsCollector>>>,
    dns_collector_health: Option<JoinHandle<()>>,
    /// 持久化防护采集器（阶段 5）。`None` 表示未启用或启动失败。
    pub registry_collector: Option<Arc<Mutex<WindowsRegistryCollector>>>,
    registry_collector_health: Option<JoinHandle<()>>,
    pub _tracing_guard: TracingGuard,
}

/// 启动顺序：配置 → 日志 → 令牌 → 数据库 → 健康注册 → API。
pub async fn bootstrap(console_mode: bool) -> AEGIRNResult<Runtime> {
    let config_path = config_path_from_env();

    if !config_path.exists() {
        if console_mode {
            write_default_template(&config_path)?;
            info!(path = %config_path.display(), "default config template created");
        } else {
            return Err(AEGIRNError::Config(format!(
                "config file not found: {}",
                config_path.display()
            )));
        }
    }

    let config = load_from_path(&config_path)?;
    // 共享运行时防护策略：API 写策略、检测/行为阶段与 Windows 采集器共用同一实例，
    // 使开关更新对真实防护行为立即生效（而非仅写配置文件）。
    let protection = Arc::new(RuntimePolicy::new(config.protection));
    // 数据目录：按统一规则解析为绝对路径，并在启动前完成创建与可写性预检。
    // 任何一项失败都直接返回 E_CONFIG，不回退到当前工作目录。
    let paths: ResolvedPaths = config.resolve_storage_paths(console_mode)?;
    ensure_storage_dir(&paths.log_dir, "logging")?;
    ensure_storage_dir(&paths.wal_dir, "wal")?;

    // 控制台模式：按天滚动 + 非阻塞（交互式排障优先）。
    // 服务模式：固定文件名 + 同步写入（无控制台，必须保证日志完整落盘）。
    let tracing_guard = if console_mode {
        init_tracing(
            &paths.log_dir,
            &config.logging.level,
            config.logging.json_format,
        )?
    } else {
        init_service_tracing(
            &paths.log_dir,
            &config.logging.level,
            config.logging.json_format,
        )?
    };
    // 服务模式日志保留缺口修复：`init_service_tracing` 使用固定文件名（不做按日
    // 滚动），内部不会执行过期日志清理；周期清理又只在 `maintenance.enabled=true`
    // 的 Retention 任务里发生。若运维关闭 maintenance，历史按日日志将无限累积。
    // 因此服务模式在启动时也按生效配置执行一次有界保留清理（默认 7 天 / 200 MiB，
    // 可配置），只删超期的 `aegirn-service.log.YYYY-MM-DD` 文件，绝不触碰当前
    // 正在写入的文件与无法解析日期的文件。清理失败只告警，不阻断启动。
    if !console_mode {
        let cleanup = aegirn_diagnostics::cleanup_logs(
            &paths.log_dir,
            config.maintenance.log_retention_days,
            config.maintenance.log_max_total_bytes,
        );
        if !cleanup.errors.is_empty() {
            warn!(
                errors = ?cleanup.errors,
                "startup log cleanup encountered errors (startup continues)"
            );
        }
        if cleanup.deleted_files > 0 {
            info!(
                deleted = cleanup.deleted_files,
                freed_bytes = cleanup.freed_bytes,
                "expired service-mode logs cleaned at startup"
            );
        }
    }

    info!("AEGIRN core service bootstrap started");
    // 绝对路径仅 debug 级记录：普通控制台用户不需要刷这些路径，排查时调低级别即可。
    debug!(
        config = %config_path.display(),
        data_root = %paths.data_root.display(),
        wal_dir = %paths.wal_dir.display(),
        log_dir = %paths.log_dir.display(),
        "resolved service paths"
    );
    // 统一路径策略：项目运行数据落在系统盘时明确报警（不静默）。
    // 这里选择「报警 + 继续运行」：运行数据目录由配置/环境变量决定，
    // 直接拒绝启动会把已有的 C 盘部署变成不可用；但对**可安全阻止**的写入
    // （构建与测试临时目录）已在 `.cargo/config.toml` 与脚本层于写入前阻止。
    let violations = aegirn_config::paths::system_drive_violations(&paths);
    if !violations.is_empty() {
        let detail = violations.join("; ");
        warn!(
            violations = %detail,
            "AEGIRN project data root resolves to the system drive; set paths.data_root or AEGIRN_DATA_DIR to a data drive"
        );
        eprintln!(
            "AEGIRN path policy warning: project data is written to the system drive -> {detail}"
        );
    }

    let token = std::env::var(&config.server.token_env).unwrap_or_else(|_| {
        if console_mode {
            let generated = generate_token();
            // 令牌绝不写入日志，只记录已生成。
            info!("generated development token (console mode only)");
            generated
        } else {
            String::new()
        }
    });

    if token.is_empty() {
        // 服务模式没有控制台：先把原因写进服务日志，再由服务层记录致命错误并退出。
        error!(
            token_env = %config.server.token_env,
            "API token is not configured for the Windows service"
        );
        return Err(AEGIRNError::Config(format!(
            "environment variable {} must be set in service mode",
            config.server.token_env
        )));
    }

    let verifier = TokenVerifier::from_token(&token);
    let health = Arc::new(HealthAggregator::new());
    health.update(ModuleHealth::healthy("app-core"))?;
    health.update(ModuleHealth::new("app-api", HealthStatus::Starting))?;

    // 固定 SQLite 后端（零配置）：数据库始终位于 data_root 下。
    let db = Database::connect_sqlite(
        &paths.sqlite_path,
        config.database.busy_timeout_ms,
    )
    .await?;
    if config.database.migrate_on_start {
        aegirn_storage::run_migrations(&db).await?;
    }
    match db.checkpoint_wal().await {
        Ok((busy, checkpointed, written)) => info!(
            busy,
            checkpointed,
            written,
            "startup wal checkpoint completed"
        ),
        Err(error) => warn!(%error, "startup wal checkpoint failed; continuing"),
    }
    db.health_check().await?;
    health.update(ModuleHealth::healthy("storage"))?;
    info!(path = %paths.sqlite_path.display(), "sqlite backend ready");
    // 停写窗口：在启动采集器与 HTTP 服务之前完成历史告警证据引用核对与回填，
    // 避免并发写入把“历史缺失”与“新写入”混在一起；失败时保留未完成标记，
    // Retention 会继续冻结清理直到回填成功。
    match aegirn_storage::alert_evidence::backfill(&db).await {
        Ok(report) => info!(
            complete = report.complete,
            scanned = report.alerts_scanned,
            inserted = report.references_inserted,
            missing = report.missing_count,
            "alert evidence startup backfill finished"
        ),
        Err(error) => warn!(
            %error,
            "alert evidence startup backfill failed; retention cleanup remains gated"
        ),
    }
    // 修复 0008 回填缺陷（content_hash 硬编码 severity=0）造成的版本哈希不一致；
    // 只修符合回填缺陷特征的行，其它不一致保留并计数，幂等可重复执行。
    if let Some(pool) = db.sqlite_pool() {
        match aegirn_storage::alert_evidence::repair_backfill_content_hashes(pool).await {
            Ok(report) if report.repaired > 0 || report.unresolved > 0 => info!(
                scanned = report.scanned,
                repaired = report.repaired,
                unresolved = report.unresolved,
                "alert version content_hash repair finished"
            ),
            Ok(_) => {}
            Err(error) => warn!(
                %error,
                "alert version content_hash repair failed; will retry next startup"
            ),
        }
        // 启动停写窗口内先做一次历史孤儿 legacy 分类（幂等；Retention 周期也会再兜底）。
        match aegirn_storage::alert_legacy::classify_legacy_orphans(pool).await {
            Ok(mark) => {
                if mark.newly_marked > 0 || mark.total_legacy > 0 {
                    info!(
                        newly_marked = mark.newly_marked,
                        total_legacy = mark.total_legacy,
                        orphans_detected = mark.orphans_detected,
                        "historical orphan alerts legacy classification finished"
                    );
                }
            }
            Err(error) => warn!(
                %error,
                "startup legacy classification failed; retention cycle will retry"
            ),
        }
    }
    // 隔离区待办收尾：崩溃残留的 pending 记录在 API/采集器启动前安全对账，
    // 幂等可重复执行；data_root 缺失或对账失败只告警，不阻断启动。
    match aegirn_app_api::quarantine::reconcile(&db, &paths.data_root).await {
        Ok(report) => {
            if report.pending_scanned > 0 {
                info!(
                    scanned = report.pending_scanned,
                    finalized_quarantine = report.quarantined_finalized,
                    finalized_restore = report.restored_finalized,
                    finalized_delete = report.deleted_finalized,
                    cleared = report.cleared,
                    orphaned = report.orphaned,
                    left_pending = report.left_pending,
                    "quarantine pending reconciliation finished"
                );
            }
        }
        Err(error) => warn!(?error, "quarantine pending reconciliation failed; retry next startup"),
    }
    let database = Some(db);

    let device_id = load_or_create_device_id(&paths.data_root)?;
    info!(device_id = %device_id, "device identity resolved");

    let (monitor, monitoring) =
        RuntimeMonitor::start_with_protection(&config, &paths, database.clone(), protection.clone())
            .await?;

    // 本地 LLM 研判客户端：enabled=false 时不构造（UI 保持"服务未接入"）；
    // 构造/校验失败一律降级为未接入，绝不影响采集与 API 主链路。
    let mut state = AppState::new(
        verifier,
        health.clone(),
        database.clone(),
        aegirn_auth::Role::Administrator,
        Duration::from_millis(config.server.request_timeout_ms),
    )
    .with_data_root(paths.data_root.clone())
    .with_protection(protection.clone(), config_path.clone());

    // V2 防御子系统：初始化失败降级（相关 API 返回 503），不阻断 V1 采集/API 主链路。
    // 后台任务（自动响应 worker / 反勒索桥接）共享同一停止广播通道。
    let (shutdown_tx, _) = broadcast::channel(4);
    let mut defense_for_bridge: Option<Arc<aegirn_app_api::defense::DefenseState>> = None;
    match aegirn_app_api::defense::DefenseState::init(paths.data_root.clone(), database.as_ref()).await {
        Ok(report) => {
            for warning in &report.warnings {
                warn!(warning = %warning, "defense subsystem initialization warning");
            }
            let defense = Arc::new(report.state);
            if defense
                .integrity_manifest
                .read()
                .map(|manifest| manifest.is_none())
                .unwrap_or(true)
            {
                if let Err(error) = defense.rebuild_integrity_manifest("v1") {
                    warn!(%error, "initial integrity manifest build failed");
                }
            }
            state = state.with_defense(defense.clone());
            defense_for_bridge = Some(defense);
            info!("AEGIRN V2 defense subsystem initialized");
        }
        Err(error) => {
            warn!(%error, "AEGIRN V2 defense subsystem unavailable; continuing in degraded mode");
        }
    }

    if config.llm.enabled {
        match aegirn_llm::LlmClient::from_config(&config.llm) {
            Ok(client) => {
                // 完整性校验失败时降级为未接入，不加载投毒模型。
                match aegirn_llm::LlmClient::verify_model_hash(&config.llm) {
                    Ok(true) => {
                        info!(model = %config.llm.model, "local LLM client configured");
                        state = state.with_llm(
                            client,
                            Duration::from_secs(config.llm.timeout_secs),
                        );
                    }
                    Ok(false) => {
                        warn!("llm model hash mismatch or not configured; LLM stays disconnected");
                    }
                    Err(error) => {
                        warn!(code = error.code(), "llm model hash check failed; LLM stays disconnected");
                    }
                }
            }
            Err(error) => {
                warn!(code = error.code(), "llm client init failed; LLM stays disconnected");
            }
        }
    } else {
        info!("llm disabled by config; LLM stays disconnected");
    }
    // 手动 Retention 入口：无论自动调度是否启用，运维都可以显式触发
    // （POST /api/v1/maintenance/retention/run）；每次最多 3 轮、每轮最多
    // 100,000 行的硬限制由 storage 层与本入口共同保证。
    if let Some(db) = monitor.database() {
        // 与自动调度共用同一参数映射，避免两处构造漂移。
        let retention_params = crate::monitoring::retention_params_from(&config.maintenance);
        let probe_paths = paths.clone();
        let other_storage_probe: aegirn_app_api::maintenance::OtherStorageProbe = Arc::new(move || {
            crate::monitoring::other_storage_bytes(&probe_paths)
        });
        state = state.with_manual_retention(aegirn_app_api::maintenance::ManualRetentionControl::new(
            db,
            monitor.capacity_guard(),
            monitor.evidence_pins(),
            retention_params,
            paths.clone(),
            other_storage_probe,
            monitor.retention_control(),
        ));
    }
    if let Ok(desktop_token) = std::env::var("AEGIRN_DESKTOP_TOKEN") {
        let desktop_token = desktop_token.trim().to_string();
        if !desktop_token.is_empty() {
            state = state.with_desktop_verifier(TokenVerifier::from_token(&desktop_token));
            info!("desktop scoped token verifier configured");
        }
    }

    state.monitoring = Some(monitoring);

    // 进程采集器：只经既有流水线投递。启动失败默认降级（required=false），
    // 不影响 API、WAL 与持久化；required=true 时由运维显式要求强失败。
    // G5：四条 lane 的 ETW EventsLost 句柄在此登记；各采集器启动成功后
    // 记下其内部计数器的 Arc（采样侧无需再拿采集器锁）。
    let mut etw_totals = crate::monitoring::CollectorEtwTotals::default();
    let mut collector: Option<Arc<Mutex<WindowsProcessCollector>>> = None;
    let mut collector_health: Option<JoinHandle<()>> = None;
    if config.collector.enabled {
        match monitor.intake(CollectorLane::Process) {
            Some(intake) => {
                let sink = Arc::new(PipelineEventSink::with_intake(
                    intake,
                    ProcessEventNormalizer::new(device_id),
                ));
                let mut instance = WindowsProcessCollector::new(config.collector.clone(), sink);
                health.update(ModuleHealth::new("collector-windows", HealthStatus::Starting))?;
                match instance.start_with_device(device_id).await {
                    Ok(()) => {
                        health.update(instance.health().await)?;
                        etw_totals.process = Some(instance.metrics());
                        let shared = Arc::new(Mutex::new(instance));
                        collector_health = Some(spawn_collector_health(
                            shared.clone(),
                            health.clone(),
                        ));
                        collector = Some(shared);
                        info!("process collector started by the service lifecycle");
                    }
                    Err(error) => {
                        warn!(
                            code = error.code(),
                            "process collector failed to start; service continues degraded"
                        );
                        health.update(
                            ModuleHealth::new("collector-windows", HealthStatus::Unhealthy)
                                .with_message(format!("start failed: {}: {}", error.code(), error)),
                        )?;
                        if config.collector.required {
                            monitor.shutdown().await;
                            return Err(error);
                        }
                    }
                }
            }
            None => {
                warn!("event pipeline unavailable; process collector not started");
                health.update(
                    ModuleHealth::new("collector-windows", HealthStatus::Degraded)
                        .with_message("event pipeline unavailable"),
                )?;
                if config.collector.required {
                    monitor.shutdown().await;
                    return Err(AEGIRNError::Pipeline(
                        "event pipeline unavailable while collector.required=true".to_string(),
                    ));
                }
            }
        }
    } else {
        health.update(
            ModuleHealth::new("collector-windows", HealthStatus::Stopped)
                .with_message("collector disabled by configuration"),
        )?;
    }

    // 文件采集器（阶段 3 / M2）：与进程采集器共用同一份实例追踪表，保证文件事件
    // 关联到的 InstanceId 与进程事件完全一致。启动失败默认降级。
    let mut file_collector: Option<Arc<Mutex<WindowsFileCollector>>> = None;
    let mut file_collector_health: Option<JoinHandle<()>> = None;
    // V2 反勒索实时桥接：仅在 defense 可用且文件采集启用时启动。
    // 采集回调线程只做映射 + try_send 到有界队列，消费与熵采样在后台任务执行。
    let ransom_bridge = if config.file_collector.enabled {
        defense_for_bridge.as_ref().map(|defense| {
            let bridge = crate::ransom_bridge::spawn_ransom_bridge(defense.clone());
            info!("ransomware real-time bridge attached to file event sink");
            bridge
        })
    } else {
        None
    };
    if config.file_collector.enabled {
        match monitor.intake(CollectorLane::File) {
            Some(intake) => {
                let base_sink: Arc<dyn ResolvedFileEventSink> = Arc::new(
                    FilePipelineEventSink::with_intake(
                        intake,
                        FileEventNormalizer::new(device_id),
                    ),
                );
                let sink: Arc<dyn ResolvedFileEventSink> = match &ransom_bridge {
                    Some((sender, metrics, _)) => {
                        Arc::new(crate::ransom_bridge::RansomTapSink::new(
                            base_sink,
                            sender.clone(),
                            metrics.clone(),
                        ))
                    }
                    None => base_sink,
                };
                let tracker = match collector.as_ref() {
                    Some(shared) => {
                        let guard = shared.lock().await;
                        Some(guard.tracker())
                    }
                    None => None,
                };
                if tracker.is_none() {
                    warn!(
                        "process collector is not running; file events will be recorded without process attribution"
                    );
                }
                // 自监控豁免：AEGIRN 自身的运行数据（SQLite/WAL/日志/隔离区/临时
                // 目录）不参与文件监控，避免 aegirn.db-wal 等内部文件触发
                // "大文件外发"误报。运行时解析出的绝对路径在配置加载后追加，
                // 优先级高于 config.json 的 excluded_paths 静态列表。
                let mut file_config = config.file_collector.clone();
                file_config
                    .excluded_paths
                    .extend(self_monitoring_exclusions(&paths));
                let mut instance =
                    WindowsFileCollector::new(file_config, sink, tracker)
                        .with_protection(protection.clone());
                health.update(ModuleHealth::new("collector-file", HealthStatus::Starting))?;
                match instance.start_with_device(device_id).await {
                    Ok(()) => {
                        health.update(instance.health().await)?;
                        etw_totals.file = Some(instance.metrics());
                        let shared = Arc::new(Mutex::new(instance));
                        file_collector_health = Some(spawn_file_collector_health(
                            shared.clone(),
                            health.clone(),
                        ));
                        file_collector = Some(shared);
                        info!("file collector started by the service lifecycle");
                    }
                    Err(error) => {
                        warn!(
                            code = error.code(),
                            "file collector failed to start; service continues degraded"
                        );
                        health.update(
                            ModuleHealth::new("collector-file", HealthStatus::Unhealthy)
                                .with_message(format!("start failed: {}: {}", error.code(), error)),
                        )?;
                        if config.file_collector.required {
                            monitor.shutdown().await;
                            return Err(error);
                        }
                    }
                }
            }
            None => {
                warn!("event pipeline unavailable; file collector not started");
                health.update(
                    ModuleHealth::new("collector-file", HealthStatus::Degraded)
                        .with_message("event pipeline unavailable"),
                )?;
                if config.file_collector.required {
                    monitor.shutdown().await;
                    return Err(AEGIRNError::Pipeline(
                        "event pipeline unavailable while file_collector.required=true".to_string(),
                    ));
                }
            }
        }
    } else {
        health.update(
            ModuleHealth::new("collector-file", HealthStatus::Stopped)
                .with_message("file collector disabled by configuration"),
        )?;
    }

    // 网络连接采集器（阶段 3 / M3-A）。独立 ETW 会话（`AEGIRN-NetworkCollector`）与独立有界
    // 队列，与进程/文件采集器互不挤占；共享同一份实例追踪表以保证归因一致。
    // 启动失败默认降级：网络采集不可用不应让整个服务不可用。
    let mut network_collector: Option<Arc<Mutex<WindowsNetworkCollector>>> = None;
    let mut network_collector_health: Option<JoinHandle<()>> = None;
    // 网络内核 ETW 被占用（0x5）时置位：强制启用用户态 DNS 采集器作为降级监控。
    let mut dns_fallback_required = false;
    if config.network_collector.enabled {
        match monitor.intake(CollectorLane::Network) {
            Some(intake) => {
                let sink = Arc::new(NetworkPipelineEventSink::with_intake(
                    intake,
                    NetworkEventNormalizer::new(device_id),
                ));
                let tracker = shared_tracker(&collector, "network").await;
                let mut instance =
                    WindowsNetworkCollector::new(config.network_collector.clone(), sink, tracker);
                health.update(ModuleHealth::new("collector-network", HealthStatus::Starting))?;
                match instance.start_with_device(device_id).await {
                    Ok(()) => {
                        health.update(instance.health().await)?;
                        etw_totals.network = Some(instance.metrics());
                        let shared = Arc::new(Mutex::new(instance));
                        network_collector_health = Some(spawn_network_collector_health(
                            shared.clone(),
                            health.clone(),
                        ));
                        network_collector = Some(shared);
                        info!("network collector started by the service lifecycle");
                    }
                    Err(error) => {
                        // ETW 内核提供程序（Kernel-Network）在 Windows 上是独占资源：
                        // 其他安全软件（杀软/EDR）占用内核会话时，StartTraceW /
                        // EnableTraceEx2 返回 0x5 ERROR_ACCESS_DENIED。这不是致命
                        // 错误：上报降级健康状态给 UI，并回退到用户态 DNS 监控。
                        if matches!(error, AEGIRNError::PermissionDenied(_)) {
                            warn!(
                                code = error.code(),
                                "network ETW kernel provider occupied by another security product; degrading to DNS-only monitoring"
                            );
                            health.update(
                                ModuleHealth::new("collector-network", HealthStatus::Degraded)
                                    .with_message("网络监控被其他安全软件占用"),
                            )?;
                            dns_fallback_required = true;
                        } else {
                            warn!(
                                code = error.code(),
                                "network collector failed to start; service continues degraded"
                            );
                            health.update(
                                ModuleHealth::new("collector-network", HealthStatus::Unhealthy)
                                    .with_message(format!(
                                        "start failed: {}: {}",
                                        error.code(),
                                        error
                                    )),
                            )?;
                            if config.network_collector.required {
                                monitor.shutdown().await;
                                return Err(error);
                            }
                        }
                    }
                }
            }
            None => {
                warn!("event pipeline unavailable; network collector not started");
                health.update(
                    ModuleHealth::new("collector-network", HealthStatus::Degraded)
                        .with_message("event pipeline unavailable"),
                )?;
                if config.network_collector.required {
                    monitor.shutdown().await;
                    return Err(AEGIRNError::Pipeline(
                        "event pipeline unavailable while network_collector.required=true"
                            .to_string(),
                    ));
                }
            }
        }
    } else {
        health.update(
            ModuleHealth::new("collector-network", HealthStatus::Stopped)
                .with_message("network collector disabled by configuration"),
        )?;
    }

    // DNS 查询采集器（阶段 3 / M3-B）。与网络采集器生命周期完全独立。
    // 降级回退：网络内核 ETW 被其他安全软件占用时，即使配置未启用 DNS
    // 采集器也强制启用，保证用户态 DNS 监控始终可用。
    let dns_config = if dns_fallback_required && !config.dns_collector.enabled {
        info!("network kernel ETW unavailable; enabling DNS collector as user-mode fallback");
        let mut fallback = config.dns_collector.clone();
        fallback.enabled = true;
        fallback
    } else {
        config.dns_collector.clone()
    };
    let mut dns_collector: Option<Arc<Mutex<WindowsDnsCollector>>> = None;
    let mut dns_collector_health: Option<JoinHandle<()>> = None;
    if dns_config.enabled {
        match monitor.intake(CollectorLane::Dns) {
            Some(intake) => {
                let sink = Arc::new(DnsPipelineEventSink::with_intake(
                    intake,
                    DnsEventNormalizer::new(device_id),
                ));
                let tracker = shared_tracker(&collector, "dns").await;
                let mut instance =
                    WindowsDnsCollector::new(dns_config.clone(), sink).with_tracker(tracker);
                health.update(ModuleHealth::new("collector-dns", HealthStatus::Starting))?;
                match instance.start_with_device(device_id).await {
                    Ok(()) => {
                        health.update(instance.health().await)?;
                        etw_totals.dns = Some(instance.metrics());
                        let shared = Arc::new(Mutex::new(instance));
                        dns_collector_health = Some(spawn_dns_collector_health(
                            shared.clone(),
                            health.clone(),
                        ));
                        dns_collector = Some(shared);
                        info!("dns collector started by the service lifecycle");
                    }
                    Err(error) => {
                        warn!(
                            code = error.code(),
                            "dns collector failed to start; service continues degraded"
                        );
                        health.update(
                            ModuleHealth::new("collector-dns", HealthStatus::Unhealthy)
                                .with_message(format!("start failed: {}: {}", error.code(), error)),
                        )?;
                        if config.dns_collector.required {
                            monitor.shutdown().await;
                            return Err(error);
                        }
                    }
                }
            }
            None => {
                warn!("event pipeline unavailable; dns collector not started");
                health.update(
                    ModuleHealth::new("collector-dns", HealthStatus::Degraded)
                        .with_message("event pipeline unavailable"),
                )?;
                if config.dns_collector.required {
                    monitor.shutdown().await;
                    return Err(AEGIRNError::Pipeline(
                        "event pipeline unavailable while dns_collector.required=true".to_string(),
                    ));
                }
            }
        }
    } else {
        health.update(
            ModuleHealth::new("collector-dns", HealthStatus::Stopped)
                .with_message("dns collector disabled by configuration"),
        )?;
    }

    // 持久化防护采集器（阶段 5）：Run / RunOnce + 计划任务走 ETW 注册表会话，
    // 启动文件夹走用户态轮询；ETW 不可用时 Run 键与任务目录自动降级为轮询。
    //
    // 队列复用 process lane：告警是"进程写入自启动位置"的进程级事实、量级极小，
    // 单独新增第五车道会牵动隔离配置、健康数组与既有 API 语义；
    // 在未做兼容迁移前复用 process lane 是有意取舍（见阶段 5 汇报）。
    let mut registry_collector: Option<Arc<Mutex<WindowsRegistryCollector>>> = None;
    let mut registry_collector_health: Option<JoinHandle<()>> = None;
    if config.registry_collector.enabled {
        match monitor.intake(CollectorLane::Process) {
            Some(intake) => {
                let sink = Arc::new(PersistencePipelineEventSink::with_intake(intake, device_id));
                let tracker = shared_tracker(&collector, "registry").await;
                let mut instance =
                    WindowsRegistryCollector::new(config.registry_collector.clone(), sink)
                        .with_tracker(tracker)
                        .with_protection(protection.clone());
                health.update(ModuleHealth::new("collector-registry", HealthStatus::Starting))?;
                // ETW 不可用时采集器降级为轮询并返回 Ok；只有 required=true 且 ETW 失败才返回 Err。
                match instance.start_with_device(device_id).await {
                    Ok(()) => {
                        health.update(instance.health().await)?;
                        let shared = Arc::new(Mutex::new(instance));
                        registry_collector_health = Some(spawn_registry_collector_health(
                            shared.clone(),
                            health.clone(),
                        ));
                        registry_collector = Some(shared);
                        info!("persistence collector started by the service lifecycle");
                    }
                    Err(error) => {
                        warn!(
                            code = error.code(),
                            "persistence collector failed to start; service continues degraded"
                        );
                        health.update(
                            ModuleHealth::new("collector-registry", HealthStatus::Unhealthy)
                                .with_message(format!("start failed: {}: {}", error.code(), error)),
                        )?;
                        if config.registry_collector.required {
                            monitor.shutdown().await;
                            return Err(error);
                        }
                    }
                }
            }
            None => {
                warn!("event pipeline unavailable; persistence collector not started");
                health.update(
                    ModuleHealth::new("collector-registry", HealthStatus::Degraded)
                        .with_message("event pipeline unavailable"),
                )?;
                if config.registry_collector.required {
                    monitor.shutdown().await;
                    return Err(AEGIRNError::Pipeline(
                        "event pipeline unavailable while registry_collector.required=true"
                            .to_string(),
                    ));
                }
            }
        }
    } else {
        health.update(
            ModuleHealth::new("collector-registry", HealthStatus::Stopped)
                .with_message("persistence collector disabled by configuration"),
        )?;
    }

    // 后台自动响应 worker：默认关闭（ResponsePolicy::auto_respond_enabled = false），
    // 仅在策略显式开启后消费 threat_event 中 pending 事件；事件/幂等/审计全部落库。
    if state.defense.is_some() {
        let _auto_response_task = aegirn_app_api::security_response::spawn_auto_response_worker(
            state.clone(),
            shutdown_tx.subscribe(),
        );
        info!("auto response worker started (idle until policy.auto_respond_enabled = true)");
    }

    // G5：采集器启动完毕，把四条 lane 的 ETW EventsLost 句柄交给监控采样任务。
    // 未启用/启动失败的 lane 保持 None（合计按 0 处理），不影响其余 lane。
    monitor.register_collector_metrics(etw_totals);

    let server = match serve(config.server.clone(), state).await {
        Ok(server) => server,
        Err(error) => {
            monitor.shutdown().await;
            return Err(error);
        }
    };
    health.update(ModuleHealth::healthy("app-api"))?;

    Ok(Runtime {
        config,
        server,
        health,
        shutdown_tx,
        database,
        monitor,
        device_id,
        collector,
        collector_health,
        file_collector,
        file_collector_health,
        network_collector,
        network_collector_health,
        dns_collector,
        dns_collector_health,
        registry_collector,
        registry_collector_health,
        _tracing_guard: tracing_guard,
    })
}

impl Runtime {
    /// 优雅关闭：先停止采集（关闭 ETW 会话并排空桥接队列），再排空流水线，最后关闭 API 与数据库。
    pub async fn shutdown(mut self) {
        tracing::info!(port = self.config.server.port, "stopping local API server");
        // 通知后台任务（自动响应 worker 等）停止。
        let _ = self.shutdown_tx.send(());
        if let Ok(report) = self.health.report() {
            tracing::info!(status = ?report.status, "final health status");
        }
        if let Some(task) = self.collector_health.take() {
            task.abort();
            let _ = task.await;
        }
        if let Some(task) = self.file_collector_health.take() {
            task.abort();
            let _ = task.await;
        }
        if let Some(task) = self.network_collector_health.take() {
            task.abort();
            let _ = task.await;
        }
        if let Some(task) = self.dns_collector_health.take() {
            task.abort();
            let _ = task.await;
        }
        if let Some(task) = self.registry_collector_health.take() {
            task.abort();
            let _ = task.await;
        }
        // 网络与 DNS 采集器先停：它们的归因也读取进程实例表，必须早于进程采集器停止，
        // 否则停止前的最后一批事件会退化为无归因。两者彼此独立，任一失败不影响另一个。
        if let Some(collector) = self.network_collector.take() {
            let mut guard = collector.lock().await;
            if let Err(error) = guard.stop_collector().await {
                error!(code = error.code(), "network collector failed to stop cleanly");
            }
            let health = guard.health_snapshot();
            if let Err(error) = self.health.update(health) {
                warn!(code = error.code(), "network collector health update failed during shutdown");
            }
        }
        if let Some(collector) = self.dns_collector.take() {
            let mut guard = collector.lock().await;
            if let Err(error) = guard.stop_collector().await {
                error!(code = error.code(), "dns collector failed to stop cleanly");
            }
            let health = guard.health_snapshot();
            if let Err(error) = self.health.update(health) {
                warn!(code = error.code(), "dns collector health update failed during shutdown");
            }
        }
        // 持久化防护采集器与网络/DNS 一样读取进程实例表，必须早于进程采集器停止。
        if let Some(collector) = self.registry_collector.take() {
            let mut guard = collector.lock().await;
            if let Err(error) = guard.stop_collector().await {
                error!(code = error.code(), "persistence collector failed to stop cleanly");
            }
            let health = guard.health_snapshot();
            if let Err(error) = self.health.update(health) {
                warn!(
                    code = error.code(),
                    "persistence collector health update failed during shutdown"
                );
            }
        }
        // 文件采集器随后停：它的进程归因依赖进程采集器的实例表。
        if let Some(collector) = self.file_collector.take() {
            let mut guard = collector.lock().await;
            if let Err(error) = guard.stop_collector().await {
                error!(code = error.code(), "file collector failed to stop cleanly");
            }
            let health = guard.health_snapshot();
            if let Err(error) = self.health.update(health) {
                warn!(code = error.code(), "file collector health update failed during shutdown");
            }
        }
        if let Some(collector) = self.collector.take() {
            let mut guard = collector.lock().await;
            if let Err(error) = guard.stop_collector().await {
                error!(code = error.code(), "process collector failed to stop cleanly");
            }
            let health = guard.health_snapshot();
            if let Err(error) = self.health.update(health) {
                warn!(code = error.code(), "collector health update failed during shutdown");
            }
        }
        self.monitor.shutdown().await;
        self.server.task.abort();
        if let Some(db) = self.database.as_ref() {
            db.close().await;
        }
        info!(
            device_id = %self.device_id,
            "AEGIRN core service stopped gracefully"
        );
    }
}

/// 文件采集器健康刷新任务。只读取状态，不改变采集行为。
fn spawn_file_collector_health(
    collector: Arc<Mutex<WindowsFileCollector>>,
    health: Arc<HealthAggregator>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(COLLECTOR_HEALTH_INTERVAL);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        timer.tick().await;
        loop {
            timer.tick().await;
            // 锁内只调用同步快照（不跨 await），出锁后再更新健康聚合，避免持锁跨 await 死锁。
            let snapshot = {
                let guard = collector.lock().await;
                guard.health_snapshot()
            };
            if let Err(error) = health.update(snapshot) {
                warn!(code = error.code(), "file collector health refresh failed");
                break;
            }
        }
    })
}

/// 网络采集器健康刷新任务。只读取状态，不改变采集行为。
fn spawn_network_collector_health(
    collector: Arc<Mutex<WindowsNetworkCollector>>,
    health: Arc<HealthAggregator>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(COLLECTOR_HEALTH_INTERVAL);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        timer.tick().await;
        loop {
            timer.tick().await;
            // 锁内只调用同步快照（不跨 await），出锁后再更新健康聚合，避免持锁跨 await 死锁。
            let snapshot = {
                let guard = collector.lock().await;
                guard.health_snapshot()
            };
            if let Err(error) = health.update(snapshot) {
                warn!(code = error.code(), "network collector health refresh failed");
                break;
            }
        }
    })
}

/// DNS 采集器健康刷新任务。只读取状态，不改变采集行为。
fn spawn_dns_collector_health(
    collector: Arc<Mutex<WindowsDnsCollector>>,
    health: Arc<HealthAggregator>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(COLLECTOR_HEALTH_INTERVAL);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        timer.tick().await;
        loop {
            timer.tick().await;
            // 锁内只调用同步快照（不跨 await），出锁后再更新健康聚合，避免持锁跨 await 死锁。
            let snapshot = {
                let guard = collector.lock().await;
                guard.health_snapshot()
            };
            if let Err(error) = health.update(snapshot) {
                warn!(code = error.code(), "dns collector health refresh failed");
                break;
            }
        }
    })
}

/// 持久化防护采集器健康刷新任务。只读取状态，不改变采集行为。
fn spawn_registry_collector_health(
    collector: Arc<Mutex<WindowsRegistryCollector>>,
    health: Arc<HealthAggregator>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(COLLECTOR_HEALTH_INTERVAL);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        timer.tick().await;
        loop {
            timer.tick().await;
            // 锁内只调用同步快照（不跨 await），出锁后再更新健康聚合。
            let snapshot = {
                let guard = collector.lock().await;
                guard.health_snapshot()
            };
            if let Err(error) = health.update(snapshot) {
                warn!(code = error.code(), "persistence collector health refresh failed");
                break;
            }
        }
    })
}

/// 取进程采集器共享的实例追踪表。进程采集器未运行时返回 `None` 并告警：
/// 采集照常进行，只是事件不带进程归因（不伪造实例）。
async fn shared_tracker(
    collector: &Option<Arc<Mutex<WindowsProcessCollector>>>,
    label: &str,
) -> Option<Arc<std::sync::Mutex<aegirn_collector_core::InstanceTracker>>> {
    match collector.as_ref() {
        Some(shared) => {
            let guard = shared.lock().await;
            Some(guard.tracker())
        }
        None => {
            warn!(
                "{label} events will be recorded without process attribution: process collector is not running"
            );
            None
        }
    }
}

/// 采集器健康刷新任务。只读取状态，不改变采集行为。
fn spawn_collector_health(
    collector: Arc<Mutex<WindowsProcessCollector>>,
    health: Arc<HealthAggregator>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(COLLECTOR_HEALTH_INTERVAL);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        timer.tick().await;
        loop {
            timer.tick().await;
            // 锁内只调用同步快照（不跨 await），出锁后再更新健康聚合，避免持锁跨 await 死锁。
            let snapshot = {
                let guard = collector.lock().await;
                guard.health_snapshot()
            };
            if let Err(error) = health.update(snapshot) {
                warn!(code = error.code(), "collector health refresh failed");
                break;
            }
        }
    })
}

// ---- 自监控豁免 --------------------------------------------------------------
//
// AEGIRN 自身的运行数据写入（SQLite 数据库与 WAL、日志、隔离区、临时目录）
// 不属于用户文件活动，不得进入文件监控，否则会把 `aegirn.db-wal` 等内部文件
// 误报成"大文件外发"。这里基于运行时解析出的绝对路径生成目录前缀黑名单，
// 在配置加载之后追加，优先级高于 config.json 的静态 excluded_paths。

/// 生成自监控豁免的目录前缀（小写、以 `\` 结尾，与分发层子串匹配语义一致）。
///
/// 统一把 `/` 归一化为 `\`：ETW 事件路径使用 Windows 反斜杠，若 data_root 配置
/// 携带正斜杠，未归一化的前缀将永远匹配不到事件路径。这些绝对前缀同样能被
/// 分发层的「子串包含」匹配命中（绝对路径本身就包含该前缀）。
fn self_monitoring_exclusions(paths: &ResolvedPaths) -> Vec<String> {
    let mut out = Vec::new();
    for dir in [
        // `<data_root>\var\`：SQLite 数据库与 -wal/-shm 文件、日志、设备标识。
        paths.data_root.join("var"),
        // `<data_root>\quarantine\`：隔离区写入是响应动作本身，不是用户行为。
        paths.data_root.join("quarantine"),
        // `<data_root>\temp\`：运行期临时目录（统一路径策略的 TEMP 指向此处）。
        paths.data_root.join("temp"),
        // WAL 与日志目录可能被配置覆盖到 data_root 之外，单独追加精确前缀。
        paths.wal_dir.clone(),
        paths.log_dir.clone(),
    ] {
        let text = dir.display().to_string().replace('/', "\\");
        let prefix = if text.ends_with('\\') {
            text
        } else {
            format!("{text}\\")
        };
        let prefix = prefix.to_lowercase();
        if !out.contains(&prefix) {
            out.push(prefix);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn resolved(root: &str) -> ResolvedPaths {
        ResolvedPaths {
            data_root: PathBuf::from(root),
            wal_dir: PathBuf::from(root).join("var").join("wal"),
            log_dir: PathBuf::from(root).join("var").join("log"),
            sqlite_path: PathBuf::from(root).join("var").join("aegirn.db"),
        }
    }

    /// Windows 主场景：配置与事件路径均为反斜杠。
    #[test]
    fn exclusions_cover_var_quarantine_temp_wal_and_log() {
        let list = self_monitoring_exclusions(&resolved(r"D:\AEGIRN-data\runtime"));
        assert!(list.contains(&r"d:\aegirn-data\runtime\var\".to_string()));
        assert!(list.contains(&r"d:\aegirn-data\runtime\quarantine\".to_string()));
        assert!(list.contains(&r"d:\aegirn-data\runtime\temp\".to_string()));
        assert!(list.contains(&r"d:\aegirn-data\runtime\var\wal\".to_string()));
        assert!(list.contains(&r"d:\aegirn-data\runtime\var\log\".to_string()));
    }

    /// data_root 携带正斜杠时必须归一化为反斜杠，否则永远匹配不到 ETW 事件路径。
    #[test]
    fn forward_slashes_are_normalized_to_backslashes() {
        let list = self_monitoring_exclusions(&resolved("D:/AEGIRN-data/runtime"));
        assert!(list.contains(&r"d:\aegirn-data\runtime\var\".to_string()), "{list:?}");
        assert!(list.contains(&r"d:\aegirn-data\runtime\var\wal\".to_string()), "{list:?}");
    }

    /// 前缀必须小写、以反斜杠结尾：分发层的匹配是小写前缀比较，
    /// 不带分隔符的 `var` 前缀会误伤 `var-foo` 之外的同名前缀路径族。
    #[test]
    fn prefixes_are_lowercase_and_separator_terminated() {
        for prefix in self_monitoring_exclusions(&resolved(r"D:\AEGIRN-Data\RUNTIME")) {
            assert!(prefix.ends_with('\\'), "prefix must end with separator: {prefix}");
            assert_eq!(prefix, prefix.to_lowercase(), "prefix must be lowercase: {prefix}");
        }
    }

    /// WAL/日志目录被配置成 data_root 之外时，精确前缀仍然生成（且不重复）。
    #[test]
    fn external_wal_and_log_dirs_are_included_without_duplicates() {
        let mut paths = resolved(r"D:\AEGIRN-data\runtime");
        paths.wal_dir = PathBuf::from(r"E:\wal-override");
        let list = self_monitoring_exclusions(&paths);
        assert!(list.contains(&r"e:\wal-override\".to_string()));
        let unique: std::collections::HashSet<&String> = list.iter().collect();
        assert_eq!(unique.len(), list.len());
        assert_eq!(list.len(), 5, "var/quarantine/temp/wal/log 各一条: {list:?}");
    }

    /// aegirn.db-wal 落在 `<data_root>\var\` 下，必须命中豁免前缀。
    #[test]
    fn own_sqlite_wal_file_matches_the_exclusion() {
        let list = self_monitoring_exclusions(&resolved(r"D:\AEGIRN-data\runtime"));
        let wal = r"d:\aegirn-data\runtime\var\aegirn.db-wal";
        assert!(
            list.iter().any(|prefix| wal.starts_with(prefix.as_str())),
            "aegirn.db-wal 必须命中自监控豁免: {list:?}"
        );
    }
}
