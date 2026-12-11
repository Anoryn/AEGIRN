use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{broadcast, Mutex};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};
use usp_app_api::{serve, AppState, ServerHandle};
use usp_app_common::{DeviceId, USPError, USPResult};
use usp_app_core::{Module, ModuleHealth};
use usp_auth::{generate_token, TokenVerifier};
use usp_collector_core::{
    FileEventNormalizer, FilePipelineEventSink, PipelineEventSink, ProcessEventNormalizer,
};
use usp_collector_windows::{WindowsFileCollector, WindowsProcessCollector};
use usp_config::{
    config_path_from_env, ensure_storage_dir, load_from_path, load_or_create_device_id,
    write_default_template, AppConfig, ResolvedPaths,
};
use usp_diagnostics::{init_tracing, HealthAggregator, HealthStatus, TracingGuard};
use usp_storage::Database;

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
    pub _tracing_guard: TracingGuard,
}

/// 启动顺序：配置 → 日志 → 令牌 → 数据库 → 健康注册 → API。
pub async fn bootstrap(console_mode: bool) -> USPResult<Runtime> {
    let config_path = config_path_from_env();

    if !config_path.exists() {
        if console_mode {
            write_default_template(&config_path)?;
            info!(path = %config_path.display(), "default config template created");
        } else {
            return Err(USPError::Config(format!(
                "config file not found: {}",
                config_path.display()
            )));
        }
    }

    let config = load_from_path(&config_path)?;
    // 数据目录：按统一规则解析为绝对路径，并在启动前完成创建与可写性预检。
    // 任何一项失败都直接返回 E_CONFIG，不回退到当前工作目录。
    let paths: ResolvedPaths = config.resolve_storage_paths(console_mode)?;
    ensure_storage_dir(&paths.log_dir, "logging")?;
    ensure_storage_dir(&paths.wal_dir, "wal")?;

    let tracing_guard = init_tracing(&paths.log_dir, &config.logging.level, config.logging.json_format)?;

    info!(
        config = %config_path.display(),
        data_root = %paths.data_root.display(),
        wal_dir = %paths.wal_dir.display(),
        log_dir = %paths.log_dir.display(),
        "USP core service bootstrap started"
    );

    let token = std::env::var(&config.server.token_env).unwrap_or_else(|_| {
        if console_mode {
            let generated = generate_token();
            info!(token = %generated, "generated development token (console mode only)");
            generated
        } else {
            String::new()
        }
    });

    if token.is_empty() {
        return Err(USPError::Config(format!(
            "environment variable {} must be set in service mode",
            config.server.token_env
        )));
    }

    let verifier = TokenVerifier::from_token(&token);
    let health = Arc::new(HealthAggregator::new());
    health.update(ModuleHealth::healthy("app-core"))?;
    health.update(ModuleHealth::new("app-api", HealthStatus::Starting))?;

    let database = match config.database.database_url() {
        Ok(url) => {
            let db = Database::connect(
                &url,
                config.database.max_connections,
                Duration::from_secs(config.database.acquire_timeout_sec),
            )
            .await?;
            if config.database.migrate_on_start {
                usp_storage::run_migrations(&db).await?;
            }
            db.health_check().await?;
            health.update(ModuleHealth::healthy("storage"))?;
            info!("database connected and migrations verified");
            Some(db)
        }
        Err(_) => {
            health.update(
                ModuleHealth::new("storage", HealthStatus::Degraded)
                    .with_message("database URL not configured"),
            )?;
            info!("database not configured; running in degraded mode");
            None
        }
    };

    let device_id = load_or_create_device_id(&paths.data_root)?;
    info!(device_id = %device_id, "device identity resolved");

    let (monitor, monitoring) = RuntimeMonitor::start(&config, &paths, database.clone()).await?;
    let mut state = AppState::new(
        verifier,
        health.clone(),
        database.clone(),
        usp_auth::Role::Administrator,
        Duration::from_millis(config.server.request_timeout_ms),
    );

    state.monitoring = Some(monitoring);

    // 进程采集器：只经既有流水线投递。启动失败默认降级（required=false），
    // 不影响 API、WAL 与持久化；required=true 时由运维显式要求强失败。
    let mut collector: Option<Arc<Mutex<WindowsProcessCollector>>> = None;
    let mut collector_health: Option<JoinHandle<()>> = None;
    if config.collector.enabled {
        match monitor.producer() {
            Some(producer) => {
                let sink = Arc::new(PipelineEventSink::new(
                    producer,
                    ProcessEventNormalizer::new(device_id),
                ));
                let mut instance = WindowsProcessCollector::new(config.collector.clone(), sink);
                health.update(ModuleHealth::new("collector-windows", HealthStatus::Starting))?;
                match instance.start_with_device(device_id).await {
                    Ok(()) => {
                        health.update(instance.health().await)?;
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
                    return Err(USPError::Pipeline(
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
    if config.file_collector.enabled {
        match monitor.producer() {
            Some(producer) => {
                let sink = Arc::new(FilePipelineEventSink::new(
                    producer,
                    FileEventNormalizer::new(device_id),
                ));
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
                let mut instance =
                    WindowsFileCollector::new(config.file_collector.clone(), sink, tracker);
                health.update(ModuleHealth::new("collector-file", HealthStatus::Starting))?;
                match instance.start_with_device(device_id).await {
                    Ok(()) => {
                        health.update(instance.health().await)?;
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
                    return Err(USPError::Pipeline(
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

    let server = match serve(config.server.clone(), state).await {
        Ok(server) => server,
        Err(error) => {
            monitor.shutdown().await;
            return Err(error);
        }
    };
    health.update(ModuleHealth::healthy("app-api"))?;

    let (shutdown_tx, _) = broadcast::channel(4);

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
        _tracing_guard: tracing_guard,
    })
}

impl Runtime {
    /// 优雅关闭：先停止采集（关闭 ETW 会话并排空桥接队列），再排空流水线，最后关闭 API 与数据库。
    pub async fn shutdown(mut self) {
        tracing::info!(port = self.config.server.port, "stopping local API server");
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
        // 文件采集器先停：它的进程归因依赖进程采集器的实例表。
        if let Some(collector) = self.file_collector.take() {
            let mut guard = collector.lock().await;
            if let Err(error) = guard.stop_collector().await {
                error!(code = error.code(), "file collector failed to stop cleanly");
            }
            let health = guard.health().await;
            if let Err(error) = self.health.update(health) {
                warn!(code = error.code(), "file collector health update failed during shutdown");
            }
        }
        if let Some(collector) = self.collector.take() {
            let mut guard = collector.lock().await;
            if let Err(error) = guard.stop_collector().await {
                error!(code = error.code(), "process collector failed to stop cleanly");
            }
            let health = guard.health().await;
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
            "USP core service stopped gracefully"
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
            let snapshot = {
                let guard = collector.lock().await;
                guard.health().await
            };
            if let Err(error) = health.update(snapshot) {
                warn!(code = error.code(), "file collector health refresh failed");
                break;
            }
        }
    })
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
            let snapshot = {
                let guard = collector.lock().await;
                guard.health().await
            };
            if let Err(error) = health.update(snapshot) {
                warn!(code = error.code(), "collector health refresh failed");
                break;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn service_mode_rejects_missing_config() {
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("USP_CONFIG_PATH", dir.path().join("missing.json"));
        let result = bootstrap(false).await;
        assert!(result.is_err());
        std::env::remove_var("USP_CONFIG_PATH");
    }

    #[tokio::test]
    async fn shutdown_channel_is_bounded() {
        let (tx, initial_rx) = broadcast::channel::<()>(4);
        drop(initial_rx);
        let mut rx = tx.subscribe();
        assert_eq!(tx.send(()).unwrap(), 1);
        assert!(rx.recv().await.is_ok());
    }
}
