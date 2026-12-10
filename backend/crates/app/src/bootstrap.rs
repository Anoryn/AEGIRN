use std::sync::Arc;
use std::time::Duration;

use tokio::sync::broadcast;
use tracing::info;
use usp_app_api::{serve, AppState, ServerHandle};
use usp_app_common::{USPError, USPResult};
use usp_app_core::ModuleHealth;
use usp_auth::{generate_token, TokenVerifier};
use usp_config::{
    config_path_from_env, ensure_storage_dir, load_from_path, write_default_template, AppConfig,
    ResolvedPaths,
};
use usp_diagnostics::{init_tracing, HealthAggregator, HealthStatus, TracingGuard};
use usp_storage::Database;

use crate::monitoring::RuntimeMonitor;

/// 运行时句柄。持有日志 guard 与服务器句柄，保证资源生命周期正确。
pub struct Runtime {
    pub config: AppConfig,
    pub server: ServerHandle,
    pub health: Arc<HealthAggregator>,
    pub shutdown_tx: broadcast::Sender<()>,
    pub database: Option<Database>,
    pub monitor: RuntimeMonitor,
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

    let (monitor, monitoring) = RuntimeMonitor::start(&config, &paths, database.clone()).await?;
    let mut state = AppState::new(
        verifier,
        health.clone(),
        database.clone(),
        usp_auth::Role::Administrator,
        Duration::from_millis(config.server.request_timeout_ms),
    );

    state.monitoring = Some(monitoring);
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
        _tracing_guard: tracing_guard,
    })
}

impl Runtime {
    /// 优雅关闭：停止 HTTP 服务并关闭数据库连接池。
    pub async fn shutdown(self) {
        tracing::info!(port = self.config.server.port, "stopping local API server");
        if let Ok(report) = self.health.report() {
            tracing::info!(status = ?report.status, "final health status");
        }
        self.monitor.shutdown().await;
        self.server.task.abort();
        if let Some(db) = self.database.as_ref() {
            db.close().await;
        }
        info!("USP core service stopped gracefully");
    }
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
