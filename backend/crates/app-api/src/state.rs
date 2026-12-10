use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::net::TcpListener;
use usp_app_common::{USPError, USPResult};
use usp_auth::{Role, TokenVerifier};
use usp_config::ServerConfig;
use usp_diagnostics::HealthAggregator;
use usp_storage::Database;

use crate::monitoring::MonitoringReceiver;

/// API 层共享状态。不可变字段使用 Arc，便于跨请求共享。
#[derive(Clone)]
pub struct AppState {
    pub verifier: Arc<TokenVerifier>,
    pub health: Arc<HealthAggregator>,
    pub database: Option<Database>,
    pub role: Role,
    pub started_at: DateTime<Utc>,
    pub request_timeout: Duration,
    pub monitoring: Option<MonitoringReceiver>,
    pub(crate) event_queries: Arc<tokio::sync::Semaphore>,
}

impl AppState {
    pub fn new(
        verifier: TokenVerifier,
        health: Arc<HealthAggregator>,
        database: Option<Database>,
        role: Role,
        request_timeout: Duration,
    ) -> Self {
        Self {
            verifier: Arc::new(verifier),
            health,
            database,
            role,
            started_at: Utc::now(),
            request_timeout,
            monitoring: None,
            event_queries: Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }

    pub fn uptime_seconds(&self) -> i64 {
        (Utc::now() - self.started_at).num_seconds().max(0)
    }
}

/// 服务句柄，保存监听地址与启动时间，供诊断接口使用。
#[derive(Debug, Clone)]
pub struct ServerHandle {
    pub bind: String,
    pub port: u16,
    pub task: tokio::task::AbortHandle,
}

/// 启动本地 HTTP 服务。绑定地址由配置校验保证只能是 loopback。
pub async fn serve(config: ServerConfig, state: AppState) -> USPResult<ServerHandle> {
    config.validate()?;
    let addr = format!("{}:{}", config.bind, config.port);
    let listener = TcpListener::bind(&addr)
        .await
        .map_err(|e| USPError::Internal(format!("cannot bind {}: {}", addr, e)))?;

    let router = crate::routes::build_router(state);
    let task = tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, router).await {
            tracing::error!(error = %err, "local API server stopped unexpectedly");
        }
    });

    let handle = ServerHandle {
        bind: config.bind.clone(),
        port: config.port,
        task: task.abort_handle(),
    };

    tracing::info!(bind = %config.bind, port = config.port, "local API server started");
    Ok(handle)
}
