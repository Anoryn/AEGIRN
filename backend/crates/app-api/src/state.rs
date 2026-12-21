use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::net::TcpListener;
use aegirn_app_common::{AEGIRNError, AEGIRNResult};
use aegirn_auth::{Role, TokenVerifier};
use aegirn_config::ServerConfig;
use aegirn_diagnostics::HealthAggregator;
use aegirn_llm::LlmClient;
use aegirn_storage::Database;

use crate::monitoring::MonitoringReceiver;

/// API 层共享状态。不可变字段使用 Arc，便于跨请求共享。
#[derive(Clone)]
pub struct AppState {
    pub verifier: Arc<TokenVerifier>,
    /// 桌面壳的受限令牌校验器（可选）；命中时使用 desktop_role 而非全权角色。
    pub desktop_verifier: Option<Arc<TokenVerifier>>,
    pub desktop_role: Role,
    pub health: Arc<HealthAggregator>,
    pub database: Option<Database>,
    pub role: Role,
    pub started_at: DateTime<Utc>,
    pub request_timeout: Duration,
    pub monitoring: Option<MonitoringReceiver>,
    /// 数据根目录，用于解析隔离区目录。
    pub data_root: Option<PathBuf>,
    /// 手动 Retention 触发控制（bootstrap 注入；None 时手动入口不可用）。
    pub manual_retention: Option<Arc<crate::maintenance::ManualRetentionControl>>,
    /// 本地 LLM 研判客户端（None = 服务未接入，优雅降级）。
    pub llm: Option<Arc<LlmClient>>,
    /// LLM 路由独立超时（优先于全局 request_timeout）。
    pub llm_timeout: Duration,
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
            desktop_verifier: None,
            desktop_role: Role::DesktopOperator,
            health,
            database,
            role,
            started_at: Utc::now(),
            request_timeout,
            monitoring: None,
            data_root: None,
            manual_retention: None,
            llm: None,
            llm_timeout: Duration::from_secs(60),
        }
    }

    /// 配置桌面壳受限令牌校验器（仅在服务启动时调用）。
    pub fn with_desktop_verifier(mut self, verifier: TokenVerifier) -> Self {
        self.desktop_verifier = Some(Arc::new(verifier));
        self
    }

    /// 绑定手动 Retention 控制块（仅服务启动时调用一次）。
    pub fn with_manual_retention(
        mut self,
        control: crate::maintenance::ManualRetentionControl,
    ) -> Self {
        self.manual_retention = Some(Arc::new(control));
        self
    }

    /// 绑定数据根目录（仅服务启动时调用一次）。
    pub fn with_data_root(mut self, root: PathBuf) -> Self {
        self.data_root = Some(root);
        self
    }

    /// 绑定本地 LLM 客户端与独立超时（仅服务启动时调用一次）。
    pub fn with_llm(mut self, client: LlmClient, timeout: Duration) -> Self {
        self.llm = Some(Arc::new(client));
        self.llm_timeout = timeout;
        self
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
pub async fn serve(config: ServerConfig, state: AppState) -> AEGIRNResult<ServerHandle> {
    config.validate()?;
    let addr = format!("{}:{}", config.bind, config.port);
    let listener = TcpListener::bind(&addr)
        .await
        .map_err(|e| AEGIRNError::Internal(format!("cannot bind {}: {}", addr, e)))?;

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
