use axum::extract::State;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Serialize;
use tower_http::timeout::TimeoutLayer;
use usp_auth::Permission;
use usp_diagnostics::{HealthReport, OverallStatus};

use crate::middleware::authenticate;
use crate::state::AppState;

/// 版本信息。
#[derive(Debug, Serialize)]
pub struct VersionResponse {
    pub product: &'static str,
    pub version: &'static str,
    pub build: &'static str,
    pub schema_version: u16,
}

/// 系统状态响应。
#[derive(Debug, Serialize)]
pub struct SystemStatusResponse {
    pub uptime_seconds: i64,
    pub server_time: DateTime<Utc>,
    pub database_connected: bool,
    pub capture_enabled: bool,
    pub network_block_enabled: bool,
}

/// 健康检查响应，在模块健康报告上附加数据库状态。
#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: OverallStatus,
    pub generated_at: DateTime<Utc>,
    pub modules: Vec<usp_diagnostics::ModuleHealth>,
    pub database_ok: bool,
}

/// 根据请求路径决定所需权限。默认拒绝：未列出的路径返回 None。
pub fn required_permission(method: &Method, path: &str) -> Option<Permission> {
    match (method.as_str(), path) {
        ("GET", "/api/v1/health") => Some(Permission::ReadHealth),
        ("GET", "/api/v1/version") => Some(Permission::ReadHealth),
        ("GET", "/api/v1/system/status") => Some(Permission::ReadHealth),
        ("GET", p) if p.starts_with("/api/v1/events") => Some(Permission::ReadEvents),
        ("GET", p) if p.starts_with("/api/v1/processes") => Some(Permission::ReadProcesses),
        ("GET", p) if p.starts_with("/api/v1/file-events") => Some(Permission::ReadFiles),
        ("GET", p) if p.starts_with("/api/v1/network") => Some(Permission::ReadNetwork),
        ("GET", p) if p.starts_with("/api/v1/alerts") => Some(Permission::ReadAlerts),
        _ => None,
    }
}

/// 构造 API 路由。所有路由统一经过认证中间件与超时层。
pub fn build_router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/api/v1/health", get(health_handler))
        .route("/api/v1/version", get(version_handler))
        .route("/api/v1/system/status", get(system_status_handler))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            state.request_timeout,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            authenticate,
        ));

    protected.with_state(state)
}

async fn health_handler(State(state): State<AppState>) -> Response {
    let report: HealthReport = match state.health.report() {
        Ok(report) => report,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"code": err.code(), "message": err.to_string()})),
            )
                .into_response();
        }
    };

    let database_ok = match state.database.as_ref() {
        Some(db) => db.health_check().await.is_ok(),
        None => false,
    };

    let status = if database_ok {
        report.status
    } else {
        OverallStatus::Degraded
    };

    Json(HealthResponse {
        status,
        generated_at: report.generated_at,
        modules: report.modules,
        database_ok,
    })
    .into_response()
}

async fn version_handler() -> Json<VersionResponse> {
    Json(VersionResponse {
        product: "Unified Security Platform",
        version: env!("CARGO_PKG_VERSION"),
        build: "phase1-m4",
        schema_version: usp_event_model::SCHEMA_VERSION,
    })
}

async fn system_status_handler(State(state): State<AppState>) -> Json<SystemStatusResponse> {
    let database_connected = match state.database.as_ref() {
        Some(db) => db.health_check().await.is_ok(),
        None => false,
    };

    Json(SystemStatusResponse {
        uptime_seconds: state.uptime_seconds(),
        server_time: Utc::now(),
        database_connected,
        // ADR R1：V1 无抓包能力。
        capture_enabled: false,
        // ADR R3：V1 不实现主动阻断，禁止返回 true。
        network_block_enabled: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::util::ServiceExt;
    use usp_auth::TokenVerifier;
    use usp_diagnostics::HealthAggregator;
    use usp_app_core::ModuleHealth;

    fn test_state(token: &str) -> AppState {
        let health = HealthAggregator::new();
        health
            .update(ModuleHealth::healthy("test-module"))
            .unwrap();
        AppState::new(
            TokenVerifier::from_token(token),
            std::sync::Arc::new(health),
            None,
            usp_auth::Role::Administrator,
            std::time::Duration::from_secs(5),
        )
    }

    #[tokio::test]
    async fn health_requires_token() {
        let router = build_router(test_state("secret-token"));
        let response = router
            .oneshot(
                Request::builder()
                    .uri("/api/v1/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn health_accepts_valid_token() {
        let router = build_router(test_state("secret-token"));
        let response = router
            .oneshot(
                Request::builder()
                    .uri("/api/v1/health")
                    .header("authorization", "Bearer secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn system_status_reports_disabled_capabilities() {
        let router = build_router(test_state("secret-token"));
        let response = router
            .oneshot(
                Request::builder()
                    .uri("/api/v1/system/status")
                    .header("authorization", "Bearer secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["capture_enabled"], false);
        assert_eq!(value["network_block_enabled"], false);
    }

    #[test]
    fn permission_mapping_defaults_to_deny() {
        assert_eq!(
            required_permission(&Method::GET, "/api/v1/health"),
            Some(Permission::ReadHealth)
        );
        assert_eq!(
            required_permission(&Method::DELETE, "/api/v1/events"),
            None
        );
    }
}
