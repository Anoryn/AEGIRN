//! 阶段 4 / M5-FE 监控展示只读端点集成测试。
//!
//! 覆盖：`risk-events/stats`、`processes`、`network/*`、`dns/*` 的认证、RBAC、
//! 保留鉴权、入参校验及数据库不可用场景。

use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use serde_json::Value;
use tower::ServiceExt;
use aegirn_app_api::routes::build_router;
use aegirn_app_api::state::AppState;
use aegirn_auth::{Role, TokenVerifier};
use aegirn_diagnostics::HealthAggregator;
use aegirn_storage::Database;

const TOKEN: &str = "m5fe-monitoring-token";

fn state(db: Option<Database>, role: Role) -> AppState {
    AppState::new(
        TokenVerifier::from_token(TOKEN),
        Arc::new(HealthAggregator::new()),
        db,
        role,
        Duration::from_secs(5),
    )
}

async fn get(router: &axum::Router, path: &str, authorized: bool, token: &str) -> (StatusCode, Value) {
    let mut builder = Request::builder().uri(path);
    if authorized {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let response = router
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn endpoints_require_authentication_and_deny_auditor_for_processes() {
    let router = build_router(state(None, Role::Administrator));
    for path in [
        "/api/v1/risk-events/stats",
        "/api/v1/processes",
        "/api/v1/network/events",
        "/api/v1/network/stats",
        "/api/v1/dns/events",
        "/api/v1/dns/stats",
    ] {
        let (status, _) = get(&router, path, false, TOKEN).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
    // Auditor 无 ReadProcesses / ReadAlerts，但对 network/dns(ReadEvents) 有权限（仅验证网关，不含 DB）。
    let auditor = build_router(state(None, Role::Auditor));
    let (status, body) = get(&auditor, "/api/v1/processes", true, TOKEN).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = get(&auditor, "/api/v1/risk-events/stats", true, TOKEN).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

#[tokio::test]
async fn invalid_parameters_are_rejected_before_database() {
    let router = build_router(state(None, Role::Administrator));
    let cases = [
        "/api/v1/risk-events/stats?from=2026-01-01T00:00:00Z&to=2026-01-09T00:00:00Z",
        "/api/v1/processes?status=unknown",
        "/api/v1/processes?limit=0",
        "/api/v1/network/events?remote_port=70000",
        "/api/v1/dns/events?dns_query_name=a..b",
        "/api/v1/dns/stats?limit=5",
    ];
    for path in cases {
        let (status, body) = get(&router, path, true, TOKEN).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        assert_eq!(body["code"], "E_INVALID_INPUT", "{path}");
    }
}

#[tokio::test]
async fn absent_database_yields_service_unavailable_not_empty() {
    let router = build_router(state(None, Role::Administrator));
    for path in [
        "/api/v1/risk-events/stats",
        "/api/v1/processes",
        "/api/v1/network/events",
        "/api/v1/network/stats",
        "/api/v1/dns/events",
        "/api/v1/dns/stats",
    ] {
        let (status, body) = get(&router, path, true, TOKEN).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
        assert_eq!(body["code"], "E_DATABASE", "{path}");
    }
}
