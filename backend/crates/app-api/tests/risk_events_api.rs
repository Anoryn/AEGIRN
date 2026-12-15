//! 阶段 4 / M5-E：风险事件查询 API 集成测试。
//!
//! - 无需数据库的用例（认证 / RBAC 映射 / 参数校验 / 规则清单 / 分页边界）始终运行；
//! - 每个测试函数都在远小于 15 秒内完成（无 sleep、无长连接重试）。

use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use chrono::{TimeDelta, Utc};
use serde_json::Value;
use tower::ServiceExt;
use aegirn_app_api::routes::{build_router, required_permission};
use aegirn_app_api::state::AppState;
use aegirn_auth::{Permission, Role, TokenVerifier};
use aegirn_diagnostics::HealthAggregator;
use aegirn_storage::Database;

const TOKEN: &str = "risk-events-test-token";

fn state(db: Option<Database>) -> AppState {
    AppState::new(
        TokenVerifier::from_token(TOKEN),
        Arc::new(HealthAggregator::new()),
        db,
        Role::Administrator,
        Duration::from_secs(5),
    )
}

async fn get(router: &axum::Router, path: &str, authorized: bool) -> (StatusCode, Value) {
    let mut builder = Request::builder().uri(path);
    if authorized {
        builder = builder.header("authorization", format!("Bearer {TOKEN}"));
    }
    let response = router
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// 超时限制说明：纯内存 oneshot，无 I/O 等待，单项远小于 15 秒。
#[tokio::test]
async fn risk_endpoints_require_bearer_token() {
    let router = build_router(state(None));
    let paths = [
        "/api/v1/risk-events",
        "/api/v1/risk-events/00000000-0000-0000-0000-000000000000",
        "/api/v1/risk-events/00000000-0000-0000-0000-000000000000/evidence",
        "/api/v1/detection/rules",
    ];
    for path in paths {
        let (status, body) = get(&router, path, false).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(body["code"], "E_UNAUTHORIZED");
    }
}

/// 超时限制说明：纯内存断言，单项远小于 15 秒。
#[test]
fn risk_endpoints_map_to_read_alerts() {
    let paths = [
        "/api/v1/risk-events",
        "/api/v1/risk-events/{event_id}",
        "/api/v1/risk-events/{event_id}/evidence",
        "/api/v1/detection/rules",
    ];
    for path in paths {
        assert_eq!(
            required_permission(&Method::GET, path),
            Some(Permission::ReadAlerts),
            "{path}"
        );
    }
    // 默认拒绝仍然成立。
    assert_eq!(required_permission(&Method::POST, "/api/v1/risk-events"), None);
    assert_eq!(required_permission(&Method::GET, "/api/v1/risk-events/not-mapped"), None);
}

/// 超时限制说明：纯内存 oneshot，无 I/O 等待，单项远小于 15 秒。
#[tokio::test]
async fn invalid_parameters_return_bad_request() {
    let router = build_router(state(None));
    let now = Utc::now();
    let from = (now - TimeDelta::days(8)).to_rfc3339();
    let to = now.to_rfc3339();
    let queries = [
        "level=severe",
        "level=HIGH",
        "level=info",
        "limit=0",
        "limit=101",
        "limit=abc",
        "rule_id=%20",
        "ip=bad%20addr",
        "domain=a..b",
        "unknown_key=1",
        "process_instance_id=not-a-uuid",
        "after=garbage",
        "after=2026-12-01T00%3A00%3A00Z%7Cnot-a-uuid",
        "from=not-a-time",
        "from=2026-12-10T00%3A00%3A00Z&to=2026-12-01T00%3A00%3A00Z",
    ];
    for query in queries {
        let (status, body) = get(
            &router,
            &format!("/api/v1/risk-events?{query}"),
            true,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        assert_eq!(body["code"], "E_INVALID_INPUT", "{query}");
    }
    // 超过七天的窗口。
    let (status, body) = get(
        &router,
        &format!("/api/v1/risk-events?from={from}&to={to}"),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "E_INVALID_INPUT");

    // 详情与证据端点要求 UUID 路径与微秒对齐的 event_time。
    for path in [
        "/api/v1/risk-events/not-a-uuid?event_time=2026-12-01T00%3A00%3A00Z",
        "/api/v1/risk-events/00000000-0000-0000-0000-000000000000?event_time=nope",
        "/api/v1/risk-events/00000000-0000-0000-0000-000000000000/evidence",
    ] {
        let (status, body) = get(&router, path, true).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        assert_eq!(body["code"], "E_INVALID_INPUT");
    }
}

/// 超时限制说明：纯内存 oneshot，无 I/O 等待，单项远小于 15 秒。
#[tokio::test]
async fn valid_list_without_database_fails_closed_and_rules_are_readable() {
    let router = build_router(state(None));
    let (status, body) = get(&router, "/api/v1/risk-events?level=high&limit=1", true).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["code"], "E_DATABASE");

    let (status, body) = get(&router, "/api/v1/detection/rules", true).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["source"], "aegirn-detection::default_rules");
    let rules = body["rules"].as_array().unwrap();
    assert!(!rules.is_empty(), "detection must expose default rules");
    for rule in rules {
        assert!(rule["id"].is_string());
        assert!(rule["name"].is_string());
        assert!(rule["version"].is_string());
        assert!(rule["event_types"].is_array());
        assert!(matches!(
            rule["risk_level"].as_str(),
            Some("low" | "medium" | "high" | "critical")
        ));
    }
}
