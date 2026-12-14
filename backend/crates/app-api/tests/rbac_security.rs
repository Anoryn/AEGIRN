//! 阶段 4 / M5-H-C：RBAC 与安全端到端测试。
//!
//! 设计要点：
//! - 全部用例默认 `database: None`：这样一旦中间件放行，处理器必然返回 503 `E_DATABASE`，
//!   因此断言 401 / 403 就同时证明了"认证与权限判定发生在任何数据库访问之前"；
//! - 只读查询成功用例（真实 MySQL）通过 `AEGIRN_M9_DATABASE_URL` 启用，未设置时如实 SKIP；
//! - 每个用例都是纯内存 oneshot（真实 MySQL 用例仅做 1 次写入 + 3 次短查询），远小于 15 秒。

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use tower::ServiceExt;
use aegirn_app_api::routes::{build_router, required_permission};
use aegirn_app_api::state::AppState;
use aegirn_auth::{Permission, Role, TokenVerifier};
use aegirn_diagnostics::HealthAggregator;

const TOKEN: &str = "rbac-security-test-token-0123456789abcdef";

/// 4 个风险事件端点 + 规则清单：全部映射到 `ReadAlerts`。
const ALERT_PATHS: [&str; 4] = [
    "/api/v1/risk-events",
    "/api/v1/risk-events/00000000-0000-0000-0000-000000000000",
    "/api/v1/risk-events/00000000-0000-0000-0000-000000000000/evidence",
    "/api/v1/detection/rules",
];

fn state(role: Role) -> AppState {
    AppState::new(
        TokenVerifier::from_token(TOKEN),
        Arc::new(HealthAggregator::new()),
        None,
        role,
        Duration::from_secs(5),
    )
}

/// 发送请求并返回 (状态码, JSON 体, 响应头, 原始字节)。
async fn call(
    router: &Router,
    method: Method,
    path: &str,
    authorization: Option<&str>,
) -> (StatusCode, Value, HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(value) = authorization {
        builder = builder.header("authorization", value);
    }
    let response = router
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap().to_vec();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body, headers, bytes)
}

/// 401 / 403 响应体必须是且仅是 `{code, message}`，且不含任何敏感材料。
fn assert_clean_error_body(bytes: &[u8], expected_code: &str) {
    let text = String::from_utf8_lossy(bytes).to_lowercase();
    let body: Value = serde_json::from_slice(bytes).expect("error body must be json");
    let object = body.as_object().expect("error body must be an object");
    let mut keys: Vec<&String> = object.keys().collect();
    keys.sort();
    assert_eq!(keys, vec!["code", "message"], "unexpected error body shape");
    assert_eq!(body["code"], expected_code);
    let message = body["message"].as_str().unwrap();
    assert!(!message.is_empty() && message.len() < 120, "{message}");

    for needle in [
        TOKEN,
        "rbac-security-test-token",
        "password",
        "secret",
        "sqlx",
        "select ",
        "mysql",
        "panicked",
        "backtrace",
        "stack backtrace",
        "aegirn_auth",
        "aegirn_app_api",
        "fingerprint",
        "authorization",
    ] {
        assert!(
            !text.contains(needle),
            "error body leaked {needle:?}: {text}"
        );
    }
    // 不泄漏令牌指纹（sha-256 hex 前 8 位用于审计展示）。
    let fingerprint = aegirn_auth::token_fingerprint(TOKEN);
    let prefix: String = fingerprint[..4].iter().map(|b| format!("{b:02x}")).collect();
    assert!(!text.contains(&prefix), "error body leaked fingerprint prefix");
}

/// 1. 未认证：4 个风险端点 + 事件/规则端点全部 401，且证明未触碰数据库。
/// 超时限制说明：纯内存 oneshot，无 I/O，单项远小于 15 秒。
#[tokio::test]
async fn unauthenticated_requests_are_401_before_any_database_access() {
    let router = build_router(state(Role::Administrator));
    for path in ALERT_PATHS
        .iter()
        .chain(["/api/v1/events", "/api/v1/events/00000000-0000-0000-0000-000000000000"].iter())
    {
        let (status, body, headers, bytes) = call(&router, Method::GET, path, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(body["code"], "E_UNAUTHORIZED", "{path}");
        assert_clean_error_body(&bytes, "E_UNAUTHORIZED");
        let request_id = headers["x-request-id"].to_str().unwrap();
        assert_eq!(request_id.len(), 36, "request id must be a uuid");
    }
}

/// 2 + 10. 已认证但无 `ReadAlerts`（`Auditor`）：403 而不是 503，证明权限先于数据库访问。
/// 超时限制说明：纯内存 oneshot，无 I/O，单项远小于 15 秒。
#[tokio::test]
async fn restricted_role_is_forbidden_on_alert_routes() {
    let router = build_router(state(Role::Auditor));
    for path in ALERT_PATHS {
        let (status, body, headers, bytes) =
            call(&router, Method::GET, path, Some(&format!("Bearer {TOKEN}"))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(body["code"], "E_FORBIDDEN", "{path}");
        assert_clean_error_body(&bytes, "E_FORBIDDEN");
        assert!(headers.contains_key("x-request-id"));
        // 若权限判定晚于处理器执行，database=None 会先返回 503 E_DATABASE。
        assert_ne!(body["code"], "E_DATABASE", "{path}");
    }
}

/// 3. 同一受限角色仍能通过认证并进入 `ReadHealth` / `ReadEvents` 路由。
/// 超时限制说明：纯内存 oneshot，无 I/O，单项远小于 15 秒。
#[tokio::test]
async fn restricted_role_is_allowed_on_health_and_events_routes() {
    let router = build_router(state(Role::Auditor));
    let (status, body, _, _) = call(&router, Method::GET, "/api/v1/version", Some("Bearer x")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "wrong token must not pass");
    assert_eq!(body["code"], "E_UNAUTHORIZED");

    let auth = format!("Bearer {TOKEN}");
    let (status, body, _, _) = call(&router, Method::GET, "/api/v1/version", Some(&auth)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["product"], "AEGIRN");

    let (status, _, _, _) = call(&router, Method::GET, "/api/v1/health", Some(&auth)).await;
    assert_eq!(status, StatusCode::OK);

    // ReadEvents 已授予：请求进入处理器，因无数据库返回 503（而非 403）。
    let (status, body, _, _) = call(&router, Method::GET, "/api/v1/events", Some(&auth)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "E_DATABASE");
}

/// 4. 只读角色 Observer：读能力齐备（含 ReadAlerts），写/高危能力全部拒绝。
/// 超时限制说明：纯内存 oneshot，无 I/O，单项远小于 15 秒。
#[tokio::test]
async fn observer_role_reads_but_cannot_manage() {
    let router = build_router(state(Role::Observer));
    let auth = format!("Bearer {TOKEN}");

    for path in ["/api/v1/detection/rules", "/api/v1/version"] {
        let (status, body, _, _) = call(&router, Method::GET, path, Some(&auth)).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
    }
    // ReadAlerts 已授予：列表请求进入处理器（database=None → 503），而不是 403。
    let (status, body, _, _) = call(&router, Method::GET, "/api/v1/risk-events?limit=1", Some(&auth)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "E_DATABASE");

    // 写/高危能力在授权层被拒（V1 无写路由，故直接在能力层断言）。
    for permission in [
        Permission::ManageAlerts,
        Permission::ManagePolicies,
        Permission::KillProcess,
        Permission::QuarantineFile,
        Permission::ExportEvidence,
        Permission::DeleteData,
    ] {
        assert!(
            Role::Observer.authorize(permission).is_err(),
            "{permission:?} must be denied"
        );
    }

    // 未登记的方法一律默认拒绝：POST 到只读路由返回 403，而不是被处理器执行。
    let (status, body, _, _) =
        call(&router, Method::POST, "/api/v1/risk-events", Some(&auth)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["code"], "E_FORBIDDEN");
}

/// 5. 管理员：授权管理能力齐备；只读端到端可用。
/// 超时限制说明：纯内存 oneshot，无 I/O，单项远小于 15 秒。
#[tokio::test]
async fn administrator_holds_management_capabilities() {
    let router = build_router(state(Role::Administrator));
    let auth = format!("Bearer {TOKEN}");

    for permission in [
        Permission::ReadAlerts,
        Permission::ManageAlerts,
        Permission::ManagePolicies,
        Permission::KillProcess,
        Permission::ExportEvidence,
        Permission::DeleteData,
    ] {
        assert!(
            Role::Administrator.authorize(permission).is_ok(),
            "{permission:?}"
        );
    }

    let (status, body, _, _) = call(&router, Method::GET, "/api/v1/detection/rules", Some(&auth)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["source"], "aegirn-detection::default_rules");
    let (status, body, _, _) = call(&router, Method::GET, "/api/v1/risk-events", Some(&auth)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "E_DATABASE", "auth passed, only db missing");
}

/// 6. 无效 / 缺失 / 格式错误的凭证一律 401。
/// 超时限制说明：纯内存 oneshot，无 I/O，单项远小于 15 秒。
#[tokio::test]
async fn invalid_credentials_are_always_unauthorized() {
    let router = build_router(state(Role::Administrator));
    let cases = [
        None,
        Some("Bearer wrong-token"),
        Some("Bearer "),
        Some("Bearer"),
        Some("Basic dXNlcjpwYXNz"),
        Some(TOKEN), // 缺少 Bearer 前缀
        Some("bearer "), // 小写 scheme 不被接受
    ];
    for authorization in cases {
        let (status, body, _, bytes) =
            call(&router, Method::GET, "/api/v1/risk-events", authorization).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{authorization:?}");
        assert_eq!(body["code"], "E_UNAUTHORIZED", "{authorization:?}");
        assert_clean_error_body(&bytes, "E_UNAUTHORIZED");
    }
    // 前缀令牌不得通过（不做前缀匹配）。
    let truncated = &TOKEN[..TOKEN.len() - 1];
    let (status, _, _, _) = call(
        &router,
        Method::GET,
        "/api/v1/risk-events",
        Some(&format!("Bearer {truncated}")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// 7. 过期语义：当前令牌机制**没有过期时间**，因此不存在可断言的过期路径。
/// 本用例断言结构事实（只存指纹、无过期字段），把过期列为已知设计限制。
/// 超时限制说明：纯内存断言 + oneshot，单项远小于 15 秒。
#[tokio::test]
async fn token_mechanism_cannot_express_expiry() {
    let state = state(Role::Administrator);
    let value = serde_json::to_value(&*state.verifier).unwrap();
    let object = value.as_object().unwrap();
    assert_eq!(object.len(), 1);
    assert!(object.contains_key("fingerprint_hex"));
    let text = value.to_string().to_lowercase();
    for needle in ["expir", "not_after", "not_before", "ttl", "issued_at"] {
        assert!(!text.contains(needle), "no expiry metadata expected: {needle}");
    }
    // 同一个令牌可无限次重复使用：没有老化 / 轮换状态。
    let router = build_router(state);
    let auth = format!("Bearer {TOKEN}");
    for _ in 0..2 {
        let (status, _, _, _) = call(&router, Method::GET, "/api/v1/version", Some(&auth)).await;
        assert_eq!(status, StatusCode::OK);
    }
}

/// 8. 敏感材料不泄漏：401 与 403 的响应体与响应头都不含令牌、指纹或内部细节。
/// 超时限制说明：纯内存 oneshot，无 I/O，单项远小于 15 秒。
#[tokio::test]
async fn error_responses_never_echo_secrets_or_internals() {
    for (role, authorization, expected) in [
        (Role::Administrator, None, StatusCode::UNAUTHORIZED),
        (
            Role::Administrator,
            Some(format!("Bearer {TOKEN}-suffix")),
            StatusCode::UNAUTHORIZED,
        ),
        (
            Role::Auditor,
            Some(format!("Bearer {TOKEN}")),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let router = build_router(state(role));
        let (status, body, headers, bytes) =
            call(&router, Method::GET, "/api/v1/risk-events", authorization.as_deref()).await;
        assert_eq!(status, expected);
        assert_clean_error_body(&bytes, body["code"].as_str().unwrap());
        assert_eq!(
            headers.get("content-type").unwrap().to_str().unwrap(),
            "application/json",
            "error responses must be json"
        );
    }
}

/// 9. 访问审计：认证中间件对失败请求同样写入 `aegirn::audit` 结构化事件。
/// 超时限制说明：纯内存 oneshot + 内存日志缓冲，单项远小于 15 秒。
#[test]
fn audit_events_are_emitted_for_rejected_requests() {
    use std::io::Write;

    #[derive(Clone, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    struct Writer(Buffer);

    impl Write for Writer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 .0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buffer {
        type Writer = Writer;
        fn make_writer(&'a self) -> Self::Writer {
            Writer(self.clone())
        }
    }

    let buffer = Buffer::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .with_writer(buffer.clone())
        .finish();
    // 必须安装**全局** subscriber：线程局部默认订阅者在并行测试下会被其他线程重建的
    // callsite 兴趣缓存覆盖，导致事件被静默丢弃（本用例早期确实因此 flaky）。
    // 结论按 request_id 关联，因此其他并行用例写入的日志不影响断言。
    let _ = tracing::subscriber::set_global_default(subscriber);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let unauthorized = runtime.block_on(async {
        let router = build_router(state(Role::Administrator));
        call(&router, Method::GET, "/api/v1/risk-events", None).await
    });
    let forbidden = runtime.block_on(async {
        let router = build_router(state(Role::Auditor));
        call(
            &router,
            Method::GET,
            "/api/v1/risk-events",
            Some(&format!("Bearer {TOKEN}")),
        )
        .await
    });

    let logged = {
        let guard = buffer.0.lock().unwrap();
        String::from_utf8_lossy(&guard).into_owned()
    };
    let audit: Vec<Value> = logged
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| event["target"] == "aegirn::audit")
        .collect();

    for (status, _, headers, _) in [&unauthorized, &forbidden] {
        let request_id = headers["x-request-id"].to_str().unwrap().to_owned();
        let captured = audit
            .iter()
            .find(|event| event["fields"]["request_id"] == request_id.as_str())
            .unwrap_or_else(|| {
                panic!("no audit event for request {request_id}; captured: {logged}")
            });
        assert_eq!(captured["fields"]["event"], "api_request");
        assert_eq!(captured["fields"]["path"], "/api/v1/risk-events");
        assert_eq!(captured["fields"]["status"], status.as_u16());
        assert_eq!(captured["fields"]["request_id"].as_str().unwrap().len(), 36);
        // 审计日志同样不得包含令牌。
        let line = captured.to_string();
        assert!(!line.contains(TOKEN), "audit log must not contain token");
    }
}

/// 权限映射契约固化：所有只读端点默认拒绝，写方法一律未映射。
/// 超时限制说明：纯内存断言，远小于 15 秒。
#[test]
fn permission_mapping_is_deny_by_default() {
    assert_eq!(
        required_permission(&Method::GET, "/api/v1/detection/rules"),
        Some(Permission::ReadAlerts)
    );
    for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
        assert_eq!(
            required_permission(&method, "/api/v1/risk-events"),
            None,
            "{method} must not be mapped"
        );
    }
    assert_eq!(
        required_permission(&Method::GET, "/api/v1/unknown-endpoint"),
        None
    );
}

/// 真实 MySQL：Observer（含 ReadAlerts）能完成只读查询。
/// 超时限制说明：连接 5 秒超时 + 1 次批量写入 + 3 次短查询，单项 < 15 秒；
/// 未设置 AEGIRN_M9_DATABASE_URL 时立即 SKIP。
#[tokio::test]
async fn mysql_observer_can_complete_readonly_queries() {
    use chrono::{Timelike, Utc};
    use aegirn_app_common::{DeviceId, InstanceId};
    use aegirn_event_model::{EventType, RiskEventPayload, Severity, UnifiedEvent};
    use aegirn_storage::{run_migrations, BatchWriter, Database};

    let Ok(url) = std::env::var("AEGIRN_M9_DATABASE_URL") else {
        eprintln!("SKIP: AEGIRN_M9_DATABASE_URL not set");
        return;
    };
    let db = Database::connect(&url, 2, Duration::from_secs(5))
        .await
        .expect("database connection");
    run_migrations(&db).await.expect("migrations");

    let now = Utc::now().with_nanosecond(Utc::now().nanosecond() / 1000 * 1000).unwrap();
    let process = InstanceId::new();
    let payload = RiskEventPayload {
        rule_id: "rbac.observer.readonly.v1".to_string(),
        rule_version: "1.0.0".to_string(),
        risk_level: "low".to_string(),
        reason: "RBAC 只读验证".to_string(),
        confidence: 0.5,
        evidence: json!({"window_secs": 60, "observed_count": 1}),
        source_event_ids: vec![],
        detected_at: now,
        source_event_time: now,
    };
    let mut event = UnifiedEvent::new(
        DeviceId::new(),
        EventType::Alert,
        now,
        "detection.engine",
        Severity::Low,
        serde_json::to_value(&payload).unwrap(),
    );
    event.process_instance_id = Some(process);
    let event_id = event.event_id.to_string();
    let event_time = event.event_time;

    BatchWriter::new(Default::default())
        .unwrap()
        .write_batch(&db, &[event])
        .await
        .expect("write fixture");

    let state = AppState::new(
        TokenVerifier::from_token(TOKEN),
        Arc::new(HealthAggregator::new()),
        Some(db.clone()),
        Role::Observer,
        Duration::from_secs(5),
    );
    let router = build_router(state);
    let auth = format!("Bearer {TOKEN}");

    let (status, body, _, _) = call(
        &router,
        Method::GET,
        &format!("/api/v1/risk-events?process_instance_id={process}&limit=5"),
        Some(&auth),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["event_id"], event_id);

    let time = event_time.to_rfc3339().bytes().map(|b| format!("%{b:02X}")).collect::<String>();
    let (status, body, _, _) = call(
        &router,
        Method::GET,
        &format!("/api/v1/risk-events/{event_id}/evidence?event_time={time}"),
        Some(&auth),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["event_id"], event_id);

    // 同一数据对受限角色仍返回 403（真实数据库在场时也不会被读取）。
    let restricted = build_router(AppState::new(
        TokenVerifier::from_token(TOKEN),
        Arc::new(HealthAggregator::new()),
        Some(db.clone()),
        Role::Auditor,
        Duration::from_secs(5),
    ));
    let (status, body, _, _) = call(
        &restricted,
        Method::GET,
        "/api/v1/risk-events",
        Some(&auth),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["code"], "E_FORBIDDEN");

    // 精确删除本用例写入的 fixture，不触碰其他数据。
    let cleanup = sqlx::mysql::MySqlPool::connect(&url)
        .await
        .expect("cleanup connection");
    sqlx::query("DELETE FROM security_event WHERE event_id = ?")
        .bind(&event_id)
        .execute(&cleanup)
        .await
        .expect("cleanup fixture");
    let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
        .bind(&event_id)
        .fetch_one(&cleanup)
        .await
        .expect("verify cleanup");
    assert_eq!(remaining, 0);
    cleanup.close().await;
    db.close().await;
}
