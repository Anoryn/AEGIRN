//! 阶段 4 / M5-E：风险事件查询 API 集成测试。
//!
//! - 无需数据库的用例（认证 / RBAC 映射 / 参数校验 / 规则清单 / 分页边界）始终运行；
//! - 真实 MySQL 用例通过 `AEGIRN_M9_DATABASE_URL` 启用，未设置时如实 SKIP；
//! - 每个测试函数都在远小于 15 秒内完成（无 sleep、无长连接重试）。

use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use chrono::{TimeDelta, Timelike, Utc};
use serde_json::{json, Value};
use tower::ServiceExt;
use aegirn_app_api::routes::{build_router, required_permission};
use aegirn_app_api::state::AppState;
use aegirn_app_common::{DeviceId, InstanceId};
use aegirn_auth::{Permission, Role, TokenVerifier};
use aegirn_diagnostics::HealthAggregator;
use aegirn_event_model::{EventType, RiskEventPayload, Severity, UnifiedEvent};
use aegirn_storage::{run_migrations, BatchWriter, Database};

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

fn micros(time: chrono::DateTime<Utc>) -> chrono::DateTime<Utc> {
    time.with_nanosecond(time.nanosecond() / 1000 * 1000)
        .unwrap()
}

fn risk_payload(rule: &str, level: &str, ip: &str, domain: &str) -> RiskEventPayload {
    let now = micros(Utc::now());
    RiskEventPayload {
        rule_id: rule.to_string(),
        rule_version: "1.0.0".to_string(),
        risk_level: level.to_string(),
        reason: "低置信度/需人工研判：网络元数据异常".to_string(),
        confidence: 0.66,
        evidence: json!({
            "window_secs": 60,
            "observed_count": 9,
            "threshold": 5,
            "target_ips": [ip],
            "domains": [domain]
        }),
        source_event_ids: vec![aegirn_event_model::UnifiedEvent::new(
            DeviceId::new(),
            EventType::Network,
            now,
            "etw.network",
            Severity::Info,
            json!({"protocol": "tcp", "remote_addr": ip, "remote_port": 443}),
        )
        .event_id
        .to_string()],
        detected_at: now,
        source_event_time: now,
    }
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

/// 超时限制说明：真实 MySQL 用例；连接超时 5 秒、单次查询内部上限 2 秒，
/// 断言均为确定性短查询，单项 < 15 秒。未设置 AEGIRN_M9_DATABASE_URL 时立即 SKIP。
#[tokio::test]
async fn mysql_risk_events_support_contract_filters_and_keyset() {
    let Ok(url) = std::env::var("AEGIRN_M9_DATABASE_URL") else {
        eprintln!("SKIP: AEGIRN_M9_DATABASE_URL not set");
        return;
    };
    let db = Database::connect(&url, 4, Duration::from_secs(5))
        .await
        .expect("database connection");
    run_migrations(&db).await.expect("migrations");

    let now = micros(Utc::now());
    let process = InstanceId::new();
    let device = DeviceId::new();

    let mut events = Vec::new();
    for (index, (rule, level, ip, domain)) in [
        ("dns.abnormal_query.v1", "low", "203.0.113.9", "a.example.com"),
        ("dns.abnormal_query.v1", "low", "203.0.113.10", "b.example.com"),
        ("net.high_conn_rate.v1", "high", "198.51.100.7", "c.example.com"),
    ]
    .iter()
    .enumerate()
    {
        let payload = risk_payload(rule, level, ip, domain);
        let mut event = UnifiedEvent::new(
            device,
            EventType::Alert,
            now + TimeDelta::microseconds(index as i64),
            "detection.engine",
            if *level == "high" {
                Severity::High
            } else {
                Severity::Low
            },
            serde_json::to_value(&payload).unwrap(),
        );
        event.process_instance_id = Some(process);
        events.push(event);
    }
    // 非 alert 噪声：必须被 event_type='alert' 条件排除。
    events.push(UnifiedEvent::new(
        device,
        EventType::Network,
        now + TimeDelta::microseconds(3),
        "etw.network",
        Severity::Info,
        json!({"remote_addr": "203.0.113.9", "query_name": "a.example.com"}),
    ));

    let expected_ids: Vec<String> = events[..3]
        .iter()
        .map(|event| event.event_id.to_string())
        .collect();
    BatchWriter::new(Default::default())
        .unwrap()
        .write_batch(&db, &events)
        .await
        .expect("write fixtures");

    let router = build_router(state(Some(db.clone())));
    // RFC3339 含 '+'（+00:00），必须 URL 编码，否则 query 解析时 '+' 变空格导致 400。
    let from = url_encode(&(now - TimeDelta::minutes(1)).to_rfc3339());
    let to = url_encode(&(now + TimeDelta::minutes(1)).to_rfc3339());
    let base = format!(
        "/api/v1/risk-events?from={from}&to={to}&process_instance_id={process}"
    );

    // 全量分页：limit=2 + keyset 应稳定拿到全部 3 条 alert，且不含噪声行。
    let (status, page) = get(&router, &format!("{base}&limit=2"), true).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let rows = page["items"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["event_id"], expected_ids[2]);
    assert_eq!(rows[0]["rule_id"], "net.high_conn_rate.v1");
    assert_eq!(rows[0]["risk_level"], "high");
    assert_eq!(rows[0]["process_instance_id"], process.to_string());
    assert!(page["next_cursor"].is_string());
    let cursor = url_encode(page["next_cursor"].as_str().unwrap());

    let (status, page) = get(&router, &format!("{base}&limit=2&after={cursor}"), true).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let rows = page["items"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    // 降序：第一页为 index2/index1，after 指向 index1，第二页应为最旧的 index0。
    assert_eq!(rows[0]["event_id"], expected_ids[0]);
    assert!(page["next_cursor"].is_null());

    // 维度过滤：level / rule_id / ip / domain。
    let (status, page) = get(&router, &format!("{base}&level=high"), true).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"][0]["event_id"], expected_ids[2]);

    let (status, page) = get(
        &router,
        &format!("{base}&rule_id=dns.abnormal_query.v1"),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"].as_array().unwrap().len(), 2);

    let (status, page) = get(&router, &format!("{base}&ip=203.0.113.9"), true).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"][0]["event_id"], expected_ids[0]);

    // 三条 fixture 的域名分别是 a/b/c.example.com，后缀匹配 + 大小写无关应命中全部 3 条。
    let (status, page) = get(&router, &format!("{base}&domain=EXAMPLE.com"), true).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"].as_array().unwrap().len(), 3);

    // 详情与证据端点按复合主键读取。
    let time = url_encode(&events[2].event_time.to_rfc3339());
    let (status, body) = get(
        &router,
        &format!(
            "/api/v1/risk-events/{}?event_time={time}",
            events[2].event_id
        ),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rule_id"], "net.high_conn_rate.v1");
    assert_eq!(body["confidence"], 0.66);
    assert_eq!(body["source_event_ids"].as_array().unwrap().len(), 1);
    assert!(body["evidence"]["target_ips"].is_array());

    let (status, body) = get(
        &router,
        &format!(
            "/api/v1/risk-events/{}/evidence?event_time={time}",
            events[2].event_id
        ),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["event_id"], events[2].event_id.to_string());
    assert_eq!(body["evidence"]["domains"][0], "c.example.com");

    // 不存在的复合主键返回 404；非 alert 事件也不能被详情端点读取。
    let (status, body) = get(
        &router,
        &format!(
            "/api/v1/risk-events/{}?event_time={time}",
            aegirn_event_model::UnifiedEvent::new(
                device,
                EventType::Alert,
                now,
                "detection.engine",
                Severity::Low,
                json!({})
            )
            .event_id
        ),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], "E_EVENT_NOT_FOUND");

    let noise_time = url_encode(&events[3].event_time.to_rfc3339());
    let (status, body) = get(
        &router,
        &format!(
            "/api/v1/risk-events/{}?event_time={noise_time}",
            events[3].event_id
        ),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // 清理本用例写入的真实 MySQL fixture 行：按精确 event_id 删除，不触碰其他数据。
    // 用独立连接（不访问 Database 私有 pool），避免跨越 storage 分层。
    let cleanup = sqlx::mysql::MySqlPool::connect(&url)
        .await
        .expect("cleanup connection");
    let fixture_ids: Vec<String> = events.iter().map(|e| e.event_id.to_string()).collect();
    for id in &fixture_ids {
        sqlx::query("DELETE FROM security_event WHERE event_id = ?")
            .bind(id)
            .execute(&cleanup)
            .await
            .expect("cleanup fixture row");
    }
    let remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id IN (?,?,?,?)")
            .bind(&fixture_ids[0])
            .bind(&fixture_ids[1])
            .bind(&fixture_ids[2])
            .bind(&fixture_ids[3])
            .fetch_one(&cleanup)
            .await
            .expect("verify cleanup");
    assert_eq!(remaining, 0, "all fixture rows must be removed after test");
    cleanup.close().await;

    db.close().await;
}

fn url_encode(value: &str) -> String {
    value
        .bytes()
        .map(|byte| format!("%{byte:02X}"))
        .collect()
}
