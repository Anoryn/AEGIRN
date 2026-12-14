//! 阶段 4 / M5-FE 监控展示只读端点集成测试。
//!
//! 覆盖：`risk-events/stats`、`processes`、`network/*`、`dns/*` 的认证、RBAC、
//! 参数校验、分页与真实数据映射。真实 MySQL 用例通过 `AEGIRN_M9_DATABASE_URL` 或
//! `AEGIRN_DATABASE_URL` 启用，未设置时如实 SKIP；所有 fixture 按 source 精确自清理。
//! 单项用例远小于 15 秒。

use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use chrono::{TimeDelta, Timelike, Utc};
use serde_json::{json, Value};
use tower::ServiceExt;
use aegirn_app_api::routes::build_router;
use aegirn_app_api::state::AppState;
use aegirn_app_common::{DeviceId, InstanceId};
use aegirn_auth::{Role, TokenVerifier};
use aegirn_diagnostics::HealthAggregator;
use aegirn_event_model::{EventType, Severity, UnifiedEvent};
use aegirn_storage::{run_migrations, BatchWriter, Database};

const TOKEN: &str = "m5fe-monitoring-token";
const TEST_SOURCE: &str = "m5fe.monitoring.api.test";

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

fn micros() -> chrono::DateTime<Utc> {
    let now = Utc::now();
    now.with_nanosecond(now.nanosecond() / 1000 * 1000)
        .unwrap()
}

async fn database() -> Option<(Database, String)> {
    let url = std::env::var("AEGIRN_M9_DATABASE_URL")
        .or_else(|_| std::env::var("AEGIRN_DATABASE_URL"))
        .ok()?;
    let db = Database::connect(&url, 4, Duration::from_secs(5))
        .await
        .unwrap();
    run_migrations(&db).await.unwrap();
    Some((db, url))
}

/// 清理本测试 fixture：按专用 source 精确删除，绝不影响真实采集数据。
/// 使用独立连接（`Database::pool` 为 crate 私有，集成测试不可见）。
async fn cleanup(url: &str, ids: &[String]) {
    if ids.is_empty() {
        return;
    }
    let cleanup = match sqlx::mysql::MySqlPool::connect(url).await {
        Ok(pool) => pool,
        Err(_) => return,
    };
    for id in ids {
        sqlx::query("DELETE FROM security_event WHERE event_id = ? AND source = ?")
            .bind(id)
            .bind(TEST_SOURCE)
            .execute(&cleanup)
            .await
            .ok();
    }
    cleanup.close().await;
}

/// 统计窗口内的告警行数（只读，独立连接）。用于确认断言窗口"干净"。
async fn alert_count_in(
    url: &str,
    start: chrono::DateTime<Utc>,
    end: chrono::DateTime<Utc>,
) -> i64 {
    let pool = match sqlx::mysql::MySqlPool::connect(url).await {
        Ok(pool) => pool,
        Err(_) => return -1,
    };
    let result = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM security_event WHERE event_type = 'alert' \
         AND event_time >= ? AND event_time < ?",
    )
    .bind(start)
    .bind(end)
    .fetch_one(&pool)
    .await
    .unwrap_or(-1);
    pool.close().await;
    result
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

/// 真实 MySQL：告警统计按 severity 聚合、今日新增、无数据源字段为 null。
#[tokio::test]
async fn mysql_risk_stats_aggregate_by_level() {
    let Some((db, db_url)) = database().await else {
        eprintln!("SKIP: database url not set");
        return;
    };
    // 真实库持续产生告警（detection.engine / m9-summary），以 now 为锚点的
    // 2 分钟窗口会被线上告警污染，使精确计数断言随机失败（实测窗口内多出 5 条）。
    // 因此改用 6 小时前的整分钟作为确定性锚点，并先断言该窗口为空。
    let now = (micros() - TimeDelta::hours(6))
        .with_second(0)
        .unwrap()
        .with_nanosecond(0)
        .unwrap();
    let pre_count = alert_count_in(
        &db_url,
        now - TimeDelta::minutes(1),
        now + TimeDelta::minutes(1),
    )
    .await;
    assert_eq!(
        pre_count, 0,
        "断言窗口不干净：锚点前后 1 分钟已有 {pre_count} 条告警，无法做精确计数"
    );
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let mut events = Vec::new();
    for (level, severity) in [
        ("low", Severity::Low),
        ("high", Severity::High),
        ("critical", Severity::Critical),
        ("high", Severity::High),
    ] {
        let payload = aegirn_event_model::RiskEventPayload {
            rule_id: "m5fe.test.rule.v1".into(),
            rule_version: "1.0.0".into(),
            risk_level: level.into(),
            reason: "test".into(),
            confidence: 0.9,
            evidence: json!({}),
            source_event_ids: vec![],
            detected_at: now,
            source_event_time: now,
        };
        let mut event = UnifiedEvent::new(
            device,
            EventType::Alert,
            now,
            TEST_SOURCE,
            severity,
            serde_json::to_value(&payload).unwrap(),
        );
        event.process_instance_id = Some(instance);
        events.push(event);
    }
    let ids: Vec<String> = events.iter().map(|e| e.event_id.to_string()).collect();
    BatchWriter::new(Default::default())
        .unwrap()
        .write_batch(&db, &events)
        .await
        .unwrap();

    let start = (now - TimeDelta::minutes(1)).to_rfc3339();
    let end = (now + TimeDelta::minutes(1)).to_rfc3339();
    let path = format!(
        "/api/v1/risk-events/stats?from={}&to={}",
        url_encode(&start),
        url_encode(&end)
    );
    let router = build_router(state(Some(db.clone()), Role::Administrator));
    let (status, body) = get(&router, &path, true, TOKEN).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["by_level"]["low"], 1, "{body}");
    assert_eq!(body["by_level"]["high"], 2, "{body}");
    assert_eq!(body["by_level"]["critical"], 1, "{body}");
    assert_eq!(body["by_level"]["medium"], 0, "{body}");
    assert_eq!(body["total"], 4, "{body}");
    assert_eq!(body["unhandled"], Value::Null, "无数据源必须为 null，不能是 0");
    assert_eq!(body["unhandled_source"], "not_implemented", "{body}");
    cleanup(&db_url, &ids).await;
    db.close().await;
}

/// 真实 MySQL：进程按 instance_id 聚合，无命令行泄漏，退出口径正确。
#[tokio::test]
async fn mysql_processes_aggregate_by_instance() {
    let Some((db, db_url)) = database().await else {
        eprintln!("SKIP: database url not set");
        return;
    };
    // 真实库持续产生告警（detection.engine / m9-summary），以 now 为锚点的
    // 2 分钟窗口会被线上告警污染，使精确计数断言随机失败（实测窗口内多出 5 条）。
    // 因此改用 6 小时前的整分钟作为确定性锚点，并先断言该窗口为空。
    let now = (micros() - TimeDelta::hours(6))
        .with_second(0)
        .unwrap()
        .with_nanosecond(0)
        .unwrap();
    let pre_count = alert_count_in(
        &db_url,
        now - TimeDelta::minutes(1),
        now + TimeDelta::minutes(1),
    )
    .await;
    assert_eq!(
        pre_count, 0,
        "断言窗口不干净：锚点前后 1 分钟已有 {pre_count} 条告警，无法做精确计数"
    );
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let mut events = Vec::new();
    for (index, action) in ["start", "exit"].into_iter().enumerate() {
        let mut event = UnifiedEvent::new(
            device,
            EventType::Process,
            now + TimeDelta::microseconds(index as i64),
            TEST_SOURCE,
            Severity::Info,
            json!({
                "action": action,
                "pid": 4242,
                "parent_pid": 4,
                "process_name": "cmd.exe",
                "image_path": "C:\\Windows\\System32\\cmd.exe",
                "command_line": "cmd.exe /c secret-token-must-not-leak",
                "completeness": ["command_line"]
            }),
        );
        event.process_instance_id = Some(instance);
        events.push(event);
    }
    let ids: Vec<String> = events.iter().map(|e| e.event_id.to_string()).collect();
    BatchWriter::new(Default::default())
        .unwrap()
        .write_batch(&db, &events)
        .await
        .unwrap();

    let start = (now - TimeDelta::minutes(1)).to_rfc3339();
    let end = (now + TimeDelta::minutes(1)).to_rfc3339();
    let path = format!(
        "/api/v1/processes?start={}&end={}&pid=4242",
        url_encode(&start),
        url_encode(&end)
    );
    let router = build_router(state(Some(db.clone()), Role::Administrator));
    let (status, body) = get(&router, &path, true, TOKEN).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "same instance must aggregate to one row: {body}");
    assert_eq!(items[0]["instance_id"], instance.as_uuid().to_string());
    assert_eq!(items[0]["event_count"], 2);
    assert_eq!(items[0]["status"], "exited");
    assert_eq!(items[0]["command_line_available"], false);
    assert!(
        !serde_json::to_string(&body).unwrap().contains("secret-token"),
        "command line must never leak"
    );

    // 详情时间线含 start + exit 两条。
    let detail_path = format!(
        "/api/v1/processes/{}?start={}&end={}",
        instance.as_uuid(),
        url_encode(&start),
        url_encode(&end)
    );
    let (status, detail) = get(&router, &detail_path, true, TOKEN).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["timeline"].as_array().unwrap().len(), 2);
    cleanup(&db_url, &ids).await;
    db.close().await;
}

/// 真实 MySQL：网络事件列表字段来自真实 payload，不泄漏字节计数。
#[tokio::test]
async fn mysql_network_events_use_real_payload() {
    let Some((db, db_url)) = database().await else {
        eprintln!("SKIP: database url not set");
        return;
    };
    // 真实库持续产生告警（detection.engine / m9-summary），以 now 为锚点的
    // 2 分钟窗口会被线上告警污染，使精确计数断言随机失败（实测窗口内多出 5 条）。
    // 因此改用 6 小时前的整分钟作为确定性锚点，并先断言该窗口为空。
    let now = (micros() - TimeDelta::hours(6))
        .with_second(0)
        .unwrap()
        .with_nanosecond(0)
        .unwrap();
    let pre_count = alert_count_in(
        &db_url,
        now - TimeDelta::minutes(1),
        now + TimeDelta::minutes(1),
    )
    .await;
    assert_eq!(
        pre_count, 0,
        "断言窗口不干净：锚点前后 1 分钟已有 {pre_count} 条告警，无法做精确计数"
    );
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let mut event = UnifiedEvent::new(
        device,
        EventType::Network,
        now,
        TEST_SOURCE,
        Severity::Info,
        json!({
            "protocol": "tcp",
            "local_addr": "10.0.0.5",
            "local_port": 50000,
            "remote_addr": "198.51.100.7",
            "remote_port": 443,
            "direction": "outbound",
            "state": "connect",
            "bytes_sent": 123456,
            "bytes_recv": 654321,
            "pid": 4242,
            "completeness": []
        }),
    );
    event.process_instance_id = Some(instance);
    let ids = vec![event.event_id.to_string()];
    BatchWriter::new(Default::default())
        .unwrap()
        .write_batch(&db, &[event])
        .await
        .unwrap();

    let start = (now - TimeDelta::minutes(1)).to_rfc3339();
    let end = (now + TimeDelta::minutes(1)).to_rfc3339();
    let path = format!(
        "/api/v1/network/events?start={}&end={}&remote_address=198.51.100.7",
        url_encode(&start),
        url_encode(&end)
    );
    let router = build_router(state(Some(db.clone()), Role::Administrator));
    let (status, body) = get(&router, &path, true, TOKEN).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{body}");
    assert_eq!(items[0]["protocol"], "tcp");
    assert_eq!(items[0]["remote_addr"], "198.51.100.7");
    assert_eq!(items[0]["remote_port"], 443);
    assert_eq!(items[0]["pid"], 4242);
    assert!(items[0].get("bytes_sent").is_none(), "bytes must not be exposed");
    assert!(items[0].get("bytes_recv").is_none(), "bytes must not be exposed");

    let stats_path = format!(
        "/api/v1/network/stats?from={}&to={}",
        url_encode(&start),
        url_encode(&end)
    );
    let (status, stats) = get(&router, &stats_path, true, TOKEN).await;
    assert_eq!(status, StatusCode::OK, "{stats}");
    assert!(stats["total"].as_i64().unwrap() >= 1, "{stats}");
    cleanup(&db_url, &ids).await;
    db.close().await;
}

/// 真实 MySQL：DNS 四态透传，空应答不得解释为成功。
#[tokio::test]
async fn mysql_dns_events_preserve_query_status() {
    let Some((db, db_url)) = database().await else {
        eprintln!("SKIP: database url not set");
        return;
    };
    let now = micros();
    let device = DeviceId::new();
    let mut events = Vec::new();
    for (status, answers) in [("timeout", json!([])), ("success", json!(["203.0.113.9"]))] {
        let mut event = UnifiedEvent::new(
            device,
            EventType::Dns,
            now,
            TEST_SOURCE,
            Severity::Info,
            json!({
                "query_name": "a.example.com",
                "query_type": "A",
                "query_status": status,
                "response_code": 0,
                "duration_ms": 3,
                "answer_ips": answers,
                "pid": 4242,
                "completeness": []
            }),
        );
        event.process_instance_id = Some(InstanceId::new());
        events.push(event);
    }
    let ids: Vec<String> = events.iter().map(|e| e.event_id.to_string()).collect();
    BatchWriter::new(Default::default())
        .unwrap()
        .write_batch(&db, &events)
        .await
        .unwrap();

    let start = (now - TimeDelta::minutes(1)).to_rfc3339();
    let end = (now + TimeDelta::minutes(1)).to_rfc3339();
    let path = format!(
        "/api/v1/dns/events?start={}&end={}&dns_query_name=a.example.com",
        url_encode(&start),
        url_encode(&end)
    );
    let router = build_router(state(Some(db.clone()), Role::Administrator));
    let (status, body) = get(&router, &path, true, TOKEN).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{body}");
    let timeout = items
        .iter()
        .find(|v| v["query_status"] == "timeout")
        .expect("timeout event");
    assert_eq!(timeout["has_response"], false);
    assert_eq!(timeout["answer_ips"], json!([]));
    let success = items
        .iter()
        .find(|v| v["query_status"] == "success")
        .expect("success event");
    assert_eq!(success["has_response"], true);
    cleanup(&db_url, &ids).await;
    db.close().await;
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

fn url_encode(value: &str) -> String {
    value.bytes().map(|byte| format!("%{byte:02X}")).collect()
}
