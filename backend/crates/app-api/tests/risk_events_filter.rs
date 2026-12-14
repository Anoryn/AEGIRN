//! 阶段 4 / M5-H-A：风险事件过滤下推的集成测试。
//!
//! 覆盖：
//! - `rule_id` / `severity(level)` / `process_instance_id` / 时间窗 / keyset 下推；
//! - `ip` / `domain` 在 payload 字符串叶子（`target_ips`、`sample_domains` 等）上的命中；
//! - 与下推前应用层过滤（本文件内保留参考实现）结果一致；
//! - SQL 注入字符串作为绑定参数处理，不改变结果、不产生 SQL 错误；
//! - `EXPLAIN` 证明查询命中 `idx_type_time`，不出现全表扫描（`type != ALL`）。
//!
//! 真实 MySQL 用例通过 `AEGIRN_M9_DATABASE_URL` 启用，未设置时如实 SKIP；
//! 所有用例均为确定性短查询，单项远小于 15 秒，并在结束时按精确 `event_id` 自清理。

use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use chrono::{DateTime, TimeDelta, Timelike, Utc};
use serde_json::{json, Value};
use tower::ServiceExt;
use aegirn_app_api::routes::build_router;
use aegirn_app_api::state::AppState;
use aegirn_app_common::{DeviceId, InstanceId};
use aegirn_auth::{Role, TokenVerifier};
use aegirn_diagnostics::HealthAggregator;
use aegirn_event_model::{EventType, RiskEventPayload, Severity, UnifiedEvent};
use aegirn_storage::repositories::{EventOrder, RiskEventFilter, RiskEventRepository};
use aegirn_storage::{run_migrations, BatchWriter, Database};

const TOKEN: &str = "risk-events-filter-token";
/// 本测试专用的 fixture 来源标记：仅用于清理上一次中断运行遗留的行，
/// 不会匹配任何真实采集源或其它测试的数据。
const TEST_SOURCE: &str = "m5h.risk.events.filter.test";

fn state(db: Database) -> AppState {
    AppState::new(
        TokenVerifier::from_token(TOKEN),
        Arc::new(HealthAggregator::new()),
        Some(db),
        Role::Administrator,
        Duration::from_secs(5),
    )
}

async fn get(router: &axum::Router, path: &str) -> (StatusCode, Value) {
    let request = Request::builder()
        .uri(path)
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(Body::empty())
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn micros(time: DateTime<Utc>) -> DateTime<Utc> {
    time.with_nanosecond(time.nanosecond() / 1000 * 1000)
        .unwrap()
}

fn url_encode(value: &str) -> String {
    value.bytes().map(|byte| format!("%{byte:02X}")).collect()
}

fn risk_payload(
    rule: &str,
    level: &str,
    _process: InstanceId,
    ip: &str,
    domains: &[&str],
    domain_key: &str,
) -> RiskEventPayload {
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
            (domain_key): domains,
        }),
        source_event_ids: vec![UnifiedEvent::new(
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

fn severity_of(level: &str) -> Severity {
    match level {
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        other => panic!("unexpected level {other}"),
    }
}

/// 下推前的应用层匹配口径（参考实现，逐字复刻旧 `json_contains` / `matches_payload`）。
fn json_contains(value: &Value, needle: &str, domain: bool) -> bool {
    let needle = needle.trim_end_matches('.');
    let lowered = needle.to_ascii_lowercase();
    let suffix = format!(".{lowered}");
    match value {
        Value::String(text) => {
            let text = text.trim_end_matches('.');
            if domain {
                text.eq_ignore_ascii_case(needle) || text.to_ascii_lowercase().ends_with(&suffix)
            } else {
                text.eq_ignore_ascii_case(needle)
            }
        }
        Value::Array(items) => items.iter().any(|item| json_contains(item, needle, domain)),
        Value::Object(fields) => fields
            .values()
            .any(|item| json_contains(item, needle, domain)),
        _ => false,
    }
}

fn reference_matches(
    payload: &RiskEventPayload,
    level: Option<&str>,
    rule_id: Option<&str>,
    ip: Option<&str>,
    domain: Option<&str>,
) -> bool {
    if let Some(level) = level {
        if !payload.risk_level.eq_ignore_ascii_case(level) {
            return false;
        }
    }
    if let Some(rule_id) = rule_id {
        if payload.rule_id != rule_id {
            return false;
        }
    }
    let full = serde_json::to_value(payload).unwrap_or(Value::Null);
    if let Some(ip) = ip {
        if !json_contains(&full, ip, false) {
            return false;
        }
    }
    if let Some(domain) = domain {
        if !json_contains(&full, domain, true) {
            return false;
        }
    }
    true
}

#[derive(Clone)]
struct Fixture {
    id: String,
    time: DateTime<Utc>,
    process: InstanceId,
    payload: RiskEventPayload,
}

fn expected_ids(
    fixtures: &[Fixture],
    process: Option<InstanceId>,
    level: Option<&str>,
    rule_id: Option<&str>,
    ip: Option<&str>,
    domain: Option<&str>,
) -> Vec<String> {
    let mut rows: Vec<&Fixture> = fixtures
        .iter()
        .filter(|fixture| process.is_none_or(|process| fixture.process == process))
        .filter(|fixture| reference_matches(&fixture.payload, level, rule_id, ip, domain))
        .collect();
    rows.sort_by(|left, right| {
        right
            .time
            .cmp(&left.time)
            .then_with(|| right.id.cmp(&left.id))
    });
    rows.into_iter().map(|fixture| fixture.id.clone()).collect()
}

async fn cleanup(url: &str, ids: &[String]) {
    let cleanup = sqlx::mysql::MySqlPool::connect(url)
        .await
        .expect("cleanup connection");
    for id in ids {
        sqlx::query("DELETE FROM security_event WHERE event_id = ?")
            .bind(id)
            .execute(&cleanup)
            .await
            .expect("cleanup fixture row");
    }
    let placeholders = std::iter::repeat("?")
        .take(ids.len())
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!("SELECT COUNT(*) FROM security_event WHERE event_id IN ({placeholders})");
    let mut query = sqlx::query_scalar::<_, i64>(&sql);
    for id in ids {
        query = query.bind(id);
    }
    let remaining: i64 = query.fetch_one(&cleanup).await.expect("verify cleanup");
    assert_eq!(remaining, 0, "all fixture rows must be removed after test");
    cleanup.close().await;
}

/// 超时限制说明：真实 MySQL；连接超时 5 秒、查询内部上限 2 秒，fixture 7 行、
/// 全部为确定性短查询与一次 EXPLAIN，实测 < 1 秒，远小于 15 秒。未设置
/// `AEGIRN_M9_DATABASE_URL` 时立即 SKIP。
#[tokio::test]
async fn mysql_pushdown_filters_match_old_application_logic() {
    let Ok(url) = std::env::var("AEGIRN_M9_DATABASE_URL") else {
        eprintln!("SKIP: AEGIRN_M9_DATABASE_URL not set");
        return;
    };
    let db = Database::connect(&url, 4, Duration::from_secs(5))
        .await
        .expect("database connection");
    run_migrations(&db).await.expect("migrations");
    // 清理上一次中断运行遗留的本测试专属行（source 唯一 + 最近 15 分钟时间窗，
    // 命中 event_time 索引，避免无索引的 source 全表扫描）。
    let stale = sqlx::mysql::MySqlPool::connect(&url)
        .await
        .expect("stale cleanup connection");
    sqlx::query("DELETE FROM security_event WHERE source = ? AND event_time >= ?")
        .bind(TEST_SOURCE)
        .bind(micros(Utc::now()) - TimeDelta::minutes(15))
        .execute(&stale)
        .await
        .expect("clean stale fixtures");
    stale.close().await;

    let base = micros(Utc::now());
    let device = DeviceId::new();
    let process_a = InstanceId::new();
    let process_b = InstanceId::new();

    // 4 条风险 alert（真实规则可能使用的 evidence 键：target_ips / sample_domains）。
    let mut fixtures = vec![
        Fixture {
            id: String::new(),
            time: base,
            process: process_a,
            payload: risk_payload(
                "dns.abnormal_query.v1",
                "low",
                process_a,
                "203.0.113.9",
                &["a.example.com"],
                "domains",
            ),
        },
        Fixture {
            id: String::new(),
            time: base + TimeDelta::seconds(1),
            process: process_a,
            payload: risk_payload(
                "dns.abnormal_query.v1",
                "medium",
                process_a,
                "203.0.113.10",
                &["x.a.example.com"],
                "sample_domains",
            ),
        },
        Fixture {
            id: String::new(),
            time: base + TimeDelta::seconds(2),
            process: process_b,
            payload: risk_payload(
                "net.high_conn_rate.v1",
                "high",
                process_b,
                "198.51.100.7",
                &["c.example.com"],
                "domains",
            ),
        },
        Fixture {
            id: String::new(),
            time: base + TimeDelta::seconds(3),
            process: process_b,
            payload: risk_payload(
                "net.high_conn_rate.v1",
                "critical",
                process_b,
                "198.51.100.7",
                &["unrelated.example.org"],
                "domains",
            ),
        },
    ];

    let mut events = Vec::new();
    for fixture in &mut fixtures {
        let mut event = UnifiedEvent::new(
            device,
            EventType::Alert,
            fixture.time,
            TEST_SOURCE,
            severity_of(&fixture.payload.risk_level),
            serde_json::to_value(&fixture.payload).unwrap(),
        );
        event.process_instance_id = Some(fixture.process);
        fixture.id = event.event_id.to_string();
        events.push(event);
    }
    // 非 alert 噪声：即使 IP / 域名相同也必须被 event_type='alert' 排除。
    events.push(UnifiedEvent::new(
        device,
        EventType::Network,
        base + TimeDelta::seconds(4),
        TEST_SOURCE,
        Severity::Info,
        json!({"remote_addr": "203.0.113.9", "query_name": "a.example.com"}),
    ));
    // 非风险载荷的旧 alert：必须按“载荷不可用”跳过。
    events.push(UnifiedEvent::new(
        device,
        EventType::Alert,
        base + TimeDelta::seconds(5),
        TEST_SOURCE,
        Severity::Low,
        json!({"title": "legacy alert"}),
    ));
    // 字面量注入形态的 rule_id（无空白，能通过可打印校验）：用于证明参数绑定。
    let literal_payload = risk_payload(
        "'OR'1'='1",
        "low",
        process_a,
        "203.0.113.9",
        &["a.example.com"],
        "domains",
    );
    let mut literal = UnifiedEvent::new(
        device,
        EventType::Alert,
        base + TimeDelta::seconds(6),
        TEST_SOURCE,
        Severity::Low,
        serde_json::to_value(&literal_payload).unwrap(),
    );
    literal.process_instance_id = Some(process_a);
    let literal_id = literal.event_id.to_string();
    fixtures.push(Fixture {
        id: literal_id.clone(),
        time: literal.event_time,
        process: process_a,
        payload: literal_payload,
    });
    events.push(literal);

    BatchWriter::new(Default::default())
        .unwrap()
        .write_batch(&db, &events)
        .await
        .expect("write fixtures");

    let all_ids: Vec<String> = events
        .iter()
        .map(|event| event.event_id.to_string())
        .collect();
    let router = build_router(state(db.clone()));
    let from = url_encode(&(base - TimeDelta::minutes(1)).to_rfc3339());
    let to = url_encode(&(base + TimeDelta::minutes(1)).to_rfc3339());
    let window = format!("from={from}&to={to}");
    let path = |extra: &str| format!("/api/v1/risk-events?{window}{extra}");
    let extra = |process: Option<InstanceId>,
                 level: Option<&str>,
                 rule: Option<&str>,
                 ip: Option<&str>,
                 domain: Option<&str>| {
        let mut query = String::from("&limit=100");
        if let Some(rule) = rule {
            query.push_str(&format!("&rule_id={}", url_encode(rule)));
        }
        if let Some(level) = level {
            query.push_str(&format!("&level={level}"));
        }
        if let Some(ip) = ip {
            query.push_str(&format!("&ip={}", url_encode(ip)));
        }
        if let Some(domain) = domain {
            query.push_str(&format!("&domain={}", url_encode(domain)));
        }
        if let Some(process) = process {
            query.push_str(&format!("&process_instance_id={process}"));
        }
        query
    };

    // 1) 结果与旧应用层过滤逐项一致（无过滤 / rule / level / process / ip / domain / 组合）。
    let cases: Vec<(
        Option<InstanceId>,
        Option<&str>,
        Option<&str>,
        Option<&str>,
        Option<&str>,
    )> = vec![
        (None, None, None, None, None),
        (None, None, Some("dns.abnormal_query.v1"), None, None),
        (None, Some("high"), None, None, None),
        (None, Some("low"), None, None, None),
        (Some(process_a), None, None, None, None),
        (Some(process_b), None, None, None, None),
        (None, None, None, Some("203.0.113.9"), None),
        (None, None, None, Some("198.51.100.7"), None),
        (None, None, None, None, Some("example.com")),
        (None, None, None, None, Some("EXAMPLE.com.")),
        (None, None, None, None, Some("a.example.com")),
        (
            None,
            Some("low"),
            Some("dns.abnormal_query.v1"),
            Some("203.0.113.9"),
            Some("example.com"),
        ),
    ];
    for (process, level, rule, ip, domain) in cases {
        let query = extra(process, level, rule, ip, domain);
        let (status, body) = get(&router, &path(&query)).await;
        assert_eq!(status, StatusCode::OK, "{query}: {body}");
        let actual: Vec<String> = body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["event_id"].as_str().unwrap().to_string())
            .collect();
        let expected = expected_ids(&fixtures, process, level, rule, ip, domain);
        assert_eq!(actual, expected, "filter mismatch for {query}");
    }

    // 2) keyset 分页：limit=2 连续三页覆盖全部 5 条可解析 alert，且不含噪声 / 旧载荷。
    let mut cursor: Option<String> = None;
    let mut paged = Vec::new();
    for page in 0..3 {
        let mut extra = "&limit=2".to_string();
        if let Some(cursor) = &cursor {
            extra.push_str(&format!("&after={}", url_encode(cursor)));
        }
        let (status, body) = get(&router, &path(&extra)).await;
        assert_eq!(status, StatusCode::OK, "page {page}: {body}");
        let items = body["items"].as_array().unwrap();
        assert!(!items.is_empty(), "page {page} must not be empty");
        for item in items {
            paged.push(item["event_id"].as_str().unwrap().to_string());
        }
        cursor = body["next_cursor"].as_str().map(str::to_string);
        if page < 2 {
            assert!(cursor.is_some(), "page {page} must advertise another page");
        }
    }
    assert!(cursor.is_none(), "last page must not advertise a cursor");
    let expected_all = expected_ids(&fixtures, None, None, None, None, None);
    assert_eq!(
        paged, expected_all,
        "keyset pages must cover every risk event"
    );
    assert_eq!(paged.len(), 5, "noise / legacy rows must never appear");

    // 3) 注入：字面量 rule_id 只命中被引号包裹的那一条，不放大为全部行。
    let injection = format!("&rule_id={}", url_encode("'OR'1'='1"));
    let (status, body) = get(&router, &path(&injection)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let items = body["items"].as_array().unwrap();
    assert_eq!(
        items.len(),
        1,
        "quote payload must be a bound literal: {body}"
    );
    assert_eq!(items[0]["event_id"], literal_id);

    // 带空白的经典注入串在参数校验阶段被拒（400），绝不进入 SQL。
    let spaced = format!("&rule_id={}", url_encode("' OR 1=1--"));
    let (status, body) = get(&router, &path(&spaced)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "E_INVALID_INPUT");

    // 4) 仓储层直接调用：SQL 只把输入当绑定参数，返回空集而非全部行。
    let storage_filter = RiskEventFilter {
        start: base - TimeDelta::minutes(1),
        end: base + TimeDelta::minutes(1),
        rule_id: Some("'OR'1'='1".to_string()),
        severity: None,
        process_instance_id: None,
        ip: None,
        domain: None,
        order: EventOrder::Desc,
        limit: 100,
        after: None,
    };
    let rows = RiskEventRepository::page(&db, &storage_filter)
        .await
        .expect("parameterized storage query");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].event_id, literal_id);

    cleanup(&url, &all_ids).await;
    db.close().await;
}

/// 超时限制说明：真实 MySQL；单次 EXPLAIN，实测 < 0.1 秒。
#[tokio::test]
async fn mysql_pushdown_plan_uses_type_time_index() {
    let Ok(url) = std::env::var("AEGIRN_M9_DATABASE_URL") else {
        eprintln!("SKIP: AEGIRN_M9_DATABASE_URL not set");
        return;
    };
    let db = Database::connect(&url, 2, Duration::from_secs(5))
        .await
        .expect("database connection");
    run_migrations(&db).await.expect("migrations");
    let now = micros(Utc::now());
    let start = (now - TimeDelta::minutes(1)).format("%Y-%m-%d %H:%M:%S%.6f");
    let end = (now + TimeDelta::minutes(1)).format("%Y-%m-%d %H:%M:%S%.6f");
    // 与 RiskEventRepository 生成的谓词形态一致：固定 alert + 时间窗 + rule_id +
    // 两个 JSON_SEARCH 粗筛 + keyset 排序。分别验证“无 severity”（应走 idx_type_time）
    // 与“带 severity”（优化器可能选择等价的 idx_severity_time）两种计划。
    let base_select = format!(
        "EXPLAIN SELECT event_id FROM security_event \
         WHERE event_type = 'alert' AND event_time >= '{start}' AND event_time < '{end}' \
         AND CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.rule_id')) AS BINARY) = CAST('net.high_conn_rate.v1' AS BINARY) \
         AND JSON_SEARCH(LOWER(CAST(payload AS CHAR CHARACTER SET utf8mb4)), 'one', '%203.0.113.9%') IS NOT NULL \
         AND JSON_SEARCH(LOWER(CAST(payload AS CHAR CHARACTER SET utf8mb4)), 'one', '%example.com%') IS NOT NULL"
    );
    let no_severity = format!("{base_select} ORDER BY event_time DESC, event_id DESC LIMIT 51");
    let with_severity = format!(
        "EXPLAIN SELECT event_id FROM security_event \
         WHERE event_type = 'alert' AND event_time >= '{start}' AND event_time < '{end}' \
         AND severity = 3 \
         AND CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.rule_id')) AS BINARY) = CAST('net.high_conn_rate.v1' AS BINARY) \
         AND JSON_SEARCH(LOWER(CAST(payload AS CHAR CHARACTER SET utf8mb4)), 'one', '%203.0.113.9%') IS NOT NULL \
         AND JSON_SEARCH(LOWER(CAST(payload AS CHAR CHARACTER SET utf8mb4)), 'one', '%example.com%') IS NOT NULL \
         ORDER BY event_time DESC, event_id DESC LIMIT 51"
    );
    let pool = sqlx::mysql::MySqlPool::connect(&url)
        .await
        .expect("explain connection");
    use sqlx::Row;
    for (label, sql, expected_key) in [
        ("no_severity", no_severity.as_str(), Some("idx_type_time")),
        ("with_severity", with_severity.as_str(), None),
    ] {
        let row = sqlx::query(sql)
            .fetch_one(&pool)
            .await
            .unwrap_or_else(|error| panic!("{label} explain failed: {error}"));
        let access: Option<String> = row.try_get(4).expect("type column");
        let key: Option<String> = row.try_get(6).expect("key column");
        let access = access.unwrap_or_default();
        let key = key.unwrap_or_default();
        assert_ne!(access, "ALL", "{label} must not full-scan, key={key}");
        assert!(
            matches!(
                key.as_str(),
                "idx_type_time" | "idx_severity_time" | "idx_event_time_id"
            ),
            "{label} must use a time-range index, access={access}, key={key}"
        );
        if let Some(expected) = expected_key {
            assert_eq!(key, expected, "{label}");
        }
    }
    pool.close().await;
    db.close().await;
}
