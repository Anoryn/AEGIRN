//! P1.1 谱系时间线（`entity=correlation`）的**只读**真实库 / 真实 HTTP 验证。
//!
//! 约束：
//! - 全程只执行 `SELECT` 与 `GET`：不写入、不删除、不建表、不跑迁移、不启动采集器。
//! - 通过 `build_router` 在进程内挂载真实路由，因此是真实 API 行为（中间件、参数解析、
//!   DTO 序列化、游标分页全都在链路上），但不是"启动 Windows 服务"式验证。
//! - 未设置 `AEGIRN_DATABASE_URL` 时打印 SKIP 并返回（不伪装通过）。
//!
//! 覆盖：谱系隔离、无 `correlation_id` 事件排除、`limit`/排序/游标连续性、
//! `types` 过滤、空谱系、非法参数 400，以及 `entity=process` / `entity=alert`
//! 旧路径未回归。

use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::Value;
use sqlx::mysql::MySqlPool;
use sqlx::Row;
use tower::ServiceExt;
use aegirn_app_api::routes::build_router;
use aegirn_app_api::state::AppState;
use aegirn_auth::{Role, TokenVerifier};
use aegirn_diagnostics::HealthAggregator;
use aegirn_storage::Database;

const TOKEN: &str = "p11-readonly-token";
/// 与 `CORRELATION_TIMELINE_TYPES` 保持一致的 SQL 字面量（仅用于期望值计算）。
const TYPES_SQL: &str = "'process','file','network','dns','alert'";
const API_LIMIT: usize = 100;

fn router(db: Database) -> axum::Router {
    let state = AppState::new(
        TokenVerifier::from_token(TOKEN),
        Arc::new(HealthAggregator::new()),
        Some(db),
        Role::Administrator,
        Duration::from_secs(10),
    );
    build_router(state)
}

async fn get(router: &axum::Router, uri: &str) -> (StatusCode, Value) {
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(uri)
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn items(body: &Value) -> &Vec<Value> {
    body["timeline"]["items"].as_array().expect("items array")
}

fn ids(body: &Value) -> Vec<String> {
    items(body)
        .iter()
        .map(|item| item["event_id"].as_str().unwrap().to_string())
        .collect()
}

fn rfc3339(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

fn timeline_uri(entity: &str, entity_id: &str, start: DateTime<Utc>, end: DateTime<Utc>) -> String {
    format!(
        "/api/v1/correlation/timeline?entity={entity}&entity_id={entity_id}\
         &start={}&end={}&limit={API_LIMIT}",
        rfc3339(start),
        rfc3339(end)
    )
}

/// 取若干**真实**谱系标识：以 `event_type='process'` 走 `idx_type_time`，避免全表扫描。
async fn discover_lineages(pool: &MySqlPool) -> Vec<String> {
    let rows = sqlx::query(
        "SELECT DISTINCT correlation_id FROM security_event \
         WHERE event_type = 'process' AND correlation_id IS NOT NULL \
           AND event_time >= ? ORDER BY correlation_id LIMIT 3",
    )
    .bind(Utc::now() - TimeDelta::days(2))
    .fetch_all(pool)
    .await
    .expect("discover lineages");
    rows.into_iter()
        .filter_map(|row| row.try_get::<Option<String>, _>(0).ok().flatten())
        .collect()
}

struct Lineage {
    first: DateTime<Utc>,
    last: DateTime<Utc>,
}

async fn lineage_bounds(pool: &MySqlPool, id: &str) -> Option<Lineage> {
    let row = sqlx::query(
        "SELECT COUNT(*) AS c, MIN(event_time) AS lo, MAX(event_time) AS hi \
         FROM security_event WHERE correlation_id = ?",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("lineage bounds");
    let count: i64 = row.try_get("c").unwrap();
    if count == 0 {
        return None;
    }
    Some(Lineage {
        first: row.try_get("lo").unwrap(),
        last: row.try_get("hi").unwrap(),
    })
}

/// 期望结果：按实现相同的排序取前 `limit` 条（含微秒对齐的窗口）。
async fn expected_ids(
    pool: &MySqlPool,
    id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    limit: usize,
) -> Vec<String> {
    let sql = format!(
        "SELECT event_id FROM security_event \
         WHERE correlation_id = ? AND event_type IN ({TYPES_SQL}) \
           AND event_time >= ? AND event_time < ? \
         ORDER BY event_time DESC, event_id DESC LIMIT ?"
    );
    sqlx::query(&sql)
        .bind(id)
        .bind(start)
        .bind(end)
        .bind(i64::try_from(limit).unwrap())
        .fetch_all(pool)
        .await
        .expect("expected ids")
        .into_iter()
        .map(|row| row.get::<String, _>(0))
        .collect()
}

#[tokio::test]
async fn correlation_timeline_readonly_real_api() {
    let Ok(url) = std::env::var("AEGIRN_DATABASE_URL") else {
        eprintln!("SKIP: AEGIRN_DATABASE_URL not set");
        return;
    };
    let pool = MySqlPool::connect(&url).await.expect("connect pool");
    let db = Database::connect(&url, 4, Duration::from_secs(5))
        .await
        .expect("connect db");
    let router = router(db);

    let lineages = discover_lineages(&pool).await;
    if lineages.is_empty() {
        eprintln!("SKIP: 最近 2 天没有带 correlation_id 的进程事件");
        return;
    }

    // ---- 1. 谱系隔离 + 排序 + limit + 游标连续性 ----
    let mut compared = 0usize;
    for id in &lineages {
        let Some(lineage) = lineage_bounds(&pool, id).await else {
            continue;
        };
        // 取谱系起始后 5 秒的窗口，保证行数可控且排序有区分度。
        let start = lineage.first;
        let end = (lineage.first + TimeDelta::seconds(5)).min(lineage.last + TimeDelta::seconds(1));
        let (status, body) = get(&router, &timeline_uri("correlation", id, start, end)).await;
        assert_eq!(status, StatusCode::OK, "lineage {id}");
        let first_page = items(&body);
        assert!(
            first_page.len() <= API_LIMIT,
            "limit must be honoured: {}",
            first_page.len()
        );
        for item in first_page {
            assert_eq!(
                item["correlation_id"].as_str(),
                Some(id.as_str()),
                "谱系隔离被破坏"
            );
            assert_eq!(item["evidence"]["level"].as_str(), Some("exact"));
            assert_eq!(item["evidence"]["conclusive"].as_bool(), Some(true));
        }
        let got = ids(&body);
        let expected = expected_ids(&pool, id, start, end, API_LIMIT).await;
        assert_eq!(got, expected, "排序/过滤与真实数据不一致: {id}");

        // 分页：用游标取第二页，必须与期望的第二段一致且无重叠。
        if first_page.len() == API_LIMIT {
            if let Some(cursor) = body["timeline"]["next_cursor"].as_str() {
                let uri = format!(
                    "{}&after={}",
                    timeline_uri("correlation", id, start, end),
                    urlencode(cursor)
                );
                let (status2, body2) = get(&router, &uri).await;
                assert_eq!(status2, StatusCode::OK);
                let second = ids(&body2);
                let expected_second = expected_ids(&pool, id, start, end, API_LIMIT * 2).await;
                let expected_second: Vec<String> = expected_second
                    .into_iter()
                    .filter(|event| !got.contains(event))
                    .take(API_LIMIT)
                    .collect();
                assert_eq!(second, expected_second, "第二页不连续: {id}");
                assert!(
                    second.iter().all(|event| !got.contains(event)),
                    "分页出现重叠: {id}"
                );
            }
        }

        // 返回的事件中不得包含任何 correlation_id 为 NULL 或他人的行。
        if !got.is_empty() {
            let sql = format!(
                "SELECT COUNT(*) FROM security_event WHERE event_id IN ({}) \
                 AND (correlation_id IS NULL OR correlation_id <> ?)",
                placeholders(got.len())
            );
            let mut query = sqlx::query(&sql);
            for event in &got {
                query = query.bind(event);
            }
            let row = query.bind(id).fetch_one(&pool).await.expect("exclusion check");
            let leaked: i64 = row.get(0);
            assert_eq!(leaked, 0, "无关联/他人事件被纳入谱系: {id}");
        }
        compared += 1;
    }
    assert!(compared > 0, "没有可比对的谱系");
    eprintln!("verified lineages: {compared}");

    // ---- 2. types 过滤 ----
    let id = lineages[0].clone();
    let Some(lineage) = lineage_bounds(&pool, &id).await else {
        return;
    };
    let (start, end) = (lineage.first, lineage.last + TimeDelta::seconds(1));
    let file_uri = format!(
        "{}&types=file",
        timeline_uri("correlation", &id, start, end)
    );
    let (status, body) = get(&router, &file_uri).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        items(&body)
            .iter()
            .all(|item| item["event_type"] == "file"),
        "types=file 混入其他类型"
    );

    let dns_net_uri = format!(
        "{}&types=network,dns",
        timeline_uri("correlation", &id, start, end)
    );
    let (status, body) = get(&router, &dns_net_uri).await;
    assert_eq!(status, StatusCode::OK);
    let typed = items(&body);
    assert!(
        typed
            .iter()
            .all(|item| ["network", "dns"].contains(&item["event_type"].as_str().unwrap())),
        "types=network,dns 混入其他类型"
    );
    // 与真实数据对账：库里没有这两类带谱系的行时，结果必须为空（而不是回退成全量）。
    let row = sqlx::query(&format!(
        "SELECT COUNT(*) FROM security_event WHERE correlation_id = ? \
         AND event_type IN ('network','dns') AND event_time >= ? AND event_time < ?"
    ))
    .bind(&id)
    .bind(start)
    .bind(end)
    .fetch_one(&pool)
    .await
    .expect("count typed");
    let in_db: i64 = row.get(0);
    assert_eq!(
        i64::try_from(typed.len()).unwrap(),
        in_db,
        "types=network,dns 与真实库数量不一致"
    );
    eprintln!("types=file/network,dns verified on lineage {id} (db network+dns rows={in_db})");

    // alert 类型正向覆盖：取一条**真实**带告警的谱系，确认 alert 能被查出。
    let alert_lineage: Option<String> = sqlx::query(
        "SELECT correlation_id FROM security_event WHERE event_type = 'alert' \
         AND correlation_id IS NOT NULL AND event_time >= ? LIMIT 1",
    )
    .bind(Utc::now() - TimeDelta::days(2))
    .fetch_optional(&pool)
    .await
    .expect("alert lineage")
    .and_then(|row| row.try_get::<Option<String>, _>(0).ok().flatten());
    if let Some(alert_lineage) = alert_lineage {
        let Some(bounds) = lineage_bounds(&pool, &alert_lineage).await else {
            return;
        };
        let uri = format!(
            "{}&types=alert",
            timeline_uri(
                "correlation",
                &alert_lineage,
                bounds.first,
                bounds.last + TimeDelta::seconds(1)
            )
        );
        let (status, body) = get(&router, &uri).await;
        assert_eq!(status, StatusCode::OK);
        let alerts = items(&body);
        assert!(!alerts.is_empty(), "alert 类型未被谱系查询覆盖");
        assert!(alerts.iter().all(|item| item["event_type"] == "alert"));
        eprintln!("types=alert verified on lineage {alert_lineage} ({} rows)", alerts.len());
    }

    // ---- 3. 空谱系 ----
    let missing = uuid::Uuid::new_v4().to_string();
    let (status, body) = get(&router, &timeline_uri("correlation", &missing, start, end)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(items(&body).is_empty());
    assert!(body["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|gap| gap["code"] == "empty_timeline"));

    // ---- 4. 非法参数 ----
    for uri in [
        "/api/v1/correlation/timeline?entity=correlation&entity_id=".to_string(),
        "/api/v1/correlation/timeline?entity=correlation".to_string(),
        "/api/v1/correlation/timeline?entity=correlation&entity_id=not-a-uuid".to_string(),
        format!("/api/v1/correlation/timeline?entity=correlation&entity_id={id}&types=system"),
        format!(
            "/api/v1/correlation/timeline?entity=correlation&entity_id={id}&types=process,process"
        ),
        format!("/api/v1/correlation/timeline?entity=correlation&entity_id={id}&types="),
        format!("/api/v1/correlation/timeline?entity=correlation&entity_id={id}&limit=101"),
        format!("/api/v1/correlation/timeline?entity=alert&entity_id={id}&types=dns"),
    ] {
        let (status, _) = get(&router, &uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
    }

    // ---- 5. 旧端点未回归（entity=process / entity=alert）----
    let now = Utc::now();
    let window_start = now - TimeDelta::hours(24);
    let instance: Option<String> = sqlx::query(
        "SELECT process_instance_id FROM security_event \
         WHERE event_type = 'process' AND process_instance_id IS NOT NULL \
           AND event_time >= ? LIMIT 1",
    )
    .bind(window_start)
    .fetch_optional(&pool)
    .await
    .expect("instance id")
    .and_then(|row| row.try_get::<Option<String>, _>(0).ok().flatten());
    match instance {
        Some(instance) => {
            let uri = timeline_uri("process", &instance, window_start, now);
            let (status, body) = get(&router, &uri).await;
            assert!(
                status == StatusCode::OK || status == StatusCode::NOT_FOUND,
                "instance timeline regressed: {status}"
            );
            if status == StatusCode::OK {
                assert_eq!(body["entity"]["type"], "process_instance");
                assert!(items(&body)
                    .iter()
                    .all(|item| item["event_type"] != "audit"));
                eprintln!(
                    "entity=process regression ok: 200 with {} rows (instance {instance})",
                    items(&body).len()
                );
            } else {
                eprintln!("entity=process regression ok: 404 (facts missing) {instance}");
            }
        }
        None => eprintln!("SKIP: 24h 内没有带实例标识的进程事件，instance 端点未复测"),
    }

    let alert: Option<String> = sqlx::query(
        "SELECT event_id FROM security_event WHERE event_type = 'alert' \
         AND event_time >= ? LIMIT 1",
    )
    .bind(window_start)
    .fetch_optional(&pool)
    .await
    .expect("alert id")
    .and_then(|row| row.try_get::<Option<String>, _>(0).ok().flatten());
    match alert {
        Some(alert) => {
            let uri = timeline_uri("alert", &alert, window_start, now);
            let (status, body) = get(&router, &uri).await;
            assert_eq!(status, StatusCode::OK, "alert timeline regressed");
            assert_eq!(body["entity"]["type"], "alert");
            assert!(!items(&body).is_empty(), "alert timeline lost its own row");
            eprintln!(
                "entity=alert regression ok: 200 with {} rows (alert {alert})",
                items(&body).len()
            );
        }
        None => eprintln!("SKIP: 24h 内没有告警事件，alert 端点未复测"),
    }
}

fn placeholders(count: usize) -> String {
    std::iter::repeat_n("?", count).collect::<Vec<_>>().join(",")
}

/// 游标里的 `+`、`:` 等字符必须编码，否则服务端解析失败。
fn urlencode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}
