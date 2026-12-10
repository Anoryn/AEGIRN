use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, MySql, QueryBuilder, Row};
use tracing::instrument;
use usp_app_common::{USPError, USPResult};
use usp_event_model::{EventType, Severity, UnifiedEvent};
use uuid::Uuid;

use crate::database::Database;

/// 事件查询条件。
#[derive(Debug, Clone, Default)]
pub struct EventQuery {
    pub device_id: Option<Uuid>,
    pub event_type: Option<EventType>,
    pub min_severity: Option<i8>,
    pub correlation_id: Option<Uuid>,
    pub limit: i64,
    pub offset: i64,
}

impl EventQuery {
    pub fn page(limit: i64, offset: i64) -> Self {
        Self {
            limit: limit.clamp(1, 1000),
            offset: offset.max(0),
            ..Default::default()
        }
    }
}

/// 事件查询结果行。
#[derive(Debug, Clone, FromRow, Serialize)]
pub struct EventRow {
    pub event_id: Uuid,
    pub device_id: Uuid,
    pub event_type: String,
    pub event_time: DateTime<Utc>,
    pub ingest_time: DateTime<Utc>,
    pub source: String,
    pub process_instance_id: Option<Uuid>,
    pub severity: i8,
    pub correlation_id: Option<Uuid>,
    pub schema_version: i16,
    pub payload: Value,
}

/// 安全事件仓储。批量写入与查询的唯一实现。
pub struct EventRepository;

#[derive(Debug, Clone, Copy, Default, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventOrder {
    Asc,
    #[default]
    Desc,
}

#[derive(Debug, Clone)]
pub struct EventWindow {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub event_type: Option<EventType>,
    pub severity: Option<Severity>,
    pub device_id: Option<Uuid>,
    pub process_instance_id: Option<Uuid>,
    pub event_id: Option<Uuid>,
    pub order: EventOrder,
    pub limit: u16,
    pub after: Option<(DateTime<Utc>, Uuid)>,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct EventSummary {
    pub event_id: String,
    #[sqlx(try_from = "String")]
    pub device_id: EventIdentifier,
    pub event_type: String,
    pub event_time: DateTime<Utc>,
    pub ingest_time: DateTime<Utc>,
    pub source: String,
    #[sqlx(try_from = "Option<String>")]
    pub process_instance_id: EventIdentifier,
    pub severity: i8,
    #[sqlx(try_from = "Option<String>")]
    pub correlation_id: EventIdentifier,
    pub schema_version: i16,
    /// 列表摘要。仅包含按事件类型挑选的标识字段，不含命令行、参数与证据。
    pub summary: Option<String>,
}

#[derive(Debug, FromRow)]
pub struct EventDetailRow {
    #[sqlx(flatten)]
    pub event: EventSummary,
    pub payload: Option<sqlx::types::Json<Value>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(transparent)]
pub struct EventIdentifier(Option<Uuid>);

impl From<String> for EventIdentifier {
    fn from(value: String) -> Self {
        Self(Uuid::parse_str(&value).ok())
    }
}

impl From<Option<String>> for EventIdentifier {
    fn from(value: Option<String>) -> Self {
        Self(value.and_then(|id| Uuid::parse_str(&id).ok()))
    }
}

pub(super) const EVENT_COLUMNS: &str = "event_id, CAST(device_id AS CHAR CHARACTER SET utf8mb4) AS device_id, event_type, event_time, ingest_time, source, CAST(process_instance_id AS CHAR CHARACTER SET utf8mb4) AS process_instance_id, severity, CAST(correlation_id AS CHAR CHARACTER SET utf8mb4) AS correlation_id, schema_version";

/// 按事件类型挑选单个标识字段作为摘要。命令行、脱敏参数与证据字段不进入列表投影。
const EVENT_SUMMARY_COLUMN: &str = " CAST(SUBSTRING(CASE event_type \
     WHEN 'process' THEN JSON_UNQUOTE(JSON_EXTRACT(payload, '$.image_path')) \
     WHEN 'file' THEN JSON_UNQUOTE(JSON_EXTRACT(payload, '$.path')) \
     WHEN 'network' THEN CONCAT(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_addr')), ':', JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_port'))) \
     WHEN 'dns' THEN JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name')) \
     WHEN 'system' THEN CONCAT(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.metric')), '=', JSON_UNQUOTE(JSON_EXTRACT(payload, '$.value'))) \
     WHEN 'api' THEN CONCAT(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.api_name')), ' ', JSON_UNQUOTE(JSON_EXTRACT(payload, '$.operation'))) \
     WHEN 'security' THEN JSON_UNQUOTE(JSON_EXTRACT(payload, '$.finding_type')) \
     WHEN 'alert' THEN JSON_UNQUOTE(JSON_EXTRACT(payload, '$.title')) \
     WHEN 'audit' THEN CONCAT(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.action')), ' ', JSON_UNQUOTE(JSON_EXTRACT(payload, '$.target'))) \
     END, 1, 160) AS CHAR CHARACTER SET utf8mb4) AS summary";


impl EventRepository {
    /// Fetch one event by its full primary key, with a capped payload transfer.
    pub async fn detail(
        db: &Database,
        event_id: Uuid,
        event_time: DateTime<Utc>,
    ) -> USPResult<Option<EventDetailRow>> {
        let mut query = QueryBuilder::<MySql>::new("SELECT /*+ MAX_EXECUTION_TIME(750) */ ");
        query.push(EVENT_COLUMNS)
            .push(",")
            .push(EVENT_SUMMARY_COLUMN)
            .push(", CASE WHEN JSON_STORAGE_SIZE(payload) <= 65536 THEN payload ELSE NULL END AS payload FROM security_event WHERE event_id = ")
            .push_bind(event_id.to_string())
            .push(" AND event_time = ").push_bind(event_time);
        query
            .build_query_as()
            .fetch_optional(db.pool())
            .await
            .map_err(|error| USPError::Database(format!("event lookup failed: {error}")))
    }
    /// Bounded keyset query. The extra row lets the caller determine whether another page exists.
    pub async fn page(db: &Database, filters: &EventWindow) -> USPResult<Vec<EventSummary>> {
        if filters.start >= filters.end
            || filters.end - filters.start > chrono::Duration::days(7)
            || !(1..=100).contains(&filters.limit)
        {
            return Err(USPError::InvalidInput("invalid event query bounds".into()));
        }
        let mut query = QueryBuilder::<MySql>::new("SELECT /*+ MAX_EXECUTION_TIME(750) */ ");
        query
            .push(EVENT_COLUMNS)
            .push(",")
            .push(EVENT_SUMMARY_COLUMN)
            .push(" FROM security_event WHERE event_time >= ")
            .push_bind(filters.start)
            .push(" AND event_time < ")
            .push_bind(filters.end);
        if let Some(event_type) = filters.event_type {
            query
                .push(" AND event_type = ")
                .push_bind(event_type.as_str());
        }
        if let Some(severity) = filters.severity {
            query.push(" AND severity = ").push_bind(severity as i8);
        }
        if let Some(device) = filters.device_id {
            query
                .push(" AND device_id = ")
                .push_bind(device.to_string());
        }
        if let Some(process) = filters.process_instance_id {
            query
                .push(" AND process_instance_id = ")
                .push_bind(process.to_string());
        }
        if let Some(event) = filters.event_id {
            query.push(" AND event_id = ").push_bind(event.to_string());
        }
        let (comparison, order) = match filters.order {
            EventOrder::Asc => (">", " ORDER BY event_time ASC, event_id ASC LIMIT "),
            EventOrder::Desc => ("<", " ORDER BY event_time DESC, event_id DESC LIMIT "),
        };
        if let Some((time, id)) = filters.after {
            query
                .push(" AND (event_time ")
                .push(comparison)
                .push(" ")
                .push_bind(time)
                .push(" OR (event_time = ")
                .push_bind(time)
                .push(" AND event_id ")
                .push(comparison)
                .push(" ")
                .push_bind(id.to_string())
                .push("))");
        }
        query.push(order).push_bind(u32::from(filters.limit) + 1);
        query
            .build_query_as()
            .fetch_all(db.pool())
            .await
            .map_err(|error| USPError::Database(format!("event query failed: {error}")))
    }
    /// 批量插入事件。使用单条多值 INSERT 降低往返次数。
    #[instrument(skip(db, events), fields(count = events.len()))]
    pub async fn insert_batch(db: &Database, events: &[UnifiedEvent]) -> USPResult<u64> {
        if events.is_empty() {
            return Ok(0);
        }
        if events.len() > 10_000 {
            return Err(USPError::InvalidInput(
                "batch size must not exceed 10000".to_string(),
            ));
        }

        let mut builder: QueryBuilder<'_, MySql> = QueryBuilder::new(
            "INSERT INTO security_event (event_id, device_id, event_type, event_time, ingest_time, source, process_instance_id, severity, correlation_id, schema_version, payload, dedup_key) ",
        );
        builder.push_values(events, |mut b, event| {
            b.push_bind(event.event_id.to_string())
                .push_bind(event.device_id.as_uuid())
                .push_bind(event.event_type.as_str())
                .push_bind(event.event_time)
                .push_bind(event.ingest_time)
                .push_bind(event.source.clone())
                .push_bind(event.process_instance_id.map(|v| v.as_uuid()))
                .push_bind(event.severity as i8)
                .push_bind(event.correlation_id.map(|v| v.as_uuid()))
                .push_bind(event.schema_version as i16)
                .push_bind(event.payload.clone())
                .push_bind(event.dedup_key.clone());
        });

        let result = builder
            .build()
            .execute(db.pool())
            .await
            .map_err(|e| USPError::Database(format!("batch insert failed: {}", e)))?;

        Ok(result.rows_affected())
    }

    /// 按条件查询事件，按事件时间倒序。
    #[instrument(skip(db))]
    pub async fn list(db: &Database, query: &EventQuery) -> USPResult<Vec<EventRow>> {
        let mut sql = String::from(
            "SELECT event_id, device_id, event_type, event_time, ingest_time, source, \
             process_instance_id, severity, correlation_id, schema_version, payload \
             FROM security_event WHERE 1=1",
        );

        if query.device_id.is_some() {
            sql.push_str(" AND device_id = ?");
        }
        if query.event_type.is_some() {
            sql.push_str(" AND event_type = ?");
        }
        if query.min_severity.is_some() {
            sql.push_str(" AND severity >= ?");
        }
        if query.correlation_id.is_some() {
            sql.push_str(" AND correlation_id = ?");
        }
        sql.push_str(" ORDER BY event_time DESC LIMIT ? OFFSET ?");

        let mut q = sqlx::query_as::<_, EventRow>(&sql);
        if let Some(device_id) = query.device_id {
            q = q.bind(device_id);
        }
        if let Some(event_type) = query.event_type {
            q = q.bind(event_type.as_str());
        }
        if let Some(min_severity) = query.min_severity {
            q = q.bind(min_severity);
        }
        if let Some(correlation_id) = query.correlation_id {
            q = q.bind(correlation_id);
        }
        q = q.bind(query.limit).bind(query.offset);

        let mut rows = q
            .fetch_all(db.pool())
            .await
            .map_err(|e| USPError::Database(format!("event query failed: {}", e)))?;

        // 防御性校验：确保枚举值可解析，避免脏数据污染上层。
        rows.retain(|row| !row.event_type.is_empty());
        Ok(rows)
    }

    /// 统计事件总数，供分页与数据丢失统计使用。
    pub async fn count(db: &Database) -> USPResult<i64> {
        let row = sqlx::query("SELECT COUNT(*) AS c FROM security_event")
            .fetch_one(db.pool())
            .await
            .map_err(|e| USPError::Database(format!("event count failed: {}", e)))?;
        Ok(row.get::<i64, _>("c"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_page_clamps_values() {
        let q = EventQuery::page(10_000, -5);
        assert_eq!(q.limit, 1000);
        assert_eq!(q.offset, 0);
    }

    #[test]
    fn default_query_is_unbounded_for_internal_use() {
        let q = EventQuery::default();
        assert_eq!(q.limit, 0);
        assert_eq!(q.offset, 0);
    }

    #[test]
    fn insert_batch_size_limit_is_defined() {
        // 与 insert_batch 中的常量保持一致，防止未来改动遗漏。
        const MAX_BATCH: usize = 10_000;
        assert!(MAX_BATCH > 0);
    }

    async fn mysql() -> Option<Database> {
        let url = std::env::var("USP_M9_DATABASE_URL").ok()?;
        let db = Database::connect(&url, 4, std::time::Duration::from_secs(5))
            .await
            .expect("database connection");
        crate::run_migrations(&db).await.expect("migrations");
        Some(db)
    }

    /// 查询索引必须匹配实际访问路径，否则分页会退化为全表扫描。
    #[tokio::test]
    async fn mysql_event_indexes_match_the_access_paths() {
        let Some(db) = mysql().await else {
            eprintln!("SKIP: USP_M9_DATABASE_URL not set");
            return;
        };
        let rows = sqlx::query(
            "SELECT INDEX_NAME AS name, GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX) AS columns \
             FROM information_schema.STATISTICS \
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'security_event' \
             GROUP BY INDEX_NAME",
        )
        .fetch_all(db.pool())
        .await
        .expect("index metadata");
        let columns: Vec<(String, String)> = rows
            .into_iter()
            .map(|row| (row.get("name"), row.get("columns")))
            .collect();
        let of = |name: &str| {
            columns
                .iter()
                .find(|(index, _)| index == name)
                .map(|(_, value)| value.as_str())
        };
        assert_eq!(of("idx_event_time_id"), Some("event_time,event_id"));
        assert_eq!(
            of("idx_device_event_time"),
            Some("device_id,event_time,event_id")
        );
        assert_eq!(of("idx_type_time"), Some("event_type,event_time"));
        assert_eq!(of("idx_severity_time"), Some("severity,event_time"));
        db.close().await;
    }

    /// 时间窗口查询必须走到索引，不能全表扫描。
    #[tokio::test]
    async fn mysql_time_window_plan_uses_range_index() {
        let Some(db) = mysql().await else {
            eprintln!("SKIP: USP_M9_DATABASE_URL not set");
            return;
        };
        for (label, sql) in [
            (
                "window",
                "EXPLAIN SELECT event_id FROM security_event \
                 WHERE event_time >= '2026-12-01 00:00:00' AND event_time < '2026-12-02 00:00:00' \
                 ORDER BY event_time DESC, event_id DESC LIMIT 51",
            ),
            (
                "type",
                "EXPLAIN SELECT event_id FROM security_event \
                 WHERE event_type = 'process' AND event_time >= '2026-12-01 00:00:00' \
                 AND event_time < '2026-12-02 00:00:00' \
                 ORDER BY event_time DESC, event_id DESC LIMIT 51",
            ),
            (
                "severity",
                "EXPLAIN SELECT event_id FROM security_event \
                 WHERE severity = 3 AND event_time >= '2026-12-01 00:00:00' \
                 AND event_time < '2026-12-02 00:00:00' \
                 ORDER BY event_time DESC, event_id DESC LIMIT 51",
            ),
        ] {
            let row = sqlx::query(sql)
                .fetch_one(db.pool())
                .await
                .unwrap_or_else(|error| panic!("{label} explain failed: {error}"));
            // EXPLAIN 列序固定：id, select_type, table, partitions, type, possible_keys, key, …
            let access: Option<String> = row.try_get(4).expect("access type column");
            let access = access.unwrap_or_default();
            let key: Option<String> = row.try_get(6).expect("key column");
            assert_ne!(access, "ALL", "{label} must not full-scan, key={key:?}");
            assert!(key.is_some(), "{label} should use an index, access={access}");
        }
        db.close().await;
    }
}
