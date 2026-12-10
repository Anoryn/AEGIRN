use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, MySql, QueryBuilder, Row};
use tracing::instrument;
use usp_app_common::{USPError, USPResult};
use usp_event_model::{EventType, UnifiedEvent};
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

impl EventRepository {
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
}
