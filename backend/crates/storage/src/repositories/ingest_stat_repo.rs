use chrono::{DateTime, Utc};
use serde::Serialize;
use aegirn_app_common::{DeviceId, AEGIRNResult};

use crate::database::Database;

/// 一个统计周期内的事件流水线计数。
#[derive(Debug, Clone, Serialize)]
pub struct IngestStat {
    pub device_id: DeviceId,
    pub bucket_start: DateTime<Utc>,
    pub received: u64,
    pub filtered: u64,
    pub deduped: u64,
    pub dropped: u64,
    pub persisted: u64,
}

/// 数据丢失统计仓储（ADR D2 要求）。
pub struct IngestStatRepository;

impl IngestStatRepository {
    pub async fn record(db: &Database, stat: &IngestStat) -> AEGIRNResult<()>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => Self::record__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, stat).await,
            crate::dialect::DbInner::Sqlite(pool) => Self::record__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, stat).await,
        }
    }

    async fn record__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        stat: &IngestStat,
    ) -> AEGIRNResult<()>
    
    {
        sqlx::query(
            "INSERT INTO system_ingest_stat \
             (bucket_start, device_id, received, filtered, deduped, dropped, persisted) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(stat.bucket_start)
        .bind(stat.device_id.as_uuid())
        .bind(stat.received as i64)
        .bind(stat.filtered as i64)
        .bind(stat.deduped as i64)
        .bind(stat.dropped as i64)
        .bind(stat.persisted as i64)
        .execute(pool)
        .await
        .map_err(|e| aegirn_app_common::AEGIRNError::Database(format!("ingest stat failed: {}", e)))?;
        Ok(())
    }

    async fn record__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        stat: &IngestStat,
    ) -> AEGIRNResult<()>
    
    {
        sqlx::query(
            "INSERT INTO system_ingest_stat \
             (bucket_start, device_id, received, filtered, deduped, dropped, persisted) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(stat.bucket_start)
        .bind(stat.device_id.as_uuid())
        .bind(stat.received as i64)
        .bind(stat.filtered as i64)
        .bind(stat.deduped as i64)
        .bind(stat.dropped as i64)
        .bind(stat.persisted as i64)
        .execute(pool)
        .await
        .map_err(|e| aegirn_app_common::AEGIRNError::Database(format!("ingest stat failed: {}", e)))?;
        Ok(())
    }

    pub async fn recent(
        db: &Database,
        device_id: DeviceId,
        limit: i64,
    ) -> AEGIRNResult<Vec<IngestRow>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => Self::recent__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, device_id, limit).await,
            crate::dialect::DbInner::Sqlite(pool) => Self::recent__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, device_id, limit).await,
        }
    }

    async fn recent__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        device_id: DeviceId,
        limit: i64,
    ) -> AEGIRNResult<Vec<IngestRow>>
    
    {
        let rows = sqlx::query_as::<_, IngestRow>(
            "SELECT stat_id, bucket_start, received, filtered, deduped, dropped, persisted \
             FROM system_ingest_stat WHERE device_id = ? ORDER BY bucket_start DESC LIMIT ?",
        )
        .bind(device_id.as_uuid())
        .bind(limit.clamp(1, 1000))
        .fetch_all(pool)
        .await
        .map_err(|e| {
            aegirn_app_common::AEGIRNError::Database(format!("ingest stat query failed: {}", e))
        })?;
        Ok(rows)
    }

    async fn recent__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        device_id: DeviceId,
        limit: i64,
    ) -> AEGIRNResult<Vec<IngestRow>>
    
    {
        let rows = sqlx::query_as::<_, IngestRow>(
            "SELECT stat_id, bucket_start, received, filtered, deduped, dropped, persisted \
             FROM system_ingest_stat WHERE device_id = ? ORDER BY bucket_start DESC LIMIT ?",
        )
        .bind(device_id.as_uuid())
        .bind(limit.clamp(1, 1000))
        .fetch_all(pool)
        .await
        .map_err(|e| {
            aegirn_app_common::AEGIRNError::Database(format!("ingest stat query failed: {}", e))
        })?;
        Ok(rows)
    }
}

#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct IngestRow {
    pub stat_id: u64,
    pub bucket_start: DateTime<Utc>,
    pub received: i64,
    pub filtered: i64,
    pub deduped: i64,
    pub dropped: i64,
    pub persisted: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_carries_all_counters() {
        let stat = IngestStat {
            device_id: DeviceId::new(),
            bucket_start: Utc::now(),
            received: 10,
            filtered: 2,
            deduped: 1,
            dropped: 0,
            persisted: 7,
        };
        let json = serde_json::to_string(&stat).unwrap();
        assert!(json.contains("\"dropped\":0"));
        assert!(json.contains("\"persisted\":7"));
    }
}
