//! 信任名单仓储：双后端（MySQL / SQLite）实现，写入前统一规范化。

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::FromRow;
use uuid::Uuid;
use aegirn_app_common::{AEGIRNError, AEGIRNResult};

use crate::database::Database;
use crate::trust::{normalize_value, TrustEntry, TrustKind};

/// API 直接序列化的信任项。
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct TrustRow {
    pub id: String,
    pub kind: String,
    pub value: String,
    pub note: Option<String>,
    pub created_at: DateTime<Utc>,
    pub source_rule_id: Option<String>,
}

impl TrustRow {
    fn into_entry(self) -> Option<TrustEntry> {
        let kind = TrustKind::parse(&self.kind)?;
        let id = Uuid::parse_str(&self.id).ok()?;
        Some(TrustEntry {
            id,
            kind,
            value: self.value,
            note: self.note,
            created_at: self.created_at,
            source_rule_id: self.source_rule_id,
        })
    }
}

/// 信任名单仓储。
pub struct TrustRepository;

impl TrustRepository {
    /// 全部信任项（供 API 与告警抑制共用）。
    pub async fn list(db: &Database) -> AEGIRNResult<Vec<TrustEntry>> {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => {
                Self::list__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL).await
            }
            crate::dialect::DbInner::Sqlite(pool) => {
                Self::list__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE).await
            }
        }
    }

    /// 新增（`kind + value` 唯一；重复添加返回既有记录，幂等）。
    pub async fn add(
        db: &Database,
        kind: TrustKind,
        value: &str,
        note: Option<&str>,
        source_rule_id: Option<&str>,
    ) -> AEGIRNResult<TrustEntry> {
        let value = normalize_value(kind, value).map_err(AEGIRNError::InvalidInput)?;
        let note = note.map(str::trim).filter(|text| !text.is_empty());
        let source_rule_id = source_rule_id
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_string);
        let id = Uuid::new_v4();
        let created_at = Utc::now();
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => {
                Self::add__impl_mysql(
                    db,
                    pool,
                    crate::dialect::Dialect::MYSQL,
                    kind,
                    &value,
                    note,
                    source_rule_id.as_deref(),
                    id,
                    created_at,
                )
                .await
            }
            crate::dialect::DbInner::Sqlite(pool) => {
                Self::add__impl_sqlite(
                    db,
                    pool,
                    crate::dialect::Dialect::SQLITE,
                    kind,
                    &value,
                    note,
                    source_rule_id.as_deref(),
                    id,
                    created_at,
                )
                .await
            }
        }
    }

    /// 按 id 删除；不存在返回 false。
    pub async fn delete_by_id(db: &Database, id: Uuid) -> AEGIRNResult<bool> {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => {
                Self::delete_by_id__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, id).await
            }
            crate::dialect::DbInner::Sqlite(pool) => {
                Self::delete_by_id__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, id).await
            }
        }
    }

    /// 按 kind + value 删除（value 先规范化）；不存在返回 false。
    pub async fn delete_by_value(
        db: &Database,
        kind: TrustKind,
        value: &str,
    ) -> AEGIRNResult<bool> {
        let value = normalize_value(kind, value).map_err(AEGIRNError::InvalidInput)?;
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => {
                Self::delete_by_value__impl_mysql(
                    db,
                    pool,
                    crate::dialect::Dialect::MYSQL,
                    kind,
                    &value,
                )
                .await
            }
            crate::dialect::DbInner::Sqlite(pool) => {
                Self::delete_by_value__impl_sqlite(
                    db,
                    pool,
                    crate::dialect::Dialect::SQLITE,
                    kind,
                    &value,
                )
                .await
            }
        }
    }

    async fn list__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
    ) -> AEGIRNResult<Vec<TrustEntry>> {
        let _ = (db, dialect);
        let rows = sqlx::query_as::<_, TrustRow>(
            "SELECT id, kind, value, note, created_at, source_rule_id \
             FROM trust_list ORDER BY created_at DESC, id DESC",
        )
        .fetch_all(pool)
        .await
        .map_err(|e| AEGIRNError::Database(format!("trust list query failed: {e}")))?;
        Ok(rows.into_iter().filter_map(TrustRow::into_entry).collect())
    }

    async fn list__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
    ) -> AEGIRNResult<Vec<TrustEntry>> {
        let _ = (db, dialect);
        let rows = sqlx::query_as::<_, TrustRow>(
            "SELECT id, kind, value, note, created_at, source_rule_id \
             FROM trust_list ORDER BY created_at DESC, id DESC",
        )
        .fetch_all(pool)
        .await
        .map_err(|e| AEGIRNError::Database(format!("trust list query failed: {e}")))?;
        Ok(rows.into_iter().filter_map(TrustRow::into_entry).collect())
    }

    #[allow(clippy::too_many_arguments)]
    async fn add__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        kind: TrustKind,
        value: &str,
        note: Option<&str>,
        source_rule_id: Option<&str>,
        id: Uuid,
        created_at: DateTime<Utc>,
    ) -> AEGIRNResult<TrustEntry> {
        let _ = (db, dialect);
        sqlx::query(
            "INSERT IGNORE INTO trust_list (id, kind, value, note, created_at, source_rule_id) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(id.to_string())
        .bind(kind.as_str())
        .bind(value)
        .bind(note)
        .bind(created_at)
        .bind(source_rule_id)
        .execute(pool)
        .await
        .map_err(|e| AEGIRNError::Database(format!("trust insert failed: {e}")))?;
        Self::find_one_mysql(pool, kind, value).await
    }

    async fn add__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        kind: TrustKind,
        value: &str,
        note: Option<&str>,
        source_rule_id: Option<&str>,
        id: Uuid,
        created_at: DateTime<Utc>,
    ) -> AEGIRNResult<TrustEntry> {
        let _ = (db, dialect);
        sqlx::query(
            "INSERT OR IGNORE INTO trust_list (id, kind, value, note, created_at, source_rule_id) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(id.to_string())
        .bind(kind.as_str())
        .bind(value)
        .bind(note)
        .bind(created_at)
        .bind(source_rule_id)
        .execute(pool)
        .await
        .map_err(|e| AEGIRNError::Database(format!("trust insert failed: {e}")))?;
        Self::find_one_sqlite(pool, kind, value).await
    }

    async fn find_one_mysql(
        pool: &sqlx::MySqlPool,
        kind: TrustKind,
        value: &str,
    ) -> AEGIRNResult<TrustEntry> {
        let row = sqlx::query_as::<_, TrustRow>(
            "SELECT id, kind, value, note, created_at, source_rule_id \
             FROM trust_list WHERE kind = ? AND value = ? LIMIT 1",
        )
        .bind(kind.as_str())
        .bind(value)
        .fetch_optional(pool)
        .await
        .map_err(|e| AEGIRNError::Database(format!("trust lookup failed: {e}")))?
        .and_then(TrustRow::into_entry);
        row.ok_or_else(|| AEGIRNError::Database("trust entry not found after insert".to_string()))
    }

    async fn find_one_sqlite(
        pool: &sqlx::SqlitePool,
        kind: TrustKind,
        value: &str,
    ) -> AEGIRNResult<TrustEntry> {
        let row = sqlx::query_as::<_, TrustRow>(
            "SELECT id, kind, value, note, created_at, source_rule_id \
             FROM trust_list WHERE kind = ? AND value = ? LIMIT 1",
        )
        .bind(kind.as_str())
        .bind(value)
        .fetch_optional(pool)
        .await
        .map_err(|e| AEGIRNError::Database(format!("trust lookup failed: {e}")))?
        .and_then(TrustRow::into_entry);
        row.ok_or_else(|| AEGIRNError::Database("trust entry not found after insert".to_string()))
    }

    async fn delete_by_id__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        id: Uuid,
    ) -> AEGIRNResult<bool> {
        let _ = (db, dialect);
        let affected = sqlx::query("DELETE FROM trust_list WHERE id = ?")
            .bind(id.to_string())
            .execute(pool)
            .await
            .map_err(|e| AEGIRNError::Database(format!("trust delete failed: {e}")))?
            .rows_affected();
        Ok(affected > 0)
    }

    async fn delete_by_id__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        id: Uuid,
    ) -> AEGIRNResult<bool> {
        let _ = (db, dialect);
        let affected = sqlx::query("DELETE FROM trust_list WHERE id = ?")
            .bind(id.to_string())
            .execute(pool)
            .await
            .map_err(|e| AEGIRNError::Database(format!("trust delete failed: {e}")))?
            .rows_affected();
        Ok(affected > 0)
    }

    async fn delete_by_value__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        kind: TrustKind,
        value: &str,
    ) -> AEGIRNResult<bool> {
        let _ = (db, dialect);
        let affected = sqlx::query("DELETE FROM trust_list WHERE kind = ? AND value = ?")
            .bind(kind.as_str())
            .bind(value)
            .execute(pool)
            .await
            .map_err(|e| AEGIRNError::Database(format!("trust delete failed: {e}")))?
            .rows_affected();
        Ok(affected > 0)
    }

    async fn delete_by_value__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        kind: TrustKind,
        value: &str,
    ) -> AEGIRNResult<bool> {
        let _ = (db, dialect);
        let affected = sqlx::query("DELETE FROM trust_list WHERE kind = ? AND value = ?")
            .bind(kind.as_str())
            .bind(value)
            .execute(pool)
            .await
            .map_err(|e| AEGIRNError::Database(format!("trust delete failed: {e}")))?
            .rows_affected();
        Ok(affected > 0)
    }
}
