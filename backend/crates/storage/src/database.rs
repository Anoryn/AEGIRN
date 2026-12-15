use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::sqlite::SqlitePoolOptions;
use sqlx::SqlitePool;
use tracing::info;
use aegirn_app_common::{AEGIRNError, AEGIRNResult};

use crate::dialect::{Backend, DbInner, Dialect};

/// SQLite 数据库连接池和用于容量统计的文件路径。
#[derive(Debug, Clone)]
pub struct Database {
    pool: SqlitePool,
    /// SQLite 文件绝对路径，用于容量与磁盘统计。
    sqlite_path: PathBuf,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct DatabaseMetrics {
    pub connected: Option<bool>,
    pub pool_connections: Option<u32>,
    pub idle_connections: Option<u32>,
    pub active_connections: Option<u32>,
}

impl DatabaseMetrics {
    pub fn unavailable() -> Self {
        Self {
            connected: None,
            pool_connections: None,
            idle_connections: None,
            active_connections: None,
        }
    }
}

/// binlog 物理占用快照（文件系统口径；仅 MySQL 有意义）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BinlogFootprint {
    pub files: u32,
    pub total_bytes: u64,
    pub oldest_modified: Option<DateTime<Utc>>,
    pub newest_modified: Option<DateTime<Utc>>,
}

/// 本库容量统计，来自 SQLite PRAGMA 和数据库文件大小。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaSize {
    pub data_bytes: u64,
    pub index_bytes: u64,
    pub total_bytes: u64,
}

impl Database {
    /// 建立 SQLite 连接池并执行生产 PRAGMA。
    ///
    /// PRAGMA 在**每个连接**上生效：通过 `after_connect` 回调设置，避免
    /// 多连接场景下只有首连接启用 WAL / foreign_keys。
    pub async fn connect_sqlite(path: &Path, busy_timeout_ms: u64) -> AEGIRNResult<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| {
                AEGIRNError::Database(format!(
                    "cannot create sqlite directory {}: {error}",
                    parent.display()
                ))
            })?;
        }
        let timeout = Duration::from_millis(busy_timeout_ms.max(100));
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .busy_timeout(timeout)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .synchronous(sqlx::sqlite::SqliteSynchronous::Normal)
            .foreign_keys(true)
            .auto_vacuum(sqlx::sqlite::SqliteAutoVacuum::Incremental);
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .acquire_timeout(timeout.max(Duration::from_secs(1)))
            .after_connect(move |connection, _meta| {
                let busy = busy_timeout_ms.max(100) as i64;
                Box::pin(async move {
                    sqlx::query("PRAGMA journal_mode=WAL")
                        .execute(&mut *connection)
                        .await?;
                    sqlx::query("PRAGMA synchronous=NORMAL")
                        .execute(&mut *connection)
                        .await?;
                    sqlx::query("PRAGMA foreign_keys=ON")
                        .execute(&mut *connection)
                        .await?;
                    let pragma = format!("PRAGMA busy_timeout={busy}");
                    sqlx::query(&pragma).execute(&mut *connection).await?;
                    Ok(())
                })
            })
            .connect_with(options)
            .await
            .map_err(|e| {
                AEGIRNError::Database(format!(
                    "cannot connect to SQLite {}: {}",
                    path.display(),
                    sanitize_db_error(&e)
                ))
            })?;
        info!(path = %path.display(), "sqlite database connection pool established");
        Ok(Self {
            pool,
            sqlite_path: path.to_path_buf(),
        })
    }

    pub fn backend(&self) -> Backend {
        Backend::Sqlite
    }

    pub fn dialect(&self) -> Dialect {
        Dialect::SQLITE
    }

    pub(crate) fn inner(&self) -> DbInner<'_> {
        DbInner::Sqlite(&self.pool)
    }

    pub fn sqlite_pool(&self) -> Option<&SqlitePool> {
        Some(&self.pool)
    }

    /// 开启 SQLite 事务（BatchWriter 使用）。
    pub(crate) async fn begin_sqlite(&self) -> AEGIRNResult<sqlx::Transaction<'_, sqlx::Sqlite>> {
        self.pool
            .begin()
            .await
            .map_err(|e| AEGIRNError::Database(format!("begin sqlite transaction failed: {}", e)))
    }

    /// 健康检查。失败时返回错误，由 diagnostics 聚合为 Unhealthy。
    pub async fn health_check(&self) -> AEGIRNResult<()> {
        health_check_impl(&self.pool).await
    }

    /// 优雅关闭连接池。
    pub async fn close(&self) {
        self.pool.close().await;
        info!("database connection pool closed");
    }

    /// 本库容量统计（data+index 合计字节）。
    pub async fn schema_size(&self) -> AEGIRNResult<SchemaSize> {
        let page_count: i64 = sqlx::query_scalar("PRAGMA page_count")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| AEGIRNError::Database(format!("sqlite page_count failed: {e}")))?;
        let page_size: i64 = sqlx::query_scalar("PRAGMA page_size")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| AEGIRNError::Database(format!("sqlite page_size failed: {e}")))?;
        let freelist: i64 = sqlx::query_scalar("PRAGMA freelist_count")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| AEGIRNError::Database(format!("sqlite freelist failed: {e}")))?;
        let used = (page_count - freelist).max(0) as u64;
        let data_bytes = used.saturating_mul(page_size.max(0) as u64);
        let path = &self.sqlite_path;
        let file_bytes = std::fs::metadata(path)
            .map(|meta| meta.len())
            .map_err(|error| {
                AEGIRNError::Database(format!(
                    "cannot stat sqlite file {}: {error}",
                    path.display()
                ))
            })?;
        let total_bytes = file_bytes.max(data_bytes);
        Ok(SchemaSize {
            data_bytes,
            index_bytes: total_bytes.saturating_sub(data_bytes),
            total_bytes,
        })
    }

    pub async fn schema_size_bytes(&self) -> AEGIRNResult<u64> {
        Ok(self.schema_size().await?.total_bytes)
    }

    /// 数据库实际写入卷的剩余空间（字节）。
    pub async fn data_volume_free_bytes(&self) -> Result<u64, String> {
        let parent = self
            .sqlite_path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs2::available_space(parent)
            .map_err(|error| format!("available_space({}): {error}", parent.display()))
    }

    pub async fn binlog_footprint(&self) -> Result<BinlogFootprint, String> {
        Err("binlog footprint is only available for MySQL".to_string())
    }

    pub fn idle_connections(&self) -> u32 {
        self.pool.num_idle() as u32
    }

    pub fn pool_size(&self) -> u32 {
        self.pool.size()
    }

    pub async fn metrics(&self, timeout: Duration) -> DatabaseMetrics {
        let connected = tokio::time::timeout(timeout, self.health_check())
            .await
            .is_ok_and(|result| result.is_ok());
        DatabaseMetrics {
            connected: Some(connected),
            pool_connections: Some(self.pool_size()),
            idle_connections: Some(self.idle_connections()),
            active_connections: None,
        }
    }
}

async fn health_check_impl(pool: &SqlitePool) -> AEGIRNResult<()> {
    sqlx::query("SELECT 1")
        .execute(pool)
        .await
        .map_err(|e| {
            AEGIRNError::Database(format!("health check failed: {}", sanitize_db_error(&e)))
        })?;
    Ok(())
}

fn sanitize_db_error(err: &sqlx::Error) -> String {
    aegirn_app_common::redact_error_text(&err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_denied_is_redacted() {
        let err = sqlx::Error::Protocol("Access denied for user 'root'@'localhost'".to_string());
        assert_eq!(
            sanitize_db_error(&err),
            "access denied (credentials redacted)"
        );
    }
}
