use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::mysql::MySqlPoolOptions;
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::sqlite::SqlitePoolOptions;
use sqlx::MySqlPool;
use sqlx::SqlitePool;
use tracing::info;
use aegirn_app_common::{AEGIRNError, AEGIRNResult};

use crate::dialect::{Backend, DbInner, Dialect};

/// 数据库连接封装。唯一持有连接池的类型；运行时持有 MySQL 或 SQLite 之一。
#[derive(Debug, Clone)]
pub struct Database {
    inner: PoolKind,
    /// SQLite 文件绝对路径，用于容量与磁盘统计。
    sqlite_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
enum PoolKind {
    MySql(MySqlPool),
    Sqlite(SqlitePool),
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

fn is_binlog_data_file(name: &str) -> bool {
    let Some((_, suffix)) = name.rsplit_once('.') else {
        return false;
    };
    name.contains("-bin.") && !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
}

/// 本库容量统计。MySQL 来自 information_schema；SQLite 来自 PRAGMA + 文件大小。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaSize {
    pub data_bytes: u64,
    pub index_bytes: u64,
    pub total_bytes: u64,
}

impl SchemaSize {
    pub fn from_raw(data: Option<i64>, index: Option<i64>, parts: i64) -> Option<Self> {
        if parts <= 0 || data.is_none() || index.is_none() {
            return None;
        }
        let data_bytes = data.unwrap_or(0).max(0) as u64;
        let index_bytes = index.unwrap_or(0).max(0) as u64;
        Some(Self {
            data_bytes,
            index_bytes,
            total_bytes: data_bytes.saturating_add(index_bytes),
        })
    }
}

impl Database {
    /// 兼容旧调用方的 MySQL 连接方式。新代码应使用 [`Database::connect_mysql`]
    /// 或 [`Database::connect_sqlite`]。
    pub async fn connect(
        url: &str,
        max_connections: u32,
        acquire_timeout: Duration,
    ) -> AEGIRNResult<Self> {
        Self::connect_mysql(url, max_connections, acquire_timeout).await
    }

    /// 建立 MySQL 连接池。连接串由调用方从环境变量读取，禁止硬编码在源码中。
    pub async fn connect_mysql(
        url: &str,
        max_connections: u32,
        acquire_timeout: Duration,
    ) -> AEGIRNResult<Self> {
        let pool = MySqlPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(acquire_timeout)
            .connect(url)
            .await
            .map_err(|e| {
                AEGIRNError::Database(format!(
                    "cannot connect to MySQL: {}",
                    sanitize_db_error(&e)
                ))
            })?;

        info!("mysql database connection pool established");
        Ok(Self {
            inner: PoolKind::MySql(pool),
            sqlite_path: None,
        })
    }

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
            inner: PoolKind::Sqlite(pool),
            sqlite_path: Some(path.to_path_buf()),
        })
    }

    pub fn backend(&self) -> Backend {
        match &self.inner {
            PoolKind::MySql(_) => Backend::MySql,
            PoolKind::Sqlite(_) => Backend::Sqlite,
        }
    }

    pub fn dialect(&self) -> Dialect {
        match self.backend() {
            Backend::MySql => Dialect::MYSQL,
            Backend::Sqlite => Dialect::SQLITE,
        }
    }

    /// 仅供 `with_db!` 宏使用。
    pub(crate) fn inner(&self) -> DbInner<'_> {
        match &self.inner {
            PoolKind::MySql(pool) => DbInner::MySql(pool),
            PoolKind::Sqlite(pool) => DbInner::Sqlite(pool),
        }
    }

    /// 仅供旧版 MySQL 专用测试夹具使用；生产代码必须经 `with_db!` 分派。
    pub fn pool(&self) -> &MySqlPool {
        self.mysql_pool()
            .expect("mysql-only test fixture called with sqlite backend")
    }

    pub fn mysql_pool(&self) -> Option<&MySqlPool> {
        match &self.inner {
            PoolKind::MySql(pool) => Some(pool),
            _ => None,
        }
    }

    pub fn sqlite_pool(&self) -> Option<&SqlitePool> {
        match &self.inner {
            PoolKind::Sqlite(pool) => Some(pool),
            _ => None,
        }
    }

    /// 开启 MySQL 事务（BatchWriter 使用）。
    pub(crate) async fn begin_mysql(&self) -> AEGIRNResult<sqlx::Transaction<'_, sqlx::MySql>> {
        self.mysql_pool()
            .ok_or_else(|| AEGIRNError::Database("backend is not mysql".to_string()))?
            .begin()
            .await
            .map_err(|e| AEGIRNError::Database(format!("begin mysql transaction failed: {}", e)))
    }

    /// 开启 SQLite 事务（BatchWriter 使用）。
    pub(crate) async fn begin_sqlite(&self) -> AEGIRNResult<sqlx::Transaction<'_, sqlx::Sqlite>> {
        self.sqlite_pool()
            .ok_or_else(|| AEGIRNError::Database("backend is not sqlite".to_string()))?
            .begin()
            .await
            .map_err(|e| AEGIRNError::Database(format!("begin sqlite transaction failed: {}", e)))
    }

    /// 健康检查。失败时返回错误，由 diagnostics 聚合为 Unhealthy。
    pub async fn health_check(&self) -> AEGIRNResult<()> {
        crate::with_db!(self, |pool, _dialect| health_check_impl(pool).await)
    }

    /// 优雅关闭连接池。
    pub async fn close(&self) {
        match &self.inner {
            PoolKind::MySql(pool) => pool.close().await,
            PoolKind::Sqlite(pool) => pool.close().await,
        }
        info!("database connection pool closed");
    }

    /// 本库容量统计（data+index 合计字节）。
    pub async fn schema_size(&self) -> AEGIRNResult<SchemaSize> {
        match &self.inner {
            PoolKind::MySql(pool) => {
                let row: (Option<i64>, Option<i64>, i64) = sqlx::query_as(
                    "SELECT CAST(SUM(data_length) AS SIGNED), \
                            CAST(SUM(index_length) AS SIGNED), \
                            COUNT(*) \
                     FROM information_schema.partitions WHERE table_schema = DATABASE()",
                )
                .fetch_one(pool)
                .await
                .map_err(|e| AEGIRNError::Database(format!("schema size failed: {}", e)))?;
                SchemaSize::from_raw(row.0, row.1, row.2).ok_or_else(|| {
                    AEGIRNError::Database("schema size statistics unavailable".to_string())
                })
            }
            PoolKind::Sqlite(pool) => {
                let page_count: i64 = sqlx::query_scalar("PRAGMA page_count")
                    .fetch_one(pool)
                    .await
                    .map_err(|e| AEGIRNError::Database(format!("sqlite page_count failed: {e}")))?;
                let page_size: i64 = sqlx::query_scalar("PRAGMA page_size")
                    .fetch_one(pool)
                    .await
                    .map_err(|e| AEGIRNError::Database(format!("sqlite page_size failed: {e}")))?;
                let freelist: i64 = sqlx::query_scalar("PRAGMA freelist_count")
                    .fetch_one(pool)
                    .await
                    .map_err(|e| AEGIRNError::Database(format!("sqlite freelist failed: {e}")))?;
                let used = (page_count - freelist).max(0) as u64;
                let data_bytes = used.saturating_mul(page_size.max(0) as u64);
                let path = self.sqlite_path.as_deref().ok_or_else(|| {
                    AEGIRNError::Database("sqlite file path unavailable".to_string())
                })?;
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
        }
    }

    pub async fn schema_size_bytes(&self) -> AEGIRNResult<u64> {
        Ok(self.schema_size().await?.total_bytes)
    }

    /// 数据库实际写入卷的剩余空间（字节）。
    pub async fn data_volume_free_bytes(&self) -> Result<u64, String> {
        match &self.inner {
            PoolKind::MySql(pool) => {
                let (datadir,): (String,) = sqlx::query_as("SELECT @@datadir")
                    .fetch_one(pool)
                    .await
                    .map_err(|error| error.to_string())?;
                let path = datadir.trim();
                if path.is_empty() {
                    return Err("mysql reported an empty datadir".to_string());
                }
                fs2::available_space(path)
                    .map_err(|error| format!("available_space({path}): {error}"))
            }
            PoolKind::Sqlite(_) => {
                let path = self
                    .sqlite_path
                    .as_deref()
                    .ok_or_else(|| "sqlite path not configured".to_string())?;
                let parent = path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                fs2::available_space(parent)
                    .map_err(|error| format!("available_space({}): {error}", parent.display()))
            }
        }
    }

    /// binlog 占用统计：仅 MySQL。SQLite 返回明确错误（不伪造 0）。
    pub async fn binlog_footprint(&self) -> Result<BinlogFootprint, String> {
        let PoolKind::MySql(pool) = &self.inner else {
            return Err("binlog footprint is only available for MySQL".to_string());
        };
        let (datadir,): (String,) = sqlx::query_as("SELECT @@datadir")
            .fetch_one(pool)
            .await
            .map_err(|error| error.to_string())?;
        binlog_footprint_at(datadir.trim())
    }

    pub fn idle_connections(&self) -> u32 {
        match &self.inner {
            PoolKind::MySql(pool) => pool.num_idle() as u32,
            PoolKind::Sqlite(pool) => pool.num_idle() as u32,
        }
    }

    pub fn pool_size(&self) -> u32 {
        match &self.inner {
            PoolKind::MySql(pool) => pool.size(),
            PoolKind::Sqlite(pool) => pool.size(),
        }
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

async fn health_check_impl<DB: sqlx::Database>(pool: &sqlx::Pool<DB>) -> AEGIRNResult<()>
where
    for<'c> &'c mut DB::Connection: sqlx::Executor<'c, Database = DB>,
    for<'a> DB::Arguments<'a>: sqlx::IntoArguments<'a, DB>,
{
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
    use tracing::warn;

    #[test]
    fn access_denied_is_redacted() {
        let err = sqlx::Error::Protocol("Access denied for user 'root'@'localhost'".to_string());
        assert_eq!(
            sanitize_db_error(&err),
            "access denied (credentials redacted)"
        );
    }

    #[tokio::test]
    async fn connect_rejects_invalid_url_without_panic() {
        let result = Database::connect("not-a-valid-url", 1, Duration::from_millis(100)).await;
        assert!(result.is_err());
        let err = result.err().unwrap();
        assert_eq!(err.code(), "E_DATABASE");
        warn!("invalid url rejected as expected");
    }

    #[test]
    fn schema_size_normalizes_null_decimal_and_empty_stats() {
        let size = SchemaSize::from_raw(Some(700_000_000), Some(250_000_000), 13).unwrap();
        assert_eq!(size.data_bytes, 700_000_000);
        assert_eq!(size.index_bytes, 250_000_000);
        assert_eq!(size.total_bytes, 950_000_000);
        assert!(SchemaSize::from_raw(None, Some(1), 3).is_none());
        assert!(SchemaSize::from_raw(Some(1), None, 3).is_none());
        assert!(SchemaSize::from_raw(Some(0), Some(0), 0).is_none());
        let clamped = SchemaSize::from_raw(Some(-5), Some(-2), 1).unwrap();
        assert_eq!(clamped.total_bytes, 0);
        let maxed = SchemaSize::from_raw(Some(i64::MAX), Some(i64::MAX), 1).unwrap();
        assert_eq!(maxed.total_bytes, 2 * (i64::MAX as u64));
    }
}

fn binlog_footprint_at(dir: &str) -> Result<BinlogFootprint, String> {
    let entries = std::fs::read_dir(dir).map_err(|error| format!("read_dir({dir}): {error}"))?;
    let mut files = 0u32;
    let mut total = 0u64;
    let mut oldest: Option<DateTime<Utc>> = None;
    let mut newest: Option<DateTime<Utc>> = None;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_binlog_data_file(&name) {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_file() {
            continue;
        }
        files = files.saturating_add(1);
        total = total.saturating_add(meta.len());
        if let Ok(modified) = meta.modified() {
            let at = DateTime::<Utc>::from(modified);
            oldest = Some(oldest.map_or(at, |current| current.min(at)));
            newest = Some(newest.map_or(at, |current| current.max(at)));
        }
    }
    if files == 0 {
        return Err(format!("no binlog data files found under {dir}"));
    }
    Ok(BinlogFootprint {
        files,
        total_bytes: total,
        oldest_modified: oldest,
        newest_modified: newest,
    })
}

#[cfg(test)]
mod binlog_footprint_tests {
    use super::{binlog_footprint_at, is_binlog_data_file};

    #[test]
    fn binlog_names_are_recognised_without_the_index_file() {
        assert!(is_binlog_data_file("LAPTOP-6FL69F1E-bin.000484"));
        assert!(is_binlog_data_file("host-bin.1"));
        assert!(!is_binlog_data_file("LAPTOP-6FL69F1E-bin.index"));
        assert!(!is_binlog_data_file("ibdata1"));
        assert!(!is_binlog_data_file("LAPTOP-6FL69F1E-bin."));
        assert!(!is_binlog_data_file("nostem.000001"));
    }

    #[tokio::test]
    #[ignore = "reads the live MySQL datadir (read-only); run explicitly with --ignored"]
    async fn binlog_footprint_probe_on_real_directory() {
        let Ok(url) = std::env::var("AEGIRN_DATABASE_URL") else {
            return;
        };
        let db = crate::database::Database::connect(&url, 1, std::time::Duration::from_secs(5))
            .await
            .expect("connect");
        let footprint = db.binlog_footprint().await.expect("binlog footprint");
        assert!(footprint.files > 0);
        assert!(footprint.total_bytes > 0);
        db.close().await;
    }

    #[test]
    fn missing_directory_is_an_error_not_zero() {
        assert!(binlog_footprint_at("Z:/definitely/not/here").is_err());
    }
}
