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

/// SQLite WAL 文件软上限（字节）。
///
/// 依据：2 GiB 总预算下，主库是主要增长项；WAL 只承担检查点间的增量。
/// 64 MiB 足以吸收一个采集批次，同时避免 `journal_size_limit=-1` 时
/// WAL 随长时间运行无限增长。该 PRAGMA 在每个连接上设置，SQLite 在
/// 检查点时按此值截断 WAL，不删除未提交数据。
pub const DEFAULT_SQLITE_WAL_SIZE_LIMIT_BYTES: i64 = 64 * 1024 * 1024;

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
                    let wal_limit = format!(
                        "PRAGMA journal_size_limit={}",
                        DEFAULT_SQLITE_WAL_SIZE_LIMIT_BYTES
                    );
                    sqlx::query(&wal_limit).execute(&mut *connection).await?;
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
        // Keep historical pins separate from the live alert reference index. This is
        // idempotent and also ensures retention can run with migrations disabled.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS retention_evidence_pin (evidence_id TEXT PRIMARY KEY) WITHOUT ROWID",
        )
        .execute(&pool)
        .await
        .map_err(|e| {
            AEGIRNError::Database(format!(
                "cannot initialize SQLite retention evidence pins: {}",
                sanitize_db_error(&e)
            ))
        })?;
        // Idempotent definitions for the dictionary-backed alert evidence store;
        // migrations provide the same schema in normal deployments.
        for statement in [
            "CREATE TABLE IF NOT EXISTS evidence_id_map (pin_id INTEGER PRIMARY KEY, evidence_id TEXT NOT NULL UNIQUE)",
            "CREATE TABLE IF NOT EXISTS alert_evidence_ref_v2 (alert_id TEXT PRIMARY KEY, alert_time TEXT NOT NULL, evidence_ids BLOB NOT NULL, FOREIGN KEY (alert_id, alert_time) REFERENCES security_event(event_id, event_time) ON DELETE CASCADE) WITHOUT ROWID",
            "CREATE TABLE IF NOT EXISTS alert_evidence_index (pin_id INTEGER NOT NULL, alert_id TEXT NOT NULL, PRIMARY KEY (pin_id, alert_id), FOREIGN KEY (pin_id) REFERENCES evidence_id_map(pin_id) ON DELETE CASCADE, FOREIGN KEY (alert_id) REFERENCES alert_evidence_ref_v2(alert_id) ON DELETE CASCADE) WITHOUT ROWID",
            "CREATE TABLE IF NOT EXISTS evidence_pin_state (pin_id INTEGER PRIMARY KEY REFERENCES evidence_id_map(pin_id) ON DELETE CASCADE, ref_count INTEGER NOT NULL DEFAULT 0, zero_since TEXT)",
            "CREATE TABLE IF NOT EXISTS alert_version_state (alert_id TEXT PRIMARY KEY, accepted_version INTEGER NOT NULL, content_hash TEXT NOT NULL, tombstone INTEGER NOT NULL DEFAULT 0 CHECK (tombstone IN (0, 1)), updated_at TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS alert_version_conflict (id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id TEXT NOT NULL, incoming_version INTEGER NOT NULL, accepted_version INTEGER NOT NULL, incoming_hash TEXT NOT NULL, accepted_hash TEXT NOT NULL, detected_at TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS alert_evidence_missing (id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id TEXT NOT NULL, alert_time TEXT NOT NULL, evidence_id TEXT, reason TEXT NOT NULL, detail TEXT, recorded_at TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS alert_evidence_backfill_state (singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1), complete INTEGER NOT NULL DEFAULT 0 CHECK (complete IN (0, 1)), total_alerts INTEGER NOT NULL DEFAULT 0, alerts_scanned INTEGER NOT NULL DEFAULT 0, references_inserted INTEGER NOT NULL DEFAULT 0, references_existing INTEGER NOT NULL DEFAULT 0, missing_count INTEGER NOT NULL DEFAULT 0, conflicts_count INTEGER NOT NULL DEFAULT 0, last_event_time TEXT, last_event_id TEXT, updated_at TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS drop_record (id INTEGER PRIMARY KEY AUTOINCREMENT, recorded_at TEXT NOT NULL, source TEXT NOT NULL, reason TEXT NOT NULL, count INTEGER NOT NULL CHECK (count >= 0), detail TEXT)",
            "CREATE TABLE IF NOT EXISTS evidence_pin_allocator (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), next_pin_id INTEGER NOT NULL CHECK (next_pin_id >= 1), high_water_pin_id INTEGER NOT NULL DEFAULT 0 CHECK (high_water_pin_id >= 0), exhausted INTEGER NOT NULL DEFAULT 0 CHECK (exhausted IN (0, 1)), updated_at TEXT NOT NULL)",
        ] {
            sqlx::query(statement).execute(&pool).await.map_err(|e| {
                AEGIRNError::Database(format!("cannot initialize SQLite evidence store: {}", sanitize_db_error(&e)))
            })?;
        }
        sqlx::query(
            "INSERT OR IGNORE INTO evidence_pin_allocator(singleton, next_pin_id, high_water_pin_id, exhausted, updated_at) \
             VALUES (1, COALESCE((SELECT MAX(pin_id) FROM evidence_id_map), 0) + 1, COALESCE((SELECT MAX(pin_id) FROM evidence_id_map), 0), 0, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
        )
        .execute(&pool)
        .await
        .map_err(|e| {
            AEGIRNError::Database(format!("cannot initialize evidence pin allocator: {}", sanitize_db_error(&e)))
        })?;
        // 防御性推进（与迁移 0009 的防御 UPDATE 同语义）：分配器行存在但落后于
        // 字典已用 pin_id 时（例如回退到旧代码写入后再升级、手工恢复字典），
        // 把高水位推进到已用最大值之后，避免后续分配撞主键。该修复不依赖迁移
        // 重跑（sqlx 不会重复执行已应用的迁移），在每次建库连接时幂等生效。
        sqlx::query(
            "UPDATE evidence_pin_allocator \
             SET high_water_pin_id = COALESCE((SELECT MAX(pin_id) FROM evidence_id_map), 0), \
                 next_pin_id = COALESCE((SELECT MAX(pin_id) FROM evidence_id_map), 0) + 1, \
                 exhausted = 0 \
             WHERE singleton = 1 \
               AND next_pin_id <= COALESCE((SELECT MAX(pin_id) FROM evidence_id_map), 0)",
        )
        .execute(&pool)
        .await
        .map_err(|e| {
            AEGIRNError::Database(format!(
                "cannot advance evidence pin allocator high water: {}",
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

    /// SQLite 主库文件路径（容量/迁移阶段测量使用，只读访问）。
    pub fn sqlite_path(&self) -> &Path {
        &self.sqlite_path
    }

    /// 开启 SQLite 事务（测试/只读场景使用）。
    #[allow(dead_code)]
    pub(crate) async fn begin_sqlite(&self) -> AEGIRNResult<sqlx::Transaction<'_, sqlx::Sqlite>> {
        self.pool
            .begin()
            .await
            .map_err(|e| AEGIRNError::Database(format!("begin sqlite transaction failed: {}", e)))
    }

    /// 读后写事务：立即获取 SQLite 写锁（BEGIN IMMEDIATE），避免延迟事务在
    /// 读快照升级写锁时遇到 SQLITE_BUSY_SNAPSHOT(517)。
    pub(crate) async fn begin_immediate_sqlite(
        &self,
    ) -> AEGIRNResult<sqlx::Transaction<'_, sqlx::Sqlite>> {
        self.pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|e| {
                AEGIRNError::Database(format!("begin immediate sqlite transaction failed: {}", e))
            })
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

    /// 主库、SQLite WAL 和共享内存文件的物理占用。
    pub fn sqlite_file_bytes(&self) -> std::io::Result<u64> {
        sqlite_file_bytes_at(&self.sqlite_path)
    }

    /// 主动执行 WAL 检查点并截断 WAL 文件。
    ///
    /// 返回 SQLite 的 (busy, log_checkpointed, log_written)；启动阶段在无活跃
    /// 读取事务时调用，可把 WAL 回落到一个受控大小，避免历史峰值长期驻留。
    pub async fn checkpoint_wal(&self) -> AEGIRNResult<(i64, i64, i64)> {
        let row: (i64, i64, i64) = sqlx::query_as("PRAGMA wal_checkpoint(TRUNCATE)")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| AEGIRNError::Database(format!("wal checkpoint failed: {}", sanitize_db_error(&e))))?;
        Ok(row)
    }

    /// 每轮最多回收 16,384 个空闲页。旧库未启用 incremental 时等待离线维护。
    pub(crate) async fn reclaim_free_pages(&self) -> Result<u64, sqlx::Error> {
        let mut connection = self.pool.acquire().await?;
        let mode: i64 = sqlx::query_scalar("PRAGMA auto_vacuum").fetch_one(&mut *connection).await?;
        if mode != 2 {
            return Ok(0);
        }
        let before: i64 = sqlx::query_scalar("PRAGMA page_count").fetch_one(&mut *connection).await?;
        let free: i64 = sqlx::query_scalar("PRAGMA freelist_count").fetch_one(&mut *connection).await?;
        if free == 0 {
            return Ok(0);
        }
        sqlx::query("PRAGMA incremental_vacuum(16384)").execute(&mut *connection).await?;
        let after: i64 = sqlx::query_scalar("PRAGMA page_count").fetch_one(&mut *connection).await?;
        let page_size: i64 = sqlx::query_scalar("PRAGMA page_size").fetch_one(&mut *connection).await?;
        Ok((before - after).max(0) as u64 * page_size as u64)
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

/// 主库、SQLite WAL 与 SHM 侧车文件的物理占用合计（每个文件只计一次）。
pub(crate) fn sqlite_file_bytes_at(path: &Path) -> std::io::Result<u64> {
    let mut bytes = std::fs::metadata(path)?.len();
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        match std::fs::metadata(sidecar) {
            Ok(metadata) => bytes = bytes.saturating_add(metadata.len()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(bytes)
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

    #[tokio::test]
    async fn sqlite_connections_apply_wal_size_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wal-limit.db");
        let db = Database::connect_sqlite(&path, 5_000).await.unwrap();
        let pool = db.sqlite_pool().unwrap();
        let limit: i64 = sqlx::query_scalar("PRAGMA journal_size_limit")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(limit, DEFAULT_SQLITE_WAL_SIZE_LIMIT_BYTES);
    }

    #[test]
    fn sqlite_file_bytes_counts_main_wal_and_shm_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("accounting.db");
        std::fs::write(&path, vec![0u8; 100]).unwrap();
        let wal_path = dir.path().join("accounting.db-wal");
        let shm_path = dir.path().join("accounting.db-shm");
        // 无侧车文件时只统计主库。
        assert_eq!(sqlite_file_bytes_at(&path).unwrap(), 100);
        // 侧车文件存在：主库 + WAL + SHM 各计一次，不遗漏不重复。
        std::fs::write(&wal_path, vec![0u8; 128]).unwrap();
        std::fs::write(&shm_path, vec![0u8; 32]).unwrap();
        assert_eq!(sqlite_file_bytes_at(&path).unwrap(), 100 + 128 + 32);
        std::fs::remove_file(&wal_path).unwrap();
        std::fs::remove_file(&shm_path).unwrap();
        assert_eq!(sqlite_file_bytes_at(&path).unwrap(), 100);
    }
}
