use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;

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

/// 写锁优先闸门：实时安全事件写入优先于后台清理（retention）。
///
/// SQLite 只有单写者。后台清理若与实时批量提交同时争锁，实时链路会被拖慢。
/// 该闸门是**进程内协作**机制（不改变 SQLite 锁语义、不关闭 WAL/同步持久性）：
/// - 实时写入（批量提交等安全事件写入）持有 `realtime` 计数；
/// - 清理任务进入写事务前登记 `maintenance_waiting`，等待当前实时写在途事务完成；
/// - 等待期间新实时写让位（不再插队），保证清理获得**有界**的一次写事务机会；
/// - 清理释放后立即唤醒实时写，实时写只承受单个有界清理事务的等待。
/// - 清理任务本身按小批次执行并在批间休眠，因此不会永久占用写通道。
struct WriteGate {
    state: Mutex<WriteGateState>,
    changed: watch::Sender<u64>,
}

#[derive(Default)]
struct WriteGateState {
    realtime_active: usize,
    maintenance_active: bool,
    maintenance_waiting: bool,
}

impl std::fmt::Debug for WriteGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WriteGate")
    }
}

impl WriteGate {
    fn new() -> Arc<Self> {
        let (changed, _) = watch::channel(0u64);
        Arc::new(Self {
            state: Mutex::new(WriteGateState::default()),
            changed,
        })
    }

    fn notify(&self) {
        self.changed
            .send_modify(|version| *version = version.wrapping_add(1));
    }
}

/// 写闸门守卫：drop 时释放对应计数并唤醒等待者。
pub struct WriteGuard {
    gate: Arc<WriteGate>,
    maintenance: bool,
}

impl std::fmt::Debug for WriteGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteGuard")
            .field("maintenance", &self.maintenance)
            .finish()
    }
}

impl Drop for WriteGuard {
    fn drop(&mut self) {
        {
            let mut state = self
                .gate
                .state
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if self.maintenance {
                state.maintenance_active = false;
            } else {
                state.realtime_active = state.realtime_active.saturating_sub(1);
            }
        }
        self.gate.notify();
    }
}

impl Database {
    /// 获取实时写优先守卫（批量事件提交与安全事件投影）。
    pub async fn realtime_write_guard(&self) -> WriteGuard {
        let mut changed = self.write_gate.changed.subscribe();
        loop {
            {
                let mut state = self
                    .write_gate
                    .state
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                if !state.maintenance_active && !state.maintenance_waiting {
                    state.realtime_active += 1;
                    return WriteGuard {
                        gate: self.write_gate.clone(),
                        maintenance: false,
                    };
                }
            }
            if changed.changed().await.is_err() {
                tokio::task::yield_now().await;
            }
        }
    }

    /// 获取后台清理写守卫（低优先级、有界事务专用）。
    ///
    /// 登记等待后不再允许新的实时写插队；等待当前实时写在途事务完成后独占执行
    /// 一个短事务。调用方必须在持有守卫期间只执行单批有界写事务并尽快释放。
    pub async fn maintenance_write_guard(&self) -> WriteGuard {
        let mut changed = self.write_gate.changed.subscribe();
        loop {
            {
                let mut state = self
                    .write_gate
                    .state
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                if !state.maintenance_active {
                    if state.realtime_active == 0 {
                        state.maintenance_active = true;
                        state.maintenance_waiting = false;
                        return WriteGuard {
                            gate: self.write_gate.clone(),
                            maintenance: true,
                        };
                    }
                    state.maintenance_waiting = true;
                }
            }
            if changed.changed().await.is_err() {
                tokio::task::yield_now().await;
            }
        }
    }
}

/// SQLite 数据库连接池和用于容量统计的文件路径。
#[derive(Debug, Clone)]
pub struct Database {
    pool: SqlitePool,
    /// SQLite 文件绝对路径，用于容量与磁盘统计。
    sqlite_path: PathBuf,
    /// 进程内实时/清理写优先级闸门。
    write_gate: Arc<WriteGate>,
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
    /// 连接级 PRAGMA（synchronous/foreign_keys/busy_timeout/journal_size_limit）在
    /// `after_connect` 设置；数据库级持久 PRAGMA（journal_mode=WAL / auto_vacuum）
    /// 只在建池前用一次性连接设置，避免每个新连接执行 `PRAGMA journal_mode=WAL`
    /// 时等待独占锁（大库 + 持续写入下会触发 10s busy_timeout，阻塞启动）。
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
        // 一次性连接：仅设置数据库级持久 PRAGMA（WAL 与 incremental auto_vacuum 写入
        // 数据库头，后续连接自动继承），不设置每连接选项，避免触发锁等待。
        {
            use sqlx::Connection;
            let init_options = SqliteConnectOptions::new()
                .filename(path)
                .create_if_missing(true)
                .busy_timeout(timeout);
            let mut connection = sqlx::SqliteConnection::connect_with(&init_options)
                .await
                .map_err(|e| {
                    AEGIRNError::Database(format!(
                        "cannot open SQLite {} for initialization: {}",
                        path.display(),
                        sanitize_db_error(&e)
                    ))
                })?;
            // 仅在模式不匹配时设置（写型 PRAGMA 会取写锁；已是目标模式时只读查询，避免阻塞）。
            // 顺序要求：auto_vacuum 必须在首次创建 WAL/表之前设置，否则不会生效。
            let auto_vacuum: i64 = sqlx::query_scalar("PRAGMA auto_vacuum")
                .fetch_one(&mut connection)
                .await
                .map_err(|e| {
                    AEGIRNError::Database(format!(
                        "cannot read SQLite auto_vacuum: {}",
                        sanitize_db_error(&e)
                    ))
                })?;
            if auto_vacuum != 2 {
                sqlx::query("PRAGMA auto_vacuum=INCREMENTAL")
                    .execute(&mut connection)
                    .await
                    .map_err(|e| {
                        AEGIRNError::Database(format!(
                            "cannot initialize SQLite auto_vacuum: {}",
                            sanitize_db_error(&e)
                        ))
                    })?;
            }
            let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode")
                .fetch_one(&mut connection)
                .await
                .map_err(|e| {
                    AEGIRNError::Database(format!(
                        "cannot read SQLite journal_mode: {}",
                        sanitize_db_error(&e)
                    ))
                })?;
            if !journal_mode.eq_ignore_ascii_case("wal") {
                sqlx::query("PRAGMA journal_mode=WAL")
                    .execute(&mut connection)
                    .await
                    .map_err(|e| {
                        AEGIRNError::Database(format!(
                            "cannot initialize SQLite journal_mode=WAL: {}",
                            sanitize_db_error(&e)
                        ))
                    })?;
            }
            connection.close().await.map_err(|e| {
                AEGIRNError::Database(format!(
                    "cannot close SQLite initialization connection: {}",
                    sanitize_db_error(&e)
                ))
            })?;
        }
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .busy_timeout(timeout)
            .synchronous(sqlx::sqlite::SqliteSynchronous::Normal)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .acquire_timeout(timeout.max(Duration::from_secs(1)))
            .after_connect(move |connection, _meta| {
                let busy = busy_timeout_ms.max(100) as i64;
                Box::pin(async move {
                    // 仅连接级 PRAGMA（不取数据库级独占锁，可并发执行）。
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
            write_gate: WriteGate::new(),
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
        // 分小批回收空闲页：单次 incremental_vacuum(16384) 会持写锁数秒到十余秒，
        // 阻塞持久化写入；改为多次小块（每块 256 页，最多 16 块 = 4096 页）并在
        // 块间短暂让出。每块走后台清理写闸门，不抢占实时事件提交。
        let mut reclaimed_pages: i64 = 0;
        for _ in 0..16 {
            let free: i64 = sqlx::query_scalar("PRAGMA freelist_count")
                .fetch_one(&mut *connection)
                .await?;
            if free <= 0 {
                break;
            }
            let guard = self.maintenance_write_guard().await;
            let pages_before: i64 = sqlx::query_scalar("PRAGMA page_count")
                .fetch_one(&mut *connection)
                .await?;
            sqlx::query("PRAGMA incremental_vacuum(256)")
                .execute(&mut *connection)
                .await?;
            let pages_after: i64 = sqlx::query_scalar("PRAGMA page_count")
                .fetch_one(&mut *connection)
                .await?;
            reclaimed_pages += (pages_before - pages_after).max(0);
            drop(guard);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let page_size: i64 = sqlx::query_scalar("PRAGMA page_size")
            .fetch_one(&mut *connection)
            .await?;
        Ok(reclaimed_pages.max(0) as u64 * page_size as u64)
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

    #[tokio::test]
    async fn new_pool_connection_does_not_run_locking_pragma() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("conn-pragma.db");
        let db = Database::connect_sqlite(&path, 500).await.unwrap();
        let pool = db.sqlite_pool().unwrap();
        let mut conn1 = pool.acquire().await.unwrap();
        sqlx::query("CREATE TABLE IF NOT EXISTS t_lock(x INTEGER)")
            .execute(&mut *conn1)
            .await
            .unwrap();
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn1).await.unwrap();
        sqlx::query("INSERT INTO t_lock VALUES(1)")
            .execute(&mut *conn1)
            .await
            .unwrap();
        // 旧实现每个新连接执行 PRAGMA journal_mode=WAL，会等待写锁直到 busy_timeout；
        // 现在连接级 after_connect 只执行非锁定 PRAGMA，应能立即建立连接。
        let started = std::time::Instant::now();
        let conn2 = pool
            .acquire()
            .await
            .expect("new connection must not block on journal_mode PRAGMA");
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(300),
            "new connection blocked on locking PRAGMA: {elapsed:?}"
        );
        drop(conn2);
        sqlx::query("ROLLBACK").execute(&mut *conn1).await.unwrap();
        drop(conn1);
        db.close().await;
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
