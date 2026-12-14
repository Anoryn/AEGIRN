use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::mysql::MySqlPoolOptions;
use sqlx::MySqlPool;
use tracing::info;
use aegirn_app_common::{AEGIRNError, AEGIRNResult};

/// 数据库连接封装。唯一持有 [`MySqlPool`] 的类型。
#[derive(Debug, Clone)]
pub struct Database {
    pool: MySqlPool,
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

/// binlog 物理占用快照（文件系统口径）。
///
/// 依据：`SHOW BINARY LOGS` 需要 `REPLICATION CLIENT` 权限，应用账号通常不具备；
/// binlog 与数据目录同卷，用文件大小求和同样是真实口径，且不依赖额外授权。
/// 目录不可读时返回错误，调用方必须记为「未知」，绝不当作 0。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BinlogFootprint {
    /// 正在使用的 binlog 文件数（不含 `.index`）。
    pub files: u32,
    /// 全部 binlog 文件总字节数。
    pub total_bytes: u64,
    /// 最旧文件的修改时间。
    pub oldest_modified: Option<DateTime<Utc>>,
    /// 最新文件的修改时间。
    pub newest_modified: Option<DateTime<Utc>>,
}

/// `name` 是否为 binlog 数据文件（`<host>-bin.<数字>`，排除 `.index`）。
fn is_binlog_data_file(name: &str) -> bool {
    let Some((_, suffix)) = name.rsplit_once('.') else {
        return false;
    };
    name.contains("-bin.") && !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
}

/// 本库容量统计（数据与索引逻辑占用，来自 information_schema.partitions）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaSize {
    pub data_bytes: u64,
    pub index_bytes: u64,
    pub total_bytes: u64,
}

impl SchemaSize {
    /// 对 SUM 结果做 NULL/DECIMAL/负值归一化；`parts` 为参与统计的表或分区行数。
    /// 返回 None 表示统计不可用（不得当作 0 容量）。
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
    /// 建立连接池。连接串由调用方从环境变量读取，禁止硬编码在源码中。
    pub async fn connect(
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

        info!("database connection pool established");
        Ok(Self { pool })
    }

    /// 返回内部连接池引用，仅供本 crate 的仓储实现使用。
    pub(crate) fn pool(&self) -> &MySqlPool {
        &self.pool
    }

    /// 开启事务（仅供本 crate 的批量写入器使用）。
    pub(crate) async fn begin(&self) -> AEGIRNResult<sqlx::Transaction<'_, sqlx::MySql>> {
        self.pool
            .begin()
            .await
            .map_err(|e| AEGIRNError::Database(format!("begin transaction failed: {}", e)))
    }

    /// 健康检查。失败时返回错误，由 diagnostics 聚合为 Unhealthy。
    pub async fn health_check(&self) -> AEGIRNResult<()> {
        sqlx::query("SELECT 1")
            .execute(self.pool())
            .await
            .map_err(|e| {
                AEGIRNError::Database(format!("health check failed: {}", sanitize_db_error(&e)))
            })?;
        Ok(())
    }

    /// 优雅关闭连接池。
    pub async fn close(&self) {
        self.pool.close().await;
        info!("database connection pool closed");
    }

    /// 本库容量统计（data+index 逻辑占用）。
    ///
    /// 口径：information_schema.partitions 中本 schema 的所有行逐行求和。
    /// 分区表在该视图中每个分区一行（无重复父表行），普通表一行；因此
    /// SUM 天然覆盖 security_event 的全部分区且不会与父表重复计算。
    /// CAST 处理 DECIMAL，COALESCE 处理 NULL；无有效统计行时返回错误，
    /// 绝不返回虚假的低容量。
    ///
    /// 注意：这是**应用层预算口径**，不是 MySQL 硬配额，也不包含
    /// binlog / undo / redo / 共享表空间与文件系统碎片等实际磁盘占用。
    pub async fn schema_size(&self) -> AEGIRNResult<SchemaSize> {
        let row: (Option<i64>, Option<i64>, i64) = sqlx::query_as(
            "SELECT CAST(SUM(data_length) AS SIGNED), \
                    CAST(SUM(index_length) AS SIGNED), \
                    COUNT(*) \
             FROM information_schema.partitions WHERE table_schema = DATABASE()",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| AEGIRNError::Database(format!("schema size probe failed: {e}")))?;
        SchemaSize::from_raw(row.0, row.1, row.2).ok_or_else(|| {
            AEGIRNError::Database("schema size probe returned no usable partition statistics".into())
        })
    }

    /// 数据库实际写入卷的剩余空间（字节）。
    ///
    /// 口径：`SELECT @@datadir`（只读）得到的**真实数据目录**，再取该卷的可用空间。
    /// 这正是 binlog / undo / redo / 表空间共同落盘的位置，因此它是物理磁盘保护的
    /// 正确探测目标 —— 而不是本项目工作区所在盘。
    pub async fn data_volume_free_bytes(&self) -> Result<u64, String> {
        let (datadir,): (String,) = sqlx::query_as("SELECT @@datadir")
            .fetch_one(&self.pool)
            .await
            .map_err(|error| error.to_string())?;
        let path = datadir.trim();
        if path.is_empty() {
            return Err("mysql reported an empty datadir".to_string());
        }
        fs2::available_space(path).map_err(|error| format!("available_space({path}): {error}"))
    }

    /// 统计 binlog 物理占用（`<datadir>` 下的 `*-bin.<序号>` 文件之和）。
    ///
    /// 不执行 `SHOW BINARY LOGS`（无权限），不修改、不删除任何 binlog。
    pub async fn binlog_footprint(&self) -> Result<BinlogFootprint, String> {
        let (datadir,): (String,) = sqlx::query_as("SELECT @@datadir")
            .fetch_one(&self.pool)
            .await
            .map_err(|error| error.to_string())?;
        binlog_footprint_at(datadir.trim())
    }

    /// 兼容旧调用方：返回 data+index 合计字节。
    pub async fn schema_size_bytes(&self) -> AEGIRNResult<u64> {        Ok(self.schema_size().await?.total_bytes)
    }

    /// 当前空闲连接数，用于诊断。
    pub fn idle_connections(&self) -> u32 {
        self.pool.num_idle() as u32
    }

    /// Bounded probe for background sampling. SQLx does not expose active MySQL sessions.
    pub async fn metrics(&self, timeout: Duration) -> DatabaseMetrics {
        let connected = tokio::time::timeout(timeout, self.health_check())
            .await
            .is_ok_and(|result| result.is_ok());
        DatabaseMetrics {
            connected: Some(connected),
            pool_connections: Some(self.pool.size()),
            idle_connections: Some(self.idle_connections()),
            active_connections: None,
        }
    }
}

/// 数据库错误文本脱敏（委托 `aegirn_app_common::redact_error_text`）。
///
/// 覆盖 `user@host`、连接串 URL、SQL 语句片段与引号内标识符（表名/列名/数据值），
/// 防止 sqlx 报错把库结构或账户信息泄露给前端或落盘到日志。
/// `AEGIRNError::Database` 的 Display 亦统一经过同一脱敏器。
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
        // NULL/DECIMAL 输入与空统计不得得到 0 容量。
        assert!(SchemaSize::from_raw(None, Some(1), 3).is_none());
        assert!(SchemaSize::from_raw(Some(1), None, 3).is_none());
        assert!(SchemaSize::from_raw(Some(0), Some(0), 0).is_none());
        // 负值与溢出上界收敛为 0 / saturating。
        let clamped = SchemaSize::from_raw(Some(-5), Some(-2), 1).unwrap();
        assert_eq!(clamped.total_bytes, 0);
        let maxed = SchemaSize::from_raw(Some(i64::MAX), Some(i64::MAX), 1).unwrap();
        assert_eq!(maxed.total_bytes, 2 * (i64::MAX as u64));
    }
}

/// 目录级 binlog 统计（纯函数，便于单测；不做任何写操作）。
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
        // 目录可读但没有任何 binlog 文件：可能是 log_bin 关闭或目录不同 —— 报错而不是报 0。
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

    /// 真实数据目录（只读）：统计当前 binlog 占用，用于运维核对。
    #[tokio::test]
    #[ignore = "reads the live MySQL datadir (read-only); run explicitly with --ignored"]
    async fn binlog_footprint_probe_on_real_directory() {
        let Ok(url) = std::env::var("AEGIRN_DATABASE_URL") else {
            eprintln!("SKIP: AEGIRN_DATABASE_URL not set");
            return;
        };
        let db = crate::database::Database::connect(&url, 1, std::time::Duration::from_secs(5))
            .await
            .expect("connect");
        let footprint = db.binlog_footprint().await.expect("binlog footprint");
        eprintln!(
            "binlog files={} total={:.2} GB oldest={:?} newest={:?}",
            footprint.files,
            footprint.total_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            footprint.oldest_modified,
            footprint.newest_modified
        );
        assert!(footprint.files > 0);
        assert!(footprint.total_bytes > 0);
        db.close().await;
    }

    /// 目录不存在时返回错误（不伪造 0）。
    #[test]
    fn missing_directory_is_an_error_not_zero() {
        assert!(binlog_footprint_at("Z:/definitely/not/here").is_err());
    }
}
