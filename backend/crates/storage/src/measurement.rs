//! 数据库 / WAL 字节测量（R3-15、B4、R2-5）。
//!
//! 口径显式区分，绝不互相替代：
//! - **物理文件字节**：操作系统报告的普通文件长度（`metadata().len()`），包含主库、
//!   SQLite `-wal`、`-shm` 侧车文件以及应用 WAL 目录下的顶层文件；不估算、不按块大小推算。
//!   缺失的侧车文件按 0 字节计并标记 `present=false`，不伪造文件。
//! - **逻辑页字节**：SQLite `PRAGMA page_count * page_size`；`effective_pages = page_count -
//!   freelist_count` 为当前有效页，`reusable_pages = freelist_count` 为可复用页。
//!   WAL 模式下已提交但尚未 checkpoint 的页可能仍只在 `-wal` 中，因此逻辑总量与主文件
//!   物理长度不要求相等；DROP 后的页先进入 freelist 变为可复用页，不等于立即释放磁盘。
//! - **应用 WAL 字节**：WAL 目录顶层文件的物理长度之和（与 `WalManager::space_usage`
//!   同口径），其中 `.seg` 段文件单独列出；不包含 `dead_letter/` 等子目录，也不把
//!   `dead_letter` 误计为可回收段。
//! - **每告警 WAL 字节**：两个测量边界之间 `-wal` 物理字节的净增量除以期间写入的告警数；
//!   净增量为负（发生 checkpoint 截断）或告警数为 0 时返回 `None`，不报 0 冒充测量。
//!   该值是区间聚合口径，包含同区间其他页帧、DDL 页与帧填充，不是单行编码的精确字节数。

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use aegirn_app_common::{AEGIRNError, AEGIRNResult};

use crate::database::Database;

/// 物理文件字节口径说明（随报告输出，便于复算）。
pub const PHYSICAL_BYTE_BASIS: &str =
    "filesystem metadata().len() of main db, SQLite -wal/-shm sidecars and top-level app WAL dir files; missing sidecars are 0 and flagged absent";
pub const LOGICAL_BYTE_BASIS: &str =
    "SQLite PRAGMA page_count*page_size on a live connection; effective=page_count-freelist_count; reusable=freelist_count; uncheckpointed WAL pages may not be in the main file yet";
pub const APP_WAL_BYTE_BASIS: &str =
    "sum of top-level file lengths in app WAL dir (same basis as WalManager::space_usage); .seg segments listed separately; subdirectories excluded";
pub const JOURNAL_SIZE_LIMIT_BASIS: &str =
    "SQLite journal_size_limit is a soft truncation target applied at checkpoint/reset; it is not a hard quota and does not reject writes";

/// SQLite 主库与侧车文件的物理字节。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteFileBytes {
    pub main_bytes: u64,
    pub wal_bytes: u64,
    pub wal_present: bool,
    pub shm_bytes: u64,
    pub shm_present: bool,
    /// 主库 + 实际存在的 -wal/-shm 之和（每个文件只计一次）。
    pub total_bytes: u64,
}

/// SQLite 逻辑页口径。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogicalPageBytes {
    pub page_size: u64,
    pub page_count: u64,
    pub freelist_pages: u64,
    pub effective_pages: u64,
    pub reusable_pages: u64,
    pub logical_total_bytes: u64,
    pub effective_bytes: u64,
    pub reusable_bytes: u64,
}

/// 当前连接实际生效的 SQLite 运行参数（用于 R2-5 现场核验）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteRuntimeConfig {
    pub journal_mode: String,
    pub synchronous: i64,
    pub journal_size_limit_bytes: i64,
    /// 恒为 false：`journal_size_limit` 只是 checkpoint 时的软截断目标，不是硬上限。
    pub journal_size_limit_is_hard_limit: bool,
    pub journal_size_limit_basis: String,
    pub auto_vacuum: i64,
}

/// 应用 WAL 目录物理占用。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppWalFootprint {
    pub dir: PathBuf,
    pub dir_exists: bool,
    pub segment_count: usize,
    pub segment_bytes: u64,
    /// WAL 目录顶层非 `.seg` 文件（如 `.wal.lock`）的物理字节。
    pub other_file_bytes: u64,
    pub total_bytes: u64,
}

/// 一次数据库 / 应用 WAL 的真实测量快照。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageMeasurement {
    pub measured_at: DateTime<Utc>,
    pub sqlite_path: PathBuf,
    pub physical: SqliteFileBytes,
    pub logical: LogicalPageBytes,
    pub runtime: SqliteRuntimeConfig,
    pub app_wal: AppWalFootprint,
    /// 数据库所在卷的剩余字节；探测失败为 None，不伪造 0。
    pub volume_free_bytes: Option<u64>,
    pub physical_byte_basis: String,
    pub logical_byte_basis: String,
    pub app_wal_byte_basis: String,
}

/// 迁移阶段测量记录（0008 / 0009 等）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationPhaseMeasurement {
    pub phase: String,
    pub alerts_written: u64,
    pub wal_bytes_before: u64,
    pub wal_bytes_after: u64,
    pub wal_bytes_delta: i64,
    /// 每告警 WAL 字节（区间净增口径）；delta<0 或 alerts_written=0 时为 None。
    pub wal_bytes_per_alert: Option<f64>,
    pub storage: StorageMeasurement,
    pub boundary: String,
}

/// 测量主库、SQLite 侧车、逻辑页、应用 WAL 与卷剩余空间。
pub async fn measure_database(db: &Database, wal_dir: &Path) -> AEGIRNResult<StorageMeasurement> {
    let pool = db
        .sqlite_pool()
        .ok_or_else(|| AEGIRNError::Database("sqlite pool unavailable for measurement".into()))?;
    measure_pool(pool, db.sqlite_path(), wal_dir).await
}

/// 使用已有连接池执行测量（测试与迁移阶段工具复用同一实现）。
pub async fn measure_pool(
    pool: &SqlitePool,
    sqlite_path: &Path,
    wal_dir: &Path,
) -> AEGIRNResult<StorageMeasurement> {
    let page_size = pragma_i64(pool, "PRAGMA page_size").await?;
    let page_count = pragma_i64(pool, "PRAGMA page_count").await?;
    let freelist = pragma_i64(pool, "PRAGMA freelist_count").await?;
    let synchronous = pragma_i64(pool, "PRAGMA synchronous").await?;
    let journal_size_limit_bytes = pragma_i64(pool, "PRAGMA journal_size_limit").await?;
    let auto_vacuum = pragma_i64(pool, "PRAGMA auto_vacuum").await?;
    let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("sqlite PRAGMA journal_mode failed: {error}")))?;

    let page_size = page_size.max(0) as u64;
    let page_count = page_count.max(0) as u64;
    let freelist_pages = (freelist.max(0) as u64).min(page_count);
    let effective_pages = page_count.saturating_sub(freelist_pages);
    let logical = LogicalPageBytes {
        page_size,
        page_count,
        freelist_pages,
        effective_pages,
        reusable_pages: freelist_pages,
        logical_total_bytes: page_count.saturating_mul(page_size),
        effective_bytes: effective_pages.saturating_mul(page_size),
        reusable_bytes: freelist_pages.saturating_mul(page_size),
    };

    let main_bytes = std::fs::metadata(sqlite_path)
        .map_err(|error| {
            AEGIRNError::Database(format!(
                "cannot stat sqlite main file {}: {error}",
                sqlite_path.display()
            ))
        })?
        .len();
    let (wal_bytes, wal_present) = sidecar_len(sqlite_path, "-wal")?;
    let (shm_bytes, shm_present) = sidecar_len(sqlite_path, "-shm")?;
    let physical = SqliteFileBytes {
        main_bytes,
        wal_bytes,
        wal_present,
        shm_bytes,
        shm_present,
        total_bytes: main_bytes
            .saturating_add(wal_bytes)
            .saturating_add(shm_bytes),
    };

    let volume_dir = sqlite_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let volume_free_bytes = fs2::available_space(volume_dir).ok();

    Ok(StorageMeasurement {
        measured_at: Utc::now(),
        sqlite_path: sqlite_path.to_path_buf(),
        physical,
        logical,
        runtime: SqliteRuntimeConfig {
            journal_mode,
            synchronous,
            journal_size_limit_bytes,
            journal_size_limit_is_hard_limit: false,
            journal_size_limit_basis: JOURNAL_SIZE_LIMIT_BASIS.to_string(),
            auto_vacuum,
        },
        app_wal: measure_app_wal(wal_dir),
        volume_free_bytes,
        physical_byte_basis: PHYSICAL_BYTE_BASIS.to_string(),
        logical_byte_basis: LOGICAL_BYTE_BASIS.to_string(),
        app_wal_byte_basis: APP_WAL_BYTE_BASIS.to_string(),
    })
}

/// 只测量应用 WAL 目录的物理占用（不依赖数据库连接）。
pub fn measure_app_wal(dir: &Path) -> AppWalFootprint {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return AppWalFootprint {
                dir: dir.to_path_buf(),
                dir_exists: false,
                segment_count: 0,
                segment_bytes: 0,
                other_file_bytes: 0,
                total_bytes: 0,
            };
        }
        Err(_) => {
            return AppWalFootprint {
                dir: dir.to_path_buf(),
                dir_exists: true,
                segment_count: 0,
                segment_bytes: 0,
                other_file_bytes: 0,
                total_bytes: 0,
            };
        }
    };
    let mut segment_count = 0usize;
    let mut segment_bytes = 0u64;
    let mut other_file_bytes = 0u64;
    for entry in entries.flatten() {
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if !metadata.is_file() {
            continue;
        }
        let len = metadata.len();
        let path = entry.path();
        if path.extension().is_some_and(|extension| extension == "seg") {
            segment_count += 1;
            segment_bytes = segment_bytes.saturating_add(len);
        } else {
            other_file_bytes = other_file_bytes.saturating_add(len);
        }
    }
    AppWalFootprint {
        dir: dir.to_path_buf(),
        dir_exists: true,
        segment_count,
        segment_bytes,
        other_file_bytes,
        total_bytes: segment_bytes.saturating_add(other_file_bytes),
    }
}

/// 记录一个迁移阶段的测量结果，并计算区间净增的每告警 WAL 字节。
pub fn migration_phase_measurement(
    phase: impl Into<String>,
    alerts_written: u64,
    wal_bytes_before: u64,
    storage: StorageMeasurement,
) -> MigrationPhaseMeasurement {
    let wal_bytes_after = storage.physical.wal_bytes;
    let delta = wal_bytes_after as i128 - wal_bytes_before as i128;
    let wal_bytes_per_alert = if alerts_written > 0 && delta >= 0 {
        Some(delta as f64 / alerts_written as f64)
    } else {
        None
    };
    MigrationPhaseMeasurement {
        phase: phase.into(),
        alerts_written,
        wal_bytes_before,
        wal_bytes_after,
        wal_bytes_delta: delta.clamp(i64::MIN as i128, i64::MAX as i128) as i64,
        wal_bytes_per_alert,
        storage,
        boundary: "net physical -wal file length delta between two measurement boundaries on the same database; includes checkpoint truncation, other pages/DDL frames and frame padding; aggregate measurement, not per-row encoding; None when delta<0 or alerts_written=0".to_string(),
    }
}

/// 当前 SQLite `-wal` 物理字节（文件不存在为 0）。
pub fn sqlite_wal_bytes(sqlite_path: &Path) -> std::io::Result<u64> {
    Ok(sidecar_len(sqlite_path, "-wal")
        .map_err(|error| std::io::Error::other(error.to_string()))?
        .0)
}

async fn pragma_i64(pool: &SqlitePool, pragma: &str) -> AEGIRNResult<i64> {
    sqlx::query_scalar(pragma)
        .fetch_one(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("sqlite {pragma} failed: {error}")))
}

fn sidecar_len(sqlite_path: &Path, suffix: &str) -> AEGIRNResult<(u64, bool)> {
    let mut sidecar = sqlite_path.as_os_str().to_os_string();
    sidecar.push(suffix);
    match std::fs::metadata(&sidecar) {
        Ok(metadata) => Ok((metadata.len(), true)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok((0, false)),
        Err(error) => Err(AEGIRNError::Database(format!(
            "cannot stat sqlite sidecar {}: {error}",
            PathBuf::from(sidecar).display()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
    use std::time::Duration;

    async fn raw_pool(path: &Path) -> SqlitePool {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_secs(5));
        SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn measurement_distinguishes_physical_logical_reusable_and_app_wal_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("measure.db");
        let pool = raw_pool(&db_path).await;
        sqlx::query("CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT NOT NULL)")
            .execute(&pool)
            .await
            .unwrap();
        // 写入足够多的页，再删除大部分行制造 freelist 可复用页。
        for index in 0..200 {
            sqlx::query("INSERT INTO t(body) VALUES (?)")
                .bind(format!("{index:04}-{}", "x".repeat(2048)))
                .execute(&pool)
                .await
                .unwrap();
        }
        sqlx::query("DELETE FROM t WHERE id <= 150")
            .execute(&pool)
            .await
            .unwrap();

        let wal_dir = dir.path().join("app-wal");
        std::fs::create_dir_all(&wal_dir).unwrap();
        std::fs::write(wal_dir.join("wal-00000000000000000001.seg"), vec![0u8; 100]).unwrap();
        std::fs::write(wal_dir.join(".wal.lock"), vec![0u8; 5]).unwrap();
        std::fs::create_dir_all(wal_dir.join("dead_letter")).unwrap();
        std::fs::write(wal_dir.join("dead_letter").join("ignored.seg"), vec![0u8; 999]).unwrap();

        let measured = measure_pool(&pool, &db_path, &wal_dir).await.unwrap();
        assert!(measured.physical.main_bytes > 0);
        assert_eq!(
            measured.physical.total_bytes,
            measured.physical.main_bytes
                + measured.physical.wal_bytes
                + measured.physical.shm_bytes
        );
        assert!(measured.physical.wal_present, "WAL mode creates -wal sidecar");
        assert!(
            measured.physical.shm_present,
            "live WAL connection keeps -shm sidecar; file-level trio is measurable"
        );
        assert!(measured.physical.shm_bytes > 0);
        assert_eq!(measured.runtime.journal_mode.to_ascii_lowercase(), "wal");
        assert!(!measured.runtime.journal_size_limit_is_hard_limit);
        assert!(measured.runtime.journal_size_limit_basis.contains("not a hard quota"));

        assert!(measured.logical.page_size >= 512);
        assert!(measured.logical.page_count >= 1);
        assert_eq!(
            measured.logical.logical_total_bytes,
            measured.logical.page_count * measured.logical.page_size
        );
        assert_eq!(
            measured.logical.effective_pages + measured.logical.reusable_pages,
            measured.logical.page_count
        );
        assert_eq!(
            measured.logical.effective_bytes + measured.logical.reusable_bytes,
            measured.logical.logical_total_bytes
        );
        assert!(
            measured.logical.reusable_pages > 0,
            "deleted rows must surface as reusable freelist pages, not as free disk"
        );
        assert!(measured.logical.reusable_bytes > 0);

        assert_eq!(measured.app_wal.segment_count, 1);
        assert_eq!(measured.app_wal.segment_bytes, 100);
        assert_eq!(measured.app_wal.other_file_bytes, 5);
        assert_eq!(measured.app_wal.total_bytes, 105);
        assert!(measured.volume_free_bytes.is_some());
        pool.close().await;
    }

    #[test]
    fn app_wal_measurement_reports_missing_directory_without_fabricating_files() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist");
        let footprint = measure_app_wal(&missing);
        assert!(!footprint.dir_exists);
        assert_eq!(footprint.total_bytes, 0);
        assert_eq!(footprint.segment_count, 0);
    }

    /// R2-5：文件级测量——主库 / `-wal` / `-shm` 三件套各自独立计测；
    /// 缺失侧车按 0 字节 + `present=false` 如实报告，不伪造文件；
    /// 卷余量字段来自 fs2 真实探测（失败为 None，不伪造 0）。
    #[tokio::test]
    async fn file_trio_reports_missing_sidecars_as_zero_and_volume_free_is_real() {
        let dir = tempfile::tempdir().unwrap();
        // 池打开在 pool.db 上，但被测文件是无侧车的裸主库文件（测试构造场景）。
        let pool = raw_pool(&dir.path().join("pool.db")).await;
        let bare = dir.path().join("bare.db");
        std::fs::write(&bare, vec![0u8; 10]).unwrap();
        let wal_dir = dir.path().join("app-wal");
        std::fs::create_dir_all(&wal_dir).unwrap();

        let measured = measure_pool(&pool, &bare, &wal_dir).await.unwrap();
        assert_eq!(measured.physical.main_bytes, 10);
        assert!(!measured.physical.wal_present);
        assert_eq!(measured.physical.wal_bytes, 0);
        assert!(!measured.physical.shm_present);
        assert_eq!(measured.physical.shm_bytes, 0);
        assert_eq!(measured.physical.total_bytes, 10);
        // 卷余量字段存在且为真实探测值（临时目录卷必然有剩余空间）。
        assert!(measured.volume_free_bytes.is_some());
        assert!(measured.volume_free_bytes.unwrap() > 0);
        pool.close().await;
    }

    #[tokio::test]
    async fn migration_phases_measure_0008_and_0009_with_explicit_wal_boundaries() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("phases.db");
        let wal_dir = dir.path().join("app-wal");
        let pool = raw_pool(&db_path).await;

        for sql in [
            include_str!("../../../migrations-sqlite/0001_init.sql"),
            include_str!("../../../migrations-sqlite/0002_event_query_indexes.sql"),
            include_str!("../../../migrations-sqlite/0003_source_time_index.sql"),
            include_str!("../../../migrations-sqlite/0004_quarantine.sql"),
            include_str!("../../../migrations-sqlite/0005_trust_list.sql"),
            include_str!("../../../migrations-sqlite/0006_alert_evidence_refs.sql"),
            include_str!("../../../migrations-sqlite/0007_alert_evidence_store.sql"),
        ] {
            sqlx::raw_sql(sql).execute(&pool).await.unwrap();
        }

        // 在 0007 之后写入告警行，作为 0008 回填的输入。
        for index in 0..10 {
            sqlx::query(
                "INSERT INTO security_event(event_id, device_id, event_type, event_time, ingest_time, source, severity, schema_version, payload) \
                 VALUES (?, 'device', 'alert', '2026-12-16T00:00:00Z', '2026-12-16T00:00:00Z', 'test', 3, 1, '{}')",
            )
            .bind(format!("alert-{index}"))
            .execute(&pool)
            .await
            .unwrap();
        }
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&pool)
            .await
            .unwrap();

        let before = measure_pool(&pool, &db_path, &wal_dir).await.unwrap();
        let wal_before = before.physical.wal_bytes;

        sqlx::raw_sql(include_str!(
            "../../../migrations-sqlite/0008_evidence_lifecycle_audit_drop.sql"
        ))
        .execute(&pool)
        .await
        .unwrap();
        let after_0008 = measure_pool(&pool, &db_path, &wal_dir).await.unwrap();
        let phase_0008 =
            migration_phase_measurement("0008", 10, wal_before, after_0008.clone());
        assert_eq!(phase_0008.phase, "0008");
        assert_eq!(phase_0008.alerts_written, 10);
        assert_eq!(phase_0008.wal_bytes_before, wal_before);
        assert_eq!(phase_0008.wal_bytes_after, after_0008.physical.wal_bytes);
        assert_eq!(
            phase_0008.wal_bytes_delta,
            after_0008.physical.wal_bytes as i64 - wal_before as i64
        );
        if phase_0008.wal_bytes_delta >= 0 {
            assert_eq!(
                phase_0008.wal_bytes_per_alert,
                Some(phase_0008.wal_bytes_delta as f64 / 10.0)
            );
        } else {
            assert!(phase_0008.wal_bytes_per_alert.is_none());
        }
        // 0008 新增表/索引已可测量；逻辑页与物理口径同时存在。
        assert!(phase_0008.storage.logical.page_count >= before.logical.page_count);
        assert!(phase_0008.storage.physical.main_bytes > 0);

        sqlx::raw_sql(include_str!(
            "../../../migrations-sqlite/0009_evidence_pin_allocator.sql"
        ))
        .execute(&pool)
        .await
        .unwrap();
        let after_0009 = measure_pool(&pool, &db_path, &wal_dir).await.unwrap();
        let phase_0009 = migration_phase_measurement(
            "0009",
            0,
            after_0008.physical.wal_bytes,
            after_0009.clone(),
        );
        assert!(phase_0009.wal_bytes_per_alert.is_none(), "zero alerts must be None");
        assert!(phase_0009.wal_bytes_after > 0);

        // 负增量（checkpoint 截断）不报告每告警字节。
        let truncated = migration_phase_measurement(
            "negative",
            5,
            after_0009.physical.wal_bytes + 128,
            after_0009.clone(),
        );
        assert_eq!(truncated.wal_bytes_delta, -128);
        assert!(truncated.wal_bytes_per_alert.is_none());
        assert!(truncated.boundary.contains("not per-row encoding"));
        pool.close().await;
    }
}
