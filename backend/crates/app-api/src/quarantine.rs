//! 文件隔离区：隔离、列表、恢复、彻底删除。
//!
//! 安全约束：
//! - 只接受绝对路径中的普通文件，拒绝系统关键目录与 AEGIRN 自身文件；
//! - 跨盘移动采用「复制 → SHA-256 校验 → 删除源」，失败回滚；
//! - 恢复前拒绝覆盖已存在目标，并复核隔离文件摘要；
//! - 所有文件系统改动之前先在 SQLite 写入待办记录（pending），崩溃后由
//!   启动对账 [`reconcile`] 按文件两侧实际存在性安全收尾，避免「文件被移走但
//!   无 UI 记录」或「记录指向已永久删除文件」的悬空状态。
//!
//! # 状态机
//!
//! | 状态 | 含义 | 收尾去向 |
//! |---|---|---|
//! | `pending_quarantine` | 待办已登记，源文件尚未移入隔离区 | `quarantined` / `orphaned`，或回滚后清除记录 |
//! | `pending_delete` | 待办已登记，隔离文件尚未删除 | `deleted` |
//! | `pending_restore` | 待办已登记，隔离文件尚未移回 | `restored` / `orphaned` |
//! | `quarantined` | 终态：文件在隔离区 | — |
//! | `restored` | 终态：文件已回到原路径 | — |
//! | `deleted` | 终态：文件已物理删除 | — |
//! | `orphaned` | 终态：崩溃后两侧均缺失，仅留审计记录 | — |

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::FromRow;
use tokio::io::AsyncReadExt;
use uuid::Uuid;
use aegirn_storage::Database;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineError {
    InvalidInput(&'static str),
    NotFound(&'static str),
    Conflict(&'static str),
    Io,
    Database,
}

impl QuarantineError {
    pub fn api_code(self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "E_INVALID_INPUT",
            Self::NotFound(_) => "E_NOT_FOUND",
            Self::Conflict(_) => "E_CONFLICT",
            Self::Io => "E_IO",
            Self::Database => "E_DATABASE",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidInput(message)
            | Self::NotFound(message)
            | Self::Conflict(message) => message,
            Self::Io => "file operation failed; quarantine state was not changed",
            Self::Database => "quarantine record operation failed",
        }
    }
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct QuarantineRecord {
    pub id: String,
    pub original_path: String,
    pub quarantine_path: String,
    pub sha256: String,
    pub file_size: i64,
    pub rule_id: Option<String>,
    pub created_at: DateTime<Utc>,
    pub status: String,
}

pub const STATUS_QUARANTINED: &str = "quarantined";
pub const STATUS_RESTORED: &str = "restored";
pub const STATUS_DELETED: &str = "deleted";
pub const STATUS_PENDING_QUARANTINE: &str = "pending_quarantine";
pub const STATUS_PENDING_DELETE: &str = "pending_delete";
pub const STATUS_PENDING_RESTORE: &str = "pending_restore";
pub const STATUS_ORPHANED: &str = "orphaned";

/// 隔离目录：`<data_root>/quarantine`。
pub fn quarantine_dir(data_root: &Path) -> PathBuf {
    data_root.join("quarantine")
}

fn normalize(path: &Path) -> String {
    let mut text = path.to_string_lossy().replace('/', "\\");
    // canonicalize() 在 Windows 上返回 `\\?\` 前缀，必须先剥离，
    // 否则 C:\Windows 等系统目录校验会被绕过。
    if let Some(rest) = text.strip_prefix("\\\\?\\UNC\\") {
        text = format!("\\\\{rest}");
    } else if let Some(rest) = text.strip_prefix("\\\\?\\") {
        text = rest.to_string();
    }
    text.to_ascii_lowercase()
}

/// 去掉 Windows `\\?\` 前缀，给 API/UI 展示可读的绝对路径。
fn display_path(path: &Path) -> String {
    let text = path.to_string_lossy();
    text.strip_prefix("\\\\?\\").unwrap_or(&text).replace('/', "\\")
}

fn is_within(path: &Path, root: &Path) -> bool {
    let path = normalize(path);
    let root = normalize(root);
    path == root || path.starts_with(&(root + "\\"))
}

/// 校验源路径：绝对路径、普通文件、不在系统关键目录或 AEGIRN 自身目录。
pub fn validate_source(path: &Path, data_root: &Path) -> Result<PathBuf, QuarantineError> {
    if !path.is_absolute() {
        return Err(QuarantineError::InvalidInput("file_path must be absolute"));
    }
    let windows_roots = [
        PathBuf::from(r"C:\Windows"),
        std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_default(),
        PathBuf::from(r"C:\ProgramData\Microsoft\Windows Defender"),
        PathBuf::from(r"C:\Program Files\WindowsApps"),
    ];
    let self_roots = [
        std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(Path::to_path_buf))
            .unwrap_or_default(),
        data_root.to_path_buf(),
        quarantine_dir(data_root),
    ];
    let protected: Vec<&PathBuf> = windows_roots
        .iter()
        .chain(self_roots.iter())
        .filter(|root| !root.as_os_str().is_empty())
        .collect();

    // 先用原始路径拒绝，绝不打开/复制系统关键文件。
    for root in &protected {
        if is_within(path, root) {
            return Err(QuarantineError::InvalidInput(
                "system-critical or AEGIRN own files cannot be quarantined",
            ));
        }
    }
    let canonical = path
        .canonicalize()
        .map_err(|_| QuarantineError::NotFound("file does not exist or is not accessible"))?;
    if !canonical.is_file() {
        return Err(QuarantineError::InvalidInput("path is not a regular file"));
    }
    for root in &protected {
        let root = root.canonicalize().unwrap_or_else(|_| (*root).clone());
        if is_within(&canonical, &root) {
            return Err(QuarantineError::InvalidInput(
                "system-critical or AEGIRN own files cannot be quarantined",
            ));
        }
    }
    Ok(canonical)
}

async fn sha256_of(path: &Path) -> Result<String, QuarantineError> {
    let mut file = tokio::fs::File::open(path)
        .await
        .map_err(|_| QuarantineError::Io)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .await
            .map_err(|_| QuarantineError::Io)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

async fn hash_matches(path: &Path, expected: &str) -> Result<bool, QuarantineError> {
    let actual = sha256_of(path).await?;
    Ok(actual.eq_ignore_ascii_case(expected))
}

/// 复制 → 校验摘要 → 删除源。失败时清理已复制的目标，保留源文件。
async fn move_with_hash(source: &Path, target: &Path, expected: &str) -> Result<(), QuarantineError> {
    tokio::fs::copy(source, target)
        .await
        .map_err(|_| QuarantineError::Io)?;
    match sha256_of(target).await {
        Ok(actual) if actual.eq_ignore_ascii_case(expected) => {}
        _ => {
            let _ = tokio::fs::remove_file(target).await;
            return Err(QuarantineError::Io);
        }
    }
    if let Err(error) = tokio::fs::remove_file(source).await {
        let _ = tokio::fs::remove_file(target).await;
        tracing::error!(path = %source.display(), %error, "quarantine rollback failed after copy");
        return Err(QuarantineError::Io);
    }
    Ok(())
}

async fn insert_record(db: &Database, record: &QuarantineRecord) -> Result<(), QuarantineError> {
    let sql = "INSERT INTO quarantine_record \
        (id, original_path, quarantine_path, sha256, file_size, rule_id, created_at, status) \
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
    let result = if let Some(pool) = db.sqlite_pool() {
        sqlx::query(sql)
            .bind(&record.id)
            .bind(&record.original_path)
            .bind(&record.quarantine_path)
            .bind(&record.sha256)
            .bind(record.file_size)
            .bind(&record.rule_id)
            .bind(record.created_at)
            .bind(&record.status)
            .execute(pool)
            .await
            .map(|_| ())
    } else {
        return Err(QuarantineError::Database);
    };
    result.map_err(|error| {
        tracing::error!(error = %error, "failed to insert quarantine record");
        QuarantineError::Database
    })
}

async fn get_record(db: &Database, id: &str) -> Result<QuarantineRecord, QuarantineError> {
    let sql = "SELECT id, original_path, quarantine_path, sha256, file_size, rule_id, created_at, status \
               FROM quarantine_record WHERE id = ?";
    let result = if let Some(pool) = db.sqlite_pool() {
        sqlx::query_as::<_, QuarantineRecord>(sql)
            .bind(id)
            .fetch_optional(pool)
            .await
    } else {
        return Err(QuarantineError::Database);
    };
    result
        .map_err(|error| {
            tracing::error!(error = %error, "failed to read quarantine record");
            QuarantineError::Database
        })?
        .ok_or(QuarantineError::NotFound("quarantine record not found"))
}

async fn update_status(
    db: &Database,
    id: &str,
    status: &str,
) -> Result<(), QuarantineError> {
    let sql = "UPDATE quarantine_record SET status = ? WHERE id = ?";
    let result = if let Some(pool) = db.sqlite_pool() {
        sqlx::query(sql)
            .bind(status)
            .bind(id)
            .execute(pool)
            .await
            .map(|_| ())
    } else {
        return Err(QuarantineError::Database);
    };
    result.map_err(|error| {
        tracing::error!(error = %error, "failed to update quarantine record");
        QuarantineError::Database
    })
}

async fn remove_record(db: &Database, id: &str) -> Result<(), QuarantineError> {
    let sql = "DELETE FROM quarantine_record WHERE id = ?";
    let result = if let Some(pool) = db.sqlite_pool() {
        sqlx::query(sql)
            .bind(id)
            .execute(pool)
            .await
            .map(|_| ())
    } else {
        return Err(QuarantineError::Database);
    };
    result.map_err(|error| {
        tracing::error!(error = %error, "failed to remove quarantine record");
        QuarantineError::Database
    })
}

/// 待办记录是否属于「尚未完成、不应作为普通可处置项展示」的状态。
fn is_pending(status: &str) -> bool {
    status.starts_with("pending_")
}

/// 列表隐藏：待办（半完成）与不可恢复的 orphaned 记录不进入普通隔离清单，
/// 避免前端把它们当成可恢复/可删除的正常隔离项。
fn is_hidden_from_list(status: &str) -> bool {
    is_pending(status) || status == STATUS_ORPHANED
}

pub async fn list(db: &Database) -> Result<Vec<QuarantineRecord>, QuarantineError> {
    let sql = "SELECT id, original_path, quarantine_path, sha256, file_size, rule_id, created_at, status \
               FROM quarantine_record ORDER BY created_at DESC LIMIT 500";
    let result = if let Some(pool) = db.sqlite_pool() {
        sqlx::query_as::<_, QuarantineRecord>(sql).fetch_all(pool).await
    } else {
        return Err(QuarantineError::Database);
    };
    let rows = result.map_err(|error| {
        tracing::error!(error = %error, "failed to list quarantine records");
        QuarantineError::Database
    })?;
    Ok(rows
        .into_iter()
        .filter(|record| !is_hidden_from_list(&record.status))
        .collect())
}

pub async fn quarantine_file(
    db: &Database,
    data_root: &Path,
    file_path: &str,
    rule_id: Option<String>,
) -> Result<QuarantineRecord, QuarantineError> {
    let path = Path::new(file_path);
    let source = validate_source(path, data_root)?;
    let sha256 = sha256_of(&source).await?;
    let file_size = tokio::fs::metadata(&source)
        .await
        .map_err(|_| QuarantineError::Io)?
        .len() as i64;

    let dir = quarantine_dir(data_root);
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|_| QuarantineError::Io)?;
    let name = source
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .filter(|name| !name.is_empty() && !name.contains('\\') && !name.contains('/'))
        .unwrap_or_else(|| "quarantined.bin".to_string());
    let id = Uuid::new_v4().to_string();
    let target = dir.join(format!("{id}-{name}"));
    if target.exists() {
        return Err(QuarantineError::Conflict("quarantine file name collision"));
    }

    // 先登记待办，再触碰任何文件；崩溃后由 reconcile 收尾。
    let record = QuarantineRecord {
        id,
        original_path: display_path(&source),
        quarantine_path: target.to_string_lossy().to_string(),
        sha256,
        file_size,
        rule_id,
        created_at: Utc::now(),
        status: STATUS_PENDING_QUARANTINE.to_string(),
    };
    insert_record(db, &record).await?;

    if let Err(error) = move_with_hash(&source, &target, &record.sha256).await {
        // 尽力回滚：把文件放回原路径；回滚失败则保留待办，等待启动对账处理。
        if rollback_quarantine(&source, &target).await.is_err() {
            tracing::error!(
                id = %record.id,
                "quarantine rollback failed; reconcile will retry at startup"
            );
        } else {
            let _ = remove_record(db, &record.id).await;
        }
        return Err(error);
    }
    update_status(db, &record.id, STATUS_QUARANTINED).await?;
    let mut finalized = record;
    finalized.status = STATUS_QUARANTINED.to_string();
    Ok(finalized)
}

/// 隔离失败后的回滚：两侧存在性与摘要决定如何清理，绝不覆盖已存在的原文件。
async fn rollback_quarantine(source: &Path, target: &Path) -> Result<(), QuarantineError> {
    if !target.is_file() {
        // 复制未开始或副本已被清理；源文件应仍在原位。
        return Ok(());
    }
    if source.exists() {
        // 两侧都在：目标是多余副本，丢弃；绝不覆盖源文件。
        let _ = tokio::fs::remove_file(target).await;
        return Ok(());
    }
    // 副本在、源不在：把副本移回原路径，摘要复核通过后才算回滚完成。
    let actual = sha256_of(target).await?;
    move_with_hash(target, source, &actual).await
}

pub async fn restore_file(db: &Database, id: &str) -> Result<QuarantineRecord, QuarantineError> {
    let record = get_record(db, id).await?;
    if record.status != STATUS_QUARANTINED {
        return Err(QuarantineError::Conflict(
            "only quarantined files can be restored",
        ));
    }
    let quarantined = PathBuf::from(&record.quarantine_path);
    if !quarantined.is_file() {
        return Err(QuarantineError::NotFound("quarantined file is missing"));
    }
    let actual = sha256_of(&quarantined).await?;
    if !actual.eq_ignore_ascii_case(&record.sha256) {
        return Err(QuarantineError::Conflict("quarantined file hash mismatch"));
    }
    let original = PathBuf::from(&record.original_path);
    if original.exists() {
        return Err(QuarantineError::Conflict(
            "original path already exists; overwrite is refused",
        ));
    }
    if let Some(parent) = original.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|_| QuarantineError::Io)?;
    }

    // 先登记待办，再移回；崩溃后由 reconcile 收尾。
    update_status(db, id, STATUS_PENDING_RESTORE).await?;

    if let Err(error) = move_with_hash(&quarantined, &original, &record.sha256).await {
        // 尽力回滚：文件已到原路径但隔离区副本缺失时，把它移回隔离区。
        if original.is_file() && !quarantined.exists() {
            if let Ok(restored_hash) = sha256_of(&original).await {
                let _ = move_with_hash(&original, &quarantined, &restored_hash).await;
            }
        }
        if quarantined.is_file() {
            let _ = update_status(db, id, STATUS_QUARANTINED).await;
        } else {
            tracing::error!(
                id = %record.id,
                "restore rollback incomplete; reconcile will retry at startup"
            );
        }
        return Err(error);
    }
    update_status(db, id, STATUS_RESTORED).await?;
    let mut restored = record;
    restored.status = STATUS_RESTORED.to_string();
    Ok(restored)
}

pub async fn delete_file(db: &Database, id: &str) -> Result<QuarantineRecord, QuarantineError> {
    let record = get_record(db, id).await?;
    if record.status != STATUS_QUARANTINED {
        return Err(QuarantineError::Conflict(
            "only quarantined files can be permanently deleted",
        ));
    }
    let quarantined = PathBuf::from(&record.quarantine_path);
    if !quarantined.is_file() {
        return Err(QuarantineError::NotFound("quarantined file is missing"));
    }
    let actual = sha256_of(&quarantined).await?;
    if !actual.eq_ignore_ascii_case(&record.sha256) {
        return Err(QuarantineError::Conflict("quarantined file hash mismatch"));
    }

    // 先登记待办，再删文件；崩溃后由 reconcile 收尾（文件已删则直接归档为 deleted）。
    update_status(db, id, STATUS_PENDING_DELETE).await?;

    let remove_failed = tokio::fs::remove_file(&quarantined).await.is_err();
    if remove_failed || quarantined.exists() {
        // 删除未完成：文件仍在则回滚为 quarantined，列表保留可见、可再次操作；
        // 文件已消失则保留 pending_delete，交给启动对账归档为 deleted。
        match revert_pending_delete_if_present(db, &record).await {
            Ok(true) => tracing::info!(
                id = %record.id,
                "delete failed but quarantined file retained; reverted to quarantined"
            ),
            Ok(false) => tracing::error!(
                id = %record.id,
                "file gone after failed delete; startup reconcile will mark deleted"
            ),
            Err(revert_error) => tracing::error!(
                id = %record.id,
                ?revert_error,
                "revert to quarantined failed; startup reconcile will retry"
            ),
        }
        return Err(QuarantineError::Io);
    }
    update_status(db, id, STATUS_DELETED).await?;
    let mut deleted = record;
    deleted.status = STATUS_DELETED.to_string();
    Ok(deleted)
}

/// 删除失败后的状态收尾：文件仍在则尽力回滚为 `quarantined`（列表仍可见、可再次操作）；
/// 文件已消失则保留 `pending_delete`，等待启动对账归档。回滚本身失败时记录错误并保留待办。
/// 返回 `Ok(true)` 表示已回滚到 `quarantined`。
pub async fn revert_pending_delete_if_present(
    db: &Database,
    record: &QuarantineRecord,
) -> Result<bool, QuarantineError> {
    let file = PathBuf::from(&record.quarantine_path);
    if file.is_file() {
        update_status(db, &record.id, STATUS_QUARANTINED).await?;
        Ok(true)
    } else {
        Ok(false)
    }
}

// ---- 启动对账 -------------------------------------------------------------

/// 对账结果：按收尾去向计数，便于启动日志与测试断言。
#[derive(Debug, Default, Clone, Serialize)]
pub struct ReconcileReport {
    pub pending_scanned: usize,
    /// 待办隔离完成，最终进入隔离区。
    pub quarantined_finalized: usize,
    /// 待办恢复完成，最终回到原路径。
    pub restored_finalized: usize,
    /// 待办删除完成（含崩溃时文件已被删除）。
    pub deleted_finalized: usize,
    /// 隔离回滚成功，待办记录已清除，源文件保持原位。
    pub cleared: usize,
    /// 两侧均缺失，不可恢复，归档为 orphaned。
    pub orphaned: usize,
    /// 存在冲突/摘要不符等需人工复核的情况，保留待办原样不动。
    pub left_pending: usize,
}

/// 启动时扫描所有待办记录，按文件两侧的实际存在性安全收尾。
///
/// 幂等：重复调用不会破坏已有终态；非待办记录不处理。`data_root` 不存在时直接跳过，
/// 不做任何文件系统改动。
pub async fn reconcile(db: &Database, data_root: &Path) -> Result<ReconcileReport, QuarantineError> {
    let mut report = ReconcileReport::default();
    if !data_root.is_dir() {
        return Ok(report);
    }
    let records = fetch_pending(db).await?;
    report.pending_scanned = records.len();
    for record in records {
        match record.status.as_str() {
            STATUS_PENDING_QUARANTINE => reconcile_quarantine(db, &record, &mut report).await,
            STATUS_PENDING_DELETE => reconcile_delete(db, &record, &mut report).await,
            STATUS_PENDING_RESTORE => reconcile_restore(db, &record, &mut report).await,
            other => {
                tracing::warn!(status = other, "unexpected pending status ignored");
                report.left_pending += 1;
            }
        }
    }
    Ok(report)
}

async fn fetch_pending(db: &Database) -> Result<Vec<QuarantineRecord>, QuarantineError> {
    let sql = "SELECT id, original_path, quarantine_path, sha256, file_size, rule_id, created_at, status \
               FROM quarantine_record \
               WHERE status = ? OR status = ? OR status = ?";
    let result = if let Some(pool) = db.sqlite_pool() {
        sqlx::query_as::<_, QuarantineRecord>(sql)
            .bind(STATUS_PENDING_QUARANTINE)
            .bind(STATUS_PENDING_DELETE)
            .bind(STATUS_PENDING_RESTORE)
            .fetch_all(pool)
            .await
    } else {
        return Err(QuarantineError::Database);
    };
    result.map_err(|error| {
        tracing::error!(error = %error, "failed to fetch pending quarantine records");
        QuarantineError::Database
    })
}

/// 隔离待办收尾：
/// - 目标在、源不在：副本已就位，摘要复核通过后定稿 `quarantined`；
/// - 源在、目标不在：移动未发生，清除待办记录，源文件保持原位；
/// - 两侧都在：复制成功但源删除失败；摘要通过则补删源，摘要不符则丢弃多余副本；
/// - 两侧都不在：不可恢复，归档 `orphaned`。
async fn reconcile_quarantine(
    db: &Database,
    record: &QuarantineRecord,
    report: &mut ReconcileReport,
) {
    let source = PathBuf::from(&record.original_path);
    let target = PathBuf::from(&record.quarantine_path);
    let source_exists = source.is_file();
    let target_exists = target.is_file();

    match (source_exists, target_exists) {
        (false, true) => match hash_matches(&target, &record.sha256).await {
            Ok(true) => match update_status(db, &record.id, STATUS_QUARANTINED).await {
                Ok(()) => report.quarantined_finalized += 1,
                Err(error) => {
                    tracing::error!(id = %record.id, ?error, "reconcile quarantine finalize failed");
                    report.left_pending += 1;
                }
            },
            Ok(false) => {
                tracing::warn!(id = %record.id, "quarantined copy hash mismatch; left pending for review");
                report.left_pending += 1;
            }
            Err(error) => {
                tracing::error!(id = %record.id, ?error, "reconcile quarantine hash check failed");
                report.left_pending += 1;
            }
        },
        (true, false) => match remove_record(db, &record.id).await {
            Ok(()) => report.cleared += 1,
            Err(error) => {
                tracing::error!(id = %record.id, ?error, "reconcile quarantine clear failed");
                report.left_pending += 1;
            }
        },
        (true, true) => match hash_matches(&target, &record.sha256).await {
            Ok(true) => match tokio::fs::remove_file(&source).await {
                Ok(()) => match update_status(db, &record.id, STATUS_QUARANTINED).await {
                    Ok(()) => report.quarantined_finalized += 1,
                    Err(error) => {
                        tracing::error!(id = %record.id, ?error, "reconcile quarantine finalize failed");
                        report.left_pending += 1;
                    }
                },
                Err(error) => {
                    tracing::error!(id = %record.id, ?error, "reconcile source removal failed");
                    report.left_pending += 1;
                }
            },
            Ok(false) => {
                // 副本摘要不符：丢弃多余副本，源文件保留；待办记录清除。
                let _ = tokio::fs::remove_file(&target).await;
                match remove_record(db, &record.id).await {
                    Ok(()) => report.cleared += 1,
                    Err(error) => {
                        tracing::error!(id = %record.id, ?error, "reconcile quarantine clear failed");
                        report.left_pending += 1;
                    }
                }
            }
            Err(error) => {
                tracing::error!(id = %record.id, ?error, "reconcile quarantine hash check failed");
                report.left_pending += 1;
            }
        },
        (false, false) => match update_status(db, &record.id, STATUS_ORPHANED).await {
            Ok(()) => {
                tracing::error!(id = %record.id, "quarantined source and copy both missing; marked orphaned");
                report.orphaned += 1;
            }
            Err(error) => {
                tracing::error!(id = %record.id, ?error, "reconcile orphan marking failed");
                report.left_pending += 1;
            }
        },
    }
}

/// 删除待办收尾：文件存在则复核摘要后重试删除；文件已消失则直接归档 `deleted`。
async fn reconcile_delete(
    db: &Database,
    record: &QuarantineRecord,
    report: &mut ReconcileReport,
) {
    let file = PathBuf::from(&record.quarantine_path);
    if !file.is_file() {
        match update_status(db, &record.id, STATUS_DELETED).await {
            Ok(()) => report.deleted_finalized += 1,
            Err(error) => {
                tracing::error!(id = %record.id, ?error, "reconcile delete finalize failed");
                report.left_pending += 1;
            }
        }
        return;
    }
    match hash_matches(&file, &record.sha256).await {
        Ok(true) => match tokio::fs::remove_file(&file).await {
            Ok(()) => match update_status(db, &record.id, STATUS_DELETED).await {
                Ok(()) => report.deleted_finalized += 1,
                Err(error) => {
                    tracing::error!(id = %record.id, ?error, "reconcile delete finalize failed");
                    report.left_pending += 1;
                }
            },
            Err(error) => {
                tracing::error!(id = %record.id, ?error, "reconcile delete retry failed");
                report.left_pending += 1;
            }
        },
        Ok(false) => {
            tracing::warn!(id = %record.id, "file hash mismatch before delete; left pending for review");
            report.left_pending += 1;
        }
        Err(error) => {
            tracing::error!(id = %record.id, ?error, "reconcile delete hash check failed");
            report.left_pending += 1;
        }
    }
}

/// 恢复待办收尾：
/// - 隔离副本在、原路径不在：摘要复核后移回原路径，定稿 `restored`；
/// - 隔离副本不在、原路径在：恢复已完成，复核原路径摘要后定稿 `restored`；
/// - 两侧都在：目标冲突，拒绝覆盖，保留待办等待人工复核；
/// - 两侧都不在：不可恢复，归档 `orphaned`。
async fn reconcile_restore(
    db: &Database,
    record: &QuarantineRecord,
    report: &mut ReconcileReport,
) {
    let quarantined = PathBuf::from(&record.quarantine_path);
    let original = PathBuf::from(&record.original_path);
    let q_exists = quarantined.is_file();
    let o_exists = original.is_file();

    match (q_exists, o_exists) {
        (true, false) => {
            if let Some(parent) = original.parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
            match move_with_hash(&quarantined, &original, &record.sha256).await {
                Ok(()) => match update_status(db, &record.id, STATUS_RESTORED).await {
                    Ok(()) => report.restored_finalized += 1,
                    Err(error) => {
                        tracing::error!(id = %record.id, ?error, "reconcile restore finalize failed");
                        report.left_pending += 1;
                    }
                },
                Err(error) => {
                    tracing::error!(id = %record.id, ?error, "reconcile restore move failed");
                    report.left_pending += 1;
                }
            }
        }
        (false, true) => match hash_matches(&original, &record.sha256).await {
            Ok(true) => match update_status(db, &record.id, STATUS_RESTORED).await {
                Ok(()) => report.restored_finalized += 1,
                Err(error) => {
                    tracing::error!(id = %record.id, ?error, "reconcile restore finalize failed");
                    report.left_pending += 1;
                }
            },
            Ok(false) => match update_status(db, &record.id, STATUS_ORPHANED).await {
                Ok(()) => {
                    tracing::error!(id = %record.id, "restored file hash mismatch; marked orphaned");
                    report.orphaned += 1;
                }
                Err(error) => {
                    tracing::error!(id = %record.id, ?error, "reconcile orphan marking failed");
                    report.left_pending += 1;
                }
            },
            Err(error) => {
                tracing::error!(id = %record.id, ?error, "reconcile restore hash check failed");
                report.left_pending += 1;
            }
        },
        (true, true) => {
            tracing::warn!(
                id = %record.id,
                "restore conflict: original and quarantine copy both exist; left pending for review"
            );
            report.left_pending += 1;
        }
        (false, false) => match update_status(db, &record.id, STATUS_ORPHANED).await {
            Ok(()) => {
                tracing::error!(id = %record.id, "restored file and quarantine copy both missing; marked orphaned");
                report.orphaned += 1;
            }
            Err(error) => {
                tracing::error!(id = %record.id, ?error, "reconcile orphan marking failed");
                report.left_pending += 1;
            }
        },
    }
}

// ---- HTTP handlers -------------------------------------------------------

use axum::extract::{Extension, State};
use axum::Json;
use crate::audit::{begin, finish, finish_failure, RequestId};
use serde::Deserialize;

use crate::error::{ApiFailure, ErrorCode};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct QuarantineRequest {
    pub file_path: String,
    #[serde(default)]
    pub rule_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct QuarantineIdRequest {
    pub id: String,
}

#[derive(Debug, Serialize)]
pub struct QuarantineListResponse {
    pub items: Vec<QuarantineRecord>,
}

fn db_of(state: &AppState) -> Result<&Database, ApiFailure> {
    state.database.as_ref().ok_or_else(|| {
        ApiFailure::new(
            ErrorCode::Database,
            "storage backend is not available",
        )
    })
}

fn root_of(state: &AppState) -> Result<&Path, ApiFailure> {
    state.data_root.as_deref().ok_or_else(|| {
        ApiFailure::new(ErrorCode::Internal, "data root is not configured for quarantine")
    })
}

fn map_error(error: QuarantineError) -> ApiFailure {
    match error {
        QuarantineError::InvalidInput(message) => {
            ApiFailure::new(ErrorCode::InvalidInput, message)
        }
        QuarantineError::NotFound(message) => ApiFailure::new(ErrorCode::NotFound, message),
        QuarantineError::Conflict(message) => ApiFailure::new(ErrorCode::Conflict, message),
        QuarantineError::Io => ApiFailure::new(ErrorCode::Io, error.message()),
        QuarantineError::Database => ApiFailure::new(ErrorCode::Database, error.message()),
    }
}

pub(crate) async fn quarantine_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(request): Json<QuarantineRequest>,
) -> Result<Json<QuarantineRecord>, ApiFailure> {
    if request.file_path.trim().is_empty() {
        return Err(ApiFailure::invalid("file_path must not be empty"));
    }
    let rule_id = request
        .rule_id
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let target = request.file_path.trim().to_string();
    let action = "quarantine.file";
    begin(&state, &request_id.0, action, &target).await?;
    match quarantine_file(db_of(&state)?, root_of(&state)?, &target, rule_id).await {
        Ok(record) => {
            finish(&state, &request_id.0, action, &target, "success").await?;
            Ok(Json(record))
        }
        Err(error) => {
            finish_failure(
                &state,
                &request_id.0,
                action,
                &target,
                &format!("failed:{}", error.message()),
            )
            .await;
            Err(map_error(error))
        }
    }
}

pub(crate) async fn list_handler(
    State(state): State<AppState>,
) -> Result<Json<QuarantineListResponse>, ApiFailure> {
    let items = list(db_of(&state)?).await.map_err(map_error)?;
    Ok(Json(QuarantineListResponse { items }))
}

pub(crate) async fn restore_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(request): Json<QuarantineIdRequest>,
) -> Result<Json<QuarantineRecord>, ApiFailure> {
    if request.id.trim().is_empty() {
        return Err(ApiFailure::invalid("id must not be empty"));
    }
    let target = request.id.trim().to_string();
    let action = "quarantine.restore";
    begin(&state, &request_id.0, action, &target).await?;
    match restore_file(db_of(&state)?, &target).await {
        Ok(record) => {
            finish(&state, &request_id.0, action, &target, "success").await?;
            Ok(Json(record))
        }
        Err(error) => {
            finish_failure(
                &state,
                &request_id.0,
                action,
                &target,
                &format!("failed:{}", error.message()),
            )
            .await;
            Err(map_error(error))
        }
    }
}

pub(crate) async fn delete_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(request): Json<QuarantineIdRequest>,
) -> Result<Json<QuarantineRecord>, ApiFailure> {
    if request.id.trim().is_empty() {
        return Err(ApiFailure::invalid("id must not be empty"));
    }
    let target = request.id.trim().to_string();
    let action = "quarantine.delete";
    begin(&state, &request_id.0, action, &target).await?;
    match delete_file(db_of(&state)?, &target).await {
        Ok(record) => {
            finish(&state, &request_id.0, action, &target, "success").await?;
            Ok(Json(record))
        }
        Err(error) => {
            finish_failure(
                &state,
                &request_id.0,
                action,
                &target,
                &format!("failed:{}", error.message()),
            )
            .await;
            Err(map_error(error))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_dir_is_under_data_root() {
        assert_eq!(
            quarantine_dir(Path::new(r"D:\AEGIRN-data")),
            PathBuf::from(r"D:\AEGIRN-data\quarantine")
        );
    }

    #[test]
    fn windows_system_paths_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let result = validate_source(
            Path::new(r"C:\Windows\System32\definitely-not-a-real-file.bin"),
            dir.path(),
        );
        assert!(matches!(result, Err(QuarantineError::InvalidInput(_))));
    }

    #[tokio::test]
    async fn sha256_matches_known_digest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty.bin");
        tokio::fs::write(&path, b"").await.unwrap();
        assert_eq!(
            sha256_of(&path).await.unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn pending_and_orphaned_are_hidden_from_list() {
        assert!(is_hidden_from_list(STATUS_PENDING_QUARANTINE));
        assert!(is_hidden_from_list(STATUS_PENDING_DELETE));
        assert!(is_hidden_from_list(STATUS_PENDING_RESTORE));
        assert!(is_hidden_from_list(STATUS_ORPHANED));
        assert!(!is_hidden_from_list(STATUS_QUARANTINED));
        assert!(!is_hidden_from_list(STATUS_RESTORED));
        assert!(!is_hidden_from_list(STATUS_DELETED));
    }
}
