//! 文件隔离区：隔离、列表、恢复、彻底删除。
//!
//! 安全约束：
//! - 只接受绝对路径中的普通文件，拒绝系统关键目录与 AEGIRN 自身文件；
//! - 跨盘移动采用「复制 → SHA-256 校验 → 删除源」，失败回滚；
//! - 恢复前拒绝覆盖已存在目标，并复核隔离文件摘要；
//! - 彻底删除先删文件再改记录，任一步失败都不返回成功。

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

pub async fn list(db: &Database) -> Result<Vec<QuarantineRecord>, QuarantineError> {
    let sql = "SELECT id, original_path, quarantine_path, sha256, file_size, rule_id, created_at, status \
               FROM quarantine_record ORDER BY created_at DESC LIMIT 500";
    let result = if let Some(pool) = db.sqlite_pool() {
        sqlx::query_as::<_, QuarantineRecord>(sql).fetch_all(pool).await
    } else {
        return Err(QuarantineError::Database);
    };
    result.map_err(|error| {
        tracing::error!(error = %error, "failed to list quarantine records");
        QuarantineError::Database
    })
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

    move_with_hash(&source, &target, &sha256).await?;
    let record = QuarantineRecord {
        id,
        original_path: display_path(&source),
        quarantine_path: target.to_string_lossy().to_string(),
        sha256,
        file_size,
        rule_id,
        created_at: Utc::now(),
        status: STATUS_QUARANTINED.to_string(),
    };
    if let Err(error) = insert_record(db, &record).await {
        // 回滚：把文件放回原路径，避免出现「文件已移走但无记录」。
        if let Ok(actual) = sha256_of(&target).await {
            if move_with_hash(&target, &source, &actual).await.is_err() {
                tracing::error!(id = %record.id, "quarantine rollback failed; manual recovery required");
            }
        }
        return Err(error);
    }
    Ok(record)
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
    move_with_hash(&quarantined, &original, &record.sha256).await?;
    if let Err(error) = update_status(db, id, STATUS_RESTORED).await {
        // 数据库失败时把文件放回隔离区，保持「记录=quarantined 且文件在隔离区」。
        if let Ok(restored_hash) = sha256_of(&original).await {
            let _ = move_with_hash(&original, &quarantined, &restored_hash).await;
        }
        return Err(error);
    }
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
    tokio::fs::remove_file(&quarantined)
        .await
        .map_err(|_| QuarantineError::Io)?;
    if quarantined.exists() {
        return Err(QuarantineError::Io);
    }
    update_status(db, id, STATUS_DELETED).await?;
    let mut deleted = record;
    deleted.status = STATUS_DELETED.to_string();
    Ok(deleted)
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
        ApiFailure::new(
            ErrorCode::Internal,
            "data root is not configured for quarantine",
        )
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
}
