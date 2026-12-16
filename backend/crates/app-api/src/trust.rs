//! 信任名单 API：列表 / 新增 / 删除。
//!
//! 所有写操作都映射到管理员权限（`Permission::DeleteData`），读操作使用 `ReadHealth`，
//! 与设置页既有存储后端接口保持同一权限口径。

use axum::extract::{Query, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use tracing::warn;
use uuid::Uuid;

use aegirn_app_common::AEGIRNError;
use aegirn_storage::repositories::TrustRepository;
use aegirn_storage::trust::TrustKind;
use aegirn_storage::{Database, TrustEntry};

use crate::error::{ApiFailure, ErrorCode};
use crate::state::AppState;

const MAX_NOTE_LEN: usize = 512;
const MAX_RULE_ID_LEN: usize = 128;
const MAX_VALUE_LEN: usize = 1024;

#[derive(Debug, Serialize)]
pub struct TrustListResponse {
    pub items: Vec<TrustEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddTrustRequest {
    pub kind: String,
    pub value: String,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub source_rule_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteTrustParams {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DeleteTrustResponse {
    pub deleted: bool,
}

fn db_of(state: &AppState) -> Result<&Database, ApiFailure> {
    state.database.as_ref().ok_or_else(|| {
        ApiFailure::new(ErrorCode::Database, "storage backend is not available")
    })
}

fn map_storage_error(error: AEGIRNError) -> ApiFailure {
    match error {
        AEGIRNError::InvalidInput(_) => {
            ApiFailure::invalid("invalid trust value or kind")
        }
        other => {
            warn!(error = %other, "trust store operation failed");
            ApiFailure::new(ErrorCode::Database, "trust store operation failed")
        }
    }
}

pub(crate) async fn list(
    State(state): State<AppState>,
) -> Result<Json<TrustListResponse>, ApiFailure> {
    let items = TrustRepository::list(db_of(&state)?)
        .await
        .map_err(map_storage_error)?;
    Ok(Json(TrustListResponse { items }))
}

pub(crate) async fn add(
    State(state): State<AppState>,
    Json(request): Json<AddTrustRequest>,
) -> Result<Json<TrustEntry>, ApiFailure> {
    let kind = TrustKind::parse(&request.kind)
        .ok_or_else(|| ApiFailure::invalid("kind must be process_path / process_name / sha256 / file_path_prefix"))?;
    let value = request.value.trim();
    if value.is_empty() {
        return Err(ApiFailure::invalid("value must not be empty"));
    }
    if value.chars().count() > MAX_VALUE_LEN {
        return Err(ApiFailure::invalid("value is too long"));
    }
    if request
        .note
        .as_deref()
        .is_some_and(|note| note.chars().count() > MAX_NOTE_LEN)
    {
        return Err(ApiFailure::invalid("note is too long"));
    }
    if request
        .source_rule_id
        .as_deref()
        .is_some_and(|rule| rule.chars().count() > MAX_RULE_ID_LEN)
    {
        return Err(ApiFailure::invalid("source_rule_id is too long"));
    }

    let entry = TrustRepository::add(
        db_of(&state)?,
        kind,
        value,
        request.note.as_deref(),
        request.source_rule_id.as_deref(),
    )
    .await
    .map_err(map_storage_error)?;
    Ok(Json(entry))
}

/// 删除：`?id=…` 或 `?kind=…&value=…`，两种形式二选一。
pub(crate) async fn delete(
    State(state): State<AppState>,
    Query(params): Query<DeleteTrustParams>,
) -> Result<Json<DeleteTrustResponse>, ApiFailure> {
    let db = db_of(&state)?;
    let by_id = params
        .id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let kind = params
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let value = params
        .value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());

    let deleted = match (by_id, kind, value) {
        (Some(id), None, None) => {
            let id = Uuid::parse_str(id).map_err(|_| ApiFailure::invalid("id must be a UUID"))?;
            TrustRepository::delete_by_id(db, id)
                .await
                .map_err(map_storage_error)?
        }
        (None, Some(kind), Some(value)) => {
            let kind = TrustKind::parse(kind)
                .ok_or_else(|| ApiFailure::invalid("unknown trust kind"))?;
            TrustRepository::delete_by_value(db, kind, value)
                .await
                .map_err(map_storage_error)?
        }
        _ => {
            return Err(ApiFailure::invalid(
                "provide either id, or both kind and value",
            ))
        }
    };
    if !deleted {
        return Err(ApiFailure::new(
            ErrorCode::NotFound,
            "trust entry not found",
        ));
    }
    Ok(Json(DeleteTrustResponse { deleted }))
}
