//! 安全审计日志查询 API（读取 `audit_log` 表，只读）。

use axum::extract::{Query, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{ApiFailure, ErrorCode};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub(crate) struct AuditLogQuery {
    page: Option<u32>,
    limit: Option<u32>,
    action: Option<String>,
    outcome: Option<String>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
struct AuditLogRow {
    audit_id: i64,
    actor_type: String,
    actor_id: String,
    action: String,
    target_type: Option<String>,
    target_id: Option<String>,
    result: i64,
    detail_json: Option<String>,
    request_id: Option<String>,
    phase: Option<String>,
    outcome: Option<String>,
    created_at: String,
}

/// GET /api/v1/audit/logs
pub(crate) async fn audit_logs(
    State(state): State<AppState>,
    Query(query): Query<AuditLogQuery>,
) -> Result<Json<Value>, ApiFailure> {
    let pool = state
        .database
        .as_ref()
        .and_then(|db| db.sqlite_pool())
        .ok_or_else(|| ApiFailure::unavailable(ErrorCode::Database, "database unavailable"))?;
    let limit = query.limit.unwrap_or(20).clamp(1, 100) as i64;
    let page = query.page.unwrap_or(1).max(1) as i64;
    let offset = (page - 1) * limit;
    let action = query.action.filter(|s| !s.trim().is_empty());
    let outcome = query.outcome.filter(|s| !s.trim().is_empty());
    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log WHERE (? IS NULL OR action = ?) AND (? IS NULL OR outcome = ?)",
    )
    .bind(&action)
    .bind(&action)
    .bind(&outcome)
    .bind(&outcome)
    .fetch_one(pool)
    .await
    .map_err(|_| ApiFailure::unavailable(ErrorCode::Database, "audit log unavailable"))?;
    let rows: Vec<AuditLogRow> = sqlx::query_as(
        "SELECT audit_id, actor_type, actor_id, action, target_type, target_id, result, detail_json, request_id, phase, outcome, created_at FROM audit_log WHERE (? IS NULL OR action = ?) AND (? IS NULL OR outcome = ?) ORDER BY audit_id DESC LIMIT ? OFFSET ?",
    )
    .bind(&action)
    .bind(&action)
    .bind(&outcome)
    .bind(&outcome)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await
    .map_err(|_| ApiFailure::unavailable(ErrorCode::Database, "audit log unavailable"))?;
    Ok(Json(json!({ "items": rows, "page": page, "limit": limit, "total": total })))
}
