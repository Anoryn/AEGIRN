//! V2 文件安全 API：文件身份识别、信誉名单、YARA 规则集、按需扫描任务与报告导出。

use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Extension, Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine as _;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{FromRow, SqlitePool};
use uuid::Uuid;

use aegirn_defense::reputation::{ListEntry, ListKind};
use aegirn_defense::scan::{resolve_roots, ScanKind, ScanOptions, ScanProgress};

use crate::audit::{begin, finish, finish_failure, RequestId};
use crate::defense::DefenseState;
use crate::error::{ApiFailure, ErrorCode};
use crate::state::AppState;

fn defense(state: &AppState) -> Result<Arc<DefenseState>, ApiFailure> {
    state.defense.clone().ok_or_else(|| {
        ApiFailure::unavailable(ErrorCode::Io, "defense subsystem is not initialized")
    })
}

fn pool(state: &AppState) -> Result<&SqlitePool, ApiFailure> {
    state
        .database
        .as_ref()
        .and_then(|db| db.sqlite_pool())
        .ok_or_else(|| ApiFailure::unavailable(ErrorCode::Database, "database unavailable"))
}

async fn audit_begin(state: &AppState, request_id: &str, action: &str, target: &str) -> Result<(), ApiFailure> {
    begin(state, request_id, action, target).await
}

async fn audit_finish(
    state: &AppState,
    request_id: &str,
    action: &str,
    target: &str,
    outcome: &str,
) -> Result<(), ApiFailure> {
    match finish(state, request_id, action, target, outcome).await {
        Ok(()) => Ok(()),
        Err(failure) => {
            finish_failure(state, request_id, action, target, "audit_failed").await;
            Err(failure)
        }
    }
}

// ---------------------------------------------------------------------------
// 文件身份与信誉
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IdentifyRequest {
    path: String,
}

/// POST /api/v1/files/identify
pub(crate) async fn identify_handler(
    State(state): State<AppState>,
    Json(request): Json<IdentifyRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let path_text = request.path.trim().to_string();
    if path_text.is_empty() || path_text.len() > 4096 {
        return Err(ApiFailure::invalid("file path must be 1..=4096 characters"));
    }
    let path = PathBuf::from(&path_text);
    if !path.is_file() {
        return Err(ApiFailure::invalid("file does not exist or is not a regular file"));
    }
    let defense = defense(&state)?;
    let identity = tokio::task::spawn_blocking(move || aegirn_defense::identity::identify_file(&path))
        .await
        .map_err(|_| ApiFailure::new(ErrorCode::Internal, "identification task failed"))?
        .map_err(|error| match error {
            aegirn_defense::identity::IdentityError::NotAFile
            | aegirn_defense::identity::IdentityError::TooLarge(_) => {
                ApiFailure::invalid("file is not eligible for identification")
            }
            _ => ApiFailure::unavailable(ErrorCode::Io, "file could not be read"),
        })?;
    let (identity, reputation) = defense.identify_with_reputation(identity);
    Ok(Json(crate::defense::verdict_summary(&identity, &reputation)))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReputationListQuery {
    kind: Option<String>,
}

/// GET /api/v1/reputation/list
pub(crate) async fn reputation_list(
    State(state): State<AppState>,
    Query(query): Query<ReputationListQuery>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let filter = match query.kind.as_deref() {
        Some(kind) => Some(
            ListKind::parse(kind)
                .ok_or_else(|| ApiFailure::invalid("unknown reputation list kind"))?,
        ),
        None => None,
    };
    let store = defense
        .reputation
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let entries: Vec<ListEntry> = store
        .list()
        .into_iter()
        .filter(|entry| filter.is_none_or(|kind| entry.kind == kind))
        .collect();
    Ok(Json(json!({ "items": entries, "total": entries.len() })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReputationAddRequest {
    kind: String,
    value: String,
    note: Option<String>,
}

/// POST /api/v1/reputation/list
pub(crate) async fn reputation_add(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(request): Json<ReputationAddRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let kind = ListKind::parse(&request.kind)
        .ok_or_else(|| ApiFailure::invalid("unknown reputation list kind"))?;
    if request.value.len() > 1024 {
        return Err(ApiFailure::invalid("reputation value too long"));
    }
    let action = "defense.reputation.add";
    let target = format!("{}:{}", request.kind, request.value);
    audit_begin(&state, &request_id.0, action, &target).await?;
    let add_result = {
        let mut store = defense.reputation.write().unwrap_or_else(|p| p.into_inner());
        store.add(kind, &request.value, request.note.clone()).cloned()
    };
    let entry = match add_result {
        Ok(entry) => entry,
        Err(_) => {
            finish_failure(&state, &request_id.0, action, &target, "invalid").await;
            return Err(ApiFailure::invalid("invalid reputation value"));
        }
    };
    if let Err(error) = defense.save_reputation() {
        tracing::error!(%error, action, "failed to persist reputation list");
        finish_failure(&state, &request_id.0, action, &target, "failed").await;
        return Err(ApiFailure::unavailable(ErrorCode::Io, "reputation list could not be persisted"));
    }
    audit_finish(&state, &request_id.0, action, &target, "success").await?;
    Ok(Json(json!({ "entry": entry })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReputationRemoveRequest {
    kind: String,
    value: String,
}

/// POST /api/v1/reputation/list/remove
pub(crate) async fn reputation_remove(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(request): Json<ReputationRemoveRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let kind = ListKind::parse(&request.kind)
        .ok_or_else(|| ApiFailure::invalid("unknown reputation list kind"))?;
    let action = "defense.reputation.remove";
    let target = format!("{}:{}", request.kind, request.value);
    audit_begin(&state, &request_id.0, action, &target).await?;
    let remove_result = {
        let mut store = defense.reputation.write().unwrap_or_else(|p| p.into_inner());
        store.remove(kind, &request.value)
    };
    let removed = match remove_result {
        Ok(removed) => removed,
        Err(_) => {
            finish_failure(&state, &request_id.0, action, &target, "invalid").await;
            return Err(ApiFailure::invalid("invalid reputation value"));
        }
    };
    if let Err(error) = defense.save_reputation() {
        tracing::error!(%error, action, "failed to persist reputation list");
        finish_failure(&state, &request_id.0, action, &target, "failed").await;
        return Err(ApiFailure::unavailable(ErrorCode::Io, "reputation list could not be persisted"));
    }
    audit_finish(&state, &request_id.0, action, &target, "success").await?;
    Ok(Json(json!({ "removed": removed })))
}

// ---------------------------------------------------------------------------
// YARA 规则集
// ---------------------------------------------------------------------------

/// GET /api/v1/yara/rules
pub(crate) async fn yara_list(State(state): State<AppState>) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let engine = defense.yara.lock().unwrap_or_else(|p| p.into_inner());
    Ok(Json(json!({
        "rule_sets": engine.list_rule_sets(),
        "enabled_rule_count": engine.enabled_rule_count(),
        "has_compile_errors": engine.has_compile_errors(),
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct YaraUpsertRequest {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default = "default_true")]
    enabled: bool,
    source: String,
}

fn default_true() -> bool {
    true
}

/// POST /api/v1/yara/rules
pub(crate) async fn yara_upsert(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(request): Json<YaraUpsertRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let action = "defense.yara.upsert";
    let target = format!("yara:{}", request.id);
    audit_begin(&state, &request_id.0, action, &target).await?;
    let result = {
        let mut engine = defense.yara.lock().unwrap_or_else(|p| p.into_inner());
        engine.add_rule_set(&request.id, &request.name, &request.source, request.enabled)
    };
    let info = match result {
        Ok(info) => info,
        Err(error) => {
            tracing::warn!(%error, action, "YARA rule set rejected");
            finish_failure(&state, &request_id.0, action, &target, "invalid").await;
            return Err(ApiFailure::invalid("YARA rule set failed to compile"));
        }
    };
    if let Err(error) = defense.save_yara_meta() {
        tracing::error!(%error, action, "failed to persist YARA rule metadata");
        finish_failure(&state, &request_id.0, action, &target, "failed").await;
        return Err(ApiFailure::unavailable(ErrorCode::Io, "YARA rule set could not be persisted"));
    }
    audit_finish(&state, &request_id.0, action, &target, "success").await?;
    Ok(Json(json!({ "rule_set": info })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct YaraToggleRequest {
    id: String,
    enabled: bool,
}

/// POST /api/v1/yara/rules/toggle
pub(crate) async fn yara_toggle(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(request): Json<YaraToggleRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let action = "defense.yara.toggle";
    let target = format!("yara:{}", request.id);
    audit_begin(&state, &request_id.0, action, &target).await?;
    let result = {
        let mut engine = defense.yara.lock().unwrap_or_else(|p| p.into_inner());
        engine.set_enabled(&request.id, request.enabled)
    };
    match result {
        Ok(info) => {
            if let Err(error) = defense.save_yara_meta() {
                tracing::error!(%error, action, "failed to persist YARA rule metadata");
                finish_failure(&state, &request_id.0, action, &target, "failed").await;
                return Err(ApiFailure::unavailable(ErrorCode::Io, "YARA rule set could not be persisted"));
            }
            audit_finish(&state, &request_id.0, action, &target, "success").await?;
            Ok(Json(json!({ "rule_set": info })))
        }
        Err(message) => {
            finish_failure(&state, &request_id.0, action, &target, "invalid").await;
            Err(if message.contains("not found") {
                ApiFailure::new(ErrorCode::NotFound, "YARA rule set not found")
            } else {
                ApiFailure::invalid("YARA rule set has compile errors and cannot be enabled")
            })
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct YaraDeleteRequest {
    id: String,
}

/// POST /api/v1/yara/rules/delete
pub(crate) async fn yara_delete(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(request): Json<YaraDeleteRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let action = "defense.yara.delete";
    let target = format!("yara:{}", request.id);
    audit_begin(&state, &request_id.0, action, &target).await?;
    let removed = {
        let mut engine = defense.yara.lock().unwrap_or_else(|p| p.into_inner());
        engine.remove_rule_set(&request.id)
    };
    if !removed {
        finish_failure(&state, &request_id.0, action, &target, "not_found").await;
        return Err(ApiFailure::new(ErrorCode::NotFound, "YARA rule set not found"));
    }
    let sanitized = crate::defense::sanitize_id(&request.id);
    let file = defense.defense_dir.join("yara").join(format!("{sanitized}.yar"));
    let _ = std::fs::remove_file(file);
    if let Err(error) = defense.save_yara_meta() {
        tracing::error!(%error, action, "failed to persist YARA rule metadata");
        finish_failure(&state, &request_id.0, action, &target, "failed").await;
        return Err(ApiFailure::unavailable(ErrorCode::Io, "YARA rule set could not be persisted"));
    }
    audit_finish(&state, &request_id.0, action, &target, "success").await?;
    Ok(Json(json!({ "removed": true })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct YaraScanRequest {
    path: Option<String>,
    data_base64: Option<String>,
}

/// POST /api/v1/yara/scan
pub(crate) async fn yara_scan(
    State(state): State<AppState>,
    Json(request): Json<YaraScanRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    match (request.path, request.data_base64) {
        (Some(path), None) => {
            let path = PathBuf::from(path.trim());
            if path.as_os_str().is_empty() || !path.is_file() {
                return Err(ApiFailure::invalid("file does not exist or is not a regular file"));
            }
            let yara = defense.yara.clone();
            let result = tokio::task::spawn_blocking(move || {
                let mut engine = yara.lock().unwrap_or_else(|p| p.into_inner());
                engine.scan_file(&path)
            })
            .await
            .map_err(|_| ApiFailure::new(ErrorCode::Internal, "YARA scan task failed"))?;
            match result {
                Ok(matches) => Ok(Json(json!({ "matches": matches, "count": matches.len() }))),
                Err(error) => {
                    tracing::warn!(%error, "YARA file scan failed");
                    Err(ApiFailure::unavailable(ErrorCode::Io, "YARA scan failed"))
                }
            }
        }
        (None, Some(encoded)) => {
            if encoded.len() > 96 * 1024 * 1024 {
                return Err(ApiFailure::invalid("memory scan payload too large"));
            }
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(encoded.as_bytes())
                .map_err(|_| ApiFailure::invalid("data_base64 is not valid base64"))?;
            if bytes.len() > 64 * 1024 * 1024 {
                return Err(ApiFailure::invalid("memory scan payload exceeds 64 MiB"));
            }
            let yara = defense.yara.clone();
            let result = tokio::task::spawn_blocking(move || {
                let mut engine = yara.lock().unwrap_or_else(|p| p.into_inner());
                engine.scan_bytes(&bytes)
            })
            .await
            .map_err(|_| ApiFailure::new(ErrorCode::Internal, "YARA scan task failed"))?;
            match result {
                Ok(matches) => Ok(Json(json!({ "matches": matches, "count": matches.len() }))),
                Err(error) => {
                    tracing::warn!(%error, "YARA memory scan failed");
                    Err(ApiFailure::unavailable(ErrorCode::Io, "YARA scan failed"))
                }
            }
        }
        _ => Err(ApiFailure::invalid("provide exactly one of path or data_base64")),
    }
}

// ---------------------------------------------------------------------------
// 按需扫描任务
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScanStartRequest {
    kind: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    roots: Vec<String>,
    #[serde(default)]
    extensions: Vec<String>,
    max_files: Option<u64>,
    max_file_bytes: Option<u64>,
    skip_trusted: Option<bool>,
}

/// POST /api/v1/scan/start
pub(crate) async fn scan_start(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(request): Json<ScanStartRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let db = pool(&state)?;
    let kind = ScanKind::parse(&request.kind)
        .ok_or_else(|| ApiFailure::invalid("scan kind must be file|directory|quick|full|custom"))?;
    let target = request.target.trim().to_string();
    if target.len() > 4096 {
        return Err(ApiFailure::invalid("scan target too long"));
    }
    let mut options = ScanOptions::default();
    options.roots = request.roots.clone();
    options.extensions = request.extensions.clone();
    if let Some(max_files) = request.max_files {
        if !(1..=2_000_000).contains(&max_files) {
            return Err(ApiFailure::invalid("max_files must be 1..=2000000"));
        }
        options.max_files = max_files;
    }
    if let Some(max_bytes) = request.max_file_bytes {
        if !(1024..=1024 * 1024 * 1024).contains(&max_bytes) {
            return Err(ApiFailure::invalid("max_file_bytes must be 1024..=1073741824"));
        }
        options.max_file_bytes = max_bytes;
    }
    if let Some(skip_trusted) = request.skip_trusted {
        options.skip_trusted = skip_trusted;
    }
    // 提前校验目标，非法目标直接 400（不产生无意义任务记录）。
    resolve_roots(kind, &target, &options).map_err(|_| {
        ApiFailure::invalid("scan target is invalid or does not exist")
    })?;

    let action = "defense.scan.start";
    let task_id = Uuid::new_v4().to_string();
    let target_audit = format!("scan:{}", kind.as_str());
    audit_begin(&state, &request_id.0, action, &target_audit).await?;
    let now = Utc::now().to_rfc3339();
    if let Err(error) = sqlx::query(
        "INSERT INTO scan_task (id, kind, target, status, total_files, scanned_files, threat_count, bytes_scanned, created_at) VALUES (?, ?, ?, 'queued', 0, 0, 0, 0, ?)",
    )
    .bind(&task_id)
    .bind(kind.as_str())
    .bind(&target)
    .bind(&now)
    .execute(db)
    .await
    {
        tracing::error!(%error, action, "failed to insert scan task");
        finish_failure(&state, &request_id.0, action, &target_audit, "failed").await;
        return Err(ApiFailure::unavailable(ErrorCode::Database, "scan task could not be recorded"));
    }
    defense.start_scan(task_id.clone(), kind, target.clone(), options);
    let _ = sqlx::query("UPDATE scan_task SET status = 'running' WHERE id = ? AND status = 'queued'")
        .bind(&task_id)
        .execute(db)
        .await;
    audit_finish(&state, &request_id.0, action, &target_audit, "success").await?;
    Ok(Json(json!({ "task_id": task_id, "status": "running" })))
}

#[derive(Debug, Deserialize)]
pub(crate) struct ScanTaskQuery {
    page: Option<u32>,
    limit: Option<u32>,
    status: Option<String>,
    kind: Option<String>,
}

#[derive(Debug, Serialize, FromRow)]
pub(crate) struct ScanTaskRow {
    id: String,
    kind: String,
    target: String,
    status: String,
    total_files: i64,
    scanned_files: i64,
    threat_count: i64,
    bytes_scanned: i64,
    error: Option<String>,
    created_at: String,
    finished_at: Option<String>,
}

/// GET /api/v1/scan/tasks
pub(crate) async fn scan_list(
    State(state): State<AppState>,
    Query(query): Query<ScanTaskQuery>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let db = pool(&state)?;
    let limit = query.limit.unwrap_or(20).clamp(1, 100) as i64;
    let page = query.page.unwrap_or(1).max(1) as i64;
    let offset = (page - 1) * limit;
    let status = query.status.filter(|s| !s.trim().is_empty());
    let kind = query.kind.filter(|s| !s.trim().is_empty());
    if let Some(status) = &status {
        if !matches!(status.as_str(), "queued" | "running" | "completed" | "cancelled" | "failed") {
            return Err(ApiFailure::invalid("invalid scan status filter"));
        }
    }
    if let Some(kind) = &kind {
        if ScanKind::parse(kind).is_none() {
            return Err(ApiFailure::invalid("invalid scan kind filter"));
        }
    }
    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM scan_task WHERE (? IS NULL OR status = ?) AND (? IS NULL OR kind = ?)",
    )
    .bind(&status)
    .bind(&status)
    .bind(&kind)
    .bind(&kind)
    .fetch_one(db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "scan task count query failed");
        ApiFailure::unavailable(ErrorCode::Database, "scan tasks unavailable")
    })?;
    let rows: Vec<ScanTaskRow> = sqlx::query_as(
        "SELECT id, kind, target, status, total_files, scanned_files, threat_count, bytes_scanned, error, created_at, finished_at FROM scan_task WHERE (? IS NULL OR status = ?) AND (? IS NULL OR kind = ?) ORDER BY created_at DESC LIMIT ? OFFSET ?",
    )
    .bind(&status)
    .bind(&status)
    .bind(&kind)
    .bind(&kind)
    .bind(limit)
    .bind(offset)
    .fetch_all(db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "scan task list query failed");
        ApiFailure::unavailable(ErrorCode::Database, "scan tasks unavailable")
    })?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|row| scan_row_json(&defense, row))
        .collect();
    Ok(Json(json!({ "items": items, "page": page, "limit": limit, "total": total })))
}

fn live_progress(defense: &DefenseState, task_id: &str) -> Option<ScanProgress> {
    defense
        .scans
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(task_id)
        .map(|running| running.control.progress())
}

fn scan_row_json(defense: &DefenseState, row: ScanTaskRow) -> Value {
    let progress = live_progress(defense, &row.id);
    let mut value = json!({
        "id": row.id,
        "kind": row.kind,
        "target": row.target,
        "status": row.status,
        "total_files": row.total_files,
        "scanned_files": row.scanned_files,
        "threat_count": row.threat_count,
        "bytes_scanned": row.bytes_scanned,
        "error": row.error,
        "created_at": row.created_at,
        "finished_at": row.finished_at,
        "live": progress.is_some(),
    });
    if let Some(progress) = progress {
        value["progress"] = serde_json::to_value(progress).unwrap_or(Value::Null);
    }
    value
}

#[derive(Debug, Serialize, FromRow)]
pub(crate) struct ScanResultRow {
    id: String,
    file_path: String,
    sha256: String,
    verdict: String,
    rule_id: Option<String>,
    severity: Option<String>,
    detail_json: Option<String>,
    created_at: String,
}

fn result_json(row: ScanResultRow) -> Value {
    let detail = row
        .detail_json
        .as_deref()
        .and_then(|text| serde_json::from_str::<Value>(text).ok())
        .unwrap_or(Value::Null);
    json!({
        "id": row.id,
        "file_path": row.file_path,
        "sha256": row.sha256,
        "verdict": row.verdict,
        "rule_id": row.rule_id,
        "severity": row.severity,
        "detail": detail,
        "created_at": row.created_at,
    })
}

async fn fetch_task(db: &SqlitePool, task_id: &str) -> Result<ScanTaskRow, ApiFailure> {
    sqlx::query_as::<_, ScanTaskRow>(
        "SELECT id, kind, target, status, total_files, scanned_files, threat_count, bytes_scanned, error, created_at, finished_at FROM scan_task WHERE id = ?",
    )
    .bind(task_id)
    .fetch_optional(db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "scan task fetch failed");
        ApiFailure::unavailable(ErrorCode::Database, "scan task unavailable")
    })?
    .ok_or_else(|| ApiFailure::new(ErrorCode::NotFound, "scan task not found"))
}

/// GET /api/v1/scan/tasks/{task_id}
pub(crate) async fn scan_detail(
    State(state): State<AppState>,
    Path(task_id): Path<String>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let db = pool(&state)?;
    let row = fetch_task(db, &task_id).await?;
    let mut value = scan_row_json(&defense, row);
    let results: Vec<ScanResultRow> = sqlx::query_as(
        "SELECT id, file_path, sha256, verdict, rule_id, severity, detail_json, created_at FROM scan_result WHERE task_id = ? ORDER BY CASE verdict WHEN 'malicious' THEN 0 WHEN 'suspicious' THEN 1 ELSE 2 END, file_path LIMIT 500",
    )
    .bind(&task_id)
    .fetch_all(db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "scan results query failed");
        ApiFailure::unavailable(ErrorCode::Database, "scan results unavailable")
    })?;
    value["results"] = Value::Array(results.into_iter().map(result_json).collect());
    Ok(Json(value))
}

/// POST /api/v1/scan/tasks/{task_id}/cancel
pub(crate) async fn scan_cancel(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Path(task_id): Path<String>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let db = pool(&state)?;
    let action = "defense.scan.cancel";
    let target = format!("scan_task:{task_id}");
    audit_begin(&state, &request_id.0, action, &target).await?;
    let row = fetch_task(db, &task_id).await?;
    if !matches!(row.status.as_str(), "queued" | "running") {
        finish_failure(&state, &request_id.0, action, &target, "conflict").await;
        return Err(ApiFailure::new(ErrorCode::Conflict, "scan task is not running"));
    }
    let cancelled = defense
        .scans
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&task_id)
        .map(|running| {
            running.control.cancel();
            true
        })
        .unwrap_or(false);
    if !cancelled {
        finish_failure(&state, &request_id.0, action, &target, "conflict").await;
        return Err(ApiFailure::new(ErrorCode::Conflict, "scan task is not active in this process"));
    }
    audit_finish(&state, &request_id.0, action, &target, "success").await?;
    Ok(Json(json!({ "task_id": task_id, "cancel_requested": true })))
}

/// GET /api/v1/scan/tasks/{task_id}/report
pub(crate) async fn scan_report(
    State(state): State<AppState>,
    Path(task_id): Path<String>,
) -> Result<Response, ApiFailure> {
    let defense = defense(&state)?;
    let db = pool(&state)?;
    let row = fetch_task(db, &task_id).await?;
    let task = scan_row_json(&defense, row);
    let results: Vec<ScanResultRow> = sqlx::query_as(
        "SELECT id, file_path, sha256, verdict, rule_id, severity, detail_json, created_at FROM scan_result WHERE task_id = ? ORDER BY file_path LIMIT 5000",
    )
    .bind(&task_id)
    .fetch_all(db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "scan report query failed");
        ApiFailure::unavailable(ErrorCode::Database, "scan report unavailable")
    })?;
    let report = json!({
        "report_generated_at": Utc::now().to_rfc3339(),
        "product": "AEGIRN",
        "task": task,
        "results": results.into_iter().map(result_json).collect::<Vec<_>>(),
    });
    let body = serde_json::to_string_pretty(&report)
        .map_err(|_| ApiFailure::new(ErrorCode::Internal, "report serialization failed"))?;
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"aegirn-scan-{task_id}.json\""),
            ),
        ],
        body,
    )
        .into_response())
}
