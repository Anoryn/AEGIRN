//! V2 威胁事件、行为规则与反勒索 API。

use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Extension, Path, Query, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{FromRow, SqlitePool};

use aegirn_defense::behavior::{BehaviorEngine, BehaviorEvent, BehaviorRule};
use aegirn_defense::model::{Severity, ThreatEvent};
use aegirn_defense::ransomware::{BackupRecord, CanaryAlert};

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
// 统一威胁事件
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, FromRow)]
pub(crate) struct ThreatRow {
    pub id: String,
    pub dedup_key: Option<String>,
    pub event_time: String,
    pub created_at: String,
    pub source_module: String,
    pub threat_type: String,
    pub severity: String,
    pub risk_score: i64,
    pub message: String,
    pub status: String,
    pub acknowledged_at: Option<String>,
    pub acknowledged_by: Option<String>,
    pub file_identity: Option<String>,
    pub process_identity: Option<String>,
    pub network_info: Option<String>,
    pub mitre_attack: Option<String>,
    pub rule_id: Option<String>,
    pub evidence_refs: Option<String>,
    pub response_state: String,
    pub response_action_id: Option<String>,
    pub updated_at: String,
}

fn parse_json_column(text: Option<&str>) -> Value {
    text.and_then(|t| serde_json::from_str::<Value>(t).ok())
        .unwrap_or(Value::Null)
}

pub(crate) fn threat_row_json(row: ThreatRow) -> Value {
    json!({
        "id": row.id,
        "dedup_key": row.dedup_key,
        "event_time": row.event_time,
        "created_at": row.created_at,
        "source_module": row.source_module,
        "threat_type": row.threat_type,
        "severity": row.severity,
        "risk_score": row.risk_score,
        "message": row.message,
        "status": row.status,
        "acknowledged_at": row.acknowledged_at,
        "acknowledged_by": row.acknowledged_by,
        "file_identity": parse_json_column(row.file_identity.as_deref()),
        "process_identity": parse_json_column(row.process_identity.as_deref()),
        "network_info": parse_json_column(row.network_info.as_deref()),
        "mitre_attack": parse_json_column(row.mitre_attack.as_deref()),
        "rule_id": row.rule_id,
        "evidence_refs": parse_json_column(row.evidence_refs.as_deref()),
        "response_state": row.response_state,
        "response_action_id": row.response_action_id,
        "updated_at": row.updated_at,
    })
}

pub(crate) fn threat_row_to_event(row: &ThreatRow) -> Result<ThreatEvent, String> {
    let severity = Severity::parse(&row.severity).ok_or_else(|| "invalid severity in threat_event".to_string())?;
    let event_time = DateTime::parse_from_rfc3339(&row.event_time)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| e.to_string())?;
    let created_at = DateTime::parse_from_rfc3339(&row.created_at)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or(event_time);
    let file_identity = row
        .file_identity
        .as_deref()
        .and_then(|text| serde_json::from_str::<aegirn_defense::identity::FileIdentity>(text).ok());
    let process_identity = row
        .process_identity
        .as_deref()
        .and_then(|text| serde_json::from_str::<aegirn_defense::model::ProcessIdentity>(text).ok());
    let network_info = row
        .network_info
        .as_deref()
        .and_then(|text| serde_json::from_str::<aegirn_defense::model::NetworkInfo>(text).ok());
    let mitre_attack = row
        .mitre_attack
        .as_deref()
        .and_then(|text| serde_json::from_str::<Vec<String>>(text).ok())
        .unwrap_or_default();
    let evidence_refs = row
        .evidence_refs
        .as_deref()
        .and_then(|text| serde_json::from_str::<Vec<String>>(text).ok())
        .unwrap_or_default();
    Ok(ThreatEvent {
        id: row.id.clone(),
        dedup_key: row.dedup_key.clone(),
        event_time,
        created_at,
        source_module: row.source_module.clone(),
        threat_type: row.threat_type.clone(),
        severity,
        risk_score: row.risk_score.clamp(0, 100) as u8,
        message: row.message.clone(),
        status: row.status.clone(),
        file_identity,
        process_identity,
        network_info,
        mitre_attack,
        rule_id: row.rule_id.clone(),
        evidence_refs,
        response_state: row.response_state.clone(),
        response_action_id: row.response_action_id.clone(),
    })
}

#[derive(Debug, Deserialize)]
pub(crate) struct ThreatQuery {
    page: Option<u32>,
    limit: Option<u32>,
    status: Option<String>,
    severity: Option<String>,
    source: Option<String>,
    /// asc | desc（按 event_time）
    sort: Option<String>,
    from: Option<String>,
    to: Option<String>,
}

/// GET /api/v1/threats
pub(crate) async fn threats_list(
    State(state): State<AppState>,
    Query(query): Query<ThreatQuery>,
) -> Result<Json<Value>, ApiFailure> {
    let db = pool(&state)?;
    let limit = query.limit.unwrap_or(20).clamp(1, 100) as i64;
    let page = query.page.unwrap_or(1).max(1) as i64;
    let offset = (page - 1) * limit;
    let status = query.status.filter(|s| !s.trim().is_empty());
    if let Some(status) = &status {
        if !matches!(status.as_str(), "open" | "acknowledged" | "resolved" | "false_positive") {
            return Err(ApiFailure::invalid("invalid threat status filter"));
        }
    }
    let severity = query.severity.filter(|s| !s.trim().is_empty());
    if let Some(severity) = &severity {
        if Severity::parse(severity).is_none() {
            return Err(ApiFailure::invalid("invalid threat severity filter"));
        }
    }
    let source = query.source.filter(|s| !s.trim().is_empty());
    let from = match query.from.as_deref() {
        Some(value) => Some(
            DateTime::parse_from_rfc3339(value)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|_| ApiFailure::invalid("invalid from timestamp"))?,
        ),
        None => None,
    };
    let to = match query.to.as_deref() {
        Some(value) => Some(
            DateTime::parse_from_rfc3339(value)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|_| ApiFailure::invalid("invalid to timestamp"))?,
        ),
        None => None,
    };
    if let (Some(from), Some(to)) = (from, to) {
        if from >= to {
            return Err(ApiFailure::invalid("from must be earlier than to"));
        }
    }
    let desc = match query.sort.as_deref() {
        None | Some("desc") => true,
        Some("asc") => false,
        Some(_) => return Err(ApiFailure::invalid("sort must be asc or desc")),
    };
    let order_sql = if desc { "DESC" } else { "ASC" };

    let from_text = from.map(|dt| dt.to_rfc3339());
    let to_text = to.map(|dt| dt.to_rfc3339());
    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM threat_event WHERE (? IS NULL OR status = ?) AND (? IS NULL OR severity = ?) AND (? IS NULL OR source_module = ?) AND (? IS NULL OR event_time >= ?) AND (? IS NULL OR event_time <= ?)",
    )
    .bind(&status)
    .bind(&status)
    .bind(&severity)
    .bind(&severity)
    .bind(&source)
    .bind(&source)
    .bind(&from_text)
    .bind(&from_text)
    .bind(&to_text)
    .bind(&to_text)
    .fetch_one(db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "threat count query failed");
        ApiFailure::unavailable(ErrorCode::Database, "threat events unavailable")
    })?;
    let sql = format!(
        "SELECT id, dedup_key, event_time, created_at, source_module, threat_type, severity, risk_score, message, status, acknowledged_at, acknowledged_by, file_identity, process_identity, network_info, mitre_attack, rule_id, evidence_refs, response_state, response_action_id, updated_at FROM threat_event WHERE (? IS NULL OR status = ?) AND (? IS NULL OR severity = ?) AND (? IS NULL OR source_module = ?) AND (? IS NULL OR event_time >= ?) AND (? IS NULL OR event_time <= ?) ORDER BY event_time {order_sql} LIMIT ? OFFSET ?"
    );
    let rows: Vec<ThreatRow> = sqlx::query_as(&sql)
        .bind(&status)
        .bind(&status)
        .bind(&severity)
        .bind(&severity)
        .bind(&source)
        .bind(&source)
        .bind(&from_text)
        .bind(&from_text)
        .bind(&to_text)
        .bind(&to_text)
        .bind(limit)
        .bind(offset)
        .fetch_all(db)
        .await
        .map_err(|error| {
            tracing::error!(%error, "threat list query failed");
            ApiFailure::unavailable(ErrorCode::Database, "threat events unavailable")
        })?;
    let items: Vec<Value> = rows.into_iter().map(threat_row_json).collect();
    Ok(Json(json!({
        "items": items,
        "page": page,
        "limit": limit,
        "total": total,
        "sort": if desc { "desc" } else { "asc" },
    })))
}

async fn fetch_threat(db: &SqlitePool, id: &str) -> Result<ThreatRow, ApiFailure> {
    sqlx::query_as::<_, ThreatRow>(
        "SELECT id, dedup_key, event_time, created_at, source_module, threat_type, severity, risk_score, message, status, acknowledged_at, acknowledged_by, file_identity, process_identity, network_info, mitre_attack, rule_id, evidence_refs, response_state, response_action_id, updated_at FROM threat_event WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "threat fetch failed");
        ApiFailure::unavailable(ErrorCode::Database, "threat event unavailable")
    })?
    .ok_or_else(|| ApiFailure::new(ErrorCode::NotFound, "threat event not found"))
}

/// GET /api/v1/threats/{id}
pub(crate) async fn threat_detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiFailure> {
    let db = pool(&state)?;
    let row = fetch_threat(db, &id).await?;
    Ok(Json(threat_row_json(row)))
}

/// POST /api/v1/threats/{id}/acknowledge
pub(crate) async fn threat_acknowledge(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiFailure> {
    let db = pool(&state)?;
    let action = "threat.acknowledge";
    let target = format!("threat:{id}");
    audit_begin(&state, &request_id.0, action, &target).await?;
    let row = match fetch_threat(db, &id).await {
        Ok(row) => row,
        Err(failure) => {
            finish_failure(&state, &request_id.0, action, &target, "not_found").await;
            return Err(failure);
        }
    };
    if !matches!(row.status.as_str(), "open" | "acknowledged") {
        finish_failure(&state, &request_id.0, action, &target, "conflict").await;
        return Err(ApiFailure::new(ErrorCode::Conflict, "closed threat event cannot be acknowledged"));
    }
    let now = Utc::now().to_rfc3339();
    if let Err(error) = sqlx::query(
        "UPDATE threat_event SET status = 'acknowledged', acknowledged_at = COALESCE(acknowledged_at, ?), acknowledged_by = COALESCE(acknowledged_by, 'administrator'), updated_at = ? WHERE id = ?",
    )
    .bind(&now)
    .bind(&now)
    .bind(&id)
    .execute(db)
    .await
    {
        tracing::error!(%error, action, "failed to acknowledge threat");
        finish_failure(&state, &request_id.0, action, &target, "failed").await;
        return Err(ApiFailure::unavailable(ErrorCode::Database, "threat acknowledgement failed"));
    }
    audit_finish(&state, &request_id.0, action, &target, "success").await?;
    let updated = fetch_threat(db, &id).await?;
    Ok(Json(threat_row_json(updated)))
}

// ---------------------------------------------------------------------------
// 行为规则
// ---------------------------------------------------------------------------

/// GET /api/v1/behavior/rules
pub(crate) async fn behavior_rules(
    State(state): State<AppState>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let engine = defense.behavior.lock().unwrap_or_else(|p| p.into_inner());
    let rules = engine.rules().to_vec();
    Ok(Json(json!({
        "items": rules,
        "total": rules.len(),
        "enabled": rules.iter().filter(|r| r.enabled).count(),
    })))
}

/// POST /api/v1/behavior/rules
pub(crate) async fn behavior_upsert(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(rule): Json<serde_json::Value>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let db = pool(&state)?;
    let rule: BehaviorRule = serde_json::from_value(rule)
        .map_err(|_| ApiFailure::invalid("invalid behavior rule definition"))?;
    rule.validate()
        .map_err(|_| ApiFailure::invalid("behavior rule failed validation"))?;
    let action = "defense.behavior.upsert";
    let target = format!("behavior:{}", rule.id);
    audit_begin(&state, &request_id.0, action, &target).await?;
    {
        let mut engine = defense.behavior.lock().unwrap_or_else(|p| p.into_inner());
        engine
            .upsert_rule(rule.clone())
            .map_err(|_| ApiFailure::invalid("behavior rule failed validation"))?;
    }
    // 持久化：同 id 旧版本停用，新版本写入。
    if let Err(error) = sqlx::query("UPDATE behavior_rule SET enabled = 0 WHERE id = ?")
        .bind(&rule.id)
        .execute(db)
        .await
    {
        tracing::error!(%error, action, "failed to disable previous behavior rule version");
        finish_failure(&state, &request_id.0, action, &target, "failed").await;
        return Err(ApiFailure::unavailable(ErrorCode::Database, "behavior rule could not be persisted"));
    }
    if let Err(error) = crate::defense::persist_behavior_rule(db, &rule).await {
        tracing::error!(%error, action, "failed to persist behavior rule");
        finish_failure(&state, &request_id.0, action, &target, "failed").await;
        return Err(ApiFailure::unavailable(ErrorCode::Database, "behavior rule could not be persisted"));
    }
    audit_finish(&state, &request_id.0, action, &target, "success").await?;
    Ok(Json(json!({ "rule": rule })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BehaviorToggleRequest {
    id: String,
    enabled: bool,
}

/// POST /api/v1/behavior/rules/toggle
pub(crate) async fn behavior_toggle(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(request): Json<BehaviorToggleRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let db = pool(&state)?;
    let action = "defense.behavior.toggle";
    let target = format!("behavior:{}", request.id);
    audit_begin(&state, &request_id.0, action, &target).await?;
    // 仅更新引擎当前生效的规则版本，避免把同 id 的历史版本一并启用
    // （重启后 `WHERE enabled = 1` 可能加载到旧版本定义）。
    let version = {
        let mut engine = defense.behavior.lock().unwrap_or_else(|p| p.into_inner());
        if engine.set_enabled(&request.id, request.enabled) {
            engine.rule(&request.id).map(|rule| rule.version.clone())
        } else {
            None
        }
    };
    let Some(version) = version else {
        finish_failure(&state, &request_id.0, action, &target, "not_found").await;
        return Err(ApiFailure::new(ErrorCode::NotFound, "behavior rule not found"));
    };
    if let Err(error) = sqlx::query(
        "UPDATE behavior_rule SET enabled = ?, updated_at = ? WHERE id = ? AND version = ?",
    )
    .bind(if request.enabled { 1_i64 } else { 0_i64 })
    .bind(Utc::now().to_rfc3339())
    .bind(&request.id)
    .bind(&version)
    .execute(db)
    .await
    {
        tracing::error!(%error, action, "failed to persist behavior rule toggle");
        finish_failure(&state, &request_id.0, action, &target, "failed").await;
        return Err(ApiFailure::unavailable(ErrorCode::Database, "behavior rule could not be persisted"));
    }
    audit_finish(&state, &request_id.0, action, &target, "success").await?;
    Ok(Json(json!({ "id": request.id, "enabled": request.enabled })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BehaviorDeleteRequest {
    id: String,
}

/// POST /api/v1/behavior/rules/delete
pub(crate) async fn behavior_delete(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(request): Json<BehaviorDeleteRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let db = pool(&state)?;
    let action = "defense.behavior.delete";
    let target = format!("behavior:{}", request.id);
    audit_begin(&state, &request_id.0, action, &target).await?;
    let removed = {
        let mut engine = defense.behavior.lock().unwrap_or_else(|p| p.into_inner());
        engine.remove_rule(&request.id)
    };
    if !removed {
        finish_failure(&state, &request_id.0, action, &target, "not_found").await;
        return Err(ApiFailure::new(ErrorCode::NotFound, "behavior rule not found"));
    }
    if let Err(error) = sqlx::query("DELETE FROM behavior_rule WHERE id = ?")
        .bind(&request.id)
        .execute(db)
        .await
    {
        tracing::error!(%error, action, "failed to delete behavior rule");
        finish_failure(&state, &request_id.0, action, &target, "failed").await;
        return Err(ApiFailure::unavailable(ErrorCode::Database, "behavior rule could not be deleted"));
    }
    audit_finish(&state, &request_id.0, action, &target, "success").await?;
    Ok(Json(json!({ "id": request.id, "removed": true })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BehaviorReplayRequest {
    /// 可选：回放测试某条规则（不落库）；缺省使用当前启用的全部规则。
    rule: Option<BehaviorRule>,
    events: Vec<BehaviorEvent>,
    /// 最多返回命中的条数（默认 200，上限 1000）。
    limit: Option<usize>,
}

/// POST /api/v1/behavior/replay
pub(crate) async fn behavior_replay(
    State(state): State<AppState>,
    Json(request): Json<BehaviorReplayRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    if request.events.is_empty() {
        return Err(ApiFailure::invalid("replay requires at least one event"));
    }
    if request.events.len() > 10_000 {
        return Err(ApiFailure::invalid("replay supports at most 10000 events"));
    }
    let limit = request.limit.unwrap_or(200).clamp(1, 1000);
    if let Some(rule) = &request.rule {
        rule.validate()
            .map_err(|_| ApiFailure::invalid("test rule failed validation"))?;
    }
    let hits = if let Some(rule) = &request.rule {
        BehaviorEngine::replay(std::slice::from_ref(rule), &request.events)
    } else {
        let rules = {
            let engine = defense.behavior.lock().unwrap_or_else(|p| p.into_inner());
            engine.rules().to_vec()
        };
        BehaviorEngine::replay(&rules, &request.events)
    };
    let total = hits.len();
    let items: Vec<_> = hits.into_iter().take(limit).collect();
    Ok(Json(json!({ "total_hits": total, "items": items })))
}

// ---------------------------------------------------------------------------
// 反勒索
// ---------------------------------------------------------------------------

/// GET /api/v1/ransomware/status
pub(crate) async fn ransomware_status(State(state): State<AppState>) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let alerts: Vec<CanaryAlert> = defense
        .canaries
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .check();
    let canaries = defense
        .canaries
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .canaries()
        .to_vec();
    let config = defense
        .ransom
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .config()
        .clone();
    let (backup_count, backup_bytes): (i64, i64) = match pool(&state) {
        Ok(db) => sqlx::query_as("SELECT COUNT(*), COALESCE(SUM(file_size), 0) FROM backup_version WHERE status = 'available'")
            .fetch_one(db)
            .await
            .unwrap_or((0, 0)),
        Err(_) => (0, 0),
    };
    Ok(Json(json!({
        "canaries": canaries,
        "canary_alerts": alerts,
        "config": config,
        "backup_root": defense.backups.root().to_string_lossy(),
        "backup_count": backup_count,
        "backup_bytes": backup_bytes,
        "default_benign_processes": aegirn_defense::ransomware::DEFAULT_BENIGN_PROCESSES,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BackupRequest {
    path: String,
    trigger_event: Option<String>,
}

/// POST /api/v1/ransomware/backups
pub(crate) async fn ransomware_backup(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(request): Json<BackupRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let db = pool(&state)?;
    let path_text = request.path.trim().to_string();
    if path_text.is_empty() || path_text.len() > 4096 {
        return Err(ApiFailure::invalid("path must be 1..=4096 characters"));
    }
    let path = PathBuf::from(&path_text);
    let action = "ransomware.backup.create";
    let target = format!("backup:{path_text}");
    audit_begin(&state, &request_id.0, action, &target).await?;
    let backups = defense.backups.clone();
    let trigger = request.trigger_event.clone();
    let result = tokio::task::spawn_blocking(move || backups.backup_file(&path, trigger.as_deref()))
        .await
        .map_err(|_| ApiFailure::new(ErrorCode::Internal, "backup task failed"))?;
    let record = match result {
        Ok(record) => record,
        Err(error) => {
            tracing::warn!(%error, action, "backup failed");
            finish_failure(&state, &request_id.0, action, &target, "failed").await;
            return Err(ApiFailure::invalid("file could not be backed up (missing, unreadable or too large)"));
        }
    };
    if let Err(error) = sqlx::query(
        "INSERT INTO backup_version (id, original_path, backup_path, sha256, file_size, created_at, trigger_event, status) VALUES (?, ?, ?, ?, ?, ?, ?, 'available')",
    )
    .bind(&record.id)
    .bind(&record.original_path)
    .bind(&record.backup_path)
    .bind(&record.sha256)
    .bind(record.file_size as i64)
    .bind(record.created_at.to_rfc3339())
    .bind(&record.trigger_event)
    .execute(db)
    .await
    {
        tracing::error!(%error, action, "failed to record backup metadata");
        finish_failure(&state, &request_id.0, action, &target, "failed").await;
        return Err(ApiFailure::unavailable(ErrorCode::Database, "backup metadata could not be recorded"));
    }
    audit_finish(&state, &request_id.0, action, &target, "success").await?;
    Ok(Json(json!({ "backup": record })))
}

#[derive(Debug, Deserialize)]
pub(crate) struct BackupListQuery {
    path: Option<String>,
    page: Option<u32>,
    limit: Option<u32>,
}

#[derive(Debug, Serialize, FromRow)]
pub(crate) struct BackupRow {
    id: String,
    original_path: String,
    backup_path: String,
    sha256: String,
    file_size: i64,
    created_at: String,
    trigger_event: Option<String>,
    status: String,
}

/// GET /api/v1/ransomware/backups
pub(crate) async fn ransomware_backups(
    State(state): State<AppState>,
    Query(query): Query<BackupListQuery>,
) -> Result<Json<Value>, ApiFailure> {
    let db = pool(&state)?;
    let limit = query.limit.unwrap_or(20).clamp(1, 100) as i64;
    let page = query.page.unwrap_or(1).max(1) as i64;
    let offset = (page - 1) * limit;
    let path = query.path.filter(|p| !p.trim().is_empty());
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM backup_version WHERE (? IS NULL OR original_path = ?)")
        .bind(&path)
        .bind(&path)
        .fetch_one(db)
        .await
        .map_err(|_| ApiFailure::unavailable(ErrorCode::Database, "backups unavailable"))?;
    let rows: Vec<BackupRow> = sqlx::query_as(
        "SELECT id, original_path, backup_path, sha256, file_size, created_at, trigger_event, status FROM backup_version WHERE (? IS NULL OR original_path = ?) ORDER BY created_at DESC LIMIT ? OFFSET ?",
    )
    .bind(&path)
    .bind(&path)
    .bind(limit)
    .bind(offset)
    .fetch_all(db)
    .await
    .map_err(|_| ApiFailure::unavailable(ErrorCode::Database, "backups unavailable"))?;
    Ok(Json(json!({ "items": rows, "page": page, "limit": limit, "total": total })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RestoreRequest {
    backup_id: String,
}

/// POST /api/v1/ransomware/restore
pub(crate) async fn ransomware_restore(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(request): Json<RestoreRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let db = pool(&state)?;
    let action = "ransomware.backup.restore";
    let target = format!("backup:{}", request.backup_id);
    audit_begin(&state, &request_id.0, action, &target).await?;
    let row: Option<BackupRow> = sqlx::query_as(
        "SELECT id, original_path, backup_path, sha256, file_size, created_at, trigger_event, status FROM backup_version WHERE id = ?",
    )
    .bind(&request.backup_id)
    .fetch_optional(db)
    .await
    .map_err(|_| ApiFailure::unavailable(ErrorCode::Database, "backup unavailable"))?;
    let Some(row) = row else {
        finish_failure(&state, &request_id.0, action, &target, "not_found").await;
        return Err(ApiFailure::new(ErrorCode::NotFound, "backup not found"));
    };
    if row.status == "pruned" {
        finish_failure(&state, &request_id.0, action, &target, "conflict").await;
        return Err(ApiFailure::new(ErrorCode::Conflict, "backup has been pruned"));
    }
    let created_at = DateTime::parse_from_rfc3339(&row.created_at)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| ApiFailure::new(ErrorCode::Internal, "stored backup timestamp invalid"))?;
    let record = BackupRecord {
        id: row.id.clone(),
        original_path: row.original_path.clone(),
        backup_path: row.backup_path.clone(),
        sha256: row.sha256.clone(),
        file_size: row.file_size.max(0) as u64,
        created_at,
        trigger_event: row.trigger_event.clone(),
    };
    let backups = defense.backups.clone();
    let result = tokio::task::spawn_blocking(move || backups.restore(&record))
        .await
        .map_err(|_| ApiFailure::new(ErrorCode::Internal, "restore task failed"))?;
    if let Err(error) = result {
        tracing::warn!(%error, action, "backup restore failed");
        finish_failure(&state, &request_id.0, action, &target, "failed").await;
        return Err(ApiFailure::unavailable(ErrorCode::Io, "backup restore failed integrity or IO check"));
    }
    let _ = sqlx::query("UPDATE backup_version SET status = 'restored' WHERE id = ?")
        .bind(&row.id)
        .execute(db)
        .await;
    audit_finish(&state, &request_id.0, action, &target, "success").await?;
    Ok(Json(json!({ "restored": true, "backup_id": row.id, "original_path": row.original_path })))
}

/// POST /api/v1/ransomware/canary/check
pub(crate) async fn ransomware_canary_check(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let action = "ransomware.canary.check";
    let target = "canaries";
    audit_begin(&state, &request_id.0, action, target).await?;
    let alerts: Vec<CanaryAlert> = defense
        .canaries
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .check();
    let mut event_ids = Vec::new();
    if let Ok(db) = pool(&state) {
        for alert in &alerts {
            let event = ThreatEvent::new(
                aegirn_defense::model::SourceModule::Ransomware,
                "canary_tampering",
                Severity::Critical,
                85,
                format!("canary file {} detected: {}", alert.kind, alert.path),
            )
            .with_rule("ransomware.canary")
            .with_mitre(["T1486".to_string()])
            .with_dedup_key(format!("canary:{}:{}:{}", alert.path, alert.kind, alert.actual_sha256.clone().unwrap_or_default()))
            .with_evidence(format!("canary:{}", alert.path));
            if let Ok(id) = crate::defense::insert_threat_event(db, &event).await {
                event_ids.push(id);
            }
        }
    }
    audit_finish(&state, &request_id.0, action, target, "success").await?;
    Ok(Json(json!({ "alerts": alerts, "threat_event_ids": event_ids })))
}

// ---------------------------------------------------------------------------
// 在线事件评估入口（供采集器/文件防护运行时投递行为与文件活动）
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BehaviorEvaluateRequest {
    event: BehaviorEvent,
}

/// POST /api/v1/behavior/evaluate
///
/// 对单条实时行为事件执行规则引擎评估，命中即写入统一威胁事件（幂等键 = 规则 + 事件 ID）。
pub(crate) async fn behavior_evaluate(
    State(state): State<AppState>,
    Json(request): Json<BehaviorEvaluateRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let db = pool(&state)?;
    let event = request.event;
    if event.event_id.trim().is_empty() || event.kind.trim().is_empty() || event.process.name.trim().is_empty() {
        return Err(ApiFailure::invalid("behavior event requires event_id, kind and process.name"));
    }
    if event.event_id.len() > 256 || event.kind.len() > 64 {
        return Err(ApiFailure::invalid("behavior event field too long"));
    }
    let hits = {
        let mut engine = defense.behavior.lock().unwrap_or_else(|p| p.into_inner());
        engine.evaluate(&event)
    };
    let mut threat_event_ids = Vec::new();
    for hit in &hits {
        let mut threat = ThreatEvent::new(
            aegirn_defense::model::SourceModule::Behavior,
            "behavior_anomaly",
            hit.severity,
            hit.risk_score,
            format!("{} (rule {}, matched {})", hit.reason, hit.rule_id, hit.matched_count),
        )
        .with_rule(hit.rule_id.clone())
        .with_mitre(hit.mitre_attack.clone())
        .with_process(event.process.clone())
        .with_dedup_key(format!("behavior:{}:{}", hit.rule_id, event.event_id))
        .with_evidence(format!("behavior_event:{}", event.event_id));
        threat.event_time = hit.detected_at;
        match crate::defense::insert_threat_event(db, &threat).await {
            Ok(id) => threat_event_ids.push(id),
            Err(error) => {
                tracing::error!(%error, rule_id = %hit.rule_id, "failed to persist behavior threat event");
                return Err(ApiFailure::unavailable(ErrorCode::Database, "behavior hit could not be persisted"));
            }
        }
    }
    Ok(Json(json!({ "hits": hits, "threat_event_ids": threat_event_ids })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RansomObserveRequest {
    activity: aegirn_defense::ransomware::FileActivity,
}

/// POST /api/v1/ransomware/observe
///
/// 投递一条实时文件活动到反勒索检测器；仅在多信号综合评分达阈值时写入威胁事件。
pub(crate) async fn ransomware_observe(
    State(state): State<AppState>,
    Json(request): Json<RansomObserveRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let db = pool(&state)?;
    let activity = request.activity;
    if activity.path.trim().is_empty() || activity.process_name.trim().is_empty() {
        return Err(ApiFailure::invalid("file activity requires path and process_name"));
    }
    let verdict = {
        let mut detector = defense.ransom.lock().unwrap_or_else(|p| p.into_inner());
        detector.observe(activity.clone())
    };
    let mut threat_event_ids = Vec::new();
    if verdict.malicious {
        let process = aegirn_defense::model::ProcessIdentity {
            pid: activity.pid,
            name: activity.process_name.clone(),
            path: activity.process_path.clone(),
            command_line: None,
            parent_pid: None,
            parent_path: None,
            user: None,
        };
        let bucket = activity.timestamp.timestamp() / 30;
        let threat = ThreatEvent::new(
            aegirn_defense::model::SourceModule::Ransomware,
            "ransomware_behavior",
            Severity::Critical,
            verdict.score,
            format!(
                "ransomware behavior suspected for {} (score {}): {}",
                activity.process_name,
                verdict.score,
                verdict.signals.iter().map(|s| s.kind.as_str()).collect::<Vec<_>>().join(", ")
            ),
        )
        .with_rule("ransomware.behavior")
        .with_mitre(verdict.mitre_attack.clone())
        .with_process(process)
        .with_dedup_key(format!(
            "ransomware:{}:{}:{}",
            activity.pid, activity.process_name, bucket
        ))
        .with_evidence(format!("file_activity:{}", activity.path));
        match crate::defense::insert_threat_event(db, &threat).await {
            Ok(id) => threat_event_ids.push(id),
            Err(error) => {
                tracing::error!(%error, "failed to persist ransomware threat event");
                return Err(ApiFailure::unavailable(ErrorCode::Database, "ransomware hit could not be persisted"));
            }
        }
    }
    Ok(Json(json!({ "verdict": verdict, "threat_event_ids": threat_event_ids })))
}
