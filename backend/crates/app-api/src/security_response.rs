//! V2 自动响应、威胁情报、自保护、WFP 网络阻断与统一防护状态 API。

use std::net::ToSocketAddrs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Extension, Path, Query, State};
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{FromRow, SqlitePool};
use uuid::Uuid;

use aegirn_defense::intel::{
    parse_verifying_key, sign_bundle, verify_bundle, IntelBundle, Ioc, IocKind, SignedIntelBundle,
};
use aegirn_defense::model::Severity;
use aegirn_defense::ransomware::BackupRecord;
use aegirn_defense::response::{
    ActionOutcome, ActionType, ResponseExecutor, ResponsePlan, ResponsePolicy,
};
use aegirn_defense::wfp::{WfpBlockRequest, WfpEngine};
use aegirn_defense::selfprotect::{verify_update_package};

use crate::audit::{begin, finish, finish_failure, RequestId};
use crate::defense::DefenseState;
use crate::error::{ApiFailure, ErrorCode};
use crate::state::AppState;

use super::security_threats::{threat_row_to_event, ThreatRow};

fn defense(state: &AppState) -> Result<Arc<DefenseState>, ApiFailure> {
    state.defense.clone().ok_or_else(|| {
        ApiFailure::unavailable(ErrorCode::Io, "defense subsystem is not initialized")
    })
}

fn db_of(state: &AppState) -> Result<aegirn_storage::Database, ApiFailure> {
    state
        .database
        .clone()
        .ok_or_else(|| ApiFailure::unavailable(ErrorCode::Database, "database unavailable"))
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
// 响应策略
// ---------------------------------------------------------------------------

/// GET /api/v1/response/policy
pub(crate) async fn response_policy_get(
    State(state): State<AppState>,
) -> Result<Json<ResponsePolicy>, ApiFailure> {
    let defense = defense(&state)?;
    let policy = defense
        .response_policy
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    Ok(Json(policy))
}

/// PUT /api/v1/response/policy
pub(crate) async fn response_policy_put(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    payload: Result<Json<ResponsePolicy>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<ResponsePolicy>, ApiFailure> {
    let defense = defense(&state)?;
    let Json(policy) = payload
        .map_err(|_| ApiFailure::invalid("response policy payload is invalid"))?;
    policy
        .validate()
        .map_err(|_| ApiFailure::invalid("response policy failed validation"))?;
    let action = "defense.response.policy.update";
    let target = "response-policy";
    audit_begin(&state, &request_id.0, action, target).await?;
    *defense
        .response_policy
        .write()
        .unwrap_or_else(|p| p.into_inner()) = policy.clone();
    if let Err(error) = defense.save_response_policy() {
        tracing::error!(%error, action, "failed to persist response policy");
        finish_failure(&state, &request_id.0, action, target, "failed").await;
        return Err(ApiFailure::unavailable(ErrorCode::Io, "response policy could not be persisted"));
    }
    audit_finish(&state, &request_id.0, action, target, "success").await?;
    Ok(Json(policy))
}

// ---------------------------------------------------------------------------
// 真实系统动作执行器
// ---------------------------------------------------------------------------

pub(crate) struct AppResponseExecutor {
    pub(crate) state: AppState,
}

fn ensure_wfp(defense: &DefenseState) -> Result<std::sync::MutexGuard<'_, Option<WfpEngine>>, String> {
    let mut guard = defense.wfp.lock().unwrap_or_else(|p| p.into_inner());
    if guard.is_none() {
        *guard = Some(WfpEngine::open().map_err(|e| e.to_string())?);
    }
    Ok(guard)
}

fn parse_host_port(target: &str) -> (String, Option<u16>) {
    let target = target.trim();
    if let Some(rest) = target.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return (host.to_string(), port);
        }
    }
    if let Some((host, port)) = target.rsplit_once(':') {
        if let Ok(port) = port.parse::<u16>() {
            return (host.to_string(), Some(port));
        }
    }
    (target.to_string(), None)
}

async fn block_network_target(state: &AppState, target: &str) -> Result<String, String> {
    let defense = state
        .defense
        .clone()
        .ok_or_else(|| "defense subsystem unavailable".to_string())?;
    let (host, port) = parse_host_port(target);
    if host.is_empty() {
        return Err("network block target is empty".to_string());
    }
    let mut ips: Vec<String> = Vec::new();
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        ips.push(ip.to_string());
    } else {
        let lookup_host = host.clone();
        let lookup_port = port.unwrap_or(443);
        let resolved = tokio::task::spawn_blocking(move || {
            (lookup_host.as_str(), lookup_port)
                .to_socket_addrs()
                .map(|iter| iter.map(|addr| addr.ip().to_string()).collect::<Vec<_>>())
        })
        .await
        .map_err(|_| "DNS resolution task failed".to_string())?
        .map_err(|e| format!("cannot resolve target host: {e}"))?;
        for ip in resolved {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        ips.truncate(8);
    }
    if ips.is_empty() {
        return Err("network block target resolved to no address".to_string());
    }
    let mut filter_ids = Vec::new();
    let result = (|| -> Result<(), String> {
        let guard = ensure_wfp(&defense)?;
        let engine = guard.as_ref().ok_or_else(|| "WFP engine unavailable".to_string())?;
        for ip in &ips {
            let request = WfpBlockRequest {
                remote_ip: Some(ip.clone()),
                remote_port: port,
                protocol: None,
                process_path: None,
            };
            match engine.block(&request) {
                Ok(info) => filter_ids.push(info.id.to_string()),
                Err(error) => {
                    for id in &filter_ids {
                        if let Ok(id) = id.parse::<u64>() {
                            let _ = engine.unblock(id);
                        }
                    }
                    return Err(error.to_string());
                }
            }
        }
        Ok(())
    })();
    result?;
    Ok(filter_ids.join(","))
}

#[async_trait]
impl ResponseExecutor for AppResponseExecutor {
    async fn execute(&self, action_type: ActionType, target: &str) -> Result<String, String> {
        match action_type {
            ActionType::RecordEvent => Ok(format!("recorded:{target}")),
            ActionType::CreateAlert => {
                let db = self
                    .state
                    .database
                    .as_ref()
                    .ok_or_else(|| "database unavailable".to_string())?;
                let pool = db.sqlite_pool().ok_or_else(|| "database unavailable".to_string())?;
                let row: Option<ThreatRow> = sqlx::query_as(
                    "SELECT id, dedup_key, event_time, created_at, source_module, threat_type, severity, risk_score, message, status, acknowledged_at, acknowledged_by, file_identity, process_identity, network_info, mitre_attack, rule_id, evidence_refs, response_state, response_action_id, updated_at FROM threat_event WHERE id = ?",
                )
                .bind(target)
                .fetch_optional(pool)
                .await
                .map_err(|e| e.to_string())?;
                let (rule_id, severity, title, description, evidence) = match &row {
                    Some(row) => (
                        row.rule_id.clone().unwrap_or_else(|| row.threat_type.clone()),
                        Severity::parse(&row.severity).map(|s| s.base_score() as i64 / 25 + 1).unwrap_or(3).clamp(1, 4),
                        row.message.clone(),
                        format!("source={} type={} score={}", row.source_module, row.threat_type, row.risk_score),
                        row.evidence_refs.clone().unwrap_or_else(|| "[]".to_string()),
                    ),
                    None => (
                        "response.alert".to_string(),
                        3,
                        format!("manual response alert for {target}"),
                        "triggered by response orchestrator".to_string(),
                        "[]".to_string(),
                    ),
                };
                let alert_id = Uuid::new_v4().to_string();
                sqlx::query(
                    "INSERT INTO security_alert (alert_id, rule_id, severity, status, title, description, device_id, correlation_id, trigger_event_id, evidence_json, created_at) VALUES (?, ?, ?, 0, ?, ?, 'local', NULL, ?, ?, ?)",
                )
                .bind(&alert_id)
                .bind(&rule_id)
                .bind(severity)
                .bind(&title)
                .bind(&description)
                .bind(target)
                .bind(&evidence)
                .bind(Utc::now().to_rfc3339())
                .execute(pool)
                .await
                .map_err(|e| e.to_string())?;
                Ok(alert_id)
            }
            ActionType::TerminateProcess => {
                let pid: u32 = target
                    .trim()
                    .parse()
                    .map_err(|_| "terminate target must be a numeric PID".to_string())?;
                if pid == 0 || pid == 4 {
                    return Err("refusing to terminate system-critical PID".to_string());
                }
                tokio::task::spawn_blocking(move || crate::process_kill::terminate_process(pid))
                    .await
                    .map_err(|_| "terminate task failed".to_string())?
                    .map(|_| format!("terminated:{pid}"))
            }
            ActionType::QuarantineFile => {
                let db = db_of(&self.state).map_err(|_| "database unavailable".to_string())?;
                let root = self
                    .state
                    .data_root
                    .clone()
                    .ok_or_else(|| "data root unavailable".to_string())?;
                let record = crate::quarantine::quarantine_file(&db, &root, target, Some("response.orchestrator".to_string()))
                    .await
                    .map_err(|e| e.message().to_string())?;
                Ok(record.id)
            }
            ActionType::BlockNetwork => block_network_target(&self.state, target).await,
            ActionType::DisablePersistence => Err(
                "persistence disable requires an explicit registry/task target (not automated for generic targets)"
                    .to_string(),
            ),
            ActionType::RestoreFile => {
                let db = db_of(&self.state).map_err(|_| "database unavailable".to_string())?;
                let pool = db.sqlite_pool().ok_or_else(|| "database unavailable".to_string())?;
                let row: Option<(String, String, String, i64, String, Option<String>)> = sqlx::query_as(
                    "SELECT id, backup_path, sha256, file_size, created_at, trigger_event FROM backup_version WHERE original_path = ? AND status IN ('available','restored') ORDER BY created_at DESC LIMIT 1",
                )
                .bind(target)
                .fetch_optional(pool)
                .await
                .map_err(|e| e.to_string())?;
                let Some((id, backup_path, sha256, file_size, created_at, trigger_event)) = row else {
                    return Err("no backup version available for restore target".to_string());
                };
                let created_at = chrono::DateTime::parse_from_rfc3339(&created_at)
                    .map(|dt| dt.with_timezone(&Utc))
                    .map_err(|e| e.to_string())?;
                let record = BackupRecord {
                    id: id.clone(),
                    original_path: target.to_string(),
                    backup_path,
                    sha256,
                    file_size: file_size.max(0) as u64,
                    created_at,
                    trigger_event,
                };
                let defense = self
                    .state
                    .defense
                    .clone()
                    .ok_or_else(|| "defense subsystem unavailable".to_string())?;
                let backups = defense.backups.clone();
                tokio::task::spawn_blocking(move || backups.restore(&record))
                    .await
                    .map_err(|_| "restore task failed".to_string())?
                    .map_err(|e| e)?;
                let _ = sqlx::query("UPDATE backup_version SET status = 'restored' WHERE id = ?")
                    .bind(&id)
                    .execute(pool)
                    .await;
                Ok(id)
            }
            ActionType::RevokeRule => Err("revoke_rule is executed only through rollback".to_string()),
        }
    }

    async fn rollback(
        &self,
        action_type: ActionType,
        _target: &str,
        result_ref: &str,
    ) -> Result<(), String> {
        match action_type {
            ActionType::RestoreFile => {
                // 隔离动作的回滚：恢复隔离区文件。
                let db = db_of(&self.state).map_err(|_| "database unavailable".to_string())?;
                crate::quarantine::restore_file(&db, result_ref)
                    .await
                    .map(|_| ())
                    .map_err(|e| e.message().to_string())
            }
            ActionType::RevokeRule => {
                let defense = self
                    .state
                    .defense
                    .clone()
                    .ok_or_else(|| "defense subsystem unavailable".to_string())?;
                let guard = ensure_wfp(&defense)?;
                let engine = guard.as_ref().ok_or_else(|| "WFP engine unavailable".to_string())?;
                for part in result_ref.split(',').filter(|p| !p.trim().is_empty()) {
                    let id: u64 = part
                        .trim()
                        .parse()
                        .map_err(|_| "invalid WFP filter id in rollback reference".to_string())?;
                    engine.unblock(id).map_err(|e| e.to_string())?;
                }
                Ok(())
            }
            _ => Err("action has no rollback implementation".to_string()),
        }
    }
}

pub(crate) async fn persist_outcomes(
    db: &SqlitePool,
    threat_event_id: Option<&str>,
    plan: &ResponsePlan,
    outcomes: &[ActionOutcome],
    policy: &ResponsePolicy,
) -> Result<(), String> {
    let now = Utc::now().to_rfc3339();
    let mut first_action_id: Option<String> = None;
    let mut any_pending = false;
    let mut any_success = false;
    let mut any_failed = false;
    for outcome in outcomes {
        let id = Uuid::new_v4().to_string();
        // 幂等跳过（本进程内此前已成功执行）按 succeeded 落库并带回原结果引用，
        // 否则重启后数据库幂等检查会把该动作当作未成功而重复执行。
        let idempotent_skip = outcome.status == "skipped"
            && outcome.error.as_deref() == Some(aegirn_defense::response::IDEMPOTENT_SKIP_REASON);
        let persisted_status = if idempotent_skip {
            "succeeded"
        } else {
            outcome.status.as_str()
        };
        let persisted_error = if idempotent_skip {
            None
        } else {
            outcome.error.as_deref()
        };
        if persisted_status == "succeeded" && first_action_id.is_none() {
            first_action_id = Some(id.clone());
        }
        if persisted_status == "succeeded" {
            any_success = true;
        }
        if outcome.status == "pending_confirmation" {
            any_pending = true;
        }
        if outcome.status == "failed" {
            any_failed = true;
        }
        let policy_level = plan
            .actions
            .iter()
            .find(|a| a.action_type == outcome.action_type && a.target == outcome.target)
            .map(|a| a.policy_level.clone())
            .unwrap_or_else(|| "manual".to_string());
        // 幂等键唯一：同一威胁+动作+目标重复处理（例如自动响应 worker 与人工响应
        // 交叉、或重启后重试）时更新既有记录而不是触发 UNIQUE 冲突。
        // 已成功（succeeded）的记录不得被 pending_confirmation 或 attempts=0 的幂等跳过
        // 覆盖为未成功状态（避免成功记录被降级、进而导致重启后重复执行危险动作）。
        sqlx::query(
            "INSERT INTO response_action (id, threat_event_id, action_type, target, policy_level, status, idempotency_key, attempts, max_attempts, result, rollback_of, error, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?) ON CONFLICT(idempotency_key) DO UPDATE SET status = CASE WHEN response_action.status = 'succeeded' AND (excluded.status = 'pending_confirmation' OR excluded.attempts = 0) THEN response_action.status ELSE excluded.status END, attempts = CASE WHEN response_action.status = 'succeeded' AND (excluded.status = 'pending_confirmation' OR excluded.attempts = 0) THEN response_action.attempts ELSE excluded.attempts END, max_attempts = excluded.max_attempts, result = CASE WHEN response_action.status = 'succeeded' AND (excluded.status = 'pending_confirmation' OR excluded.attempts = 0) THEN response_action.result ELSE excluded.result END, error = CASE WHEN response_action.status = 'succeeded' AND (excluded.status = 'pending_confirmation' OR excluded.attempts = 0) THEN response_action.error ELSE excluded.error END, updated_at = excluded.updated_at",
        )
        .bind(&id)
        .bind(threat_event_id)
        .bind(outcome.action_type.as_str())
        .bind(&outcome.target)
        .bind(&policy_level)
        .bind(persisted_status)
        .bind(&outcome.idempotency_key)
        .bind(outcome.attempts as i64)
        .bind((1 + policy.max_retries.min(5)) as i64)
        .bind(&outcome.result)
        .bind(persisted_error)
        .bind(&now)
        .bind(&now)
        .execute(db)
        .await
        .map_err(|e| e.to_string())?;
    }
    if let Some(threat_id) = threat_event_id {
        let state_text = if any_pending {
            "planned"
        } else if any_failed {
            if any_success { "partial" } else { "failed" }
        } else if any_success {
            "responded"
        } else {
            "skipped"
        };
        sqlx::query(
            "UPDATE threat_event SET response_state = ?, response_action_id = COALESCE(response_action_id, ?), updated_at = ? WHERE id = ?",
        )
        .bind(state_text)
        .bind(&first_action_id)
        .bind(&now)
        .bind(threat_id)
        .execute(db)
        .await
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RespondRequest {
    #[serde(default)]
    authorized: bool,
}

/// POST /api/v1/threats/{id}/respond
pub(crate) async fn threat_respond(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Path(id): Path<String>,
    Json(request): Json<RespondRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let pool = pool(&state)?;
    let action = "response.execute";
    let target = format!("threat:{id}");
    audit_begin(&state, &request_id.0, action, &target).await?;
    let row = sqlx::query_as::<_, ThreatRow>(
        "SELECT id, dedup_key, event_time, created_at, source_module, threat_type, severity, risk_score, message, status, acknowledged_at, acknowledged_by, file_identity, process_identity, network_info, mitre_attack, rule_id, evidence_refs, response_state, response_action_id, updated_at FROM threat_event WHERE id = ?",
    )
    .bind(&id)
    .fetch_optional(pool)
    .await
    .map_err(|_| ApiFailure::unavailable(ErrorCode::Database, "threat event unavailable"))?;
    let Some(row) = row else {
        finish_failure(&state, &request_id.0, action, &target, "not_found").await;
        return Err(ApiFailure::new(ErrorCode::NotFound, "threat event not found"));
    };
    let event = threat_row_to_event(&row)
        .map_err(|_| ApiFailure::new(ErrorCode::Internal, "stored threat event is invalid"))?;
    let policy = defense
        .response_policy
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let executor = AppResponseExecutor { state: state.clone() };
    let (plan, outcomes) = {
        let mut orchestrator = defense.orchestrator.lock().await;
        let plan = orchestrator.plan(&policy, &event, request.authorized);
        let outcomes = orchestrator.execute(&plan, &executor, &policy).await;
        (plan, outcomes)
    };
    if let Err(error) = persist_outcomes(pool, Some(&id), &plan, &outcomes, &policy).await {
        tracing::error!(%error, action, "failed to persist response outcomes");
        finish_failure(&state, &request_id.0, action, &target, "failed").await;
        return Err(ApiFailure::unavailable(ErrorCode::Database, "response outcomes could not be recorded"));
    }
    audit_finish(&state, &request_id.0, action, &target, "success").await?;
    Ok(Json(json!({ "plan": plan, "outcomes": outcomes })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManualActionRequest {
    threat_event_id: Option<String>,
    action_type: String,
    target: String,
    confirmed: bool,
}

/// POST /api/v1/response/actions
pub(crate) async fn response_manual_action(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(request): Json<ManualActionRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let pool = pool(&state)?;
    let action_type = ActionType::parse(&request.action_type)
        .ok_or_else(|| ApiFailure::invalid("unknown action_type"))?;
    let action = "response.manual";
    let target_audit = format!("{}:{}", action_type.as_str(), request.target);
    audit_begin(&state, &request_id.0, action, &target_audit).await?;
    let planned = {
        let orchestrator = defense.orchestrator.lock().await;
        orchestrator.plan_manual(
            request.threat_event_id.as_deref().unwrap_or("manual"),
            action_type,
            &request.target,
            request.confirmed,
        )
    };
    let planned = match planned {
        Ok(planned) => planned,
        Err(_) => {
            finish_failure(&state, &request_id.0, action, &target_audit, "invalid").await;
            return Err(ApiFailure::invalid("high-risk action requires explicit confirmation"));
        }
    };
    let policy = defense
        .response_policy
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let plan = ResponsePlan {
        threat_event_id: request.threat_event_id.clone().unwrap_or_else(|| "manual".to_string()),
        risk_score: 100,
        actions: vec![planned],
    };
    let executor = AppResponseExecutor { state: state.clone() };
    let outcomes = {
        let mut orchestrator = defense.orchestrator.lock().await;
        orchestrator.execute(&plan, &executor, &policy).await
    };
    if let Err(error) = persist_outcomes(pool, request.threat_event_id.as_deref(), &plan, &outcomes, &policy).await {
        tracing::error!(%error, action, "failed to persist manual action outcome");
        finish_failure(&state, &request_id.0, action, &target_audit, "failed").await;
        return Err(ApiFailure::unavailable(ErrorCode::Database, "response action could not be recorded"));
    }
    audit_finish(&state, &request_id.0, action, &target_audit, "success").await?;
    Ok(Json(json!({ "plan": plan, "outcomes": outcomes })))
}

#[derive(Debug, Deserialize)]
pub(crate) struct ActionListQuery {
    page: Option<u32>,
    limit: Option<u32>,
    status: Option<String>,
    threat_event_id: Option<String>,
    action_type: Option<String>,
}

#[derive(Debug, Serialize, FromRow)]
pub(crate) struct ActionRow {
    id: String,
    threat_event_id: Option<String>,
    action_type: String,
    target: String,
    policy_level: String,
    status: String,
    idempotency_key: String,
    attempts: i64,
    max_attempts: i64,
    result: Option<String>,
    error: Option<String>,
    created_at: String,
    updated_at: String,
}

/// GET /api/v1/response/actions
pub(crate) async fn response_actions_list(
    State(state): State<AppState>,
    Query(query): Query<ActionListQuery>,
) -> Result<Json<Value>, ApiFailure> {
    let db = pool(&state)?;
    let limit = query.limit.unwrap_or(20).clamp(1, 100) as i64;
    let page = query.page.unwrap_or(1).max(1) as i64;
    let offset = (page - 1) * limit;
    let status = query.status.filter(|s| !s.trim().is_empty());
    let threat_id = query.threat_event_id.filter(|s| !s.trim().is_empty());
    let action_type = query.action_type.filter(|s| !s.trim().is_empty());
    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM response_action WHERE (? IS NULL OR status = ?) AND (? IS NULL OR threat_event_id = ?) AND (? IS NULL OR action_type = ?)",
    )
    .bind(&status)
    .bind(&status)
    .bind(&threat_id)
    .bind(&threat_id)
    .bind(&action_type)
    .bind(&action_type)
    .fetch_one(db)
    .await
    .map_err(|_| ApiFailure::unavailable(ErrorCode::Database, "response actions unavailable"))?;
    let rows: Vec<ActionRow> = sqlx::query_as(
        "SELECT id, threat_event_id, action_type, target, policy_level, status, idempotency_key, attempts, max_attempts, result, error, created_at, updated_at FROM response_action WHERE (? IS NULL OR status = ?) AND (? IS NULL OR threat_event_id = ?) AND (? IS NULL OR action_type = ?) ORDER BY created_at DESC LIMIT ? OFFSET ?",
    )
    .bind(&status)
    .bind(&status)
    .bind(&threat_id)
    .bind(&threat_id)
    .bind(&action_type)
    .bind(&action_type)
    .bind(limit)
    .bind(offset)
    .fetch_all(db)
    .await
    .map_err(|_| ApiFailure::unavailable(ErrorCode::Database, "response actions unavailable"))?;
    Ok(Json(json!({ "items": rows, "page": page, "limit": limit, "total": total })))
}

/// POST /api/v1/response/actions/{id}/rollback
pub(crate) async fn response_action_rollback(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let pool = pool(&state)?;
    let action = "response.rollback";
    let target = format!("response_action:{id}");
    audit_begin(&state, &request_id.0, action, &target).await?;
    let row: Option<ActionRow> = sqlx::query_as(
        "SELECT id, threat_event_id, action_type, target, policy_level, status, idempotency_key, attempts, max_attempts, result, error, created_at, updated_at FROM response_action WHERE id = ?",
    )
    .bind(&id)
    .fetch_optional(pool)
    .await
    .map_err(|_| ApiFailure::unavailable(ErrorCode::Database, "response action unavailable"))?;
    let Some(row) = row else {
        finish_failure(&state, &request_id.0, action, &target, "not_found").await;
        return Err(ApiFailure::new(ErrorCode::NotFound, "response action not found"));
    };
    if row.status != "succeeded" {
        finish_failure(&state, &request_id.0, action, &target, "conflict").await;
        return Err(ApiFailure::new(ErrorCode::Conflict, "only succeeded actions can be rolled back"));
    }
    let action_type = ActionType::parse(&row.action_type)
        .ok_or_else(|| ApiFailure::new(ErrorCode::Internal, "stored action_type is invalid"))?;
    let outcome = ActionOutcome {
        threat_event_id: row.threat_event_id.clone().unwrap_or_default(),
        action_type,
        target: row.target.clone(),
        idempotency_key: row.idempotency_key.clone(),
        status: row.status.clone(),
        attempts: row.attempts as u32,
        result: row.result.clone(),
        error: None,
    };
    let executor = AppResponseExecutor { state: state.clone() };
    let result = {
        let mut orchestrator = defense.orchestrator.lock().await;
        orchestrator.rollback(&outcome, &executor).await
    };
    if let Err(error) = result {
        tracing::warn!(%error, action, "response action rollback failed");
        finish_failure(&state, &request_id.0, action, &target, "failed").await;
        return Err(ApiFailure::unavailable(ErrorCode::Io, "rollback failed or action is not reversible"));
    }
    let now = Utc::now().to_rfc3339();
    let _ = sqlx::query("UPDATE response_action SET status = 'rolled_back', updated_at = ? WHERE id = ?")
        .bind(&now)
        .bind(&id)
        .execute(pool)
        .await;
    if let Some(threat_id) = &row.threat_event_id {
        let _ = sqlx::query("UPDATE threat_event SET response_state = 'rolled_back', updated_at = ? WHERE id = ?")
            .bind(&now)
            .bind(threat_id)
            .execute(pool)
            .await;
    }
    audit_finish(&state, &request_id.0, action, &target, "success").await?;
    Ok(Json(json!({ "id": id, "status": "rolled_back", "action_type": row.action_type })))
}

// ---------------------------------------------------------------------------
// 威胁情报
// ---------------------------------------------------------------------------

fn public_key_of(defense: &DefenseState) -> Result<aegirn_defense::VerifyingKey, ApiFailure> {
    let hex_key = defense
        .intel_public_key_hex
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
        .ok_or_else(|| ApiFailure::unavailable(ErrorCode::Io, "intel signing key is not configured"))?;
    parse_verifying_key(&hex_key)
        .map_err(|_| ApiFailure::unavailable(ErrorCode::Io, "intel public key is invalid"))
}

/// GET /api/v1/intel/status
pub(crate) async fn intel_status(State(state): State<AppState>) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let (version, ioc_count, yara_rule_count, applied_versions, by_kind) = {
        let store = defense.intel.read().unwrap_or_else(|p| p.into_inner());
        let mut by_kind = std::collections::BTreeMap::<String, usize>::new();
        for ioc in store.iocs() {
            *by_kind.entry(ioc.kind.as_str().to_string()).or_insert(0) += 1;
        }
        (
            store.version().to_string(),
            store.ioc_count(),
            store.yara_rules().len(),
            store.applied_versions().to_vec(),
            by_kind,
        )
    };
    let public_key_hex = defense
        .intel_public_key_hex
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let last_release: Option<(String, String, String)> = if let Ok(db) = pool(&state) {
        sqlx::query_as("SELECT version, kind, installed_at FROM intel_release ORDER BY installed_at DESC LIMIT 1")
            .fetch_optional(db)
            .await
            .ok()
            .flatten()
    } else {
        None
    };
    let (last_version, last_kind, last_installed_at) = match last_release {
        Some((v, k, t)) => (Some(v), Some(k), Some(t)),
        None => (None, None, None),
    };
    Ok(Json(json!({
        "version": version,
        "ioc_count": ioc_count,
        "yara_rule_count": yara_rule_count,
        "applied_versions": applied_versions,
        "by_kind": by_kind,
        "public_key_hex": public_key_hex,
        "has_signing_key": defense.intel_signing_key_hex.is_some(),
        "last_release": {
            "version": last_version,
            "kind": last_kind,
            "installed_at": last_installed_at,
        },
    })))
}

#[derive(Debug, Deserialize)]
pub(crate) struct IocListQuery {
    kind: Option<String>,
    search: Option<String>,
    page: Option<u32>,
    limit: Option<u32>,
}

/// GET /api/v1/intel/iocs
pub(crate) async fn intel_iocs(
    State(state): State<AppState>,
    Query(query): Query<IocListQuery>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let kind = match query.kind.as_deref() {
        Some(kind) if !kind.trim().is_empty() => {
            Some(IocKind::parse(kind).ok_or_else(|| ApiFailure::invalid("unknown ioc kind"))?)
        }
        _ => None,
    };
    let search = query
        .search
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let limit = query.limit.unwrap_or(50).clamp(1, 200) as usize;
    let page = query.page.unwrap_or(1).max(1) as usize;
    let store = defense.intel.read().unwrap_or_else(|p| p.into_inner());
    let mut items: Vec<&Ioc> = store
        .iocs()
        .filter(|ioc| kind.is_none_or(|k| ioc.kind == k))
        .filter(|ioc| {
            search
                .as_deref()
                .is_none_or(|needle| ioc.value.to_ascii_lowercase().contains(needle))
        })
        .collect();
    items.sort_by(|a, b| (a.kind.as_str(), &a.value).cmp(&(b.kind.as_str(), &b.value)));
    let total = items.len();
    let offset = (page - 1).saturating_mul(limit);
    let page_items: Vec<Ioc> = items.into_iter().skip(offset).take(limit).cloned().collect();
    Ok(Json(json!({ "items": page_items, "page": page, "limit": limit, "total": total })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IocImportRequest {
    csv: String,
    version: Option<String>,
    source: Option<String>,
}

/// POST /api/v1/intel/ioc/import
pub(crate) async fn intel_import(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(request): Json<IocImportRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let pool = pool(&state)?;
    if request.csv.len() > 4 * 1024 * 1024 {
        return Err(ApiFailure::invalid("IOC import payload exceeds 4 MiB"));
    }
    let action = "defense.intel.import";
    let target = "intel:ioc-import";
    audit_begin(&state, &request_id.0, action, target).await?;
    let signing_key_hex = match defense.intel_signing_key_hex.clone() {
        Some(key) => key,
        None => {
            finish_failure(&state, &request_id.0, action, target, "unavailable").await;
            return Err(ApiFailure::unavailable(ErrorCode::Io, "intel signing key is not configured"));
        }
    };
    let public_key = public_key_of(&defense)?;
    // 在独立临时库解析，任何非法行都拒绝整个导入（避免部分导入进入生产策略）。
    let mut temp = aegirn_defense::intel::IntelStore::new("import-temp");
    let source = request.source.clone().unwrap_or_else(|| "local-import".to_string());
    if let Err(error) = temp.import_csv(&request.csv, &source) {
        finish_failure(&state, &request_id.0, action, target, "invalid").await;
        return Err(ApiFailure::invalid("IOC CSV contains invalid entries"));
    }
    let iocs: Vec<Ioc> = temp.iocs().cloned().collect();
    if iocs.is_empty() {
        finish_failure(&state, &request_id.0, action, target, "invalid").await;
        return Err(ApiFailure::invalid("IOC CSV contains no valid entries"));
    }
    let version = request
        .version
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| format!("local-{}", Utc::now().timestamp_millis()));
    let bundle = IntelBundle {
        version: version.clone(),
        created_at: Utc::now(),
        incremental: true,
        entries: iocs
            .into_iter()
            .map(|ioc| aegirn_defense::intel::BundleEntry { ioc, removed: false })
            .collect(),
        yara_rules: Default::default(),
    };
    let signing_key = aegirn_defense::selfprotect::signing_key_from_hex(&signing_key_hex)
        .map_err(|_| ApiFailure::unavailable(ErrorCode::Io, "intel signing key is invalid"))?;
    let signed = sign_bundle(&bundle, &signing_key)
        .map_err(|_| ApiFailure::new(ErrorCode::Internal, "intel bundle signing failed"))?;
    let report = {
        let mut store = defense.intel.write().unwrap_or_else(|p| p.into_inner());
        store.apply_bundle(&signed, &public_key)
    };
    let report = match report {
        Ok(report) => report,
        Err(error) => {
            finish_failure(&state, &request_id.0, action, target, "rejected").await;
            return Err(ApiFailure::invalid("intel bundle was rejected (version or signature)"));
        }
    };
    if let Err(error) = defense.save_intel() {
        tracing::error!(%error, action, "failed to persist intel store");
        finish_failure(&state, &request_id.0, action, target, "failed").await;
        return Err(ApiFailure::unavailable(ErrorCode::Io, "intel store could not be persisted"));
    }
    let _ = record_release(pool, &signed, "intel", report.added + report.updated).await;
    audit_finish(&state, &request_id.0, action, target, "success").await?;
    Ok(Json(json!({ "report": report })))
}

async fn record_release(
    pool: &SqlitePool,
    signed: &SignedIntelBundle,
    kind: &str,
    item_count: usize,
) -> Result<(), String> {
    let body = serde_json::to_vec(&signed.bundle).map_err(|e| e.to_string())?;
    let sha256 = aegirn_defense::identity::sha256_bytes(&body);
    sqlx::query(
        "INSERT INTO intel_release (id, version, kind, sha256, signature, item_count, status, installed_at, detail_json) VALUES (?, ?, ?, ?, ?, ?, 'installed', ?, ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&signed.bundle.version)
    .bind(kind)
    .bind(sha256)
    .bind(&signed.signature)
    .bind(item_count as i64)
    .bind(Utc::now().to_rfc3339())
    .bind(serde_json::to_string(&json!({ "incremental": signed.bundle.incremental })).unwrap_or_default())
    .execute(pool)
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

/// POST /api/v1/intel/bundle/apply
pub(crate) async fn intel_apply_bundle(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(signed): Json<SignedIntelBundle>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let pool = pool(&state)?;
    let public_key = public_key_of(&defense)?;
    let action = "defense.intel.apply";
    let target = format!("intel:{}", signed.bundle.version);
    audit_begin(&state, &request_id.0, action, &target).await?;
    if let Err(error) = verify_bundle(&signed, &public_key) {
        tracing::warn!(%error, action, "intel bundle signature verification failed");
        finish_failure(&state, &request_id.0, action, &target, "invalid").await;
        return Err(ApiFailure::invalid("intel bundle signature verification failed"));
    }
    let report = {
        let mut store = defense.intel.write().unwrap_or_else(|p| p.into_inner());
        store.apply_bundle(&signed, &public_key)
    };
    let report = match report {
        Ok(report) => report,
        Err(error) => {
            tracing::warn!(%error, action, "intel bundle rejected");
            finish_failure(&state, &request_id.0, action, &target, "rejected").await;
            return Err(ApiFailure::invalid("intel bundle rejected (duplicate version or invalid entries)"));
        }
    };
    if let Err(error) = defense.save_intel() {
        tracing::error!(%error, action, "failed to persist intel store");
        finish_failure(&state, &request_id.0, action, &target, "failed").await;
        return Err(ApiFailure::unavailable(ErrorCode::Io, "intel store could not be persisted"));
    }
    let _ = record_release(pool, &signed, "intel", report.added + report.updated).await;
    audit_finish(&state, &request_id.0, action, &target, "success").await?;
    Ok(Json(json!({ "report": report })))
}

/// POST /api/v1/intel/rollback
pub(crate) async fn intel_rollback(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let action = "defense.intel.rollback";
    let target = "intel:rollback";
    audit_begin(&state, &request_id.0, action, target).await?;
    let restored = {
        let mut store = defense.intel.write().unwrap_or_else(|p| p.into_inner());
        store.rollback()
    };
    let restored = match restored {
        Ok(version) => version,
        Err(_) => {
            finish_failure(&state, &request_id.0, action, target, "conflict").await;
            return Err(ApiFailure::new(ErrorCode::Conflict, "no previous intel version to roll back to"));
        }
    };
    if let Err(error) = defense.save_intel() {
        tracing::error!(%error, action, "failed to persist rolled-back intel store");
        finish_failure(&state, &request_id.0, action, target, "failed").await;
        return Err(ApiFailure::unavailable(ErrorCode::Io, "intel store could not be persisted"));
    }
    audit_finish(&state, &request_id.0, action, target, "success").await?;
    Ok(Json(json!({ "restored_version": restored })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IocDeleteRequest {
    kind: String,
    value: String,
}

/// POST /api/v1/intel/iocs/delete
pub(crate) async fn intel_ioc_delete(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(request): Json<IocDeleteRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let kind = IocKind::parse(&request.kind)
        .ok_or_else(|| ApiFailure::invalid("unknown ioc kind"))?;
    let action = "defense.intel.ioc.delete";
    let target = format!("intel:{}:{}", request.kind, request.value);
    audit_begin(&state, &request_id.0, action, &target).await?;
    let remove_result = {
        let mut store = defense.intel.write().unwrap_or_else(|p| p.into_inner());
        store.remove_ioc(kind, &request.value)
    };
    let removed = match remove_result {
        Ok(removed) => removed,
        Err(_) => {
            finish_failure(&state, &request_id.0, action, &target, "invalid").await;
            return Err(ApiFailure::invalid("invalid IOC value"));
        }
    };
    if removed {
        if let Err(error) = defense.save_intel() {
            tracing::error!(%error, action, "failed to persist intel store");
            finish_failure(&state, &request_id.0, action, &target, "failed").await;
            return Err(ApiFailure::unavailable(ErrorCode::Io, "intel store could not be persisted"));
        }
    }
    audit_finish(&state, &request_id.0, action, &target, "success").await?;
    Ok(Json(json!({ "removed": removed })))
}

// ---------------------------------------------------------------------------
// 自保护
// ---------------------------------------------------------------------------

/// GET /api/v1/self-protection/status
pub(crate) async fn selfprotect_status(State(state): State<AppState>) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let manifest_meta = defense
        .integrity_manifest
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
        .map(|m| json!({
            "version": m.version,
            "generated_at": m.generated_at,
            "file_count": m.files.len(),
        }));
    // 完整性校验会全量哈希服务二进制，放到阻塞线程池执行，避免阻塞 Tokio worker。
    let report = {
        let defense = defense.clone();
        tokio::task::spawn_blocking(move || defense.check_integrity())
            .await
            .map_err(|_| ApiFailure::new(ErrorCode::Internal, "integrity check task failed"))?
    };
    let public_key_hex = defense
        .intel_public_key_hex
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let minifilter = defense.minifilter_status();
    Ok(Json(json!({
        "integrity": {
            "initialized": manifest_meta.is_some(),
            "manifest": manifest_meta,
            "report": report,
        },
        "update_verification": {
            "public_key_configured": public_key_hex.is_some(),
            "public_key_hex": public_key_hex,
        },
        "driver": {
            "service_name": "AegirnMinifilter",
            "loaded": minifilter.loaded,
            "heartbeat_ok": minifilter.heartbeat_ok,
            "status": if minifilter.loaded { "loaded" } else { "not_loaded" },
            "detail": minifilter.detail,
            "receiver": defense.minifilter_stats(),
            "policy": defense.minifilter_policy(),
        },
    })))
}

/// POST /api/v1/self-protection/manifest/rebuild
pub(crate) async fn selfprotect_rebuild(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let action = "selfprotect.manifest.rebuild";
    let target = "integrity-manifest";
    audit_begin(&state, &request_id.0, action, target).await?;
    let version = format!("v{}", Utc::now().format("%Y%m%d%H%M%S"));
    // 重建与校验需要对服务二进制做完整 SHA-256，放阻塞线程池执行，避免占用异步运行时线程。
    let rebuilt = tokio::task::spawn_blocking(move || {
        defense.rebuild_integrity_manifest_with_report(&version)
    })
    .await
    .map_err(|_| ApiFailure::new(ErrorCode::Internal, "integrity manifest rebuild task failed"))?;
    match rebuilt {
        Ok((manifest, report)) => {
            audit_finish(&state, &request_id.0, action, target, "success").await?;
            Ok(Json(json!({
                "manifest": { "version": manifest.version, "generated_at": manifest.generated_at, "file_count": manifest.files.len() },
                "report": report,
            })))
        }
        Err(error) => {
            tracing::error!(%error, action, "integrity manifest rebuild failed");
            finish_failure(&state, &request_id.0, action, target, "failed").await;
            Err(ApiFailure::unavailable(ErrorCode::Io, "integrity manifest could not be rebuilt"))
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerifyPackageRequest {
    package_dir: String,
}

/// POST /api/v1/self-protection/verify-package
pub(crate) async fn selfprotect_verify_package(
    State(state): State<AppState>,
    Json(request): Json<VerifyPackageRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let public_key = public_key_of(&defense)?;
    let dir = PathBuf::from(request.package_dir.trim());
    if !dir.is_dir() {
        return Err(ApiFailure::invalid("package_dir does not exist"));
    }
    let verified = tokio::task::spawn_blocking(move || verify_update_package(&dir, &public_key))
        .await
        .map_err(|_| ApiFailure::new(ErrorCode::Internal, "package verification task failed"))?;
    match verified {
        Ok(package) => Ok(Json(json!({
            "valid": true,
            "version": package.manifest.version,
            "kind": package.manifest.kind,
            "file_count": package.verified_files.len(),
        }))),
        Err(error) => {
            tracing::warn!(%error, "update package verification failed");
            Ok(Json(json!({ "valid": false, "reason": error })))
        }
    }
}

// ---------------------------------------------------------------------------
// WFP 网络阻断
// ---------------------------------------------------------------------------

/// GET /api/v1/network/wfp/status
pub(crate) async fn wfp_status(State(state): State<AppState>) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let mut last_error: Option<String> = None;
    let (opened, net_events_enabled, filters) = {
        let mut guard = defense.wfp.lock().unwrap_or_else(|p| p.into_inner());
        if guard.is_none() {
            match WfpEngine::open() {
                Ok(engine) => {
                    let _ = engine.set_net_events(true);
                    *guard = Some(engine);
                }
                Err(error) => last_error = Some(error.to_string()),
            }
        }
        match guard.as_ref() {
            Some(engine) => (true, engine.net_events_enabled(), engine.list()),
            None => (false, false, Vec::new()),
        }
    };
    Ok(Json(json!({
        "engine_open": opened,
        "net_events_enabled": net_events_enabled,
        "filters": filters,
        "last_error": last_error,
    })))
}

/// POST /api/v1/network/wfp/block
pub(crate) async fn wfp_block(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(request): Json<WfpBlockRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    request
        .validate()
        .map_err(|_| ApiFailure::invalid("invalid WFP block request"))?;
    let action = "network.wfp.block";
    let target = format!(
        "{}:{}",
        request.remote_ip.clone().unwrap_or_else(|| "*".into()),
        request.remote_port.map(|p| p.to_string()).unwrap_or_else(|| "*".into())
    );
    audit_begin(&state, &request_id.0, action, &target).await?;
    let open_result = {
        let mut guard = defense.wfp.lock().unwrap_or_else(|p| p.into_inner());
        if guard.is_none() {
            match WfpEngine::open() {
                Ok(engine) => {
                    let _ = engine.set_net_events(true);
                    *guard = Some(engine);
                    Ok(())
                }
                Err(error) => Err(error.to_string()),
            }
        } else {
            Ok(())
        }
    };
    if let Err(error) = open_result {
        tracing::warn!(%error, action, "WFP engine open failed");
        finish_failure(&state, &request_id.0, action, &target, "failed").await;
        return Err(ApiFailure::unavailable(
            ErrorCode::Io,
            "WFP engine could not be opened (administrator/SYSTEM required)",
        ));
    }
    let result = {
        let guard = defense.wfp.lock().unwrap_or_else(|p| p.into_inner());
        guard
            .as_ref()
            .ok_or_else(|| "WFP engine unavailable".to_string())
            .and_then(|engine| engine.block_all(&request).map_err(|e| e.to_string()))
    };
    match result {
        Ok(filters) => {
            let primary = filters.first().cloned();
            audit_finish(&state, &request_id.0, action, &target, "success").await?;
            // 保留既有 `filter` 字段兼容单地址族调用方，同时返回 `filters` 全部过滤器
            // （无 remote_ip 的端口/协议策略会同时创建 IPv4 与 IPv6 两个过滤器）。
            Ok(Json(json!({ "filter": primary, "filters": filters })))
        }
        Err(error) => {
            tracing::warn!(%error, action, "WFP block failed");
            finish_failure(&state, &request_id.0, action, &target, "failed").await;
            Err(ApiFailure::unavailable(ErrorCode::Io, "WFP block operation failed"))
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WfpUnblockRequest {
    filter_id: u64,
}

/// POST /api/v1/network/wfp/unblock
pub(crate) async fn wfp_unblock(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Json(request): Json<WfpUnblockRequest>,
) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let action = "network.wfp.unblock";
    let target = format!("wfp_filter:{}", request.filter_id);
    audit_begin(&state, &request_id.0, action, &target).await?;
    let result = {
        let guard = defense.wfp.lock().unwrap_or_else(|p| p.into_inner());
        match guard.as_ref() {
            Some(engine) => engine.unblock(request.filter_id).map_err(|e| e.to_string()),
            None => Err("WFP engine is not open".to_string()),
        }
    };
    match result {
        Ok(()) => {
            audit_finish(&state, &request_id.0, action, &target, "success").await?;
            Ok(Json(json!({ "unblocked": true, "filter_id": request.filter_id })))
        }
        Err(error) => {
            tracing::warn!(%error, action, "WFP unblock failed");
            finish_failure(&state, &request_id.0, action, &target, "failed").await;
            Err(ApiFailure::unavailable(ErrorCode::Io, "WFP unblock operation failed"))
        }
    }
}

/// GET /api/v1/network/wfp/filters
pub(crate) async fn wfp_filters(State(state): State<AppState>) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let guard = defense.wfp.lock().unwrap_or_else(|p| p.into_inner());
    let filters = guard.as_ref().map(|engine| engine.list()).unwrap_or_default();
    Ok(Json(json!({ "items": filters, "total": filters.len(), "engine_open": guard.is_some() })))
}

// ---------------------------------------------------------------------------
// 统一防护状态
// ---------------------------------------------------------------------------

/// GET /api/v1/protection/status
pub(crate) async fn protection_status(State(state): State<AppState>) -> Result<Json<Value>, ApiFailure> {
    let defense = defense(&state)?;
    let yara = {
        let engine = defense.yara.lock().unwrap_or_else(|p| p.into_inner());
        json!({
            "rule_sets": engine.list_rule_sets().len(),
            "enabled_rules": engine.enabled_rule_count(),
            "has_compile_errors": engine.has_compile_errors(),
        })
    };
    let intel = {
        let store = defense.intel.read().unwrap_or_else(|p| p.into_inner());
        json!({
            "version": store.version(),
            "ioc_count": store.ioc_count(),
            "yara_rule_count": store.yara_rules().len(),
        })
    };
    let behavior = {
        let engine = defense.behavior.lock().unwrap_or_else(|p| p.into_inner());
        json!({
            "rules": engine.rules().len(),
            "enabled": engine.rules().iter().filter(|r| r.enabled).count(),
        })
    };
    let (canary_count, canary_alerts) = {
        let canaries = defense.canaries.lock().unwrap_or_else(|p| p.into_inner());
        (canaries.canaries().len(), canaries.check().len())
    };
    let integrity = defense.check_integrity().map(|report| {
        json!({ "ok": report.ok, "checked": report.checked, "issues": report.issues.len() })
    });
    let wfp = {
        let guard = defense.wfp.lock().unwrap_or_else(|p| p.into_inner());
        json!({
            "engine_open": guard.is_some(),
            "filter_count": guard.as_ref().map(|e| e.list().len()).unwrap_or(0),
            "net_events_enabled": guard.as_ref().map(|e| e.net_events_enabled()).unwrap_or(false),
        })
    };
    let response_policy = defense
        .response_policy
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let running_scans = defense.scans.lock().unwrap_or_else(|p| p.into_inner()).len();

    let db = pool(&state)?;
    let open_threats: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM threat_event WHERE status = 'open'")
        .fetch_one(db)
        .await
        .unwrap_or(0);
    let total_threats: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM threat_event")
        .fetch_one(db)
        .await
        .unwrap_or(0);
    let backup_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM backup_version WHERE status = 'available'")
        .fetch_one(db)
        .await
        .unwrap_or(0);
    let last_scan: Option<(String, String, String)> = sqlx::query_as(
        "SELECT id, kind, status FROM scan_task ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    let last_intel: Option<(String, String)> = sqlx::query_as(
        "SELECT version, installed_at FROM intel_release ORDER BY installed_at DESC LIMIT 1",
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    let protection_flags = state.protection.as_ref().map(|p| p.snapshot());
    let minifilter = defense.minifilter_status();
    let driver_status = if minifilter.loaded { "loaded" } else { "not_loaded" };

    Ok(Json(json!({
        "protection_flags": protection_flags,
        "modules": {
            "file_security": { "engine": "yara-x", "yara": yara, "intel": intel },
            "scan": { "running_tasks": running_scans, "last_task": last_scan.map(|(id, kind, status)| json!({"id": id, "kind": kind, "status": status})) },
            "behavior": behavior,
            "ransomware": { "canaries": canary_count, "canary_alerts": canary_alerts, "available_backups": backup_count },
            "response": { "policy": response_policy },
            "wfp": wfp,
            "self_protection": { "integrity": integrity, "driver_status": driver_status },
            "threats": { "open": open_threats, "total": total_threats },
            "intel_last_release": last_intel.map(|(version, installed_at)| json!({"version": version, "installed_at": installed_at})),
        }
    })))
}

// ---------------------------------------------------------------------------
// 后台自动响应 worker（受策略控制）
// ---------------------------------------------------------------------------

/// 自动响应 worker 轮询间隔。
const AUTO_RESPONSE_INTERVAL: Duration = Duration::from_secs(3);
/// 每轮最多处理的待处理事件数（有界）。
const AUTO_RESPONSE_BATCH: i64 = 10;
/// 仅处理最近 1 小时内产生且仍为 `pending` 的事件，避免策略开启后追溯执行历史事件。
const AUTO_RESPONSE_MAX_EVENT_AGE_SECS: i64 = 3600;

/// 策略闸门：全局开关与自动响应 worker 开关同时打开才允许后台消费待处理事件。
/// 默认策略 `auto_respond_enabled = false`，必须显式配置开启。
pub(crate) fn auto_response_policy_gate(policy: &ResponsePolicy) -> bool {
    policy.enabled && policy.auto_respond_enabled
}

/// 启动后台自动响应任务。事件由各检测模块写入 `threat_event`（`response_state = 'pending'`），
/// 本任务按策略消费：仅执行 `plan()` 判定为自动可执行（`policy_level = automatic` 且
/// `requires_confirmation = false`）的动作；需确认的高风险动作只记录为 `pending_confirmation`。
/// 服务重启后未处理事件仍在库中，会继续被下一轮消费；已成功动作按幂等键跳过。
pub fn spawn_auto_response_worker(
    state: AppState,
    mut shutdown: tokio::sync::broadcast::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(AUTO_RESPONSE_INTERVAL);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = shutdown.recv() => {
                    tracing::info!(action = "response.worker_stopped", "auto response worker stopped");
                    break;
                }
                _ = timer.tick() => {
                    if let Err(error) = auto_response_cycle(&state).await {
                        tracing::warn!(%error, action = "response.worker_cycle_failed", "auto response worker cycle failed");
                    }
                }
            }
        }
    })
}

async fn auto_response_cycle(state: &AppState) -> Result<(), String> {
    let Some(defense) = state.defense.clone() else {
        return Ok(());
    };
    let policy = defense
        .response_policy
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    if !auto_response_policy_gate(&policy) {
        return Ok(());
    }
    let Some(pool) = state
        .database
        .as_ref()
        .and_then(|db| db.sqlite_pool())
    else {
        return Ok(());
    };
    let cutoff =
        (Utc::now() - chrono::Duration::seconds(AUTO_RESPONSE_MAX_EVENT_AGE_SECS)).to_rfc3339();
    let rows: Vec<ThreatRow> = sqlx::query_as::<_, ThreatRow>(
        "SELECT id, dedup_key, event_time, created_at, source_module, threat_type, severity, risk_score, message, status, acknowledged_at, acknowledged_by, file_identity, process_identity, network_info, mitre_attack, rule_id, evidence_refs, response_state, response_action_id, updated_at FROM threat_event WHERE response_state = 'pending' AND status = 'open' AND created_at >= ? ORDER BY created_at ASC LIMIT ?",
    )
    .bind(&cutoff)
    .bind(AUTO_RESPONSE_BATCH)
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;
    if rows.is_empty() {
        return Ok(());
    }
    let executor = AppResponseExecutor {
        state: state.clone(),
    };
    for row in rows {
        let event = match threat_row_to_event(&row) {
            Ok(event) => event,
            Err(error) => {
                tracing::warn!(%error, threat_event_id = %row.id, "auto response skipped invalid threat event");
                continue;
            }
        };
        let plan = {
            let orchestrator = defense.orchestrator.lock().await;
            orchestrator.plan(&policy, &event, false)
        };
        // 数据库幂等：服务重启后内存幂等缓存为空，已成功执行过的动作必须跳过。
        let mut effective = plan.clone();
        let mut actions = Vec::with_capacity(plan.actions.len());
        for action in plan.actions.iter() {
            let key = aegirn_defense::response::idempotency_key(
                &plan.threat_event_id,
                action.action_type,
                &action.target,
            );
            let already_succeeded: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM response_action WHERE idempotency_key = ? AND status = 'succeeded'",
            )
            .bind(&key)
            .fetch_one(pool)
            .await
            .unwrap_or(0);
            if already_succeeded == 0 {
                actions.push(action.clone());
            }
        }
        if actions.is_empty() {
            let _ = sqlx::query(
                "UPDATE threat_event SET response_state = 'responded', updated_at = ? WHERE id = ? AND response_state = 'pending'",
            )
            .bind(Utc::now().to_rfc3339())
            .bind(&row.id)
            .execute(pool)
            .await;
            continue;
        }
        effective.actions = actions;
        let outcomes = {
            let mut orchestrator = defense.orchestrator.lock().await;
            orchestrator.execute(&effective, &executor, &policy).await
        };
        if let Err(error) =
            persist_outcomes(pool, Some(&row.id), &effective, &outcomes, &policy).await
        {
            tracing::error!(%error, threat_event_id = %row.id, "auto response outcomes persist failed");
            continue;
        }
        tracing::info!(
            threat_event_id = %row.id,
            risk_score = event.risk_score,
            actions = outcomes.len(),
            succeeded = outcomes.iter().filter(|o| o.status == "succeeded").count(),
            pending_confirmation = outcomes.iter().filter(|o| o.status == "pending_confirmation").count(),
            failed = outcomes.iter().filter(|o| o.status == "failed").count(),
            "auto response worker handled threat event"
        );
    }
    Ok(())
}

#[cfg(test)]
mod auto_response_tests {
    use super::*;

    #[test]
    fn auto_response_worker_requires_explicit_opt_in() {
        let mut policy = ResponsePolicy::default();
        assert!(!auto_response_policy_gate(&policy));
        policy.auto_respond_enabled = true;
        policy.enabled = false;
        assert!(!auto_response_policy_gate(&policy));
        policy.enabled = true;
        assert!(auto_response_policy_gate(&policy));
    }
}
