//! 高权操作持久审计。
//!
//! 复用 0001 的 `audit_log` 表，并在 0008 增补 `request_id/phase/outcome` 列。
//! 高权动作必须先写 `intent`（失败即拒绝执行），执行后再写 `result`；结果写入
//! 失败时尝试写 `unknown` 并向上返回错误，不伪装成完整成功。

use chrono::{SecondsFormat, Utc};
use serde_json::Value;
use sqlx::SqlitePool;
use aegirn_app_common::{AEGIRNError, AEGIRNResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditPhase {
    Intent,
    Result,
    Unknown,
}

impl AuditPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Intent => "intent",
            Self::Result => "result",
            Self::Unknown => "unknown",
        }
    }
}

fn now_text() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

async fn insert_phase(
    pool: &SqlitePool,
    request_id: &str,
    phase: AuditPhase,
    action: &str,
    target: &str,
    actor: &str,
    outcome: Option<&str>,
    detail: &Value,
) -> AEGIRNResult<()> {
    let result_code: i64 = match phase {
        AuditPhase::Intent => 0,
        AuditPhase::Result => {
            if outcome.is_some_and(|value| value.starts_with("success") || value == "ok") {
                1
            } else {
                -1
            }
        }
        AuditPhase::Unknown => 2,
    };
    let detail_text = serde_json::to_string(detail).unwrap_or_else(|_| "{}".to_string());
    sqlx::query(
        "INSERT INTO audit_log \
         (actor_type, actor_id, action, target_type, target_id, result, detail_json, \
          created_at, request_id, phase, outcome) \
         VALUES ('service', ?, ?, 'high_risk', ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(actor)
    .bind(action)
    .bind(target)
    .bind(result_code)
    .bind(detail_text)
    .bind(now_text())
    .bind(request_id)
    .bind(phase.as_str())
    .bind(outcome)
    .execute(pool)
    .await
    .map(|_| ())
    .map_err(|e| AEGIRNError::Database(format!("audit {action} {} write failed: {e}", phase.as_str())))
}

pub async fn record_intent(
    pool: &SqlitePool,
    request_id: &str,
    action: &str,
    target: &str,
) -> AEGIRNResult<()> {
    insert_phase(
        pool,
        request_id,
        AuditPhase::Intent,
        action,
        target,
        "administrator",
        None,
        &serde_json::json!({ "phase": "intent" }),
    )
    .await
}

pub async fn record_result(
    pool: &SqlitePool,
    request_id: &str,
    action: &str,
    target: &str,
    outcome: &str,
) -> AEGIRNResult<()> {
    insert_phase(
        pool,
        request_id,
        AuditPhase::Result,
        action,
        target,
        "administrator",
        Some(outcome),
        &serde_json::json!({ "outcome": outcome }),
    )
    .await
}

pub async fn record_unknown(
    pool: &SqlitePool,
    request_id: &str,
    action: &str,
    target: &str,
    detail: &str,
) -> AEGIRNResult<()> {
    insert_phase(
        pool,
        request_id,
        AuditPhase::Unknown,
        action,
        target,
        "administrator",
        Some("unknown"),
        &serde_json::json!({ "detail": detail }),
    )
    .await
}

/// 写入带结构化摘要的 result 审计（供 LLM 等只需摘要、不记原文的模块使用）。
///
/// `detail` 必须由调用方保证只含摘要字段（模型版本、耗时、结果分类），
/// 不得包含原始 prompt、证据明细或任何凭据。
pub async fn record_result_detail(
    pool: &SqlitePool,
    request_id: &str,
    action: &str,
    target: &str,
    outcome: &str,
    detail: &Value,
) -> AEGIRNResult<()> {
    insert_phase(
        pool,
        request_id,
        AuditPhase::Result,
        action,
        target,
        "administrator",
        Some(outcome),
        detail,
    )
    .await
}

/// 读取某请求的审计记录（测试/诊断用）。
pub async fn records_for_request(
    pool: &SqlitePool,
    request_id: &str,
) -> Result<Vec<(String, String, Option<String>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT phase, action, outcome FROM audit_log WHERE request_id = ? ORDER BY audit_id",
    )
    .bind(request_id)
    .fetch_all(pool)
    .await
}
