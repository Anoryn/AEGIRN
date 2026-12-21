//! 本地 LLM 研判 API。
//!
//! - `POST /api/v1/llm/analyze`：接受已聚合的证据，调用本地推理服务返回强校验裁决；
//! - `GET  /api/v1/llm/status`：查询推理服务与模型配置状态。
//!
//! 安全约束：
//! - 独立 60s 超时（在 routes.rs 单独挂层，不占全局 10s）；
//! - 权限默认拒绝，显式放行（见 routes.rs::required_permission）；
//! - audit 只记录请求 ID / 告警 ID / 模型版本 / 耗时 / 结果摘要，绝不记录 prompt；
//! - 服务未接入或不可用时优雅降级，不抛给采集主链路。

use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::warn;

use aegirn_llm::{AnalyzeInput, EvidenceItem, LlmVerdict, ReviewFlag};

use crate::audit::RequestId;
use crate::error::{ApiFailure, ErrorCode};
use crate::state::AppState;

/// 分析请求体。证据由后端既有接口聚合后传入，文本字段在 client 层统一脱敏。
#[derive(Debug, Clone, Deserialize)]
pub struct AnalyzeRequest {
    /// 关联告警 ID（用于 audit target_id 与人工复核定位）。
    pub alert_id: String,
    pub evidence: Vec<EvidenceInput>,
    /// 用户画像备注（可选，入模前脱敏裁剪）。
    pub profile_note: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EvidenceInput {
    pub event_id: String,
    pub event_type: String,
    pub summary: String,
    pub process_path: Option<String>,
    pub command_line: Option<String>,
    pub identity: Option<String>,
    pub domain: Option<String>,
}

/// 分析响应：裁决 + 复核标记 + 摘要。
#[derive(Debug, Serialize)]
pub struct AnalyzeResponse {
    pub request_id: String,
    pub alert_id: String,
    pub verdict: LlmVerdict,
    pub needs_review: bool,
    pub review_flags: Vec<ReviewFlag>,
    /// 结果摘要（模型版本、耗时、引用数），供前端展示"需人工复核"。
    pub model: String,
    pub duration_ms: u64,
}

/// POST /api/v1/llm/analyze
pub(crate) async fn analyze(
    State(state): State<AppState>,
    axum::extract::Extension(request_id): axum::extract::Extension<RequestId>,
    Json(req): Json<AnalyzeRequest>,
) -> Result<Json<AnalyzeResponse>, ApiFailure> {
    if req.alert_id.trim().is_empty() {
        return Err(ApiFailure::invalid("alert_id must not be empty"));
    }
    if req.evidence.is_empty() || req.evidence.len() > 32 {
        return Err(ApiFailure::invalid("evidence length must be 1..=32"));
    }

    let client = state.llm.as_ref().ok_or_else(|| {
        ApiFailure::unavailable(
            ErrorCode::LlmUnavailable,
            "LLM service not connected",
        )
    })?;

    let evidence: Vec<EvidenceItem> = req
        .evidence
        .into_iter()
        .map(|e| EvidenceItem {
            event_id: e.event_id,
            event_type: e.event_type,
            summary: e.summary,
            process_path: e.process_path,
            command_line: e.command_line,
            identity: e.identity,
            domain: e.domain,
        })
        .collect();

    let input = AnalyzeInput {
        evidence,
        profile_note: req.profile_note,
    };

    // intent 审计：写失败即拒绝执行（遵循 audit crate 约定）。
    let pool = state
        .database
        .as_ref()
        .and_then(|db| db.sqlite_pool())
        .ok_or_else(|| ApiFailure::new(ErrorCode::Database, "audit storage unavailable"))?;
    aegirn_audit::record_intent(pool, &request_id.0, "llm.analyze", &req.alert_id)
        .await
        .map_err(|_| ApiFailure::new(ErrorCode::Database, "audit unavailable; action refused"))?;

    match client.analyze(input).await {
        Ok((validated, summary)) => {
            // result 审计：只写结构化摘要，无 prompt / 响应原文。
            let detail = json!({
                "model": summary.model,
                "duration_ms": summary.duration_ms,
                "risk_level": summary.risk_level,
                "needs_review": summary.needs_review,
                "evidence_ref_count": summary.evidence_ref_count,
                "outcome": summary.outcome
            });
            let _ = aegirn_audit::record_result_detail(
                pool,
                &request_id.0,
                "llm.analyze",
                &req.alert_id,
                &summary.outcome,
                &detail,
            )
            .await;

            Ok(Json(AnalyzeResponse {
                request_id: request_id.0,
                alert_id: req.alert_id,
                verdict: validated.verdict,
                needs_review: validated.needs_review,
                review_flags: validated.review_flags,
                model: summary.model,
                duration_ms: summary.duration_ms,
            }))
        }
        Err(error) => {
            warn!(code = error.code(), "llm analysis failed; degraded");
            let _ = aegirn_audit::record_unknown(
                pool,
                &request_id.0,
                "llm.analyze",
                &req.alert_id,
                error.code(),
            )
            .await;
            match error.code() {
                "E_INVALID_INPUT" => Err(ApiFailure::new(
                    ErrorCode::LlmInvalidOutput,
                    "LLM output rejected by schema validation",
                )),
                "E_TIMEOUT" => Err(ApiFailure::new(
                    ErrorCode::LlmUnavailable,
                    "LLM inference timed out",
                )),
                _ => Err(ApiFailure::new(
                    ErrorCode::LlmUnavailable,
                    "LLM service unavailable",
                )),
            }
        }
    }
}

/// GET /api/v1/llm/status
pub(crate) async fn status(State(state): State<AppState>) -> Json<aegirn_llm::LlmStatus> {
    match state.llm.as_ref() {
        Some(client) => Json(client.probe().await),
        None => Json(aegirn_llm::LlmStatus {
            enabled: false,
            configured: false,
            model: String::new(),
            endpoint_host: String::new(),
            available: false,
            detail: "服务未接入".to_string(),
        }),
    }
}
