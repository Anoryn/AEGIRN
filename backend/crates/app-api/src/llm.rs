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

/// 研判历史列表响应条目（来自 llm_analysis 表，仅摘要字段）。
#[derive(Debug, Serialize)]
pub struct AnalysisHistoryItem {
    pub request_id: String,
    pub alert_id: String,
    pub model: String,
    pub risk_level: String,
    pub confidence: f64,
    pub reasons_summary: String,
    pub evidence_refs: Vec<String>,
    pub needs_review: bool,
    pub review_flags: Vec<String>,
    pub duration_ms: i64,
    pub created_at: String,
}

/// 理由摘要写入上限（字符），超出截断；原始完整理由不入库。
const REASONS_SUMMARY_MAX_CHARS: usize = 500;

fn reasons_summary(reasons: &[String]) -> String {
    let joined = reasons.join("；");
    if joined.chars().count() <= REASONS_SUMMARY_MAX_CHARS {
        return joined;
    }
    let cut: String = joined.chars().take(REASONS_SUMMARY_MAX_CHARS).collect();
    format!("{cut}…")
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

            // 持久化研判历史（仅摘要字段）。写入失败不影响响应，只记警告。
            // 用 serde snake_case 序列化，与前端 review_flags 枚举保持一致
            // （如 SuspectedInjection -> suspected_injection）。
            let flags: Vec<String> = validated
                .review_flags
                .iter()
                .filter_map(|f| serde_json::to_value(f).ok())
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
            let summary_text = reasons_summary(&validated.verdict.reasons);
            let entry = aegirn_storage::LlmAnalysisEntry {
                request_id: &request_id.0,
                alert_id: &req.alert_id,
                model: &summary.model,
                risk_level: validated.verdict.risk_level.as_str(),
                confidence: validated.verdict.confidence,
                reasons_summary: &summary_text,
                evidence_refs: &validated.verdict.evidence_refs,
                needs_review: validated.needs_review,
                review_flags: &flags,
                duration_ms: summary.duration_ms,
            };
            if let Err(error) = aegirn_storage::insert_analysis(pool, &entry).await {
                warn!(code = error.code(), "llm analysis history persist failed; degraded");
            }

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

/// GET /api/v1/llm/history?limit=20
///
/// 读取已落库的研判历史（仅摘要字段）。数据库不可用时返回空列表，前端优雅降级。
pub(crate) async fn history(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<HistoryQuery>,
) -> Json<Vec<AnalysisHistoryItem>> {
    let limit = params.limit.unwrap_or(20).clamp(1, 100);
    let Some(pool) = state
        .database
        .as_ref()
        .and_then(|db| db.sqlite_pool())
    else {
        return Json(Vec::new());
    };
    match aegirn_storage::list_recent(pool, limit).await {
        Ok(records) => Json(
            records
                .into_iter()
                .map(|r| AnalysisHistoryItem {
                    request_id: r.request_id,
                    alert_id: r.alert_id,
                    model: r.model,
                    risk_level: r.risk_level,
                    confidence: r.confidence,
                    reasons_summary: r.reasons_summary,
                    evidence_refs: r.evidence_refs,
                    needs_review: r.needs_review,
                    review_flags: r.review_flags,
                    duration_ms: r.duration_ms,
                    created_at: r.created_at,
                })
                .collect(),
        ),
        Err(error) => {
            warn!(code = error.code(), "llm history query failed; degraded");
            Json(Vec::new())
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct HistoryQuery {
    pub limit: Option<i64>,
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
