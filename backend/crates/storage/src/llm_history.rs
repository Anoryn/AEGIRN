//! LLM 研判历史持久化（0010_llm_analysis）。
//!
//! 安全约束：只保存摘要字段，**绝不保存**原始 prompt、证据明细、reasoning_content
//! 或模型响应原文。reasons 在写入前截断，evidence_refs / review_flags 存为 JSON 数组。
//!
//! 本模块是 llm_analysis 表唯一的 SQL 访问点，遵循"存储层唯一持有连接池"约束。

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use aegirn_app_common::{AEGIRNError, AEGIRNResult};

/// 单条研判历史（返回给 app-api，由前端展示）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmAnalysisRecord {
    pub analysis_id: i64,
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

/// 写入参数（全部为摘要字段）。
#[derive(Debug, Clone)]
pub struct LlmAnalysisEntry<'a> {
    pub request_id: &'a str,
    pub alert_id: &'a str,
    pub model: &'a str,
    pub risk_level: &'a str,
    pub confidence: f64,
    /// 已截断的理由摘要（调用方负责截断，最长 500 字符）。
    pub reasons_summary: &'a str,
    pub evidence_refs: &'a [String],
    pub needs_review: bool,
    pub review_flags: &'a [String],
    pub duration_ms: u64,
}

fn now_text() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// 写入一条研判摘要。`request_id` 唯一，重复写入（如重试）幂等忽略。
pub async fn insert_analysis(pool: &SqlitePool, entry: &LlmAnalysisEntry<'_>) -> AEGIRNResult<()> {
    let refs_json = serde_json::to_string(entry.evidence_refs).unwrap_or_else(|_| "[]".to_string());
    let flags_json = serde_json::to_string(entry.review_flags).unwrap_or_else(|_| "[]".to_string());
    sqlx::query(
        "INSERT OR IGNORE INTO llm_analysis \
         (request_id, alert_id, model, risk_level, confidence, reasons_summary, \
          evidence_refs_json, needs_review, review_flags_json, duration_ms, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(entry.request_id)
    .bind(entry.alert_id)
    .bind(entry.model)
    .bind(entry.risk_level)
    .bind(entry.confidence)
    .bind(entry.reasons_summary)
    .bind(&refs_json)
    .bind(if entry.needs_review { 1i64 } else { 0i64 })
    .bind(&flags_json)
    .bind(entry.duration_ms as i64)
    .bind(now_text())
    .execute(pool)
    .await
    .map(|_| ())
    .map_err(|e| AEGIRNError::Database(format!("llm analysis insert failed: {e}")))
}

/// 查询最近的研判历史（按创建时间倒序，`limit` 上限由调用方约束）。
pub async fn list_recent(pool: &SqlitePool, limit: i64) -> AEGIRNResult<Vec<LlmAnalysisRecord>> {
    let rows = sqlx::query_as::<_, LlmAnalysisRow>(
        "SELECT analysis_id, request_id, alert_id, model, risk_level, confidence, \
                reasons_summary, evidence_refs_json, needs_review, review_flags_json, \
                duration_ms, created_at \
         FROM llm_analysis ORDER BY created_at DESC, analysis_id DESC LIMIT ?",
    )
    .bind(limit.clamp(1, 100))
    .fetch_all(pool)
    .await
    .map_err(|e| AEGIRNError::Database(format!("llm analysis list failed: {e}")))?;

    Ok(rows.into_iter().map(|r| r.into_record()).collect())
}

#[derive(sqlx::FromRow)]
struct LlmAnalysisRow {
    analysis_id: i64,
    request_id: String,
    alert_id: String,
    model: String,
    risk_level: String,
    confidence: f64,
    reasons_summary: String,
    evidence_refs_json: String,
    needs_review: i64,
    review_flags_json: String,
    duration_ms: i64,
    created_at: String,
}

impl LlmAnalysisRow {
    fn into_record(self) -> LlmAnalysisRecord {
        let evidence_refs = serde_json::from_str(&self.evidence_refs_json).unwrap_or_default();
        let review_flags = serde_json::from_str(&self.review_flags_json).unwrap_or_default();
        LlmAnalysisRecord {
            analysis_id: self.analysis_id,
            request_id: self.request_id,
            alert_id: self.alert_id,
            model: self.model,
            risk_level: self.risk_level,
            confidence: self.confidence,
            reasons_summary: self.reasons_summary,
            evidence_refs,
            needs_review: self.needs_review != 0,
            review_flags,
            duration_ms: self.duration_ms,
            created_at: self.created_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_text_is_rfc3339_utc() {
        let text = now_text();
        assert!(text.ends_with('Z'));
        let parsed: chrono::DateTime<Utc> = chrono::DateTime::parse_from_rfc3339(&text)
            .unwrap()
            .with_timezone(&Utc);
        assert!(parsed <= Utc::now());
    }

    #[tokio::test]
    async fn insert_and_list_roundtrip_with_summary_only() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("llm_history.db")).await;
        let pool = db.sqlite_pool().unwrap();

        let refs = vec!["evt-1".to_string(), "evt-2".to_string()];
        let flags = vec!["suspected_injection".to_string()];
        let entry = LlmAnalysisEntry {
            request_id: "req-1",
            alert_id: "alert-1",
            model: "gemma-4-12b-it",
            risk_level: "high",
            confidence: 0.85,
            reasons_summary: "短时连接多域名",
            evidence_refs: &refs,
            needs_review: true,
            review_flags: &flags,
            duration_ms: 36000,
        };
        insert_analysis(pool, &entry).await.unwrap();

        let records = list_recent(pool, 20).await.unwrap();
        assert_eq!(records.len(), 1);
        let r = &records[0];
        assert_eq!(r.request_id, "req-1");
        assert_eq!(r.alert_id, "alert-1");
        assert_eq!(r.risk_level, "high");
        assert_eq!(r.evidence_refs, refs);
        assert!(r.needs_review);
        assert_eq!(r.review_flags, flags);
        // 表中不含原始 prompt / reasoning_content 列（编译期即无法写入）。
        assert!(!r.reasons_summary.is_empty());
        db.close().await;
    }

    #[tokio::test]
    async fn duplicate_request_id_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("llm_dup.db")).await;
        let pool = db.sqlite_pool().unwrap();
        let entry = LlmAnalysisEntry {
            request_id: "req-dup",
            alert_id: "alert-1",
            model: "gemma",
            risk_level: "low",
            confidence: 0.9,
            reasons_summary: "ok",
            evidence_refs: &[],
            needs_review: false,
            review_flags: &[],
            duration_ms: 100,
        };
        insert_analysis(pool, &entry).await.unwrap();
        insert_analysis(pool, &entry).await.unwrap();
        assert_eq!(list_recent(pool, 20).await.unwrap().len(), 1);
        db.close().await;
    }
}
