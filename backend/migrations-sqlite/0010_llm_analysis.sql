-- 0010: 本地 LLM 研判历史持久化。
--
-- 背景：阶段 1 已实现按需研判（POST /api/v1/llm/analyze），但结论仅在内存中，
-- 前端"分析历史"Tab 无法显示历史记录。本表以最小字段集持久化每次研判的摘要。
--
-- 安全约束（docs/llm-security-constraints.md §5）：
-- - 只记录摘要字段，绝不记录原始 prompt、证据明细、reasoning_content 或模型响应原文；
-- - reasons 以截断后的摘要文本保存，evidence_refs 存 JSON 数组（仅引用真实 ID）；
-- - 与 audit_log 的分工：audit_log 记"谁在何时做了什么高权动作"的合规审计；
--   llm_analysis 记"研判结论本身"的业务历史，两者都以 request_id 关联。
--
-- 兼容性：只新增表与索引，不修改任何既有表/数据；已有库可直接应用，回滚时丢弃本表
-- 不影响其它证据数据。

CREATE TABLE IF NOT EXISTS llm_analysis (
    analysis_id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL UNIQUE,
    alert_id TEXT NOT NULL,
    model TEXT NOT NULL,
    risk_level TEXT NOT NULL CHECK (risk_level IN ('high', 'medium', 'low', 'info')),
    confidence REAL NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    reasons_summary TEXT NOT NULL,
    evidence_refs_json TEXT NOT NULL,
    needs_review INTEGER NOT NULL CHECK (needs_review IN (0, 1)),
    review_flags_json TEXT NOT NULL DEFAULT '[]',
    duration_ms INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_llm_analysis_created ON llm_analysis(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_llm_analysis_alert ON llm_analysis(alert_id, created_at DESC);
