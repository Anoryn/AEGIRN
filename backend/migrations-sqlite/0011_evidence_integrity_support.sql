-- 0011: 证据完整性治理支撑（只增结构，不改动任何既有告警/证据数据）。
--
-- 1) alert_evidence_index 按 alert_id 查询的辅助索引：
--    完整性对账/删除对账按 alert_id 分块读取反向索引，原主键为 (pin_id, alert_id)，
--    缺少 alert_id 前导索引会导致每块全表扫描（实测单轮对账可耗时十分钟级）。
CREATE INDEX IF NOT EXISTS idx_alert_evidence_index_alert
    ON alert_evidence_index(alert_id);

-- 2) 历史孤儿告警的 legacy 标记：
--    源事件已不存在且无法恢复的告警单独登记；告警内容、payload、引用束与证据均不变。
--    标记用于在完整性对账中把“不可恢复的缺失”与“新的/可修复的缺口”区分开，
--    legacy 告警按与普通告警相同的 protected_retention_days（90 天）到期，不提前删除。
CREATE TABLE IF NOT EXISTS alert_evidence_legacy (
    alert_id TEXT PRIMARY KEY,
    alert_time TEXT NOT NULL,
    reason TEXT NOT NULL,
    missing_source_events INTEGER NOT NULL DEFAULT 0,
    marked_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_evidence_legacy_marked_at
    ON alert_evidence_legacy(marked_at);
