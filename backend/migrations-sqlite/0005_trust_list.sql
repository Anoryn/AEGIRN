-- 信任名单（白名单）：命中条目的对象不再触发同类告警。
CREATE TABLE IF NOT EXISTS trust_list (
    id TEXT NOT NULL PRIMARY KEY,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    note TEXT,
    created_at TEXT NOT NULL,
    source_rule_id TEXT,
    UNIQUE (kind, value)
);
CREATE INDEX IF NOT EXISTS idx_trust_rule ON trust_list (source_rule_id);
