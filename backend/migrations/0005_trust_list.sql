-- 信任名单（白名单）：命中条目的对象不再触发同类告警。
-- kind: process_path / process_name / sha256 / file_path_prefix
CREATE TABLE IF NOT EXISTS trust_list (
    id CHAR(36) NOT NULL,
    kind VARCHAR(32) NOT NULL,
    value VARCHAR(1024) NOT NULL,
    note VARCHAR(512) NULL,
    created_at DATETIME(6) NOT NULL,
    source_rule_id VARCHAR(128) NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_trust_kind_value (kind, value(255)),
    KEY idx_trust_rule (source_rule_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
