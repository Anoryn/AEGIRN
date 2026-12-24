-- 0013: AEGIRN V2 主动防御数据模型（文件扫描 / 威胁事件 / 响应 / 情报 / 备份 / 规则）。

-- 扫描任务：状态、进度与统计全部持久化，前端轮询真实任务状态。
CREATE TABLE IF NOT EXISTS scan_task (
    id            TEXT NOT NULL PRIMARY KEY,
    kind          TEXT NOT NULL,              -- file | directory | quick | full | custom
    target        TEXT NOT NULL,
    status        TEXT NOT NULL,              -- queued | running | completed | cancelled | failed
    total_files   INTEGER NOT NULL DEFAULT 0,
    scanned_files INTEGER NOT NULL DEFAULT 0,
    threat_count  INTEGER NOT NULL DEFAULT 0,
    bytes_scanned INTEGER NOT NULL DEFAULT 0,
    error         TEXT NULL,
    created_at    TEXT NOT NULL,
    finished_at   TEXT NULL
);
CREATE INDEX IF NOT EXISTS idx_scan_task_time ON scan_task (created_at);

-- 扫描结果：每个文件一行（clean 结果用于报告统计，可按任务清理）。
CREATE TABLE IF NOT EXISTS scan_result (
    id          TEXT NOT NULL PRIMARY KEY,
    task_id     TEXT NOT NULL,
    file_path   TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    verdict     TEXT NOT NULL,                -- malicious | suspicious | clean | error | skipped
    rule_id     TEXT NULL,
    severity    TEXT NULL,
    detail_json TEXT NULL,
    created_at  TEXT NOT NULL,
    FOREIGN KEY (task_id) REFERENCES scan_task (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_scan_result_task ON scan_result (task_id, verdict);

-- 统一威胁事件（V2）：所有检测模块统一写入此表，响应引擎据此编排。
CREATE TABLE IF NOT EXISTS threat_event (
    id             TEXT NOT NULL PRIMARY KEY,
    dedup_key      TEXT NULL,
    event_time     TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    source_module  TEXT NOT NULL,             -- yara | signature | scan | behavior | ransomware | network | file_guard | intel
    threat_type    TEXT NOT NULL,
    severity       TEXT NOT NULL,             -- low | medium | high | critical
    risk_score     INTEGER NOT NULL,          -- 0..100
    message        TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'open', -- open | acknowledged | resolved | false_positive
    acknowledged_at TEXT NULL,
    acknowledged_by TEXT NULL,
    file_identity  TEXT NULL,                 -- JSON FileIdentity
    process_identity TEXT NULL,               -- JSON ProcessIdentity
    network_info   TEXT NULL,                 -- JSON NetworkInfo
    mitre_attack   TEXT NULL,                 -- JSON array
    rule_id        TEXT NULL,
    evidence_refs  TEXT NULL,                 -- JSON array
    response_state TEXT NOT NULL DEFAULT 'pending', -- pending | planned | executing | responded | failed | skipped
    response_action_id TEXT NULL,
    updated_at     TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_threat_event_dedup ON threat_event (dedup_key);
CREATE INDEX IF NOT EXISTS idx_threat_event_time ON threat_event (event_time);
CREATE INDEX IF NOT EXISTS idx_threat_event_status ON threat_event (status, severity);

-- 自动/人工响应动作记录（幂等键唯一，支持重试、回滚与审计）。
CREATE TABLE IF NOT EXISTS response_action (
    id              TEXT NOT NULL PRIMARY KEY,
    threat_event_id TEXT NULL,
    action_type     TEXT NOT NULL,            -- record_event | create_alert | terminate_process | quarantine_file | block_network | disable_persistence | restore_file | revoke_rule
    target          TEXT NOT NULL,
    policy_level    TEXT NOT NULL,            -- automatic | manual
    status          TEXT NOT NULL,            -- pending | succeeded | failed | rolled_back | skipped
    idempotency_key TEXT NOT NULL UNIQUE,
    attempts        INTEGER NOT NULL DEFAULT 0,
    max_attempts    INTEGER NOT NULL DEFAULT 1,
    result          TEXT NULL,
    rollback_of     TEXT NULL,
    error           TEXT NULL,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_response_action_event ON response_action (threat_event_id, created_at);

-- 威胁情报 IOC。
CREATE TABLE IF NOT EXISTS intel_ioc (
    id          TEXT NOT NULL PRIMARY KEY,
    kind        TEXT NOT NULL,                -- sha256 | ip | domain | yara
    value       TEXT NOT NULL,
    severity    TEXT NOT NULL DEFAULT 'medium',
    source      TEXT NOT NULL DEFAULT 'local',
    description TEXT NULL,
    expires_at  TEXT NULL,
    created_at  TEXT NOT NULL,
    UNIQUE (kind, value)
);
CREATE INDEX IF NOT EXISTS idx_intel_ioc_kind ON intel_ioc (kind, value);

-- 情报/规则更新包安装记录（用于版本管理、回滚与审计）。
CREATE TABLE IF NOT EXISTS intel_release (
    id           TEXT NOT NULL PRIMARY KEY,
    version      TEXT NOT NULL,
    kind         TEXT NOT NULL,               -- intel | yara | behavior
    sha256       TEXT NOT NULL,
    signature    TEXT NULL,
    item_count   INTEGER NOT NULL DEFAULT 0,
    status       TEXT NOT NULL,               -- installed | rolled_back | rejected
    installed_at TEXT NOT NULL,
    detail_json  TEXT NULL
);
CREATE INDEX IF NOT EXISTS idx_intel_release_version ON intel_release (kind, version);

-- 版本化文件备份（反勒索恢复用，按 original_path + sha256 去重）。
CREATE TABLE IF NOT EXISTS backup_version (
    id            TEXT NOT NULL PRIMARY KEY,
    original_path TEXT NOT NULL,
    backup_path   TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    file_size     INTEGER NOT NULL,
    created_at    TEXT NOT NULL,
    trigger_event TEXT NULL,
    status        TEXT NOT NULL DEFAULT 'available' -- available | restored | pruned
);
CREATE INDEX IF NOT EXISTS idx_backup_version_path ON backup_version (original_path, created_at);

-- 行为检测规则（配置化、可启停、版本化）。
CREATE TABLE IF NOT EXISTS behavior_rule (
    id          TEXT NOT NULL,
    version     TEXT NOT NULL,
    name        TEXT NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1,
    severity    TEXT NOT NULL,
    score       INTEGER NOT NULL DEFAULT 50,
    definition  TEXT NOT NULL,                -- 完整 JSON 规则
    updated_at  TEXT NOT NULL,
    PRIMARY KEY (id, version)
);
