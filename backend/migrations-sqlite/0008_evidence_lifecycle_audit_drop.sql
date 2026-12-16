-- 0008: 证据字典生命周期（安全窗/引用计数）、告警版本与墓碑、回填状态、
-- 耐久丢弃记录与审计日志表。

CREATE TABLE IF NOT EXISTS evidence_pin_state (
    pin_id INTEGER PRIMARY KEY REFERENCES evidence_id_map(pin_id) ON DELETE CASCADE,
    ref_count INTEGER NOT NULL DEFAULT 0,
    zero_since TEXT
);

INSERT OR IGNORE INTO evidence_pin_state(pin_id, ref_count, zero_since)
SELECT m.pin_id, 0, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
FROM evidence_id_map m
WHERE NOT EXISTS (SELECT 1 FROM evidence_pin_state s WHERE s.pin_id = m.pin_id);

UPDATE evidence_pin_state
SET ref_count = (
        SELECT COUNT(*) FROM alert_evidence_index i WHERE i.pin_id = evidence_pin_state.pin_id
    ),
    zero_since = CASE
        WHEN (SELECT COUNT(*) FROM alert_evidence_index i WHERE i.pin_id = evidence_pin_state.pin_id) > 0
            THEN NULL
        ELSE COALESCE(zero_since, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    END;

CREATE TABLE IF NOT EXISTS alert_version_state (
    alert_id TEXT PRIMARY KEY,
    accepted_version INTEGER NOT NULL,
    content_hash TEXT NOT NULL,
    tombstone INTEGER NOT NULL DEFAULT 0 CHECK (tombstone IN (0, 1)),
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_version_conflict (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL,
    incoming_version INTEGER NOT NULL,
    accepted_version INTEGER NOT NULL,
    incoming_hash TEXT NOT NULL,
    accepted_hash TEXT NOT NULL,
    detected_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_version_conflict_alert
    ON alert_version_conflict(alert_id, detected_at);

CREATE TABLE IF NOT EXISTS alert_evidence_missing (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL,
    alert_time TEXT NOT NULL,
    evidence_id TEXT,
    reason TEXT NOT NULL,
    detail TEXT,
    recorded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_evidence_missing_alert
    ON alert_evidence_missing(alert_id);

CREATE TABLE IF NOT EXISTS alert_evidence_backfill_state (
    singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
    complete INTEGER NOT NULL DEFAULT 0 CHECK (complete IN (0, 1)),
    total_alerts INTEGER NOT NULL DEFAULT 0,
    alerts_scanned INTEGER NOT NULL DEFAULT 0,
    references_inserted INTEGER NOT NULL DEFAULT 0,
    references_existing INTEGER NOT NULL DEFAULT 0,
    missing_count INTEGER NOT NULL DEFAULT 0,
    conflicts_count INTEGER NOT NULL DEFAULT 0,
    last_event_time TEXT,
    last_event_id TEXT,
    updated_at TEXT NOT NULL
);

-- 全新库没有历史告警：直接视为无需回填；已有告警的库必须等待回填完成。
INSERT OR IGNORE INTO alert_evidence_backfill_state(
    singleton, complete, total_alerts, alerts_scanned, references_inserted,
    references_existing, missing_count, conflicts_count, updated_at
)
VALUES (
    1,
    CASE WHEN EXISTS (SELECT 1 FROM security_event WHERE event_type = 'alert') THEN 0 ELSE 1 END,
    (SELECT COUNT(*) FROM security_event WHERE event_type = 'alert'),
    0, 0, 0, 0, 0,
    strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
);

CREATE TABLE IF NOT EXISTS drop_record (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    recorded_at TEXT NOT NULL,
    source TEXT NOT NULL,
    reason TEXT NOT NULL,
    count INTEGER NOT NULL CHECK (count >= 0),
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_drop_record_time ON drop_record(recorded_at);

-- 复用 0001 的 audit_log：补充请求级意图/结果列。
ALTER TABLE audit_log ADD COLUMN request_id TEXT;
ALTER TABLE audit_log ADD COLUMN phase TEXT;
ALTER TABLE audit_log ADD COLUMN outcome TEXT;
CREATE INDEX IF NOT EXISTS idx_audit_log_request ON audit_log(request_id, action);
CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_log_intent
    ON audit_log(request_id, action, phase) WHERE phase = 'intent';
