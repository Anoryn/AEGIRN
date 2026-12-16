-- 0007: 证据引用字典化存储。
-- 目标：以「证据 ID 字典 + 每告警压缩引用集 + 反向索引」替代逐引用三列大表，
-- 保留按告警读取全部证据、按证据 ID 反查告警的能力，并保留删除级联语义。

CREATE TABLE IF NOT EXISTS evidence_id_map (
    pin_id INTEGER PRIMARY KEY,
    evidence_id TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS alert_evidence_ref_v2 (
    alert_id TEXT PRIMARY KEY,
    alert_time TEXT NOT NULL,
    evidence_ids BLOB NOT NULL,
    FOREIGN KEY (alert_id, alert_time) REFERENCES security_event(event_id, event_time) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS alert_evidence_index (
    pin_id INTEGER NOT NULL,
    alert_id TEXT NOT NULL,
    PRIMARY KEY (pin_id, alert_id),
    FOREIGN KEY (pin_id) REFERENCES evidence_id_map(pin_id) ON DELETE CASCADE,
    FOREIGN KEY (alert_id) REFERENCES alert_evidence_ref_v2(alert_id) ON DELETE CASCADE
) WITHOUT ROWID;

-- 旧版逐引用表及其触发器不再需要；新写入路径显式维护上述三张表。
DROP TRIGGER IF EXISTS security_event_alert_evidence_insert;
DROP TRIGGER IF EXISTS security_event_alert_evidence_update;
DROP INDEX IF EXISTS idx_alert_evidence_ref_id;
DROP TABLE IF EXISTS alert_evidence_ref;
DROP TABLE IF EXISTS alert_evidence_backfill;
