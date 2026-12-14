-- 0004: 文件隔离区记录（SQLite）。独立于 MySQL DDL，不使用 CHARSET/ENGINE。

CREATE TABLE quarantine_record (
    id               TEXT NOT NULL PRIMARY KEY,
    original_path    TEXT NOT NULL,
    quarantine_path  TEXT NOT NULL,
    sha256           TEXT NOT NULL,
    file_size        INTEGER NOT NULL,
    rule_id          TEXT NULL,
    created_at       TEXT NOT NULL,
    status           TEXT NOT NULL DEFAULT 'quarantined'
);
CREATE INDEX idx_quarantine_status_time ON quarantine_record (status, created_at);
