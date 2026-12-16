CREATE TABLE alert_evidence_ref (
    alert_id TEXT NOT NULL,
    alert_time TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    PRIMARY KEY (alert_id, alert_time, evidence_id),
    FOREIGN KEY (alert_id, alert_time) REFERENCES security_event(event_id, event_time) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE INDEX idx_alert_evidence_ref_id ON alert_evidence_ref(evidence_id);

CREATE TABLE alert_evidence_backfill (
    singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
    last_event_time TEXT,
    last_event_id TEXT,
    alerts_scanned INTEGER NOT NULL,
    references_inserted INTEGER NOT NULL,
    complete INTEGER NOT NULL CHECK (complete IN (0, 1))
);
