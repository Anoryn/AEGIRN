-- AEGIRN initial schema (SQLite 3 / JSON1)
-- 独立于 MySQL 迁移：不使用 ENGINE / AUTO_INCREMENT / ENUM / CHAR(n) CHARACTER SET /
-- 前缀索引 / 分区表等 MySQL 专属 DDL。逻辑 ID 以 TEXT 保存，UTC 时间以 TEXT 保存。

CREATE TABLE device_registry (
    device_id      TEXT NOT NULL PRIMARY KEY,
    hostname       TEXT NOT NULL,
    os_name        TEXT NULL,
    os_version     TEXT NULL,
    os_build       TEXT NULL,
    architecture   TEXT NULL,
    cpu_model      TEXT NULL,
    cpu_cores      INTEGER NULL,
    memory_total   INTEGER NULL,
    machine_guid   TEXT NULL,
    first_seen     TEXT NOT NULL,
    last_seen      TEXT NOT NULL,
    schema_version INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX idx_last_seen ON device_registry (last_seen);

CREATE TABLE identity_user (
    user_id         TEXT NOT NULL PRIMARY KEY,
    username        TEXT NOT NULL,
    display_name    TEXT NULL,
    password_hash   TEXT NOT NULL,
    status          INTEGER NOT NULL DEFAULT 1,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    TEXT NULL,
    created_at      TEXT NOT NULL,
    last_login_at   TEXT NULL
);
CREATE UNIQUE INDEX uq_username ON identity_user (username);

CREATE TABLE process_instance (
    instance_id       TEXT NOT NULL PRIMARY KEY,
    device_id         TEXT NOT NULL,
    pid               INTEGER NOT NULL,
    parent_instance_id TEXT NULL,
    parent_pid        INTEGER NULL,
    process_name      TEXT NOT NULL,
    image_path        TEXT NULL,
    command_line      TEXT NULL,
    user_name         TEXT NULL,
    signer            TEXT NULL,
    signature_status  INTEGER NOT NULL DEFAULT 0,
    file_hash         TEXT NULL,
    create_time       TEXT NOT NULL,
    exit_time         TEXT NULL
);
CREATE INDEX idx_pid_time ON process_instance (device_id, pid, create_time);
CREATE INDEX idx_parent ON process_instance (parent_instance_id);
CREATE INDEX idx_hash ON process_instance (file_hash);

CREATE TABLE security_event (
    event_id           TEXT NOT NULL,
    device_id          TEXT NOT NULL,
    event_type         TEXT NOT NULL,
    event_time         TEXT NOT NULL,
    ingest_time        TEXT NOT NULL,
    source             TEXT NOT NULL,
    process_instance_id TEXT NULL,
    severity           INTEGER NOT NULL,
    correlation_id     TEXT NULL,
    schema_version     INTEGER NOT NULL,
    payload            TEXT NOT NULL,
    dedup_key          TEXT NULL,
    PRIMARY KEY (event_id, event_time)
);
CREATE INDEX idx_type_time ON security_event (event_type, event_time);
CREATE INDEX idx_severity_time ON security_event (severity, event_time);
CREATE INDEX idx_correlation ON security_event (correlation_id, event_time);
CREATE INDEX idx_process ON security_event (process_instance_id, event_time);
CREATE INDEX idx_dedup ON security_event (dedup_key, event_time);

CREATE TABLE security_alert (
    alert_id         TEXT NOT NULL PRIMARY KEY,
    rule_id          TEXT NOT NULL,
    severity         INTEGER NOT NULL,
    status           INTEGER NOT NULL DEFAULT 0,
    title            TEXT NOT NULL,
    description      TEXT NULL,
    device_id        TEXT NOT NULL,
    correlation_id   TEXT NULL,
    trigger_event_id TEXT NOT NULL,
    evidence_json    TEXT NULL,
    note             TEXT NULL,
    created_at       TEXT NOT NULL,
    ack_by           TEXT NULL,
    ack_at           TEXT NULL,
    resolved_at      TEXT NULL
);
CREATE INDEX idx_status_time ON security_alert (status, created_at);
CREATE INDEX idx_severity_time_alert ON security_alert (severity, created_at);

CREATE TABLE file_event (
    event_id           TEXT NOT NULL,
    event_time         TEXT NOT NULL,
    device_id          TEXT NOT NULL,
    process_instance_id TEXT NULL,
    operation          TEXT NOT NULL,
    path               TEXT NOT NULL,
    old_path           TEXT NULL,
    sha256             TEXT NULL,
    size_bytes         INTEGER NULL,
    signature_status   INTEGER NOT NULL DEFAULT 0,
    risk_tags          TEXT NULL,
    PRIMARY KEY (event_id, event_time)
);
CREATE INDEX idx_file_time ON file_event (event_time);
CREATE INDEX idx_path ON file_event (path);
CREATE INDEX idx_file_process ON file_event (process_instance_id);

CREATE TABLE network_connection (
    connection_id      TEXT NOT NULL PRIMARY KEY,
    device_id          TEXT NOT NULL,
    process_instance_id TEXT NULL,
    protocol           TEXT NOT NULL,
    direction          TEXT NOT NULL,
    local_addr         TEXT NOT NULL,
    local_port         INTEGER NOT NULL,
    remote_addr        TEXT NOT NULL,
    remote_port        INTEGER NOT NULL,
    state              TEXT NOT NULL,
    bytes_sent         INTEGER NOT NULL DEFAULT 0,
    bytes_recv         INTEGER NOT NULL DEFAULT 0,
    start_time         TEXT NOT NULL,
    end_time           TEXT NULL
);
CREATE INDEX idx_net_time ON network_connection (start_time);
CREATE INDEX idx_remote ON network_connection (remote_addr, remote_port);
CREATE INDEX idx_net_process ON network_connection (process_instance_id);

CREATE TABLE network_dns_event (
    dns_event_id       TEXT NOT NULL PRIMARY KEY,
    device_id          TEXT NOT NULL,
    process_instance_id TEXT NULL,
    query_name         TEXT NOT NULL,
    query_type         TEXT NOT NULL,
    answer_ips         TEXT NULL,
    response_code      INTEGER NOT NULL DEFAULT 0,
    duration_ms        INTEGER NOT NULL DEFAULT 0,
    query_time         TEXT NOT NULL
);
CREATE INDEX idx_dns_time ON network_dns_event (query_time);
CREATE INDEX idx_dns_name ON network_dns_event (query_name);

CREATE TABLE audit_log (
    audit_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_type   TEXT NOT NULL,
    actor_id     TEXT NOT NULL,
    actor_name   TEXT NULL,
    action       TEXT NOT NULL,
    target_type  TEXT NULL,
    target_id    TEXT NULL,
    result       INTEGER NOT NULL,
    detail_json  TEXT NULL,
    client_addr  TEXT NULL,
    created_at   TEXT NOT NULL
);
CREATE INDEX idx_created ON audit_log (created_at);
CREATE INDEX idx_actor_action ON audit_log (actor_id, action, created_at);

CREATE TABLE system_ingest_stat (
    stat_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    bucket_start TEXT NOT NULL,
    device_id    TEXT NOT NULL,
    received     INTEGER NOT NULL DEFAULT 0,
    filtered     INTEGER NOT NULL DEFAULT 0,
    deduped      INTEGER NOT NULL DEFAULT 0,
    dropped      INTEGER NOT NULL DEFAULT 0,
    persisted    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_bucket ON system_ingest_stat (bucket_start);

CREATE TABLE system_setting (
    setting_key  TEXT NOT NULL PRIMARY KEY,
    value_json   TEXT NOT NULL,
    description  TEXT NULL,
    updated_at   TEXT NOT NULL
);
