-- USP initial schema (MySQL 8.4 / InnoDB)
-- Design constraints: no foreign keys, logical IDs only, UTC times with microsecond precision.

CREATE TABLE device_registry (
    device_id      CHAR(36) CHARACTER SET ascii NOT NULL PRIMARY KEY,
    hostname       VARCHAR(255) NOT NULL,
    os_name        VARCHAR(64) NULL,
    os_version     VARCHAR(64) NULL,
    os_build       VARCHAR(64) NULL,
    architecture   VARCHAR(32) NULL,
    cpu_model      VARCHAR(255) NULL,
    cpu_cores      SMALLINT NULL,
    memory_total   BIGINT NULL,
    machine_guid   VARCHAR(128) NULL,
    first_seen     DATETIME(6) NOT NULL,
    last_seen      DATETIME(6) NOT NULL,
    schema_version SMALLINT NOT NULL DEFAULT 1,
    INDEX idx_last_seen (last_seen)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE identity_user (
    user_id         CHAR(36) CHARACTER SET ascii NOT NULL PRIMARY KEY,
    username        VARCHAR(64) NOT NULL,
    display_name    VARCHAR(128) NULL,
    password_hash   VARCHAR(255) NOT NULL,
    status          TINYINT NOT NULL DEFAULT 1,
    failed_attempts INT NOT NULL DEFAULT 0,
    locked_until    DATETIME(6) NULL,
    created_at      DATETIME(6) NOT NULL,
    last_login_at   DATETIME(6) NULL,
    UNIQUE KEY uq_username (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE process_instance (
    instance_id       CHAR(36) CHARACTER SET ascii NOT NULL PRIMARY KEY,
    device_id         CHAR(36) CHARACTER SET ascii NOT NULL,
    pid               INT UNSIGNED NOT NULL,
    parent_instance_id CHAR(36) CHARACTER SET ascii NULL,
    parent_pid        INT UNSIGNED NULL,
    process_name      VARCHAR(255) NOT NULL,
    image_path        VARCHAR(1024) NULL,
    command_line      TEXT NULL,
    user_name         VARCHAR(255) NULL,
    signer            VARCHAR(512) NULL,
    signature_status  TINYINT NOT NULL DEFAULT 0,
    file_hash         CHAR(64) CHARACTER SET ascii NULL,
    create_time       DATETIME(6) NOT NULL,
    exit_time         DATETIME(6) NULL,
    INDEX idx_pid_time (device_id, pid, create_time),
    INDEX idx_parent (parent_instance_id),
    INDEX idx_hash (file_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE security_event (
    event_id           CHAR(36) CHARACTER SET ascii NOT NULL,
    device_id          CHAR(36) CHARACTER SET ascii NOT NULL,
    event_type         VARCHAR(32) NOT NULL,
    event_time         DATETIME(6) NOT NULL,
    ingest_time        DATETIME(6) NOT NULL,
    source             VARCHAR(64) NOT NULL,
    process_instance_id CHAR(36) CHARACTER SET ascii NULL,
    severity           TINYINT NOT NULL,
    correlation_id     CHAR(36) CHARACTER SET ascii NULL,
    schema_version     SMALLINT NOT NULL,
    payload            JSON NOT NULL,
    dedup_key          VARCHAR(128) CHARACTER SET ascii NULL,
    PRIMARY KEY (event_id, event_time),
    INDEX idx_type_time (event_type, event_time),
    INDEX idx_severity_time (severity, event_time),
    INDEX idx_correlation (correlation_id, event_time),
    INDEX idx_process (process_instance_id, event_time),
    INDEX idx_dedup (dedup_key, event_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
PARTITION BY RANGE COLUMNS(event_time) (
    PARTITION p2026_12 VALUES LESS THAN ('2027-01-01 00:00:00'),
    PARTITION pmax VALUES LESS THAN (MAXVALUE)
);

CREATE TABLE security_alert (
    alert_id         CHAR(36) CHARACTER SET ascii NOT NULL PRIMARY KEY,
    rule_id          CHAR(36) CHARACTER SET ascii NOT NULL,
    severity         TINYINT NOT NULL,
    status           TINYINT NOT NULL DEFAULT 0,
    title            VARCHAR(255) NOT NULL,
    description      TEXT NULL,
    device_id        CHAR(36) CHARACTER SET ascii NOT NULL,
    correlation_id   CHAR(36) CHARACTER SET ascii NULL,
    trigger_event_id CHAR(36) CHARACTER SET ascii NOT NULL,
    evidence_json    JSON NULL,
    note             TEXT NULL,
    created_at       DATETIME(6) NOT NULL,
    ack_by           CHAR(36) CHARACTER SET ascii NULL,
    ack_at           DATETIME(6) NULL,
    resolved_at      DATETIME(6) NULL,
    INDEX idx_status_time (status, created_at),
    INDEX idx_severity_time (severity, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE file_event (
    event_id           CHAR(36) CHARACTER SET ascii NOT NULL,
    event_time         DATETIME(6) NOT NULL,
    device_id          CHAR(36) CHARACTER SET ascii NOT NULL,
    process_instance_id CHAR(36) CHARACTER SET ascii NULL,
    operation          VARCHAR(32) NOT NULL,
    path               VARCHAR(2048) NOT NULL,
    old_path           VARCHAR(2048) NULL,
    sha256             CHAR(64) CHARACTER SET ascii NULL,
    size_bytes         BIGINT NULL,
    signature_status   TINYINT NOT NULL DEFAULT 0,
    risk_tags          JSON NULL,
    PRIMARY KEY (event_id, event_time),
    INDEX idx_time (event_time),
    INDEX idx_path (path(255)),
    INDEX idx_process (process_instance_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE network_connection (
    connection_id      CHAR(36) CHARACTER SET ascii NOT NULL PRIMARY KEY,
    device_id          CHAR(36) CHARACTER SET ascii NOT NULL,
    process_instance_id CHAR(36) CHARACTER SET ascii NULL,
    protocol           VARCHAR(16) NOT NULL,
    direction          VARCHAR(16) NOT NULL,
    local_addr         VARCHAR(64) NOT NULL,
    local_port         SMALLINT UNSIGNED NOT NULL,
    remote_addr        VARCHAR(64) NOT NULL,
    remote_port        SMALLINT UNSIGNED NOT NULL,
    state              VARCHAR(32) NOT NULL,
    bytes_sent         BIGINT NOT NULL DEFAULT 0,
    bytes_recv         BIGINT NOT NULL DEFAULT 0,
    start_time         DATETIME(6) NOT NULL,
    end_time           DATETIME(6) NULL,
    INDEX idx_time (start_time),
    INDEX idx_remote (remote_addr, remote_port),
    INDEX idx_process (process_instance_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE network_dns_event (
    dns_event_id       CHAR(36) CHARACTER SET ascii NOT NULL PRIMARY KEY,
    device_id          CHAR(36) CHARACTER SET ascii NOT NULL,
    process_instance_id CHAR(36) CHARACTER SET ascii NULL,
    query_name         VARCHAR(512) NOT NULL,
    query_type         VARCHAR(16) NOT NULL,
    answer_ips         JSON NULL,
    response_code      SMALLINT NOT NULL DEFAULT 0,
    duration_ms        BIGINT NOT NULL DEFAULT 0,
    query_time         DATETIME(6) NOT NULL,
    INDEX idx_time (query_time),
    INDEX idx_name (query_name(191))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE audit_log (
    audit_id     BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    actor_type   VARCHAR(32) NOT NULL,
    actor_id     CHAR(36) CHARACTER SET ascii NOT NULL,
    actor_name   VARCHAR(128) NULL,
    action       VARCHAR(128) NOT NULL,
    target_type  VARCHAR(64) NULL,
    target_id    VARCHAR(128) NULL,
    result       TINYINT NOT NULL,
    detail_json  JSON NULL,
    client_addr  VARCHAR(64) NULL,
    created_at   DATETIME(6) NOT NULL,
    INDEX idx_created (created_at),
    INDEX idx_actor_action (actor_id, action, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE system_ingest_stat (
    stat_id      BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    bucket_start DATETIME(6) NOT NULL,
    device_id    CHAR(36) CHARACTER SET ascii NOT NULL,
    received     BIGINT NOT NULL DEFAULT 0,
    filtered     BIGINT NOT NULL DEFAULT 0,
    deduped      BIGINT NOT NULL DEFAULT 0,
    dropped      BIGINT NOT NULL DEFAULT 0,
    persisted    BIGINT NOT NULL DEFAULT 0,
    INDEX idx_bucket (bucket_start)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE system_setting (
    setting_key  VARCHAR(128) NOT NULL PRIMARY KEY,
    value_json   JSON NOT NULL,
    description  VARCHAR(512) NULL,
    updated_at   DATETIME(6) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
