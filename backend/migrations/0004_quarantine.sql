-- 0004: 文件隔离区记录（MySQL 8.4 / InnoDB）。
-- 逻辑 ID 使用 CHAR(36) UUID；不设置外键，保持现有表设计约束。

CREATE TABLE quarantine_record (
    id               CHAR(36) CHARACTER SET ascii NOT NULL PRIMARY KEY,
    original_path    VARCHAR(2048) NOT NULL,
    quarantine_path  VARCHAR(2048) NOT NULL,
    sha256           CHAR(64) CHARACTER SET ascii NOT NULL,
    file_size        BIGINT NOT NULL,
    rule_id          VARCHAR(128) NULL,
    created_at       DATETIME(6) NOT NULL,
    status           VARCHAR(16) NOT NULL DEFAULT 'quarantined',
    INDEX idx_quarantine_status_time (status, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
