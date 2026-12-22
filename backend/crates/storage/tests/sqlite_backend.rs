//! SQLite 默认后端端到端验证（不使用本机 MySQL）。
//!
//! 覆盖：临时文件建库与迁移、PRAGMA、批量事件写入、事件/告警查询、容量统计。

use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use serde_json::json;
use aegirn_app_common::DeviceId;
use aegirn_event_model::{EventType, RiskEventPayload, Severity, UnifiedEvent};
use aegirn_storage::repositories::{EventOrder, EventWindow, FileEventFilter, RiskEventFilter, RiskEventRepository};
use aegirn_storage::{run_migrations, BatchWriter, BatchWriterConfig, Database};


#[tokio::test(flavor = "multi_thread")]
async fn sqlite_backend_end_to_end_without_mysql() {
    let dir = tempfile::tempdir().expect("temp dir");
    // 可选：把验证事件写入正在运行的控制台实例数据库，以便同时检验 API 查询。
    let path = std::env::var_os("AEGIRN_SQLITE_VERIFY_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| dir.path().join("var").join("aegirn.db"));
    let db = Database::connect_sqlite(&path, 5_000)
        .await
        .expect("connect sqlite");
    run_migrations(&db).await.expect("migrations");

    // 生产 PRAGMA 生效。
    let journal: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(db.sqlite_pool().unwrap())
        .await
        .expect("journal_mode");
    assert_eq!(journal.to_ascii_lowercase(), "wal");
    let foreign_keys: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(db.sqlite_pool().unwrap())
        .await
        .expect("foreign_keys");
    assert_eq!(foreign_keys, 1);
    let tables: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
    )
    .fetch_one(db.sqlite_pool().unwrap())
    .await
    .expect("table count");
    assert!(tables >= 11, "expected migrated tables, got {tables}");

    let device = DeviceId::new();
    let now = Utc::now();
    let mut normal = UnifiedEvent::new(
        device,
        EventType::File,
        now - ChronoDuration::seconds(2),
        "test.collector",
        Severity::Low,
        json!({ "operation": "write", "path": "C:\\Temp\\aegirn.txt" }),
    );
    normal.dedup_key = Some("sqlite-verify-file".to_string());
    let alert_payload = RiskEventPayload {
        rule_id: "sqlite.verify.rule".to_string(),
        rule_version: "1.0.0".to_string(),
        risk_level: "high".to_string(),
        reason: "SQLite verification alert".to_string(),
        confidence: 0.95,
        evidence: json!({"window_secs": 60, "note": "verification"}),
        source_event_ids: vec![normal.event_id.to_string()],
        detected_at: now,
        source_event_time: normal.event_time,
    };
    let mut alert = UnifiedEvent::new(
        device,
        EventType::Alert,
        now - ChronoDuration::seconds(1),
        "test.detection",
        Severity::High,
        serde_json::to_value(&alert_payload).expect("risk payload json"),
    );
    alert.dedup_key = Some("sqlite-verify-alert".to_string());

    let writer = BatchWriter::new(BatchWriterConfig::default()).expect("batch writer");
    let first = writer
        .write_batch(&db, &[normal.clone(), alert.clone()])
        .await
        .expect("write batch");
    assert_eq!(first.inserted, 2);
    let replay = writer
        .write_batch(&db, &[normal.clone(), alert.clone()])
        .await
        .expect("replay batch");
    assert_eq!(replay.inserted, 0);
    assert_eq!(replay.duplicates, 2);

    let rows = aegirn_storage::repositories::EventRepository::page(
        &db,
        &EventWindow {
            start: now - ChronoDuration::minutes(5),
            end: now + ChronoDuration::minutes(5),
            event_type: None,
            severity: None,
            device_id: None,
            process_instance_id: None,
            event_id: None,
            payload_pid: None,
            process_action: None,
            file: FileEventFilter::default(),
            order: EventOrder::Desc,
            limit: 50,
            after: None,
        },
    )
    .await
    .expect("event query");
    assert_eq!(rows.len(), 2, "event page should return both events");

    let alerts = RiskEventRepository::page(
        &db,
        &RiskEventFilter {
            start: now - ChronoDuration::minutes(5),
            end: now + ChronoDuration::minutes(5),
            rule_id: None,
            severity: None,
            process_instance_id: None,
            ip: None,
            domain: None,
            order: EventOrder::Desc,
            limit: 20,
            after: None,
        },
    )
    .await
    .expect("risk event query");
    assert_eq!(alerts.len(), 1, "risk event page should return the alert");

    let size = db.schema_size().await.expect("schema size");
    assert!(size.total_bytes > 0, "sqlite capacity statistics must be usable");
    assert!(path.is_file());

    db.close().await;
    tokio::time::timeout(Duration::from_secs(1), async {}).await.unwrap();
}

/// 0009 迁移幂等重跑与冲突处理：迁移版本表全量记录、重复执行不得重置或
/// 回退 evidence_pin_allocator 分配器（R3-12）。
#[tokio::test(flavor = "multi_thread")]
async fn migrations_rerun_is_idempotent_and_preserves_pin_allocator() {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("var").join("rerun.db");
    let db = Database::connect_sqlite(&path, 5_000)
        .await
        .expect("connect sqlite");
    run_migrations(&db).await.expect("first migration run");
    let pool = db.sqlite_pool().unwrap();

    let applied: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE success = 1")
        .fetch_one(pool)
        .await
        .expect("migration version count");
    assert_eq!(
        applied, 11,
        "all embedded migrations (0001..0011) must be recorded as applied"
    );

    // 写入一条告警证据，使高水位前进到 1（next=2）。
    let evidence = uuid::Uuid::new_v4().to_string();
    let alert = UnifiedEvent::new(
        DeviceId::new(),
        EventType::Alert,
        Utc::now(),
        "r3-12.migration-rerun",
        Severity::Medium,
        json!({ "source_event_ids": [evidence] }),
    );
    let writer = BatchWriter::new(BatchWriterConfig::default()).expect("batch writer");
    writer.write_batch(&db, &[alert]).await.expect("write alert");
    let before: (i64, i64) = sqlx::query_as(
        "SELECT next_pin_id, high_water_pin_id FROM evidence_pin_allocator WHERE singleton = 1",
    )
    .fetch_one(pool)
    .await
    .expect("allocator state");
    assert_eq!(before, (2, 1), "allocator must advance to max used pin_id + 1");

    // 幂等重跑：INSERT OR IGNORE 不得重置分配器行，防御 UPDATE 不得回退高水位。
    run_migrations(&db).await.expect("second migration run");
    let after: (i64, i64) = sqlx::query_as(
        "SELECT next_pin_id, high_water_pin_id FROM evidence_pin_allocator WHERE singleton = 1",
    )
    .fetch_one(pool)
    .await
    .expect("allocator state after rerun");
    assert_eq!(after, before, "migration re-run must not reset or rewind the allocator");
    let allocator_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM evidence_pin_allocator")
            .fetch_one(pool)
            .await
            .expect("allocator row count");
    assert_eq!(allocator_rows, 1, "INSERT OR IGNORE must keep the singleton row unique");
    db.close().await;
}

/// 高水位落后（手工恢复/旧代码写入）后重新打开数据库：建库连接的防御性推进
/// 必须把分配器推到已用最大值之后，且后续分配不得撞主键（R3-12 reverse rebuild）。
#[tokio::test(flavor = "multi_thread")]
async fn allocator_high_water_advances_on_reconnect_after_manual_recovery() {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("var").join("advance.db");
    let db = Database::connect_sqlite(&path, 5_000)
        .await
        .expect("connect sqlite");
    run_migrations(&db).await.expect("migrations");
    let pool = db.sqlite_pool().unwrap();

    // 模拟旧代码回退写入/手工恢复：字典里出现 pin_id=7，分配器仍停在 1。
    sqlx::query("INSERT INTO evidence_id_map(pin_id, evidence_id) VALUES (7, 'manual-recovery')")
        .execute(pool)
        .await
        .expect("manual recovery insert");
    sqlx::query(
        "UPDATE evidence_pin_allocator SET next_pin_id = 2, high_water_pin_id = 1, exhausted = 0 \
         WHERE singleton = 1",
    )
    .execute(pool)
    .await
    .expect("rewind allocator");
    db.close().await;

    // 重新打开（不重跑迁移）：连接期防御推进必须覆盖该场景。
    let db = Database::connect_sqlite(&path, 5_000)
        .await
        .expect("reconnect sqlite");
    let pool = db.sqlite_pool().unwrap();
    let (next, high_water): (i64, i64) = sqlx::query_as(
        "SELECT next_pin_id, high_water_pin_id FROM evidence_pin_allocator WHERE singleton = 1",
    )
    .fetch_one(pool)
    .await
    .expect("allocator state after reconnect");
    assert_eq!(
        (next, high_water),
        (8, 7),
        "reconnect must advance the allocator past used pin ids"
    );

    // 推进后的首次分配不得撞既有主键。
    let evidence = uuid::Uuid::new_v4().to_string();
    let alert = UnifiedEvent::new(
        DeviceId::new(),
        EventType::Alert,
        Utc::now(),
        "r3-12.allocator-advance",
        Severity::High,
        json!({ "source_event_ids": [evidence] }),
    );
    let writer = BatchWriter::new(BatchWriterConfig::default()).expect("batch writer");
    writer.write_batch(&db, &[alert]).await.expect("write after advance");
    let pin: i64 = sqlx::query_scalar("SELECT pin_id FROM evidence_id_map WHERE evidence_id = ?")
        .bind(&evidence)
        .fetch_one(pool)
        .await
        .expect("allocated pin");
    assert_eq!(pin, 8, "first allocation after advance must not collide");
    db.close().await;
}

/// 失败回滚语义：迁移/写入依赖的同事务回滚（含 DDL）在 SQLite 后端真实生效，
/// 失败路径不留半成品结构或脏数据（R3-12）。
#[tokio::test(flavor = "multi_thread")]
async fn failed_transaction_rolls_back_schema_and_data() {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("var").join("rollback.db");
    let db = Database::connect_sqlite(&path, 5_000)
        .await
        .expect("connect sqlite");
    run_migrations(&db).await.expect("migrations");
    let pool = db.sqlite_pool().unwrap();
    let allocator_before: i64 =
        sqlx::query_scalar("SELECT next_pin_id FROM evidence_pin_allocator WHERE singleton = 1")
            .fetch_one(pool)
            .await
            .expect("allocator before");

    // SQLite 支持事务性 DDL：建表 + 改数据后触发约束错误并回滚。
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.expect("begin");
    sqlx::query("CREATE TABLE rollback_probe (id INTEGER PRIMARY KEY)")
        .execute(&mut *tx)
        .await
        .expect("create probe table");
    sqlx::query("UPDATE evidence_pin_allocator SET next_pin_id = 999 WHERE singleton = 1")
        .execute(&mut *tx)
        .await
        .expect("bump allocator");
    let conflict = sqlx::query("INSERT INTO rollback_probe (id) VALUES (1), (1)")
        .execute(&mut *tx)
        .await;
    assert!(conflict.is_err(), "constraint violation must surface inside the transaction");
    tx.rollback().await.expect("rollback");

    let probe_tables: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'rollback_probe'",
    )
    .fetch_one(pool)
    .await
    .expect("probe table count");
    assert_eq!(probe_tables, 0, "DDL must roll back with the transaction");
    let allocator_after: i64 =
        sqlx::query_scalar("SELECT next_pin_id FROM evidence_pin_allocator WHERE singleton = 1")
            .fetch_one(pool)
            .await
            .expect("allocator after");
    assert_eq!(
        allocator_after, allocator_before,
        "uncommitted data changes must roll back"
    );
    db.close().await;
}
