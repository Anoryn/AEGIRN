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
