//! 批量持久化集成测试（需要真实 MySQL，通过 USP_DATABASE_URL 启用）。
//!
//! 未设置 USP_DATABASE_URL 时自动跳过，不影响无数据库环境的测试。

use std::time::Duration;

use chrono::Utc;
use usp_app_common::DeviceId;
use usp_event_model::{EventType, Severity, UnifiedEvent};
use usp_storage::{BatchWriter, BatchWriterConfig, Database};

fn make_event(event_type: EventType, severity: Severity, label: &str) -> UnifiedEvent {
    UnifiedEvent::new(
        DeviceId::new(),
        event_type,
        Utc::now(),
        "integration.test",
        severity,
        serde_json::json!({"label": label}),
    )
}

#[tokio::test]
async fn batch_insert_is_idempotent() {
    let Ok(url) = std::env::var("USP_DATABASE_URL") else {
        eprintln!("SKIP: USP_DATABASE_URL not set");
        return;
    };

    let db = Database::connect(&url, 5, Duration::from_secs(5))
        .await
        .expect("database connection");

    let writer = BatchWriter::new(BatchWriterConfig::default()).unwrap();
    let events = vec![
        make_event(EventType::System, Severity::Info, "idempotent-a"),
        make_event(EventType::System, Severity::Low, "idempotent-b"),
    ];

    // 第一次写入：全部新增
    let first = writer
        .write_batch(&db, &events)
        .await
        .expect("first batch write");
    assert_eq!(first.inserted, 2, "first write should insert 2 rows");
    assert_eq!(first.duplicates, 0);

    // 第二次写入相同 event_id：应被幂等跳过
    let second = writer
        .write_batch(&db, &events)
        .await
        .expect("second batch write");
    assert_eq!(second.inserted, 0, "duplicate write should insert 0 rows");
    assert_eq!(second.duplicates, 2, "duplicate write should report 2 duplicates");

    db.close().await;
}

#[tokio::test]
async fn batch_writer_respects_batch_size_limit() {
    let writer = BatchWriter::new(BatchWriterConfig {
        batch_size: 2,
        ..Default::default()
    })
    .unwrap();

    let Ok(url) = std::env::var("USP_DATABASE_URL") else {
        return;
    };
    let db = Database::connect(&url, 5, Duration::from_secs(5))
        .await
        .expect("database connection");

    let events = vec![
        make_event(EventType::System, Severity::Info, "1"),
        make_event(EventType::System, Severity::Info, "2"),
        make_event(EventType::System, Severity::Info, "3"),
    ];
    assert!(writer.write_batch(&db, &events).await.is_err());
    db.close().await;
}
