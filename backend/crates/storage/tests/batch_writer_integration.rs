//! 使用临时 SQLite 数据库验证批量持久化。

use std::time::Duration;

use chrono::Utc;
use aegirn_app_common::DeviceId;
use aegirn_event_model::{EventType, Severity, UnifiedEvent};
use aegirn_storage::{BatchWriter, BatchWriterConfig, Database};

async fn test_db(dir: &tempfile::TempDir) -> Database {
    let db = Database::connect_sqlite(&dir.path().join("events.db"), 5_000)
        .await
        .expect("database connection");
    aegirn_storage::run_migrations(&db).await.expect("migrations");
    db
}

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

    let dir = tempfile::tempdir().unwrap();
    let db = test_db(&dir).await;

    let writer = BatchWriter::new(BatchWriterConfig::default()).unwrap();
    let pool = db.metrics(Duration::from_secs(1)).await;
    assert_eq!(pool.connected, Some(true));
    assert!(pool.pool_connections.unwrap() > 0);
    assert_eq!(pool.active_connections, None);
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
    assert_eq!(
        second.duplicates, 2,
        "duplicate write should report 2 duplicates"
    );

    let metrics = writer.metrics();
    assert_eq!(metrics.batches_succeeded, 2);
    assert_eq!(metrics.event_persisted, 2);
    assert_eq!(metrics.duplicate_rows, 2);
    assert_eq!(metrics.average_batch_size, Some(2.0));
    db.close().await;
    assert!(writer.write_batch(&db, &events).await.is_err());
    let metrics = writer.metrics();
    assert_eq!(metrics.batches_failed, 1);
    assert_eq!(metrics.event_persist_failed, 2);
    // 连接池关闭（sqlx PoolClosed）是确定性生命周期终态，不是锁竞争/瞬态错误：
    // 重试分类修复后应快速失败，不再空转 3 次重试。
    assert_eq!(metrics.event_retry, 0);
    assert_eq!(metrics.event_persisted, 2);
    assert_eq!(metrics.write_latency.unwrap().count, 3);
}

#[tokio::test]
async fn batch_writer_respects_batch_size_limit() {
    let writer = BatchWriter::new(BatchWriterConfig {
        batch_size: 2,
        ..Default::default()
    })
    .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let db = test_db(&dir).await;

    let events = vec![
        make_event(EventType::System, Severity::Info, "1"),
        make_event(EventType::System, Severity::Info, "2"),
        make_event(EventType::System, Severity::Info, "3"),
    ];
    assert!(writer.write_batch(&db, &events).await.is_err());
    db.close().await;
}
