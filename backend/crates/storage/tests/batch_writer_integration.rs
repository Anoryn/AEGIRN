//! 批量持久化集成测试（需要真实 MySQL，通过 AEGIRN_DATABASE_URL 启用）。
//!
//! 未设置 AEGIRN_DATABASE_URL 时自动跳过，不影响无数据库环境的测试。
//!
//! 自清理：本文件写入的行全部以 `source = 'integration.test'` 标记，测试结束前按
//! **本次创建的 event_id** 精确删除并复核归零。历史上这里没有清理，反复运行在真实
//! 库里累积了 88 行，并导致按时间窗精确计数的其他测试长期失败。

use std::time::Duration;

use chrono::Utc;
use aegirn_app_common::DeviceId;
use aegirn_event_model::{EventType, Severity, UnifiedEvent};
use aegirn_storage::{BatchWriter, BatchWriterConfig, Database};

/// 按 event_id 精确删除本次测试写入的行，并返回剩余行数（应为 0）。
///
/// 只删除本测试创建的 ID，不用 `source` 做宽泛条件：`source` 无索引，
/// 在数百万行的表上会退化为全分区扫描。
async fn cleanup_rows(url: &str, ids: &[String]) -> i64 {
    if ids.is_empty() {
        return 0;
    }
    let pool = match sqlx::mysql::MySqlPool::connect(url).await {
        Ok(pool) => pool,
        Err(_) => return -1,
    };
    for id in ids {
        let _ = sqlx::query("DELETE FROM security_event WHERE event_id = ?")
            .bind(id)
            .execute(&pool)
            .await;
    }
    let placeholders = ids
        .iter()
        .map(|_| "?")
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "SELECT COUNT(*) FROM security_event WHERE event_id IN ({placeholders})"
    );
    let mut query = sqlx::query_scalar::<_, i64>(&sql);
    for id in ids {
        query = query.bind(id);
    }
    let left = query.fetch_one(&pool).await.unwrap_or(-1);
    pool.close().await;
    left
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
    let Ok(url) = std::env::var("AEGIRN_DATABASE_URL") else {
        eprintln!("SKIP: AEGIRN_DATABASE_URL not set");
        return;
    };

    let db = Database::connect(&url, 5, Duration::from_secs(5))
        .await
        .expect("database connection");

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

    let created: Vec<String> = events.iter().map(|e| e.event_id.to_string()).collect();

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
    assert_eq!(metrics.event_retry, 3);
    assert_eq!(metrics.event_persisted, 2);
    assert_eq!(metrics.write_latency.unwrap().count, 3);

    // 自清理：本次创建的行必须全部删除，且只删除自己创建的行
    let left = cleanup_rows(&url, &created).await;
    assert_eq!(left, 0, "integration test rows must be removed");
}

#[tokio::test]
async fn batch_writer_respects_batch_size_limit() {
    let writer = BatchWriter::new(BatchWriterConfig {
        batch_size: 2,
        ..Default::default()
    })
    .unwrap();

    let Ok(url) = std::env::var("AEGIRN_DATABASE_URL") else {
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
