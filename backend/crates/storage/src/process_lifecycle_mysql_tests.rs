//! P0 进程生命周期持久化的真实 MySQL 集成测试。
//!
//! 仅使用本测试生成的 instance_id 与 dedup_key 标记夹具，结束时按标记清理。
//! 未设置 AEGIRN_DATABASE_URL 时跳过（不伪装通过）。

use chrono::{TimeDelta, Utc};
use serde_json::json;
use aegirn_app_common::{DeviceId, InstanceId};
use aegirn_event_model::{EventType, ProcessAction, ProcessPayload, Severity, UnifiedEvent};
use uuid::Uuid;

use crate::batch_writer::{BatchWriter, BatchWriterConfig};
use crate::database::Database;
use crate::repositories::ProcessRepository;

const MARKER: &str = "p0.lifecycle.test";

/// MySQL DATETIME(6) 只保存微秒，测试期望统一截断到微秒。
fn micros(value: chrono::DateTime<Utc>) -> chrono::DateTime<Utc> {
    chrono::DateTime::from_timestamp(value.timestamp(), value.timestamp_subsec_micros() * 1_000)
        .unwrap()
}

async fn connect() -> Option<Database> {
    let url = std::env::var("AEGIRN_DATABASE_URL").ok()?;
    if url.trim().is_empty() {
        return None;
    }
    let db = Database::connect(&url, 4, std::time::Duration::from_secs(5))
        .await
        .expect("p0 test db connect");
    crate::test_support::ensure_schema(&db).await;
    Some(db)
}

fn process_event(
    device: DeviceId,
    instance: InstanceId,
    action: ProcessAction,
    pid: u32,
    at: chrono::DateTime<Utc>,
    _created: chrono::DateTime<Utc>,
) -> UnifiedEvent {
    let exit_status = matches!(action, ProcessAction::Exit).then_some(0);
    let payload = ProcessPayload {
        action,
        pid,
        parent_pid: None,
        image_path: "C:\\Windows\\System32\\p0-test.exe".to_string(),
        command_line: None,
        user_name: None,
        signature_status: 0,
        signer: None,
        sha256: None,
        process_name: Some("p0-test.exe".to_string()),
        user_sid: None,
        session_id: None,
        exit_status,
        completeness: vec![],
        collector: None,
    };
    let mut event = UnifiedEvent::new(
        device,
        EventType::Process,
        at,
        "p0-test",
        Severity::Info,
        json!(payload),
    );
    event.process_instance_id = Some(instance);
    event.dedup_key = Some(format!("{MARKER}:{}", instance.as_uuid()));
    event
}

async fn cleanup(db: &Database, ids: &[Uuid]) {
    if !ids.is_empty() {
        let placeholders = vec!["?"; ids.len()].join(",");
        let sql = format!("DELETE FROM process_instance WHERE instance_id IN ({placeholders})");
        let mut query = sqlx::query(&sql);
        for id in ids {
            query = query.bind(id.to_string());
        }
        query.execute(db.pool()).await.expect("fixture cleanup");
    }
    sqlx::query("DELETE FROM security_event WHERE dedup_key LIKE ?")
        .bind(format!("{MARKER}:%"))
        .execute(db.pool())
        .await
        .expect("event fixture cleanup");
}

#[tokio::test]
async fn mark_exit_uses_instance_id_and_is_idempotent() {
    let Some(db) = connect().await else {
        eprintln!("skipped: AEGIRN_DATABASE_URL not set");
        return;
    };
    let device = DeviceId::new();
    let created = micros(Utc::now() - TimeDelta::minutes(10));
    let first = InstanceId::new();
    let second = InstanceId::new(); // 同 PID 的第二个实例（PID 复用）
    let ids = vec![first.as_uuid(), second.as_uuid()];
    cleanup(&db, &ids).await;

    for instance in [first, second] {
        ProcessRepository::upsert(
            &db,
            instance,
            device.as_uuid(),
            4242,
            None,
            None,
            "p0-test.exe",
            Some("C:\\Windows\\System32\\p0-test.exe"),
            created,
        )
        .await
        .expect("upsert start");
    }

    let exit_at = created + TimeDelta::seconds(30);
    assert_eq!(
        ProcessRepository::mark_exit(&db, first, exit_at)
            .await
            .unwrap(),
        1,
        "first instance marked"
    );
    assert_eq!(
        ProcessRepository::mark_exit(&db, first, exit_at + TimeDelta::seconds(5))
            .await
            .unwrap(),
        0,
        "duplicate/late exit must not overwrite"
    );
    assert_eq!(
        ProcessRepository::mark_exit(&db, second, created - TimeDelta::seconds(1))
            .await
            .unwrap(),
        0,
        "time-inverted exit must be rejected"
    );

    let a = ProcessRepository::get(&db, first).await.unwrap().unwrap();
    let b = ProcessRepository::get(&db, second).await.unwrap().unwrap();
    assert_eq!(a.exit_time, Some(exit_at));
    assert!(b.exit_time.is_none(), "PID reuse must not leak exit status");
    assert_eq!(a.pid, b.pid, "fixture intentionally shares PID");

    cleanup(&db, &ids).await;
    db.close().await;
}

#[tokio::test]
async fn batch_writer_persists_pid_reuse_lifecycle() {
    let Some(db) = connect().await else {
        eprintln!("skipped: AEGIRN_DATABASE_URL not set");
        return;
    };
    let device = DeviceId::new();
    let writer = BatchWriter::new(BatchWriterConfig::default()).unwrap();
    let first = InstanceId::new();
    let second = InstanceId::new();
    let ids = vec![first.as_uuid(), second.as_uuid()];
    cleanup(&db, &ids).await;

    let base = micros(Utc::now() - TimeDelta::minutes(5));
    let first_start = base;
    let first_exit = base + TimeDelta::seconds(20);
    let second_start = base + TimeDelta::seconds(40); // 同 PID 的新实例
    let second_exit = base + TimeDelta::seconds(55);

    let events = vec![
        process_event(
            device,
            first,
            ProcessAction::Start,
            777,
            first_start,
            first_start,
        ),
        process_event(
            device,
            first,
            ProcessAction::Exit,
            777,
            first_exit,
            first_start,
        ),
        process_event(
            device,
            second,
            ProcessAction::Start,
            777,
            second_start,
            second_start,
        ),
        process_event(
            device,
            second,
            ProcessAction::Exit,
            777,
            second_exit,
            second_start,
        ),
    ];
    writer
        .write_batch(&db, &events)
        .await
        .expect("process batch");
    // 重放同一批：幂等，不应产生额外实例或改变退出时间。
    writer
        .write_batch(&db, &events)
        .await
        .expect("replayed batch");

    let a = ProcessRepository::get(&db, first).await.unwrap().unwrap();
    let b = ProcessRepository::get(&db, second).await.unwrap().unwrap();
    assert_eq!(a.pid, 777);
    assert_eq!(b.pid, 777);
    assert_ne!(a.instance_id, b.instance_id);
    assert_eq!(a.create_time, first_start);
    assert_eq!(b.create_time, second_start);
    assert_eq!(a.exit_time, Some(first_exit));
    assert_eq!(b.exit_time, Some(second_exit));

    let (n,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM process_instance WHERE instance_id IN (?, ?)")
            .bind(first.as_uuid().to_string())
            .bind(second.as_uuid().to_string())
            .fetch_one(db.pool())
            .await
            .unwrap();
    assert_eq!(n, 2, "replay must not create duplicate instances");

    cleanup(&db, &ids).await;
    db.close().await;
}
