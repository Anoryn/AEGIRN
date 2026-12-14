//! 信任名单端到端：幂等新增、按路径/哈希抑制、删除后恢复告警。

use chrono::Utc;
use serde_json::json;
use uuid::Uuid;

use aegirn_app_common::DeviceId;
use aegirn_event_model::{EventType, RiskEventPayload, Severity, UnifiedEvent};
use aegirn_storage::batch_writer::{BatchWriter, BatchWriterConfig};
use aegirn_storage::repositories::TrustRepository;
use aegirn_storage::trust::TrustKind;
use aegirn_storage::{run_migrations, Database};

fn alert(evidence: serde_json::Value) -> UnifiedEvent {
    let payload = RiskEventPayload {
        rule_id: "detect.malicious_file_drop".to_string(),
        rule_version: "1.0.0".to_string(),
        risk_level: "critical".to_string(),
        reason: "test drop".to_string(),
        confidence: 0.95,
        evidence,
        source_event_ids: vec![Uuid::new_v4().to_string()],
        detected_at: Utc::now(),
        source_event_time: Utc::now(),
    };
    let mut event = UnifiedEvent::alert(
        DeviceId::new(),
        Utc::now(),
        serde_json::to_value(&payload).expect("payload json"),
        Severity::Critical,
        None,
    );
    event.event_id = Uuid::new_v4();
    event.event_time = Utc::now();
    event
}

async fn alert_count(db: &Database) -> i64 {
    let pool = db.sqlite_pool().expect("sqlite pool");
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM security_event WHERE event_type = 'alert'")
        .fetch_one(pool)
        .await
        .expect("count alerts")
}

#[tokio::test(flavor = "multi_thread")]
async fn trust_entries_are_idempotent_and_suppress_alerts() {
    let dir = tempfile::tempdir().expect("temp dir");
    let db = Database::connect_sqlite(&dir.path().join("var").join("aegirn.db"), 5_000)
        .await
        .expect("connect sqlite");
    run_migrations(&db).await.expect("migrations");

    let path = "C:\\Users\\Public\\trojan.exe";
    let hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    // 重复添加（含大小写差异）保持幂等：只有一条记录，且返回同一 id。
    let first = TrustRepository::add(&db, TrustKind::ProcessPath, path, Some("fp"), None)
        .await
        .expect("add trust");
    let second = TrustRepository::add(
        &db,
        TrustKind::ProcessPath,
        "c:/users/public/TROJAN.exe",
        Some("dup"),
        None,
    )
    .await
    .expect("add duplicate");
    assert_eq!(first.id, second.id);
    assert_eq!(TrustRepository::list(&db).await.expect("list").len(), 1);

    let writer = BatchWriter::new(BatchWriterConfig::default()).expect("writer");
    let dropped = writer
        .write_batch(&db, &[alert(json!({"path": path, "sha256": hash}))])
        .await
        .expect("write suppressed alert");
    assert_eq!(dropped.suppressed_by_trust, 1);
    assert_eq!(alert_count(&db).await, 0, "trusted path must not persist");

    // 删除路径信任后同一路径的告警恢复。
    assert!(TrustRepository::delete_by_id(&db, first.id)
        .await
        .expect("delete trust"));
    let kept = writer
        .write_batch(&db, &[alert(json!({"path": path, "sha256": hash}))])
        .await
        .expect("write restored alert");
    assert_eq!(kept.suppressed_by_trust, 0);
    assert_eq!(kept.inserted, 1);
    assert_eq!(alert_count(&db).await, 1, "alert resumes after delete");

    // 哈希信任独立生效：大小写不同的 sha256 视为同一条，命中后抑制。
    let hash_entry = TrustRepository::add(&db, TrustKind::Sha256, &hash.to_uppercase(), None, None)
        .await
        .expect("add sha trust");
    assert_eq!(hash_entry.value, hash);
    let suppressed = writer
        .write_batch(&db, &[alert(json!({"file_path": path, "sha256": hash}))])
        .await
        .expect("write hash-trusted alert");
    assert_eq!(suppressed.suppressed_by_trust, 1);
    assert_eq!(alert_count(&db).await, 1);

    // 按 kind + value 删除同样生效。
    assert!(TrustRepository::delete_by_value(&db, TrustKind::Sha256, hash)
        .await
        .expect("delete by value"));
    assert_eq!(TrustRepository::list(&db).await.expect("list").len(), 0);
    let restored = writer
        .write_batch(&db, &[alert(json!({"file_path": path, "sha256": hash}))])
        .await
        .expect("write restored hash alert");
    assert_eq!(restored.inserted, 1);
    assert_eq!(alert_count(&db).await, 2);

    // 非告警事件不受信任名单影响。
    let normal = UnifiedEvent::new(
        DeviceId::new(),
        EventType::Process,
        Utc::now(),
        "test",
        Severity::Info,
        json!({"action": "start", "image_path": path}),
    );
    TrustRepository::add(&db, TrustKind::ProcessPath, path, None, None)
        .await
        .expect("re-add trust");
    let normal_result = writer
        .write_batch(&db, &[normal])
        .await
        .expect("write normal event");
    assert_eq!(normal_result.inserted, 1);
    assert_eq!(normal_result.suppressed_by_trust, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn rule_scoped_trust_only_suppresses_that_rule() {
    let dir = tempfile::tempdir().expect("temp dir");
    let db = Database::connect_sqlite(&dir.path().join("var").join("aegirn.db"), 5_000)
        .await
        .expect("connect sqlite");
    run_migrations(&db).await.expect("migrations");

    let path = "C:\\Tools\\agent.exe";
    TrustRepository::add(
        &db,
        TrustKind::ProcessPath,
        path,
        Some("other rule only"),
        Some("some.other.rule"),
    )
    .await
    .expect("add scoped trust");

    let writer = BatchWriter::new(BatchWriterConfig::default()).expect("writer");
    let result = writer
        .write_batch(&db, &[alert(json!({"path": path}))])
        .await
        .expect("write alert");
    assert_eq!(result.suppressed_by_trust, 0);
    assert_eq!(result.inserted, 1, "different rule must still alert");
}

/// 持久化告警（`detect.persistence_registry_run`）的证据形状：
/// 带 `image_path` / `process_name` / 注册表键值。这里验证写入前抑制确实生效。
fn persistence_alert() -> UnifiedEvent {
    let payload = RiskEventPayload {
        rule_id: "detect.persistence_registry_run".to_string(),
        rule_version: "1.0.0".to_string(),
        risk_level: "high".to_string(),
        reason: "检测到自启动注册表写入：HKCU\\...\\Run → Updater".to_string(),
        confidence: 0.9,
        evidence: json!({
            "kind": "detect.persistence_registry_run",
            "pid": 4242,
            "process_name": "evil.exe",
            "image_path": "C:\\Users\\Public\\evil.exe",
            "registry_key_path": "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "registry_value_name": "Updater",
            "registry_value_data": "C:\\Users\\Public\\evil.exe",
        }),
        source_event_ids: Vec::new(),
        detected_at: Utc::now(),
        source_event_time: Utc::now(),
    };
    let mut event = UnifiedEvent::alert(
        DeviceId::new(),
        Utc::now(),
        serde_json::to_value(&payload).expect("payload json"),
        Severity::High,
        None,
    );
    event.event_id = Uuid::new_v4();
    event.event_time = Utc::now();
    event
}

#[tokio::test(flavor = "multi_thread")]
async fn persistence_alerts_are_suppressed_by_process_trust() {
    let dir = tempfile::tempdir().expect("temp dir");
    let db = Database::connect_sqlite(&dir.path().join("var").join("aegirn.db"), 5_000)
        .await
        .expect("connect sqlite");
    run_migrations(&db).await.expect("migrations");

    let writer = BatchWriter::new(BatchWriterConfig::default()).expect("writer");
    let baseline = writer
        .write_batch(&db, &[persistence_alert()])
        .await
        .expect("write baseline alert");
    assert_eq!(baseline.suppressed_by_trust, 0);
    assert_eq!(baseline.inserted, 1);

    // 1) 进程路径信任：同一告警在落库前被抑制。
    TrustRepository::add(
        &db,
        TrustKind::ProcessPath,
        "C:\\Users\\Public\\evil.exe",
        Some("persistence self-test"),
        Some("detect.persistence_registry_run"),
    )
    .await
    .expect("add process path trust");
    let suppressed = writer
        .write_batch(&db, &[persistence_alert()])
        .await
        .expect("write suppressed persistence alert");
    assert_eq!(suppressed.suppressed_by_trust, 1);
    assert_eq!(suppressed.inserted, 0);
    assert_eq!(alert_count(&db).await, 1, "trusted writer must not create new alert");

    // 2) 进程名信任（大小写不敏感）：删除路径信任后按名称同样抑制。
    assert!(TrustRepository::delete_by_value(
        &db,
        TrustKind::ProcessPath,
        "C:\\Users\\Public\\evil.exe"
    )
    .await
    .expect("delete path trust"));
    TrustRepository::add(
        &db,
        TrustKind::ProcessName,
        "EVIL.EXE",
        None,
        Some("detect.persistence_registry_run"),
    )
    .await
    .expect("add process name trust");
    let by_name = writer
        .write_batch(&db, &[persistence_alert()])
        .await
        .expect("write name-trusted alert");
    assert_eq!(by_name.suppressed_by_trust, 1);
    assert_eq!(alert_count(&db).await, 1);

    // 3) 删除信任后恢复告警。
    assert!(TrustRepository::delete_by_value(&db, TrustKind::ProcessName, "EVIL.EXE")
        .await
        .expect("delete name trust"));
    let restored = writer
        .write_batch(&db, &[persistence_alert()])
        .await
        .expect("write restored alert");
    assert_eq!(restored.suppressed_by_trust, 0);
    assert_eq!(restored.inserted, 1);
    assert_eq!(alert_count(&db).await, 2);
}
