//! M5-D：风险事件（Alert + RiskEventPayload）经既有 BatchWriter 幂等落库验证。
//!
//! 目的：证明风险事件无需新表/新持久化路径——它作为标准 Alert 事件回流
//! 既有 `security_event` 表，重复处理时靠确定性 event_id 幂等，不产生第二条。
//!
//! 硬约束：单项测试 <15 秒；真实 MySQL 通过 `AEGIRN_DATABASE_URL` 启用，
//! 未设置则 SKIP 并如实记录；不修改任何数据库结构。

use std::time::Duration;

use chrono::Utc;
use aegirn_app_common::{DeviceId, InstanceId};
use aegirn_event_model::{
    EventType, RiskEventPayload, Severity, UnifiedEvent,
};
use aegirn_storage::{BatchWriter, BatchWriterConfig, Database};

/// 风险事件 dedup_key：由 rule_id+version+源事件ID拼音+窗口桶 确定性派生。
/// 口径：同一输入（含乱序）→ 同一 key；长度受 storage 列约束（≤128、ASCII）。
/// 真实 detection 模块用 sha2 生成 64 位十六进制摘要；此处用首个稳定源 ID 的
/// UUID 作为主体（固定 36 字符）保证长度有界，足以验证落库幂等这一属性。
fn deterministic_risk_dedup_key(
    rule_id: &str,
    rule_version: &str,
    source_event_ids: &mut Vec<String>,
    window_bucket: i64,
) -> String {
    source_event_ids.sort();
    source_event_ids.dedup();
    format!(
        "m5-risk:{rule_id}:{rule_version}:{}:{window_bucket}",
        source_event_ids.first().map(String::as_str).unwrap_or("none")
    )
}

fn risk_event(
    event_id: uuid::Uuid,
    device: DeviceId,
    process: InstanceId,
    source_time: chrono::DateTime<Utc>,
    detected: chrono::DateTime<Utc>,
    source_ids: Vec<String>,
) -> UnifiedEvent {
    let payload = RiskEventPayload {
        rule_id: "net.many_unique_ips.v1".to_string(),
        rule_version: "1.0.0".to_string(),
        risk_level: "medium".to_string(),
        reason: "单进程 60s 内连接 120 个不同目标 IP（阈值 100，初始默认）".to_string(),
        confidence: 0.62,
        evidence: serde_json::json!({
            "window_secs": 60,
            "unique_ips": 120,
            "threshold": 100,
            "note": "低置信度，需人工研判"
        }),
        source_event_ids: source_ids,
        detected_at: detected,
        source_event_time: source_time,
    };
    let mut event = UnifiedEvent::new(
        device,
        EventType::Alert,
        source_time,
        "detection.engine",
        Severity::Medium,
        serde_json::to_value(&payload).expect("payload json"),
    );
    event.event_id = event_id;
    event.process_instance_id = Some(process);
    event.dedup_key = Some(format!("m5-risk:{event_id}"));
    event
}

#[tokio::test]
async fn risk_event_persists_via_existing_table_and_is_idempotent() {
    // 单项超时上限 15s（测试体本身应远小于此）。
    let Ok(url) = std::env::var("AEGIRN_DATABASE_URL") else {
        eprintln!("SKIP: AEGIRN_DATABASE_URL not set (real MySQL risk-event test)");
        return;
    };
    let db = match tokio::time::timeout(
        Duration::from_secs(10),
        Database::connect(&url, 5, Duration::from_secs(5)),
    )
    .await
    {
        Ok(Ok(db)) => db,
        Ok(Err(e)) => panic!("database connect failed: {e}"),
        Err(_) => panic!("database connect exceeded 10s"),
    };

    let device = DeviceId::new();
    let process = InstanceId::new();
    let source_time = Utc::now();
    let detected = source_time + chrono::Duration::milliseconds(50);
    let mut source_ids = vec![
        uuid::Uuid::new_v4().to_string(),
        uuid::Uuid::new_v4().to_string(),
    ];
    let bucket = source_time.timestamp() / 60;
    let dedup_key = deterministic_risk_dedup_key(
        "net.many_unique_ips.v1",
        "1.0.0",
        &mut source_ids,
        bucket,
    );
    assert!(dedup_key.len() <= 128, "dedup key within storage column limit");

    // 确定性：同样输入派生同样 dedup_key（乱序 source_ids 不影响结果）。
    let mut shuffled = vec![source_ids[1].clone(), source_ids[0].clone()];
    let dedup_key_again = deterministic_risk_dedup_key(
        "net.many_unique_ips.v1",
        "1.0.0",
        &mut shuffled,
        bucket,
    );
    assert_eq!(dedup_key, dedup_key_again, "risk dedup key must be deterministic and order-independent");

    // 落库幂等靠确定性 event_id：这里取 source_ids[0] 作为稳定的风险事件 ID。
    let event_id = uuid::Uuid::parse_str(&source_ids[0]).expect("valid source uuid");
    let mut risk = risk_event(
        event_id,
        device,
        process,
        source_time,
        detected,
        source_ids.clone(),
    );
    risk.dedup_key = Some(dedup_key);
    let events = vec![risk];
    let writer = BatchWriter::new(BatchWriterConfig::default()).expect("writer");

    let first = tokio::time::timeout(Duration::from_secs(10), writer.write_batch(&db, &events))
        .await
        .expect("first write within 10s")
        .expect("first write");
    assert_eq!(first.inserted, 1, "risk event must insert as a normal alert row");
    assert_eq!(first.duplicates, 0);

    // 重复处理同一风险事件（重复事件/重放）：不新增记录。
    let second = tokio::time::timeout(Duration::from_secs(10), writer.write_batch(&db, &events))
        .await
        .expect("second write within 10s")
        .expect("second write");
    assert_eq!(second.inserted, 0, "duplicate risk event must not insert a second row");
    assert_eq!(second.duplicates, 1);

    db.close().await;
}
