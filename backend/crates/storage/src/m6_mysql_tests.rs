//! M6 关联仓储的真实 MySQL 集成测试。
//!
//! 目的：验证**实际 SQL**（UNION ALL + 排序、JSON_CONTAINS/JSON_QUOTE、
//! `idx_process` / `idx_type_time` 命中、`AS CHAR CHARACTER SET utf8mb4` 与
//! `AS SIGNED` 解码）在真实 MySQL 8.4 上成立 —— 这些都无法靠纯单元测试证明。
//!
//! 所有写入行的 `dedup_key` 以 `m6:` 前缀标记，测试结束前按该前缀删除并复核归零。
//! 选择 `dedup_key` 而非 `source` 作为清理标记：`source` 无索引，删除会全分区扫描
//! （4.5M 行实测 >20 秒），而 `idx_dedup` 可用前缀范围扫描。
//! 未设置 `AEGIRN_DATABASE_URL` 时跳过（不伪装通过）。
//!
//! 位于 crate 内部而非 `tests/`：清理需要访问连接池，而 `Database::pool()` 是
//! crate 私有。为不新增任意 SQL 执行的公共 API，本测试以 `#[cfg(test)]` 模块存在。

use std::time::Duration;

use crate::batch_writer::{BatchWriter, BatchWriterConfig};
use crate::database::Database;
use crate::repositories::{
    alert_timeline, alerts_referencing, dns_events_for_correlation, domain_timeline, event_facts,
    instance_timeline, instances_with_pid, ip_timeline, network_events_for_correlation,
    process_facts, process_facts_many, CorrDnsFilter, CorrNetworkFilter, CorrPage,
};
use chrono::{DateTime, TimeDelta, Utc};
use aegirn_app_common::DeviceId;
use aegirn_event_model::{EventType, Severity, UnifiedEvent};

const MARKER: &str = "m6.correlation.test";

fn aligned_now() -> DateTime<Utc> {
    let now = Utc::now();
    now - TimeDelta::microseconds(now.timestamp_subsec_micros() as i64 % 1_000_000)
}

fn event(
    device: DeviceId,
    event_type: EventType,
    time: DateTime<Utc>,
    severity: Severity,
    payload: serde_json::Value,
) -> UnifiedEvent {
    let mut event = UnifiedEvent::new(device, event_type, time, MARKER, severity, payload);
    // 唯一去重键，避免 INSERT IGNORE 被历史行吞掉
    event.dedup_key = Some(format!("m6:{}", event.event_id));
    event
}

struct Seeded {
    device: DeviceId,
    parent: uuid::Uuid,
    child: uuid::Uuid,
    child_start_event: uuid::Uuid,
    network_event: uuid::Uuid,
    dns_event: uuid::Uuid,
    dns_tail_event: uuid::Uuid,
    alert_event: uuid::Uuid,
    all_event_ids: Vec<uuid::Uuid>,
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
}

async fn seed(db: &Database) -> Seeded {
    let device = DeviceId::new();
    let parent_instance = uuid::Uuid::new_v4();
    let child_instance = uuid::Uuid::new_v4();
    let now = aligned_now();
    let base = now - TimeDelta::hours(1);

    let parent_start = event(
        device,
        EventType::Process,
        base,
        Severity::Info,
        serde_json::json!({
            "action": "start", "pid": 9001, "parent_pid": 4,
            "image_path": "C:\\Windows\\explorer.exe", "process_name": "explorer.exe",
            "command_line": null, "user_name": "SYSTEM", "signature_status": 1,
            "signer": null, "sha256": null, "completeness": []
        }),
    );
    let mut parent_start = parent_start;
    parent_start.process_instance_id = Some(aegirn_app_common::InstanceId::from(parent_instance));

    let mut child_start = event(
        device,
        EventType::Process,
        base + TimeDelta::minutes(2),
        Severity::Info,
        serde_json::json!({
            "action": "start", "pid": 9002, "parent_pid": 9001,
            "image_path": "C:\\Windows\\notepad.exe", "process_name": "notepad.exe",
            "command_line": null, "user_name": "SYSTEM", "signature_status": 1,
            "signer": null, "sha256": null, "completeness": []
        }),
    );
    child_start.process_instance_id = Some(aegirn_app_common::InstanceId::from(child_instance));
    let child_start_event = child_start.event_id;

    // 子进程无退出事件：用于验证 MissingExit 而不是"仍在运行"
    let mut parent_exit = event(
        device,
        EventType::Process,
        base + TimeDelta::minutes(10),
        Severity::Info,
        serde_json::json!({
            "action": "exit", "pid": 9001, "parent_pid": null,
            "image_path": "", "process_name": "explorer.exe",
            "command_line": null, "user_name": "SYSTEM", "signature_status": 1,
            "signer": null, "sha256": null, "exit_status": 0,
            "completeness": ["image_path"]
        }),
    );
    parent_exit.process_instance_id = Some(aegirn_app_common::InstanceId::from(parent_instance));

    // 网络事件：携带 PID 与 conn_id，但**故意不设实例标识**（与真实数据一致）
    let mut network = event(
        device,
        EventType::Network,
        base + TimeDelta::minutes(3),
        Severity::Medium,
        serde_json::json!({
            "protocol": "tcp", "local_addr": "10.0.0.5", "local_port": 51000,
            "remote_addr": "203.0.113.7", "remote_port": 443,
            "direction": "outbound", "bytes_sent": 0, "bytes_recv": 0,
            "state": "connect", "completeness": [], "pid": 9002,
            "collector": {
                "provider": "Microsoft-Windows-Kernel-Network", "event_id": 12,
                "event_version": 0, "conn_id": "0x1234", "attribution": "unmatched"
            }
        }),
    );
    network.process_instance_id = None;
    let network_event = network.event_id;

    let mut dns = event(
        device,
        EventType::Dns,
        base + TimeDelta::minutes(2) + TimeDelta::seconds(10),
        Severity::Info,
        serde_json::json!({
            "query_name": "Example.COM.", "query_type": "A",
            "answer_ips": ["203.0.113.7", "203.0.113.8"],
            "response_code": 0, "duration_ms": 12, "query_status": "success",
            "completeness": [], "pid": 9002
        }),
    );
    dns.process_instance_id = Some(aegirn_app_common::InstanceId::from(child_instance));
    let dns_event = dns.event_id;

    // 第二条子进程 DNS：把实例的 last_observed 推到 +5min，
    // 使 +3min 的网络事件落在存活窗口内（窗口上界来自最后观测时间，不是 now()）。
    let mut dns_tail = event(
        device,
        EventType::Dns,
        base + TimeDelta::minutes(5),
        Severity::Info,
        serde_json::json!({
            "query_name": "telemetry.example.net", "query_type": "A",
            "answer_ips": [], "response_code": 0, "duration_ms": 8,
            "query_status": "no_records", "completeness": ["answer_ips"], "pid": 9002
        }),
    );
    dns_tail.process_instance_id = Some(aegirn_app_common::InstanceId::from(child_instance));
    let dns_tail_event = dns_tail.event_id;

    let mut alert = UnifiedEvent::alert(
        device,
        base + TimeDelta::minutes(4),
        serde_json::json!({
            "rule_id": "net.high_conn_rate.v1",
            "rule_version": "1.0.0",
            "risk_level": "high",
            "reason": "test",
            "confidence": 0.9,
            "evidence": {"count": 1},
            "source_event_ids": [network_event.to_string()],
            "detected_at": base + TimeDelta::minutes(4),
            "source_event_time": base + TimeDelta::minutes(3)
        }),
        Severity::High,
        None,
    );
    alert.source = MARKER.to_string();
    alert.dedup_key = Some(format!("m6:{}", alert.event_id));
    let alert_event = alert.event_id;

    let all_event_ids = vec![
        parent_start.event_id,
        child_start.event_id,
        parent_exit.event_id,
        network_event,
        dns_event,
        dns_tail_event,
        alert_event,
    ];

    let writer = BatchWriter::new(BatchWriterConfig::default()).unwrap();
    writer
        .write_batch(
            db,
            &[
                parent_start,
                child_start,
                parent_exit,
                network,
                dns,
                dns_tail,
                alert,
            ],
        )
        .await
        .expect("seed insert");

    Seeded {
        device,
        parent: parent_instance,
        child: child_instance,
        child_start_event,
        network_event,
        dns_event,
        dns_tail_event,
        alert_event,
        all_event_ids,
        window_start: base - TimeDelta::minutes(1),
        window_end: now + TimeDelta::minutes(1),
    }
}

/// 按本次测试创建的精确 `event_id` 清理。
///
/// 不用 `source` 或 `dedup_key LIKE` 作条件：`source` 无索引（4.5M 行全分区扫描
/// 实测 >20 秒），`LIKE` 前缀也不保证命中 `idx_dedup`。主键首列 `event_id` 精确命中。
async fn cleanup(db: &Database, ids: &[uuid::Uuid]) -> i64 {
    if ids.is_empty() {
        return 0;
    }
    let mut query =
        sqlx::QueryBuilder::<sqlx::MySql>::new("DELETE FROM security_event WHERE event_id IN (");
    let mut separated = query.separated(", ");
    for id in ids {
        separated.push_bind(id.to_string());
    }
    separated.push_unseparated(")");
    query
        .build()
        .execute(db.pool())
        .await
        .expect("cleanup delete");

    let mut verify = sqlx::QueryBuilder::<sqlx::MySql>::new(
        "SELECT COUNT(*) FROM security_event WHERE event_id IN (",
    );
    let mut separated = verify.separated(", ");
    for id in ids {
        separated.push_bind(id.to_string());
    }
    separated.push_unseparated(")");
    let (left,): (i64,) = verify
        .build_query_as()
        .fetch_one(db.pool())
        .await
        .expect("cleanup verify");
    left
}

async fn connect() -> Option<Database> {
    let Ok(url) = std::env::var("AEGIRN_DATABASE_URL") else {
        eprintln!("SKIP: AEGIRN_DATABASE_URL not set");
        return None;
    };
    let db = Database::connect(&url, 4, Duration::from_secs(5))
        .await
        .expect("connect");
    Some(db)
}

#[tokio::test]
async fn mysql_correlation_queries_return_real_evidence() {
    let Some(db) = connect().await else { return };
    let seeded = seed(&db).await;

    // 1) 实例事实：父实例有创建与退出
    let parent = process_facts(&db, seeded.parent, seeded.window_start, seeded.window_end)
        .await
        .expect("parent facts")
        .expect("parent facts present");
    assert_eq!(parent.pid, Some(9001));
    assert_eq!(parent.parent_pid, Some(4));
    assert!(
        parent.create_time.is_some(),
        "start event must give create_time"
    );
    assert!(parent.exit_time.is_some(), "exit event must give exit_time");
    assert_eq!(parent.process_name.as_deref(), Some("explorer.exe"));

    // 2) 子实例：有创建、无退出（不得推断为仍在运行）
    let child = process_facts(&db, seeded.child, seeded.window_start, seeded.window_end)
        .await
        .expect("child facts")
        .expect("child facts present");
    assert_eq!(child.parent_pid, Some(9001));
    assert!(child.create_time.is_some());
    assert!(child.exit_time.is_none());
    assert!(child.last_observed >= child.create_time.unwrap());

    // 3) 批量取事实
    let batch = process_facts_many(
        &db,
        &[seeded.parent, seeded.child],
        seeded.window_start,
        seeded.window_end,
    )
    .await
    .expect("batch facts");
    assert_eq!(batch.len(), 2);

    // 4) 同 PID 实例集合
    let by_pid = instances_with_pid(
        &db,
        seeded.device.as_uuid(),
        9002,
        seeded.window_start,
        seeded.window_end,
    )
    .await
    .expect("instances by pid");
    assert_eq!(by_pid.len(), 1, "only the seeded instance uses pid 9002");

    // 5) 实例时间线：精确关联的进程/DNS 事件 + PID 推断的网络事件
    let page = CorrPage {
        limit: 50,
        after: None,
    };
    let timeline = instance_timeline(
        &db,
        seeded.child,
        Some((
            seeded.device.as_uuid(),
            9002,
            child.create_time.unwrap(),
            child.last_observed,
        )),
        seeded.window_start,
        seeded.window_end,
        page,
    )
    .await
    .expect("instance timeline");
    let ids: Vec<&str> = timeline.iter().map(|r| r.event_id.as_str()).collect();
    assert!(ids.contains(&seeded.child_start_event.to_string().as_str()));
    assert!(ids.contains(&seeded.dns_event.to_string().as_str()));
    assert!(
        ids.contains(&seeded.network_event.to_string().as_str()),
        "pid-inferred network event must be included"
    );
    assert!(
        ids.contains(&seeded.dns_tail_event.to_string().as_str()),
        "second instance-attributed dns query must be included"
    );
    // 时间线按 event_time 降序（确定性）
    assert!(timeline
        .windows(2)
        .all(|w| w[0].event_time >= w[1].event_time));

    // 6) 以 IP 为中心：网络事件 + 响应含该 IP 的 DNS
    let ip_rows = ip_timeline(
        &db,
        Some(seeded.device.as_uuid()),
        "203.0.113.7",
        seeded.window_start,
        seeded.window_end,
        page,
    )
    .await
    .expect("ip timeline");
    let types: Vec<&str> = ip_rows.iter().map(|r| r.event_type.as_str()).collect();
    assert!(types.contains(&"network"));
    assert!(
        types.contains(&"dns"),
        "dns answer containing the ip must be included"
    );

    // 7) 以域名为中心：大小写与尾点规范化后命中
    let domain_rows = domain_timeline(
        &db,
        Some(seeded.device.as_uuid()),
        "example.com",
        seeded.window_start,
        seeded.window_end,
        page,
    )
    .await
    .expect("domain timeline");
    assert_eq!(domain_rows.len(), 1);
    assert_eq!(
        domain_rows[0].related_entity.as_deref(),
        Some("Example.COM.")
    );

    // 8) 告警 ↔ 事件：显式 source_event_ids 引用
    let alerts = alerts_referencing(
        &db,
        Some(seeded.device.as_uuid()),
        &[seeded.network_event.to_string()],
        seeded.window_start,
        seeded.window_end,
        10,
    )
    .await
    .expect("alerts referencing");
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].event_id, seeded.alert_event.to_string());

    // 9) 告警时间线：自身 + 引用的事件
    let alert_rows = alert_timeline(
        &db,
        seeded.alert_event,
        Some(seeded.device.as_uuid()),
        seeded.window_start,
        seeded.window_end,
        page,
    )
    .await
    .expect("alert timeline");
    let alert_ids: Vec<&str> = alert_rows.iter().map(|r| r.event_id.as_str()).collect();
    assert!(alert_ids.contains(&seeded.alert_event.to_string().as_str()));
    assert!(alert_ids.contains(&seeded.network_event.to_string().as_str()));

    // 10) 网络事件按 PID 收窄，且 without_instance 生效
    let network_rows = network_events_for_correlation(
        &db,
        &CorrNetworkFilter {
            start: seeded.window_start,
            end: seeded.window_end,
            device_id: Some(seeded.device.as_uuid()),
            pid: Some(9002),
            remote_addr: Some("203.0.113.7".into()),
            protocol: Some("tcp".into()),
            process_instance: None,
            without_instance: true,
            page,
        },
    )
    .await
    .expect("network correlation query");
    assert_eq!(network_rows.len(), 1);
    assert_eq!(network_rows[0].remote_addr.as_deref(), Some("203.0.113.7"));
    assert_eq!(network_rows[0].pid, Some(9002));

    // 11) DNS 事件按域名收窄，且 with_answer_only 生效
    let dns_rows = dns_events_for_correlation(
        &db,
        &CorrDnsFilter {
            start: seeded.window_start,
            end: seeded.window_end,
            device_id: Some(seeded.device.as_uuid()),
            pid: None,
            domain: Some("example.com".into()),
            query_status: Some("success".into()),
            process_instance: Some(seeded.child),
            without_instance: false,
            with_answer_only: true,
            page,
        },
    )
    .await
    .expect("dns correlation query");
    assert_eq!(dns_rows.len(), 1);
    let answers = dns_rows[0]
        .answer_ips_json
        .as_deref()
        .expect("answer ips json");
    assert!(answers.contains("203.0.113.7"));

    // 12) 单事件关联要素
    let facts = event_facts(
        &db,
        seeded.network_event,
        timeline
            .iter()
            .find(|r| r.event_id == seeded.network_event.to_string())
            .map(|r| r.event_time)
            .expect("network event in timeline"),
    )
    .await
    .expect("event facts")
    .expect("event facts present");
    assert_eq!(facts.event_type, "network");
    assert_eq!(facts.pid, Some(9002));
    assert_eq!(facts.conn_id.as_deref(), Some("0x1234"));
    assert_eq!(facts.collector_attribution.as_deref(), Some("unmatched"));
    assert!(
        facts.process_instance_id.is_none(),
        "network events carry no instance id"
    );

    // 清理并复核：本次创建的行必须全部删除
    assert_eq!(
        cleanup(&db, &seeded.all_event_ids).await,
        0,
        "seeded rows must be removed"
    );
    db.close().await;
}
