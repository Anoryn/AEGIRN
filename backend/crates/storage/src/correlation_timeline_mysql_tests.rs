//! P1.1 谱系时间线（`correlation_id`）的真实 MySQL 集成测试。
//!
//! **只在显式提供隔离测试库时执行**：环境变量 `AEGIRN_P11_DATABASE_URL`。
//! 生产库变量 `AEGIRN_DATABASE_URL` 被故意忽略 —— 本测试会写入 fixture，
//! 且按 P1.1 约束**不做任何删除或清理**，因此绝不能指向真实业务库。
//! 未提供隔离库时打印 SKIP 并返回（不伪装通过）。
//!
//! 验证目标：`idx_correlation` 等值筛选下的谱系隔离、`correlation_id IS NULL`
//! 排除、五类白名单、窗口裁剪、keyset 分页、确定性排序与类型过滤。

use std::time::Duration;

use chrono::{DateTime, TimeDelta, Timelike, Utc};
use aegirn_app_common::{CorrelationId, DeviceId};
use aegirn_event_model::{EventType, Severity, UnifiedEvent};

use crate::batch_writer::{BatchWriter, BatchWriterConfig};
use crate::database::Database;
use crate::migrate::run_migrations;
use crate::repositories::{correlation_timeline, CorrPage};
use uuid::Uuid;

const MARKER: &str = "p11.correlation.timeline.test";

fn aligned(time: DateTime<Utc>) -> DateTime<Utc> {
    time.with_nanosecond(time.nanosecond() / 1000 * 1000)
        .unwrap_or(time)
}

fn event(
    device: DeviceId,
    event_type: EventType,
    time: DateTime<Utc>,
    correlation: Option<Uuid>,
    payload: serde_json::Value,
) -> UnifiedEvent {
    let mut event = UnifiedEvent::new(device, event_type, time, MARKER, Severity::Medium, payload);
    event.correlation_id = correlation.map(CorrelationId::from);
    event.dedup_key = Some(format!("p11:{}", event.event_id));
    event
}

struct Seeded {
    device: DeviceId,
    alias: String,
    other: String,
    alias_ids: Vec<String>,
    other_ids: Vec<String>,
    loose_ids: Vec<String>,
    excluded_system: String,
    outside_window: String,
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
}

async fn seed(db: &Database) -> Seeded {
    let device = DeviceId::new();
    let alias = Uuid::new_v4();
    let other = Uuid::new_v4();
    let base = aligned(Utc::now() - TimeDelta::minutes(30));

    let process = event(
        device,
        EventType::Process,
        base,
        Some(alias),
        serde_json::json!({
            "action": "start", "pid": 7101, "parent_pid": 4,
            "image_path": "C:\\Windows\\system32\\cmd.exe", "process_name": "cmd.exe",
            "command_line": "cmd.exe /c whoami", "user_name": "SYSTEM",
            "signature_status": 1, "signer": null, "sha256": null, "completeness": []
        }),
    );
    let file = event(
        device,
        EventType::File,
        base + TimeDelta::seconds(30),
        Some(alias),
        serde_json::json!({
            "action": "create", "path": "C:\\Windows\\Temp\\p11.tmp",
            "pid": 7101, "size": 12
        }),
    );
    let network = event(
        device,
        EventType::Network,
        base + TimeDelta::minutes(1),
        Some(alias),
        serde_json::json!({
            "action": "connect", "pid": 7101, "protocol": "tcp",
            "local_addr": "10.0.0.5", "local_port": 50123,
            "remote_addr": "198.51.100.23", "remote_port": 443
        }),
    );
    let dns = event(
        device,
        EventType::Dns,
        base + TimeDelta::minutes(2),
        Some(alias),
        serde_json::json!({
            "pid": 7101, "query_name": "p11.example.com", "query_type": "A",
            "query_status": 0, "answer_ips": ["198.51.100.23"]
        }),
    );
    let alert = event(
        device,
        EventType::Alert,
        base + TimeDelta::minutes(3),
        Some(alias),
        serde_json::json!({
            "rule_id": "p11-rule", "rule_version": 1, "risk_level": "high",
            "reason": "p11 lineage", "confidence": 0.9, "evidence": [],
            "source_event_ids": [], "detected_at": base, "source_event_time": base
        }),
    );
    // 白名单外类型：即便携带同一谱系标识也必须被排除。
    let system = event(
        device,
        EventType::System,
        base + TimeDelta::minutes(4),
        Some(alias),
        serde_json::json!({ "action": "boot" }),
    );
    // 窗口外：同一谱系但落在 start 之前。
    let outside = event(
        device,
        EventType::File,
        base - TimeDelta::hours(2),
        Some(alias),
        serde_json::json!({ "action": "create", "path": "C:\\Windows\\Temp\\old.tmp" }),
    );
    // 另一条谱系：用于验证隔离。
    let other_process = event(
        device,
        EventType::Process,
        base + TimeDelta::minutes(1),
        Some(other),
        serde_json::json!({
            "action": "start", "pid": 7202, "parent_pid": 4,
            "image_path": "C:\\Windows\\system32\\notepad.exe", "process_name": "notepad.exe",
            "command_line": null, "user_name": "SYSTEM", "signature_status": 1,
            "signer": null, "sha256": null, "completeness": []
        }),
    );
    let other_file = event(
        device,
        EventType::File,
        base + TimeDelta::minutes(2),
        Some(other),
        serde_json::json!({ "action": "write", "path": "C:\\Windows\\Temp\\other.txt" }),
    );
    // 无 correlation_id：同一设备、同一时间窗，必须被 `= ?` 排除。
    let loose_network = event(
        device,
        EventType::Network,
        base + TimeDelta::minutes(3),
        None,
        serde_json::json!({
            "action": "connect", "pid": 7101, "protocol": "tcp",
            "local_addr": "10.0.0.5", "local_port": 50124,
            "remote_addr": "198.51.100.24", "remote_port": 443
        }),
    );
    let loose_file = event(
        device,
        EventType::File,
        base + TimeDelta::minutes(3),
        None,
        serde_json::json!({ "action": "create", "path": "C:\\Windows\\Temp\\loose.tmp" }),
    );

    let alias_ids = vec![
        process.event_id.to_string(),
        file.event_id.to_string(),
        network.event_id.to_string(),
        dns.event_id.to_string(),
        alert.event_id.to_string(),
    ];
    let other_ids = vec![
        other_process.event_id.to_string(),
        other_file.event_id.to_string(),
    ];
    let loose_ids = vec![
        loose_network.event_id.to_string(),
        loose_file.event_id.to_string(),
    ];
    let excluded_system = system.event_id.to_string();
    let outside_window = outside.event_id.to_string();

    let writer = BatchWriter::new(BatchWriterConfig::default()).unwrap();
    writer
        .write_batch(
            db,
            &[
                process,
                file,
                network,
                dns,
                alert,
                system,
                outside,
                other_process,
                other_file,
                loose_network,
                loose_file,
            ],
        )
        .await
        .expect("seed insert");

    Seeded {
        device,
        alias: alias.to_string(),
        other: other.to_string(),
        alias_ids,
        other_ids,
        loose_ids,
        excluded_system,
        outside_window,
        window_start: base - TimeDelta::minutes(5),
        window_end: base + TimeDelta::minutes(10),
    }
}

async fn connect() -> Option<Database> {
    let Ok(url) = std::env::var("AEGIRN_P11_DATABASE_URL") else {
        eprintln!("SKIP: AEGIRN_P11_DATABASE_URL (isolated test database) not set");
        return None;
    };
    let db = Database::connect(&url, 4, Duration::from_secs(5))
        .await
        .expect("connect isolated test database");
    run_migrations(&db).await.expect("migrate isolated db");
    Some(db)
}

fn ids(rows: &[crate::repositories::TimelineRow]) -> Vec<String> {
    rows.iter().map(|row| row.event_id.clone()).collect()
}

fn page(limit: u16) -> CorrPage {
    CorrPage { limit, after: None }
}

#[tokio::test]
async fn correlation_timeline_is_lineage_scoped_and_type_filtered() {
    let Some(db) = connect().await else { return };
    let seeded = seed(&db).await;
    let alias = Uuid::parse_str(&seeded.alias).unwrap();
    let other = Uuid::parse_str(&seeded.other).unwrap();

    // 1) 默认覆盖五类，且只返回本谱系
    let rows = correlation_timeline(
        &db,
        alias,
        None,
        None,
        seeded.window_start,
        seeded.window_end,
        page(100),
    )
    .await
    .expect("correlation timeline");
    let got = ids(&rows);
    assert_eq!(got.len(), 5, "five whitelisted events expected: {got:?}");
    for expected in &seeded.alias_ids {
        assert!(got.contains(expected), "missing {expected}");
    }
    let mut unexpected: Vec<&String> = seeded
        .other_ids
        .iter()
        .chain(seeded.loose_ids.iter())
        .collect();
    unexpected.push(&seeded.excluded_system);
    unexpected.push(&seeded.outside_window);
    for leaked in unexpected {
        assert!(!got.contains(leaked), "leaked {leaked}");
    }
    for row in &rows {
        assert_eq!(row.correlation_id.as_deref(), Some(seeded.alias.as_str()));
        assert!(
            ["process", "file", "network", "dns", "alert"].contains(&row.event_type.as_str()),
            "{} escaped the whitelist",
            row.event_type
        );
    }
    // 2) 确定性排序：event_time DESC, event_id DESC
    assert!(rows
        .windows(2)
        .all(|w| w[0].event_time >= w[1].event_time));

    // 3) 谱系隔离：另一条谱系只看到自己的事件
    let other_rows = correlation_timeline(
        &db,
        other,
        None,
        None,
        seeded.window_start,
        seeded.window_end,
        page(100),
    )
    .await
    .expect("other lineage");
    let mut other_got = ids(&other_rows);
    other_got.sort();
    let mut expected = seeded.other_ids.clone();
    expected.sort();
    assert_eq!(other_got, expected);

    // 4) 类型过滤：单类
    let dns_only = correlation_timeline(
        &db,
        alias,
        None,
        Some(&["dns".to_string()]),
        seeded.window_start,
        seeded.window_end,
        page(100),
    )
    .await
    .expect("dns only");
    assert_eq!(dns_only.len(), 1);
    assert_eq!(dns_only[0].event_type, "dns");
    assert_eq!(dns_only[0].related_entity.as_deref(), Some("p11.example.com"));

    // 5) 类型过滤：多类（含白名单内新成员 file）
    let subset = vec!["process".to_string(), "alert".to_string()];
    let pair = correlation_timeline(
        &db,
        alias,
        None,
        Some(&subset),
        seeded.window_start,
        seeded.window_end,
        page(100),
    )
    .await
    .expect("pair");
    assert_eq!(pair.len(), 2);
    assert!(pair.iter().all(|row| ["process", "alert"].contains(&row.event_type.as_str())));

    // 6) 窗口裁剪：进程/文件事件在 base..+30s，本窗口只覆盖 network/dns/alert
    let narrow_start = seeded.window_start + TimeDelta::minutes(5) + TimeDelta::seconds(45);
    let narrow_end = seeded.window_start + TimeDelta::minutes(8) + TimeDelta::seconds(30);
    let narrow = correlation_timeline(
        &db,
        alias,
        None,
        None,
        narrow_start,
        narrow_end,
        page(100),
    )
    .await
    .expect("narrow window");
    let mut narrow_types: Vec<&str> = narrow.iter().map(|row| row.event_type.as_str()).collect();
    narrow_types.sort();
    assert_eq!(narrow_types, vec!["alert", "dns", "network"]);

    // 7) keyset 分页：两页拼起来等于全量，且不重不漏
    let first = correlation_timeline(
        &db,
        alias,
        None,
        None,
        seeded.window_start,
        seeded.window_end,
        page(2),
    )
    .await
    .expect("first page");
    assert_eq!(first.len(), 3, "limit+1 rows must be fetched to detect more");
    let last = first.get(1).expect("two rows");
    let cursor = CorrPage {
        limit: 2,
        after: Some((last.event_time, Uuid::parse_str(&last.event_id).unwrap())),
    };
    let second = correlation_timeline(
        &db,
        alias,
        None,
        None,
        seeded.window_start,
        seeded.window_end,
        cursor,
    )
    .await
    .expect("second page");
    let mut union = ids(&first[..2]);
    union.extend(ids(&second));
    union.sort();
    let mut expected_alias = seeded.alias_ids.clone();
    expected_alias.sort();
    assert_eq!(union, expected_alias);

    // 8) 空结果：未知谱系返回空集而不是错误
    let empty = correlation_timeline(
        &db,
        Uuid::new_v4(),
        None,
        None,
        seeded.window_start,
        seeded.window_end,
        page(100),
    )
    .await
    .expect("empty lineage");
    assert!(empty.is_empty());

    // 9) 参数校验：非法类型 / 超限分页
    let bad_types: Vec<Vec<String>> = vec![
        Vec::new(),
        vec![String::new()],
        vec!["system".to_string()],
        vec!["dns".to_string(), "dns".to_string()],
    ];
    for bad in bad_types {
        assert!(
            correlation_timeline(
                &db,
                alias,
                None,
                Some(&bad),
                seeded.window_start,
                seeded.window_end,
                page(100),
            )
            .await
            .is_err(),
            "{bad:?} must be rejected"
        );
    }
    assert!(correlation_timeline(
        &db,
        alias,
        None,
        None,
        seeded.window_start,
        seeded.window_end,
        page(101),
    )
    .await
    .is_err());
    assert!(correlation_timeline(&db, alias, None, None, seeded.window_end, seeded.window_start, page(10))
        .await
        .is_err());

    // 10) 设备收窄：指定同一设备仍返回全量，指定其他设备返回空
    let same_device = correlation_timeline(
        &db,
        alias,
        Some(seeded.device.as_uuid()),
        None,
        seeded.window_start,
        seeded.window_end,
        page(100),
    )
    .await
    .expect("same device");
    assert_eq!(same_device.len(), 5);
    let other_device = correlation_timeline(
        &db,
        alias,
        Some(Uuid::new_v4()),
        None,
        seeded.window_start,
        seeded.window_end,
        page(100),
    )
    .await
    .expect("other device");
    assert!(other_device.is_empty());
}

/// `idx_correlation (correlation_id, event_time)` 必须被优化器选中：
/// 断言执行计划里出现该索引且不出现 filesort，作为"不追加 FORCE INDEX"的依据。
#[tokio::test]
async fn correlation_timeline_uses_idx_correlation() {
    let Some(db) = connect().await else { return };
    let plan: Vec<(String,)> = sqlx::query_as(
        "EXPLAIN FORMAT=TREE SELECT event_id FROM security_event \
         WHERE correlation_id = ? AND event_type IN ('process','file','network','dns','alert') \
           AND event_time >= ? AND event_time < ? \
         ORDER BY event_time DESC, event_id DESC LIMIT 51",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(Utc::now() - TimeDelta::hours(1))
    .bind(Utc::now())
    .fetch_all(db.pool())
    .await
    .expect("explain");
    let text = plan
        .iter()
        .map(|row| row.0.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(text.contains("idx_correlation"), "{text}");
    assert!(!text.to_lowercase().contains("filesort"), "{text}");
}
