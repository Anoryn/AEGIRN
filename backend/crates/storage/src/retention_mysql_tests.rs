//! 保留清理的真实 MySQL 集成测试。
//!
//! 验证无法靠纯单元测试证明的事项：
//! 1. 普通事件过期判断与分批清理的**真实 SQL** 生效（含 `LIMIT` 分批与索引路径）；
//! 2. 重要告警/高风险行**不会**被普通事件清理删除；
//! 3. 容量状态判定与写入保护过滤与持久化协同。
//!
//! 夹具约定：写入行的 `dedup_key` 以 `ret:` 前缀标记，测试结束按前缀删除并复核。
//! 未设置 `AEGIRN_DATABASE_URL` 时跳过（不伪装通过）。

use chrono::{TimeDelta, Utc};
use aegirn_app_common::DeviceId;
use aegirn_event_model::{EventType, Severity, UnifiedEvent};

use crate::batch_writer::{BatchWriter, BatchWriterConfig};
use crate::database::Database;
use crate::retention::{
    evaluate_capacity, run_cycle, CapacityGuard, CapacityState, FailureCounters, RetentionParams,
};

/// 每个用例使用独立标记前缀，允许并行执行互不干扰。
const MARKER_ORDINARY: &str = "ret.cleanup.ordinary";
const MARKER_PROTECTED: &str = "ret.cleanup.protected";

/// 三个用例共享同一张 security_event 表，清理谓词是全局的；
/// 用互斥锁串行执行，避免并行时互相删除对方夹具。
static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn connect() -> Option<Database> {
    let url = std::env::var("AEGIRN_DATABASE_URL").ok()?;
    if url.trim().is_empty() {
        return None;
    }
    let db = Database::connect(&url, 4, std::time::Duration::from_secs(5))
        .await
        .expect("retention test db connect");
    crate::test_support::ensure_schema(&db).await;
    Some(db)
}

fn fixture(ty: EventType, sev: Severity, days_ago: i64, prefix: &str, tag: &str) -> UnifiedEvent {
    let mut event = UnifiedEvent::new(
        DeviceId::new(),
        ty,
        Utc::now() - TimeDelta::days(days_ago),
        "retention-test",
        sev,
        serde_json::json!({ "tag": tag }),
    );
    event.dedup_key = Some(format!("{prefix}:{tag}"));
    event
}

async fn delete_fixtures(db: &Database, prefix: &str) -> u64 {
    sqlx::query("DELETE FROM security_event WHERE dedup_key LIKE ?")
        .bind(format!("{prefix}:%"))
        .execute(db.pool())
        .await
        .expect("fixture cleanup")
        .rows_affected()
}

async fn count_fixtures(db: &Database, prefix: &str) -> i64 {
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM security_event WHERE dedup_key LIKE ?")
        .bind(format!("{prefix}:%"))
        .fetch_one(db.pool())
        .await
        .expect("fixture count");
    n
}

#[tokio::test]
async fn ordinary_expired_events_are_deleted_but_alerts_survive() {
    let _serial = TEST_LOCK.lock().await;
    let Some(db) = connect().await else {
        eprintln!("skipped: AEGIRN_DATABASE_URL not set");
        return;
    };

    delete_fixtures(&db, MARKER_ORDINARY).await; // 幂等：清理历史残留夹具
    let writer = BatchWriter::new(BatchWriterConfig::default()).unwrap();
    // 夹具用 2000 天前的时间戳，保留阈值用 1000 天 —— 只删除本测试的过期夹具，
    // 不触碰真实库中任何未过期数据。
    let fixtures = vec![
        // 普通事件，2000 天前（>1000 天保留）→ 应被删除。
        fixture(
            EventType::Process,
            Severity::Low,
            2000,
            MARKER_ORDINARY,
            "old-ordinary",
        ),
        fixture(
            EventType::File,
            Severity::Medium,
            2000,
            MARKER_ORDINARY,
            "old-file",
        ),
        // 高风险进程事件（severity=3）→ 重要数据，不应被普通清理删除。
        fixture(
            EventType::Process,
            Severity::High,
            2000,
            MARKER_ORDINARY,
            "old-high",
        ),
        // 告警事件（任意级别）→ 重要数据。
        fixture(
            EventType::Alert,
            Severity::Info,
            2000,
            MARKER_ORDINARY,
            "old-alert",
        ),
        // 审计类型 → 重要数据。
        fixture(
            EventType::Audit,
            Severity::Low,
            2000,
            MARKER_ORDINARY,
            "old-audit",
        ),
        // 近期普通事件 → 保留。
        fixture(
            EventType::Network,
            Severity::Low,
            0,
            MARKER_ORDINARY,
            "recent",
        ),
    ];
    writer
        .write_batch(&db, &fixtures)
        .await
        .expect("fixture insert");
    assert_eq!(count_fixtures(&db, MARKER_ORDINARY).await, 6);

    // 重要数据保留期设 0（不按时间清理），仅验证普通事件过期清理。
    let params = RetentionParams {
        delete_batch_size: 2, // 强制多批，验证分批删除
        max_batches_per_cycle: 50,
        event_retention_days: 1000,
        protected_retention_days: 0,
        process_retention_days: 0, // 本用例不测进程表，避免干扰
        stat_retention_days: 0,
        max_consecutive_failures: 3,
        // 本用例只验证保留清理，不启用物理磁盘保护（避免测试机磁盘余量影响判定）。
        disk_free_floor_bytes: 0,
        binlog_budget_bytes: 0,
        binlog_protect_bytes: 0,
        ..RetentionParams::default()
    };
    let guard = CapacityGuard::new(0, 80);
    let mut failures = FailureCounters::default();
    let report = run_cycle(&db, &guard, &params, &mut failures, None, None, None).await;

    assert!(
        report.errors.is_empty(),
        "cycle errors: {:?}",
        report.errors
    );
    assert_eq!(
        report.ordinary_events_deleted, 2,
        "exactly the two expired ordinary rows"
    );
    assert_eq!(
        report.protected_events_deleted, 0,
        "protected tier disabled"
    );

    // 复核：告警/高风险/审计/近期行必须还在，过期普通行必须消失。
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM security_event WHERE dedup_key LIKE ?")
        .bind(format!("{MARKER_ORDINARY}:%"))
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(n, 4, "survivors = high + alert + audit + recent");
    for tag in ["old-high", "old-alert", "old-audit", "recent"] {
        let (c,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM security_event WHERE dedup_key = ?")
                .bind(format!("{MARKER_ORDINARY}:{tag}"))
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert_eq!(c, 1, "survivor {tag}");
    }
    for tag in ["old-ordinary", "old-file"] {
        let (c,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM security_event WHERE dedup_key = ?")
                .bind(format!("{MARKER_ORDINARY}:{tag}"))
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert_eq!(c, 0, "expired ordinary {tag} must be gone");
    }

    let cleaned = delete_fixtures(&db, MARKER_ORDINARY).await;
    assert_eq!(cleaned, 4);
    db.close().await;
}

#[tokio::test]
async fn protected_tier_uses_independent_retention() {
    let _serial = TEST_LOCK.lock().await;
    let Some(db) = connect().await else {
        eprintln!("skipped: AEGIRN_DATABASE_URL not set");
        return;
    };

    delete_fixtures(&db, MARKER_PROTECTED).await; // 幂等：清理历史残留夹具
    let writer = BatchWriter::new(BatchWriterConfig::default()).unwrap();
    // 2500 天前的告警：普通保留（1000 天）不会动它；独立保留（1000 天）会清掉它。
    let old_alert = fixture(
        EventType::Alert,
        Severity::High,
        2500,
        MARKER_PROTECTED,
        "aged-alert",
    );
    writer.write_batch(&db, &[old_alert]).await.unwrap();
    assert_eq!(count_fixtures(&db, MARKER_PROTECTED).await, 1);

    let params = RetentionParams {
        event_retention_days: 1000,
        protected_retention_days: 1000,
        process_retention_days: 0,
        stat_retention_days: 0,
        ..RetentionParams::default()
    };
    let guard = CapacityGuard::new(0, 80);
    let mut failures = FailureCounters::default();
    let report = run_cycle(&db, &guard, &params, &mut failures, None, None, None).await;
    assert!(report.errors.is_empty());
    assert_eq!(report.ordinary_events_deleted, 0);
    assert_eq!(
        report.protected_events_deleted, 1,
        "independent protected retention deletes aged alert"
    );
    assert_eq!(count_fixtures(&db, MARKER_PROTECTED).await, 0);
    db.close().await;
}

#[tokio::test]
async fn partition_aware_capacity_and_state_transitions() {
    let _serial = TEST_LOCK.lock().await;
    let Some(db) = connect().await else {
        eprintln!("skipped: AEGIRN_DATABASE_URL not set");
        return;
    };
    // 分区表在 information_schema.partitions 中每分区一行，父表不重复。
    // 无分区环境（本地开发库常见）直接跳过：本用例验证的是"分区表容量统计"，
    // 非分区库无法证明该行为，不能靠 500MB 体积断言把环境差异当成回归。
    let (parts,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM information_schema.partitions \
         WHERE table_schema=DATABASE() AND table_name='security_event' AND partition_name IS NOT NULL",
    )
    .fetch_one(db.pool())
    .await
    .unwrap();
    if parts == 0 {
        eprintln!("skipped: security_event is not partitioned in this environment");
        db.close().await;
        return;
    }
    assert_eq!(parts, 2, "security_event has exactly two partitions");

    // 真实 MySQL 统计：分区表 security_event 的 data+index 必须计入。
    let size = db.schema_size().await.expect("schema size");
    assert_eq!(size.total_bytes, size.data_bytes + size.index_bytes);
    assert_eq!(db.schema_size_bytes().await.unwrap(), size.total_bytes);

    let used = size.total_bytes;
    // Normal: 预算远高于占用。
    assert_eq!(evaluate_capacity(used, used * 2, 80), CapacityState::Normal);
    // Warning: 预算使占用达到 80%~99%。
    assert_eq!(
        evaluate_capacity(used, used * 100 / 85, 80),
        CapacityState::Warning
    );
    // Protect: 预算低于占用。
    assert_eq!(
        evaluate_capacity(used, used - 1, 80),
        CapacityState::Protect
    );

    // 真实容量值驱动 guard 状态转换与写入保护。
    let guard = CapacityGuard::new(used * 2, 80);
    assert!(guard.observe(used).is_none());
    assert_eq!(guard.state(), CapacityState::Normal);
    let batch = || {
        vec![
            fixture(
                EventType::Process,
                Severity::Low,
                0,
                MARKER_ORDINARY,
                "capacity-ordinary",
            ),
            fixture(
                EventType::Alert,
                Severity::High,
                0,
                MARKER_ORDINARY,
                "capacity-alert",
            ),
            fixture(
                EventType::Process,
                Severity::Critical,
                0,
                MARKER_ORDINARY,
                "capacity-high",
            ),
        ]
    };
    let (kept, dropped) = guard.filter_events(batch());
    assert_eq!((kept.len(), dropped), (3, 0), "normal state writes all");

    // Warning：独立预算（占用达 85%，预警线 80%），不丢普通事件。
    let warn_guard = CapacityGuard::new(used * 100 / 85, 80);
    assert!(warn_guard.observe(used).is_some());
    assert_eq!(warn_guard.state(), CapacityState::Warning);
    let (kept, dropped) = warn_guard.filter_events(batch());
    assert_eq!(
        (kept.len(), dropped),
        (3, 0),
        "warning state still writes all"
    );

    // Protect：独立预算（低于占用），只放行重要数据；真实数据未动。
    let protect_guard = CapacityGuard::new(used - 1, 80);
    assert!(protect_guard.observe(used).is_some());
    assert_eq!(protect_guard.state(), CapacityState::Protect);
    let (kept, dropped) = protect_guard.filter_events(batch());
    assert_eq!(
        (kept.len(), dropped),
        (2, 1),
        "ordinary dropped, alert/high kept"
    );
    assert!(kept
        .iter()
        .all(|e| crate::retention::is_protected(e.event_type.as_str(), e.severity as i8)));

    // 清理任务在 Protect 下仍可运行（验证容量保护不阻塞维护）。
    let params = RetentionParams {
        event_retention_days: 1000,
        protected_retention_days: 0,
        process_retention_days: 0,
        stat_retention_days: 0,
        ..RetentionParams::default()
    };
    let mut failures = FailureCounters::default();
    let report = run_cycle(&db, &protect_guard, &params, &mut failures, None, None, None).await;
    assert!(
        report.errors.is_empty(),
        "cleanup still runs in protect: {:?}",
        report.errors
    );
    assert_eq!(report.capacity_state, CapacityState::Protect);

    // Recovery: 同一 guard 上容量回落到预算内，恢复普通写入。
    // 四态滞回：Protect 先进入 Recovery（普通写入已恢复），再回落到 Normal。
    assert!(protect_guard.observe(used / 2).is_some());
    assert_eq!(protect_guard.state(), CapacityState::Recovery);
    assert!(protect_guard.observe(used / 2).is_some());
    assert_eq!(protect_guard.state(), CapacityState::Normal);
    let (kept, dropped) = protect_guard.filter_events(batch());
    assert_eq!((kept.len(), dropped), (3, 0), "ordinary writes recovered");
    db.close().await;
}
