//! 历史孤儿告警的 legacy 标记。
//!
//! 仅针对“引用束中的源事件在 `security_event` 已不存在且无法恢复”的告警：
//! - 在独立表 `alert_evidence_legacy` 登记，不修改告警行、payload、引用束或证据；
//! - 分类幂等：已标记的告警不会重复写入，也不会尝试恢复/修复缺失源事件；
//! - legacy 告警在完整性对账中单独统计（`legacy_orphan_alerts` / `legacy_missing_events`），
//!   不再计入非 legacy 缺口 `missing_source_events`，也不阻断普通事件 retention；
//! - legacy 告警本身按正常的 `protected_retention_days`（90 天）到期，不提前删除；
//!   告警被 tombstone/删除时同事务清理 legacy 标记行。

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::SqlitePool;

use crate::alert_evidence_store::decode_pin_ids;
use crate::alert_version::now_text;

/// 分类结果（供启动/保留周期日志与测试断言）。
#[derive(Debug, Clone, Default, Serialize)]
pub struct LegacyMarkReport {
    /// 本次新标记的告警数。
    pub newly_marked: u64,
    /// 标记后 legacy 表总条数。
    pub total_legacy: u64,
    /// 当前检测到的孤儿告警总数（含此前已标记）。
    pub orphans_detected: u64,
    /// 本次被扫描的引用束数量。
    pub bundles_scanned: u64,
}

/// 扫描全部引用束，把“引用了已不存在的源事件”的告警登记为 legacy（幂等）。
///
/// 仅写入独立 legacy 表；不会修改或删除任何告警/证据/引用。
///
/// 快路径：先只读检查是否存在“尚未标记的孤儿告警”。生产健康库没有新孤儿时
/// 全程不获取 SQLite 写锁（旧实现先 BEGIN IMMEDIATE 再扫描全部引用束，会在
/// 每次对账轮次持写锁数秒，阻塞实时事件提交）。
pub async fn classify_legacy_orphans(pool: &SqlitePool) -> Result<LegacyMarkReport, sqlx::Error> {
    let mut read_tx = pool.begin().await?;
    let missing_pin_rows: Vec<i64> = sqlx::query_scalar(
        "SELECT m.pin_id FROM evidence_id_map m \
         LEFT JOIN security_event e ON e.event_id = m.evidence_id \
         WHERE e.event_id IS NULL",
    )
    .fetch_all(&mut *read_tx)
    .await?;
    let missing_pins: HashSet<u32> = missing_pin_rows
        .into_iter()
        .filter_map(|pin| u32::try_from(pin).ok())
        .collect();
    let bundles: Vec<(String, DateTime<Utc>, Vec<u8>)> = sqlx::query_as(
        "SELECT alert_id, alert_time, evidence_ids FROM alert_evidence_ref_v2",
    )
    .fetch_all(&mut *read_tx)
    .await?;
    let existing: HashSet<String> = sqlx::query_scalar("SELECT alert_id FROM alert_evidence_legacy")
        .fetch_all(&mut *read_tx)
        .await?
        .into_iter()
        .collect();
    let mut orphans_detected = 0u64;
    let mut has_pending = false;
    for (alert_id, _, blob) in &bundles {
        let Ok(pins) = decode_pin_ids(blob) else {
            continue;
        };
        let missing_count = pins.iter().filter(|pin| missing_pins.contains(pin)).count();
        if missing_count == 0 {
            continue;
        }
        orphans_detected += 1;
        if !existing.contains(alert_id) {
            has_pending = true;
        }
    }
    let total_existing = existing.len() as u64;
    if !has_pending {
        read_tx.commit().await?;
        return Ok(LegacyMarkReport {
            newly_marked: 0,
            total_legacy: total_existing,
            orphans_detected,
            bundles_scanned: bundles.len() as u64,
        });
    }
    drop(read_tx);
    classify_legacy_orphans_locked(pool).await
}

/// 写路径：确有新孤儿需要标记时才获取 `BEGIN IMMEDIATE`，重新在写事务内
/// 读取/判定并幂等插入（与旧实现一致，避免读后写竞态）。
async fn classify_legacy_orphans_locked(
    pool: &SqlitePool,
) -> Result<LegacyMarkReport, sqlx::Error> {
    // 读后需要写入 legacy 表：必须用 BEGIN IMMEDIATE 预先取得写锁，
    // 否则并发写入提交后升级事务会立即 SQLITE_BUSY_SNAPSHOT（code 517）。
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;

    // 源事件已不存在的字典条目（pin_id）。LEFT JOIN 命中 security_event 主键索引。
    let missing_pin_rows: Vec<i64> = sqlx::query_scalar(
        "SELECT m.pin_id FROM evidence_id_map m \
         LEFT JOIN security_event e ON e.event_id = m.evidence_id \
         WHERE e.event_id IS NULL",
    )
    .fetch_all(&mut *tx)
    .await?;
    let missing_pins: HashSet<u32> = missing_pin_rows
        .into_iter()
        .filter_map(|pin| u32::try_from(pin).ok())
        .collect();

    let bundles: Vec<(String, DateTime<Utc>, Vec<u8>)> = sqlx::query_as(
        "SELECT alert_id, alert_time, evidence_ids FROM alert_evidence_ref_v2",
    )
    .fetch_all(&mut *tx)
    .await?;
    let existing: HashSet<String> = sqlx::query_scalar("SELECT alert_id FROM alert_evidence_legacy")
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .collect();

    let now = now_text();
    let mut report = LegacyMarkReport {
        bundles_scanned: bundles.len() as u64,
        ..Default::default()
    };

    for (alert_id, alert_time, blob) in &bundles {
        // 损坏的引用束由结构性校验阻断并报告，这里不猜测、不打标。
        let Ok(pins) = decode_pin_ids(blob) else {
            continue;
        };
        let missing_count = pins.iter().filter(|pin| missing_pins.contains(pin)).count();
        if missing_count == 0 {
            continue;
        }
        report.orphans_detected += 1;
        if existing.contains(alert_id) {
            continue;
        }
        let result = sqlx::query(
            "INSERT OR IGNORE INTO alert_evidence_legacy \
             (alert_id, alert_time, reason, missing_source_events, marked_at) \
             VALUES (?, ?, 'source_events_missing', ?, ?)",
        )
        .bind(alert_id)
        .bind(alert_time)
        .bind(missing_count as i64)
        .bind(&now)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() > 0 {
            report.newly_marked += 1;
        }
    }

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alert_evidence_legacy")
        .fetch_one(&mut *tx)
        .await?;
    report.total_legacy = total.max(0) as u64;
    tx.commit().await?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert_evidence_store::reconcile_evidence_integrity;
    use aegirn_app_common::DeviceId;
    use aegirn_event_model::{EventType, Severity, UnifiedEvent};
    use chrono::Utc;

    fn alert_with_refs(rule: &str, refs: &[String]) -> UnifiedEvent {
        UnifiedEvent::new(
            DeviceId::new(),
            EventType::Alert,
            Utc::now(),
            "legacy-test",
            Severity::High,
            serde_json::json!({
                "rule_id": rule,
                "rule_version": "1.0.0",
                "source_event_ids": refs,
            }),
        )
    }

    #[tokio::test]
    async fn marks_only_orphan_alerts_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("legacy.db")).await;
        let writer = crate::BatchWriter::new(Default::default()).unwrap();
        let source = UnifiedEvent::new(
            DeviceId::new(),
            EventType::File,
            Utc::now(),
            "legacy-test",
            Severity::Low,
            serde_json::json!({"path": "C:\\a.bin"}),
        );
        let evidence_id = source.event_id.to_string();
        let orphan = alert_with_refs("orphan", &[uuid::Uuid::new_v4().to_string()]);
        let healthy = alert_with_refs("healthy", &[evidence_id]);
        writer
            .write_batch(&db, &[source, orphan.clone(), healthy.clone()])
            .await
            .unwrap();
        let pool = db.sqlite_pool().unwrap();

        let first = classify_legacy_orphans(pool).await.unwrap();
        assert_eq!(first.newly_marked, 1, "{first:?}");
        assert_eq!(first.total_legacy, 1);
        assert_eq!(first.orphans_detected, 1);

        let second = classify_legacy_orphans(pool).await.unwrap();
        assert_eq!(second.newly_marked, 0, "classification must be idempotent");
        assert_eq!(second.total_legacy, 1);

        let legacy_ids: Vec<String> = sqlx::query_scalar("SELECT alert_id FROM alert_evidence_legacy")
            .fetch_all(pool)
            .await
            .unwrap();
        assert_eq!(legacy_ids, vec![orphan.event_id.to_string()]);
        assert!(!legacy_ids.contains(&healthy.event_id.to_string()));

        // 对账：非 legacy 缺口归零，legacy 单独报告且不阻断。
        let report = reconcile_evidence_integrity(pool, usize::MAX).await.unwrap();
        assert_eq!(report.missing_source_events, 0, "{report:?}");
        assert_eq!(report.legacy_orphan_alerts, 1, "{report:?}");
        assert_eq!(report.legacy_missing_events, 1, "{report:?}");
        assert!(!report.blocks_deletion());
        // 告警内容/引用未被改动。
        let bundle: Vec<u8> = sqlx::query_scalar(
            "SELECT evidence_ids FROM alert_evidence_ref_v2 WHERE alert_id = ?",
        )
        .bind(orphan.event_id.to_string())
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(!bundle.is_empty(), "legacy marking must not alter evidence references");
        db.close().await;
    }
}
