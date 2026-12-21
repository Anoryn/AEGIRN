//! 告警证据引用补种（0007/0008 升级回填）。
//!
//! 0007 将旧引用合并进字典化存储时可能丢失历史告警引用。本模块在停写窗口内
//! 按 `(event_time, event_id)` 游标分批核对待回填告警的载荷引用与现有
//! `alert_evidence_ref_v2`，合并补建并同事务对账；不可恢复的引用显式写入
//! `alert_evidence_missing`（带原因），批次失败整体回滚且游标不前进。

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{Sqlite, Transaction};
use tracing::info;
use aegirn_app_common::{AEGIRNError, AEGIRNResult};

use crate::alert_evidence_store::{
    persist_alert_references, AlertReferenceBatch,
};
use crate::alert_version::{content_hash_parts, derive_version, now_text};
use crate::Database;

const BACKFILL_BATCH_SIZE: i64 = 200;

#[derive(Debug, Clone, Default, Serialize)]
pub struct BackfillReport {
    pub complete: bool,
    pub total_alerts: i64,
    pub alerts_scanned: i64,
    pub references_inserted: i64,
    pub references_existing: i64,
    pub missing_count: i64,
    pub conflicts_count: i64,
    pub batches: u64,
}

/// 回填是否完成。状态行缺失（未迁移）按未完成处理，保留清理会继续等待。
pub(crate) async fn is_complete(db: &Database) -> Result<bool, sqlx::Error> {
    let pool = db
        .sqlite_pool()
        .ok_or_else(|| sqlx::Error::Protocol("SQLite store unavailable".to_string()))?;
    let complete: Option<i64> =
        sqlx::query_scalar("SELECT complete FROM alert_evidence_backfill_state WHERE singleton = 1")
            .fetch_optional(pool)
            .await?;
    Ok(complete.unwrap_or(0) != 0)
}

fn normalize_refs(value: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    if let Some(items) = value.get("source_event_ids").and_then(Value::as_array) {
        for item in items {
            let Some(text) = item.as_str() else { continue };
            let id = text.trim().to_ascii_lowercase();
            if id.is_empty() || !seen.insert(id.clone()) {
                continue;
            }
            out.push(id);
        }
    }
    out
}

async fn insert_missing(
    tx: &mut Transaction<'_, Sqlite>,
    alert_id: &str,
    alert_time: DateTime<Utc>,
    evidence_id: Option<&str>,
    reason: &str,
    detail: &str,
    now: &str,
) -> AEGIRNResult<()> {
    sqlx::query(
        "INSERT INTO alert_evidence_missing \
         (alert_id, alert_time, evidence_id, reason, detail, recorded_at) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(alert_id)
    .bind(alert_time)
    .bind(evidence_id)
    .bind(reason)
    .bind(detail)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map(|_| ())
    .map_err(|e| AEGIRNError::Database(format!("alert evidence missing record failed: {e}")))
}

async fn backfill_one_batch(
    db: &Database,
    cursor: Option<(DateTime<Utc>, String)>,
) -> AEGIRNResult<(usize, BackfillReport, Option<(DateTime<Utc>, String)>)> {
    let mut tx = db.begin_immediate_sqlite().await?;
    let rows: Vec<(String, DateTime<Utc>, i8, Value)> = match &cursor {
        Some((time, id)) => sqlx::query_as(
            "SELECT event_id, event_time, severity, payload FROM security_event \
             WHERE event_type = 'alert' \
               AND (event_time > ? OR (event_time = ? AND event_id > ?)) \
             ORDER BY event_time, event_id LIMIT ?",
        )
        .bind(time)
        .bind(time)
        .bind(id)
        .bind(BACKFILL_BATCH_SIZE)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| AEGIRNError::Database(format!("alert backfill scan failed: {e}")))?,
        None => sqlx::query_as(
            "SELECT event_id, event_time, severity, payload FROM security_event \
             WHERE event_type = 'alert' \
             ORDER BY event_time, event_id LIMIT ?",
        )
        .bind(BACKFILL_BATCH_SIZE)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| AEGIRNError::Database(format!("alert backfill scan failed: {e}")))?,
    };

    let now = now_text();
    let mut batch = BackfillReport::default();
    batch.alerts_scanned = rows.len() as i64;
    let mut last_cursor = cursor;

    struct Prepared {
        alert_id: String,
        alert_time: DateTime<Utc>,
        /// 告警事件真实严重度：内容哈希必须与实际存储行一致（曾因硬编码 0 造成 3,360 条误报）。
        severity: i8,
        payload: Value,
        evidence_ids: Vec<String>,
        declared: usize,
        truncated: bool,
        invalid_refs: bool,
    }
    let mut prepared: Vec<Prepared> = Vec::with_capacity(rows.len());
    for (alert_id, alert_time, severity, payload) in &rows {
        last_cursor = Some((*alert_time, alert_id.clone()));
        let evidence_ids = normalize_refs(payload);
        let declared = payload
            .get("source_event_ids_total")
            .and_then(Value::as_u64)
            .map(|value| value as usize)
            .unwrap_or(evidence_ids.len());
        let truncated = payload
            .get("source_event_ids_truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || declared > evidence_ids.len();
        let invalid_refs = payload.get("source_event_ids").is_some()
            && !payload.get("source_event_ids").is_some_and(Value::is_array);
        prepared.push(Prepared {
            alert_id: alert_id.clone(),
            alert_time: *alert_time,
            severity: *severity,
            payload: payload.clone(),
            evidence_ids,
            declared,
            truncated,
            invalid_refs,
        });
    }

    let alert_ids: Vec<String> = prepared.iter().map(|p| p.alert_id.clone()).collect();
    // 批量读取既有引用 blob。
    let mut existing_blobs: std::collections::HashMap<String, Vec<u8>> =
        std::collections::HashMap::new();
    for chunk in alert_ids.chunks(400) {
        let placeholders = vec!["?"; chunk.len()].join(",");
        let sql = format!(
            "SELECT alert_id, evidence_ids FROM alert_evidence_ref_v2 WHERE alert_id IN ({placeholders})"
        );
        let mut query = sqlx::query_as::<_, (String, Vec<u8>)>(&sql);
        for id in chunk {
            query = query.bind(id.as_str());
        }
        for (id, blob) in query
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| AEGIRNError::Database(format!("backfill bundle read failed: {e}")))?
        {
            existing_blobs.insert(id, blob);
        }
    }

    let mut all_ids: HashSet<String> = HashSet::new();
    for item in &prepared {
        for id in &item.evidence_ids {
            all_ids.insert(id.clone());
        }
    }
    let all_ids: Vec<String> = all_ids.into_iter().collect();

    // 批量加载字典映射与源事件存在性（分块 IN，避免逐 ID 查询）。
    let mut id_to_pin: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
    for chunk in all_ids.chunks(400) {
        let placeholders = vec!["?"; chunk.len()].join(",");
        let sql = format!(
            "SELECT evidence_id, pin_id FROM evidence_id_map WHERE evidence_id IN ({placeholders})"
        );
        let mut query = sqlx::query_as::<_, (String, i64)>(&sql);
        for id in chunk {
            query = query.bind(id.as_str());
        }
        for (evidence_id, pin_id) in query
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| AEGIRNError::Database(format!("backfill dictionary read failed: {e}")))?
        {
            let pin = u32::try_from(pin_id).map_err(|_| {
                AEGIRNError::Database("evidence dictionary id exceeds u32".to_string())
            })?;
            id_to_pin.insert(evidence_id, pin);
        }
    }

    let mut existing_sources: HashSet<String> = HashSet::new();
    for chunk in all_ids.chunks(400) {
        let placeholders = vec!["?"; chunk.len()].join(",");
        let sql = format!("SELECT event_id FROM security_event WHERE event_id IN ({placeholders})");
        let mut query = sqlx::query_as::<_, (String,)>(&sql);
        for id in chunk {
            query = query.bind(id.as_str());
        }
        for (event_id,) in query
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| AEGIRNError::Database(format!("backfill source probe failed: {e}")))?
        {
            existing_sources.insert(event_id);
        }
    }

    // 先为每条告警计算旧/新集合，并记录缺失原因。
    struct Plan {
        alert_id: String,
        alert_time: DateTime<Utc>,
        severity: i8,
        evidence_ids: Vec<String>,
        payload: Value,
        old_list: Vec<u32>,
        expected_count: usize,
        needs_persist: bool,
    }
    let mut plans: Vec<Plan> = Vec::with_capacity(prepared.len());
    for item in prepared {
        if item.truncated {
            batch.missing_count += 1;
            insert_missing(
                &mut tx,
                &item.alert_id,
                item.alert_time,
                None,
                "payload_truncated",
                &format!(
                    "declared={}, retained={}",
                    item.declared,
                    item.evidence_ids.len()
                ),
                &now,
            )
            .await?;
        } else if item.invalid_refs {
            batch.missing_count += 1;
            insert_missing(
                &mut tx,
                &item.alert_id,
                item.alert_time,
                None,
                "payload_invalid_refs",
                "source_event_ids is not an array",
                &now,
            )
            .await?;
        }
        for evidence_id in &item.evidence_ids {
            if !existing_sources.contains(evidence_id) {
                batch.missing_count += 1;
                insert_missing(
                    &mut tx,
                    &item.alert_id,
                    item.alert_time,
                    Some(evidence_id),
                    "source_event_missing",
                    "referenced source event not found",
                    &now,
                )
                .await?;
            }
        }

        let old_list: Vec<u32> = match existing_blobs.get(&item.alert_id) {
            Some(blob) => crate::alert_evidence_store::decode_pin_ids(blob)?,
            None => Vec::new(),
        };
        let old_set: std::collections::BTreeSet<u32> = old_list.iter().copied().collect();
        batch.references_existing += old_list.len() as i64;

        let all_mapped = item
            .evidence_ids
            .iter()
            .all(|id| id_to_pin.contains_key(id));
        let new_set: std::collections::BTreeSet<u32> = item
            .evidence_ids
            .iter()
            .filter_map(|id| id_to_pin.get(id).copied())
            .collect();
        // 载荷引用已被既有完整引用覆盖（截断载荷是旧引用的子集）时无需重写。
        let needs_persist = !(all_mapped && new_set.is_subset(&old_set));
        let expected_count = if needs_persist {
            0 // 持久化后再计算
        } else {
            old_set.len()
        };
        plans.push(Plan {
            alert_id: item.alert_id,
            alert_time: item.alert_time,
            severity: item.severity,
            evidence_ids: item.evidence_ids,
            payload: item.payload,
            old_list,
            expected_count,
            needs_persist,
        });
    }

    // 仅为需要补建引用的告警加载旧 pin 对应证据 ID，并执行合并写入。
    let mut needed_pins: HashSet<u32> = HashSet::new();
    for plan in &plans {
        if plan.needs_persist {
            needed_pins.extend(plan.old_list.iter().copied());
        }
    }
    let needed_pins: Vec<u32> = needed_pins.into_iter().collect();
    let mut pin_to_evidence: std::collections::HashMap<u32, String> =
        std::collections::HashMap::new();
    for chunk in needed_pins.chunks(400) {
        let placeholders = vec!["?"; chunk.len()].join(",");
        let sql = format!(
            "SELECT pin_id, evidence_id FROM evidence_id_map WHERE pin_id IN ({placeholders})"
        );
        let mut query = sqlx::query_as::<_, (i64, String)>(&sql);
        for pin in chunk {
            query = query.bind(i64::from(*pin));
        }
        for (pin_id, evidence_id) in query
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| AEGIRNError::Database(format!("backfill pin map read failed: {e}")))?
        {
            let pin = u32::try_from(pin_id).map_err(|_| {
                AEGIRNError::Database("evidence dictionary id exceeds u32".to_string())
            })?;
            pin_to_evidence.insert(pin, evidence_id);
        }
    }

    let mut expected_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for plan in plans {
        let mut expected = plan.expected_count;
        if plan.needs_persist {
            let mut merged: Vec<String> = Vec::new();
            let mut seen: HashSet<String> = HashSet::new();
            for pin in &plan.old_list {
                let Some(evidence_id) = pin_to_evidence.get(pin) else {
                    return Err(AEGIRNError::Database(format!(
                        "backfill dictionary missing pin_id {pin}"
                    )));
                };
                if seen.insert(evidence_id.clone()) {
                    merged.push(evidence_id.clone());
                }
            }
            let existing_len = merged.len();
            for evidence_id in &plan.evidence_ids {
                if seen.insert(evidence_id.clone()) {
                    merged.push(evidence_id.clone());
                }
            }
            if !merged.is_empty() {
                let reference = AlertReferenceBatch {
                    alert_id: plan.alert_id.clone(),
                    alert_time: plan.alert_time,
                    evidence_ids: merged,
                };
                persist_alert_references(&mut tx, &[reference]).await?;
                let indexed: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM alert_evidence_index WHERE alert_id = ?",
                )
                .bind(&plan.alert_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| AEGIRNError::Database(format!("backfill reconcile failed: {e}")))?;
                expected = indexed as usize;
                batch.references_inserted += indexed as i64 - existing_len as i64;
            }
        }
        expected_counts.insert(plan.alert_id.clone(), expected);

        let version = derive_version(&plan.payload);
        let hash = content_hash_parts(plan.alert_time, plan.severity, &plan.payload);
        sqlx::query(
            "INSERT OR IGNORE INTO alert_version_state \
             (alert_id, accepted_version, content_hash, tombstone, updated_at) \
             VALUES (?, ?, ?, 0, ?)",
        )
        .bind(&plan.alert_id)
        .bind(version)
        .bind(&hash)
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(|e| AEGIRNError::Database(format!("backfill version state failed: {e}")))?;
    }

    // 批次级同事务对账：每条告警反向索引条目数必须等于预期引用数。
    for chunk in alert_ids.chunks(400) {
        let placeholders = vec!["?"; chunk.len()].join(",");
        let sql = format!(
            "SELECT alert_id, COUNT(*) FROM alert_evidence_index \
             WHERE alert_id IN ({placeholders}) GROUP BY alert_id"
        );
        let mut query = sqlx::query_as::<_, (String, i64)>(&sql);
        for id in chunk {
            query = query.bind(id.as_str());
        }
        let mut actual = std::collections::HashMap::new();
        for (alert_id, count) in query
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| AEGIRNError::Database(format!("backfill index verify failed: {e}")))?
        {
            actual.insert(alert_id, count as usize);
        }
        for id in chunk {
            let expected = expected_counts.get(id).copied().unwrap_or(0);
            let got = actual.get(id).copied().unwrap_or(0);
            if got != expected {
                return Err(AEGIRNError::Database(format!(
                    "backfill reconcile mismatch for alert {id}: indexed={got}, expected={expected}"
                )));
            }
        }
    }

    let complete = rows.len() < BACKFILL_BATCH_SIZE as usize;
    let updated = sqlx::query(
        "UPDATE alert_evidence_backfill_state SET \
           alerts_scanned = alerts_scanned + ?, \
           references_inserted = references_inserted + ?, \
           references_existing = references_existing + ?, \
           missing_count = missing_count + ?, \
           conflicts_count = conflicts_count + ?, \
           last_event_time = COALESCE(?, last_event_time), \
           last_event_id = COALESCE(?, last_event_id), \
           complete = CASE WHEN complete = 1 THEN 1 ELSE ? END, \
           updated_at = ? \
         WHERE singleton = 1",
    )
    .bind(batch.alerts_scanned)
    .bind(batch.references_inserted)
    .bind(batch.references_existing)
    .bind(batch.missing_count)
    .bind(batch.conflicts_count)
    .bind(last_cursor.as_ref().map(|(time, _)| *time))
    .bind(last_cursor.as_ref().map(|(_, id)| id.as_str()))
    .bind(i64::from(complete))
    .bind(&now)
    .execute(&mut *tx)
    .await
    .map_err(|e| AEGIRNError::Database(format!("backfill state update failed: {e}")))?;
    if updated.rows_affected() != 1 {
        return Err(AEGIRNError::Database(
            "alert evidence backfill state row missing".to_string(),
        ));
    }
    tx.commit()
        .await
        .map_err(|e| AEGIRNError::Database(format!("backfill batch commit failed: {e}")))?;
    Ok((rows.len(), batch, last_cursor))
}

/// 执行历史告警证据引用回填。批次内同事务对账，失败整体回滚；游标随成功批次推进。
pub async fn backfill(db: &Database) -> AEGIRNResult<BackfillReport> {
    let pool = db
        .sqlite_pool()
        .ok_or_else(|| AEGIRNError::Database("SQLite store unavailable".to_string()))?;
    let state: Option<(i64, Option<DateTime<Utc>>, Option<String>)> = sqlx::query_as(
        "SELECT complete, last_event_time, last_event_id \
         FROM alert_evidence_backfill_state WHERE singleton = 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|e| AEGIRNError::Database(format!("backfill state read failed: {e}")))?;
    let (complete, mut cursor) = match state {
        Some((complete, time, id)) => (
            complete != 0,
            match (time, id) {
                (Some(time), Some(id)) if !id.is_empty() => Some((time, id)),
                _ => None,
            },
        ),
        None => {
            let now = now_text();
            sqlx::query(
                "INSERT OR IGNORE INTO alert_evidence_backfill_state \
                 (singleton, complete, total_alerts, alerts_scanned, references_inserted, \
                  references_existing, missing_count, conflicts_count, updated_at) \
                 VALUES (1, 0, (SELECT COUNT(*) FROM security_event WHERE event_type = 'alert'), 0, 0, 0, 0, 0, ?)",
            )
            .bind(&now)
            .execute(pool)
            .await
            .map_err(|e| AEGIRNError::Database(format!("backfill state init failed: {e}")))?;
            (false, None)
        }
    };

    if !complete {
        // 记录总量基线（若为 0 则直接标记完成）。
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM security_event WHERE event_type = 'alert'",
        )
        .fetch_one(pool)
        .await
        .map_err(|e| AEGIRNError::Database(format!("backfill count failed: {e}")))?;
        sqlx::query("UPDATE alert_evidence_backfill_state SET total_alerts = ? WHERE singleton = 1")
            .bind(total)
            .execute(pool)
            .await
            .map_err(|e| AEGIRNError::Database(format!("backfill total update failed: {e}")))?;
    }

    let mut batches = 0u64;
    if !complete && total_alerts_needs_work(db).await? {
        loop {
            let (seen, _batch, next_cursor) = backfill_one_batch(db, cursor.clone()).await?;
            batches += 1;
            cursor = next_cursor;
            if seen < BACKFILL_BATCH_SIZE as usize {
                break;
            }
        }
        let now = now_text();
        sqlx::query(
            "UPDATE alert_evidence_backfill_state SET complete = 1, updated_at = ? WHERE singleton = 1",
        )
        .bind(&now)
        .execute(pool)
        .await
        .map_err(|e| AEGIRNError::Database(format!("backfill completion failed: {e}")))?;
    }

    let report = read_report(db).await?;
    info!(
        complete = report.complete,
        scanned = report.alerts_scanned,
        inserted = report.references_inserted,
        missing = report.missing_count,
        batches,
        "alert evidence backfill finished"
    );
    Ok(report)
}

async fn total_alerts_needs_work(db: &Database) -> AEGIRNResult<bool> {
    let pool = db.sqlite_pool().expect("SQLite database");
    let total: Option<i64> =
        sqlx::query_scalar("SELECT total_alerts FROM alert_evidence_backfill_state WHERE singleton = 1")
            .fetch_optional(pool)
            .await
            .map_err(|e| AEGIRNError::Database(format!("backfill total read failed: {e}")))?;
    Ok(total.unwrap_or(1) > 0)
}

async fn read_report(db: &Database) -> AEGIRNResult<BackfillReport> {
    let pool = db.sqlite_pool().expect("SQLite database");
    let row: Option<(i64, i64, i64, i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT complete, total_alerts, alerts_scanned, references_inserted, \
                references_existing, missing_count, conflicts_count \
         FROM alert_evidence_backfill_state WHERE singleton = 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|e| AEGIRNError::Database(format!("backfill report read failed: {e}")))?;
    let Some((complete, total_alerts, alerts_scanned, references_inserted, references_existing, missing_count, conflicts_count)) = row else {
        return Err(AEGIRNError::Database("backfill state row missing".to_string()));
    };
    Ok(BackfillReport {
        complete: complete != 0,
        total_alerts,
        alerts_scanned,
        references_inserted,
        references_existing,
        missing_count,
        conflicts_count,
        batches: 0,
    })
}

/// 历史回填内容哈希修复报告。
#[derive(Debug, Clone, Default, Serialize)]
pub struct RepairReport {
    /// 扫描的告警/版本状态行数。
    pub scanned: u64,
    /// 已按真实 severity 重算并修复 `content_hash` 的条数。
    pub repaired: u64,
    /// 不符合回填缺陷特征、无法确定性修复而保留原样的条数。
    pub unresolved: u64,
}

/// 修复 0008 回填缺陷（`content_hash` 使用 severity=0）造成的版本哈希不一致。
///
/// 仅当“存储 hash == 使用 severity=0 重算的 hash”且 `accepted_version == derive_version(payload)`
/// 时才用真实 severity 重算并更新；其它任何不一致都不擅自修改（计入 unresolved）。
/// 幂等：已修复的行再次运行直接匹配跳过。
pub async fn repair_backfill_content_hashes(
    pool: &sqlx::SqlitePool,
) -> Result<RepairReport, sqlx::Error> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let rows: Vec<(String, DateTime<Utc>, i8, Value, i64, String)> = sqlx::query_as(
        "SELECT e.event_id, e.event_time, e.severity, e.payload, \
                s.accepted_version, s.content_hash \
         FROM security_event e \
         JOIN alert_version_state s ON s.alert_id = e.event_id \
         WHERE e.event_type = 'alert' AND s.tombstone = 0",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut report = RepairReport::default();
    for (alert_id, event_time, severity, payload, accepted_version, stored_hash) in rows {
        report.scanned += 1;
        let recomputed = content_hash_parts(event_time, severity, &payload);
        let derived_version = derive_version(&payload);
        if stored_hash == recomputed {
            if accepted_version != derived_version {
                // 版本号不一致不属于回填哈希缺陷，保留原样并如实计入 unresolved。
                report.unresolved += 1;
            }
            continue;
        }
        let zero_hash = content_hash_parts(event_time, 0, &payload);
        if stored_hash == zero_hash && accepted_version == derived_version {
            sqlx::query("UPDATE alert_version_state SET content_hash = ? WHERE alert_id = ?")
                .bind(&recomputed)
                .bind(&alert_id)
                .execute(&mut *tx)
                .await?;
            report.repaired += 1;
        } else {
            report.unresolved += 1;
        }
    }
    tx.commit().await?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert_evidence_store::{alert_evidence_ids, reconcile_evidence_integrity};
    use aegirn_app_common::DeviceId;
    use chrono::TimeDelta;

    async fn insert_event(
        db: &Database,
        event_id: &str,
        event_type: &str,
        payload: Value,
        at: DateTime<Utc>,
    ) {
        sqlx::query(
            "INSERT INTO security_event (event_id, device_id, event_type, event_time, ingest_time, source, severity, schema_version, payload) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(event_id)
        .bind(DeviceId::new().to_string())
        .bind(event_type)
        .bind(at)
        .bind(at)
        .bind("backfill-test")
        .bind(1i8)
        .bind(1i16)
        .bind(payload.to_string())
        .execute(db.sqlite_pool().unwrap())
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn backfill_rebuilds_history_and_records_missing_reasons() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("backfill.db")).await;
        let now = Utc::now() - TimeDelta::minutes(5);
        let evidence = uuid::Uuid::new_v4().to_string();
        let missing = uuid::Uuid::new_v4().to_string();
        insert_event(&db, &evidence, "file", serde_json::json!({"path":"C:\\x"}), now).await;
        let alert_id = uuid::Uuid::new_v4().to_string();
        insert_event(
            &db,
            &alert_id,
            "alert",
            serde_json::json!({
                "rule_id": "net.high_conn_rate.v1",
                "rule_version": "1.0.0",
                "source_event_ids": [evidence, missing],
                "source_event_ids_total": 3,
                "source_event_ids_truncated": true
            }),
            now,
        )
        .await;

        sqlx::query(
            "UPDATE alert_evidence_backfill_state SET complete = 0, total_alerts = 1, \
             alerts_scanned = 0, references_inserted = 0, references_existing = 0, \
             missing_count = 0, last_event_time = NULL, last_event_id = NULL WHERE singleton = 1",
        )
        .execute(db.sqlite_pool().unwrap())
        .await
        .unwrap();
        assert!(!is_complete(&db).await.unwrap(), "回填未完成前必须如实报告");

        let report = backfill(&db).await.unwrap();
        assert!(report.complete);
        assert!(report.alerts_scanned >= 1);
        assert!(report.references_inserted >= 2);
        assert!(report.missing_count >= 2, "截断与源丢失都要显式记录");
        assert!(is_complete(&db).await.unwrap());

        let refs = alert_evidence_ids(&db, &alert_id).await.unwrap();
        assert!(refs.contains(&evidence));
        assert!(refs.contains(&missing));

        let reasons: Vec<(String, i64)> = sqlx::query_as(
            "SELECT reason, COUNT(*) FROM alert_evidence_missing GROUP BY reason ORDER BY reason",
        )
        .fetch_all(db.sqlite_pool().unwrap())
        .await
        .unwrap();
        assert!(reasons.iter().any(|(reason, _)| reason == "payload_truncated"));
        assert!(reasons.iter().any(|(reason, _)| reason == "source_event_missing"));

        let missing_before = report.missing_count;
        let again = backfill(&db).await.unwrap();
        assert_eq!(again.missing_count, missing_before);
        db.close().await;
    }

    #[tokio::test]
    async fn backfill_version_hash_uses_real_alert_severity() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("backfill_sev.db")).await;
        let now = Utc::now() - TimeDelta::minutes(5);
        let evidence = uuid::Uuid::new_v4().to_string();
        insert_event(&db, &evidence, "file", serde_json::json!({"path": "C:\\x"}), now).await;
        let alert_id = uuid::Uuid::new_v4().to_string();
        let payload = serde_json::json!({
            "rule_id": "r",
            "rule_version": "1.0.0",
            "source_event_ids": [evidence]
        });
        // insert_event 固定写入 severity=1；若回填仍按 0 计算则哈希必然不一致。
        insert_event(&db, &alert_id, "alert", payload.clone(), now).await;
        sqlx::query(
            "UPDATE alert_evidence_backfill_state SET complete = 0, total_alerts = 1, \
             alerts_scanned = 0, references_inserted = 0, references_existing = 0, \
             missing_count = 0, last_event_time = NULL, last_event_id = NULL WHERE singleton = 1",
        )
        .execute(db.sqlite_pool().unwrap())
        .await
        .unwrap();
        backfill(&db).await.unwrap();
        let stored: String =
            sqlx::query_scalar("SELECT content_hash FROM alert_version_state WHERE alert_id = ?")
                .bind(&alert_id)
                .fetch_one(db.sqlite_pool().unwrap())
                .await
                .unwrap();
        assert_eq!(
            stored,
            crate::alert_version::content_hash_parts(now, 1, &payload),
            "backfill must hash with the real alert severity"
        );
        db.close().await;
    }

    #[tokio::test]
    async fn repair_fixes_backfill_severity_zero_hash_only_for_repairable_rows() {
        use aegirn_event_model::{EventType, Severity, UnifiedEvent};
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("repair.db")).await;
        let writer = crate::BatchWriter::new(Default::default()).unwrap();
        let source = UnifiedEvent::new(
            DeviceId::new(),
            EventType::File,
            Utc::now(),
            "repair-test",
            Severity::Low,
            serde_json::json!({}),
        );
        let evidence = source.event_id.to_string();
        let alert = UnifiedEvent::new(
            DeviceId::new(),
            EventType::Alert,
            Utc::now(),
            "repair-test",
            Severity::High,
            serde_json::json!({
                "rule_id": "repair",
                "rule_version": "1.0.0",
                "source_event_ids": [evidence]
            }),
        );
        let alert_id = alert.event_id.to_string();
        let alert_time = alert.event_time;
        let payload = alert.payload.clone();
        writer.write_batch(&db, &[source, alert]).await.unwrap();
        let pool = db.sqlite_pool().unwrap();

        // 模拟 0008 回填缺陷：content_hash 用 severity=0 计算。
        let bad_hash = crate::alert_version::content_hash_parts(alert_time, 0, &payload);
        sqlx::query("UPDATE alert_version_state SET content_hash = ? WHERE alert_id = ?")
            .bind(&bad_hash)
            .bind(&alert_id)
            .execute(pool)
            .await
            .unwrap();
        let before = reconcile_evidence_integrity(pool, usize::MAX).await.unwrap();
        assert_eq!(before.alert_version_mismatches, 1, "{before:?}");

        let report = repair_backfill_content_hashes(pool).await.unwrap();
        assert_eq!(report.repaired, 1, "{report:?}");
        assert_eq!(report.unresolved, 0, "{report:?}");
        let after = reconcile_evidence_integrity(pool, usize::MAX).await.unwrap();
        assert_eq!(after.alert_version_mismatches, 0, "{after:?}");
        let again = repair_backfill_content_hashes(pool).await.unwrap();
        assert_eq!(again.repaired, 0, "repair must be idempotent");

        // 非回填缺陷（accepted_version 被篡改）：不擅自修改，计入 unresolved。
        sqlx::query("UPDATE alert_version_state SET accepted_version = 7 WHERE alert_id = ?")
            .bind(&alert_id)
            .execute(pool)
            .await
            .unwrap();
        let unresolved = repair_backfill_content_hashes(pool).await.unwrap();
        assert_eq!(unresolved.repaired, 0);
        assert_eq!(unresolved.unresolved, 1, "{unresolved:?}");
        db.close().await;
    }

    #[tokio::test]
    async fn backfill_batch_failure_rolls_back_without_advancing_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("backfill_fail.db")).await;
        let now = Utc::now() - TimeDelta::minutes(5);
        let alert_id = uuid::Uuid::new_v4().to_string();
        insert_event(
            &db,
            &alert_id,
            "alert",
            serde_json::json!({"source_event_ids": [uuid::Uuid::new_v4().to_string()]}),
            now,
        )
        .await;
        sqlx::query(
            "UPDATE alert_evidence_backfill_state SET complete = 0, total_alerts = 1, \
             last_event_time = NULL, last_event_id = NULL WHERE singleton = 1",
        )
        .execute(db.sqlite_pool().unwrap())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO alert_evidence_ref_v2(alert_id, alert_time, evidence_ids) VALUES (?, ?, ?)",
        )
        .bind(&alert_id)
        .bind(now)
        .bind(vec![1u8, 2, 3])
        .execute(db.sqlite_pool().unwrap())
        .await
        .unwrap();

        let result = backfill(&db).await;
        assert!(result.is_err(), "损坏引用必须返回错误而非伪装完成");
        assert!(!is_complete(&db).await.unwrap());
        let cursor: (Option<String>,) = sqlx::query_as(
            "SELECT last_event_id FROM alert_evidence_backfill_state WHERE singleton = 1",
        )
        .fetch_one(db.sqlite_pool().unwrap())
        .await
        .unwrap();
        assert!(cursor.0.is_none(), "失败批次不得推进游标");
        db.close().await;
    }

    #[tokio::test]
    async fn backfill_resumes_from_cursor_and_is_idempotent() {
        use chrono::TimeDelta;
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("resume.db")).await;
        let base = Utc::now() - TimeDelta::minutes(10);
        let e1 = uuid::Uuid::new_v4().to_string();
        let e2 = uuid::Uuid::new_v4().to_string();
        insert_event(&db, &e1, "file", serde_json::json!({"path":"C:\\1"}), base).await;
        insert_event(&db, &e2, "file", serde_json::json!({"path":"C:\\2"}), base).await;
        let a1 = uuid::Uuid::new_v4().to_string();
        let a2 = uuid::Uuid::new_v4().to_string();
        insert_event(&db, &a1, "alert", serde_json::json!({"source_event_ids": [e1]}), base).await;
        insert_event(
            &db,
            &a2,
            "alert",
            serde_json::json!({"source_event_ids": [e2]}),
            base + TimeDelta::seconds(1),
        )
        .await;
        // 模拟上次中断：游标已到 a1，扫描计数为 1。
        sqlx::query(
            "UPDATE alert_evidence_backfill_state SET complete = 0, total_alerts = 2, \
             alerts_scanned = 1, last_event_time = ?, last_event_id = ? WHERE singleton = 1",
        )
        .bind(base)
        .bind(&a1)
        .execute(db.sqlite_pool().unwrap())
        .await
        .unwrap();
        let report = backfill(&db).await.unwrap();
        assert!(report.complete);
        assert_eq!(report.alerts_scanned, 2, "恢复后只扫描游标之后的告警");
        assert_eq!(alert_evidence_ids(&db, &a2).await.unwrap(), vec![e2]);
        // 重复执行：不再重复扫描/写入。
        let again = backfill(&db).await.unwrap();
        assert_eq!(again.alerts_scanned, 2);
        assert_eq!(again.references_inserted, report.references_inserted);
        db.close().await;
    }
}
