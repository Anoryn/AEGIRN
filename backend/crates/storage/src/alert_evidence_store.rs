//! 告警证据引用的字典化存储（迁移 0007/0008）。
//!
//! - `evidence_id_map`：每个证据 ID 只保存一次，分配紧凑整数 `pin_id`；
//! - `alert_evidence_ref_v2`：每个告警一行，`evidence_ids` 为 `pin_id` 的
//!   大端 u32 序列，保留完整引用有序集合；
//! - `alert_evidence_index`：`pin_id -> alert_id` 反向索引，支持按证据 ID 反查告警；
//! - `evidence_pin_state`：引用计数与零引用起点，用于安全窗后回收字典条目。
//!
//! 删除告警会级联删除引用与反向索引；字典条目不再永久保留，零引用后进入
//! 安全窗，安全窗结束由保留清理统一回收。

use std::collections::{BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Utc};
use sqlx::{Sqlite, SqlitePool, Transaction};
use aegirn_app_common::{AEGIRNError, AEGIRNResult};

use crate::alert_version::now_text;
use crate::Database;

/// 证据字典零引用后的安全窗（秒）：期间允许重放/恢复，期满随 Retention 回收。
pub const EVIDENCE_PIN_SAFETY_WINDOW_SECS: i64 = 24 * 3600;

/// 需要写入引用存储的一批告警证据。
#[derive(Debug, Clone)]
pub(crate) struct AlertReferenceBatch {
    pub(crate) alert_id: String,
    pub(crate) alert_time: DateTime<Utc>,
    pub(crate) evidence_ids: Vec<String>,
}

fn decode_pin_blob(blob: &[u8]) -> AEGIRNResult<Vec<u32>> {
    if blob.len() % 4 != 0 {
        return Err(AEGIRNError::Database(
            "corrupt alert evidence bundle length".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(blob.len() / 4);
    for chunk in blob.chunks_exact(4) {
        out.push(u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
    Ok(out)
}

fn encode_pin_blob(pin_ids: &[u32]) -> Vec<u8> {
    pin_ids
        .iter()
        .flat_map(|id| id.to_be_bytes().to_vec())
        .collect()
}

async fn refresh_pin_states(
    tx: &mut Transaction<'_, Sqlite>,
    pin_ids: &BTreeSet<u32>,
) -> AEGIRNResult<()> {
    let now = now_text();
    for &pin_id in pin_ids {
        sqlx::query(
            "INSERT OR IGNORE INTO evidence_pin_state(pin_id, ref_count, zero_since) VALUES (?, 0, ?)",
        )
        .bind(i64::from(pin_id))
        .bind(&now)
        .execute(&mut **tx)
        .await
        .map_err(|e| AEGIRNError::Database(format!("pin state init failed: {e}")))?;

        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM alert_evidence_index WHERE pin_id = ?")
                .bind(i64::from(pin_id))
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| AEGIRNError::Database(format!("pin refcount failed: {e}")))?;

        if count > 0 {
            sqlx::query(
                "UPDATE evidence_pin_state SET ref_count = ?, zero_since = NULL WHERE pin_id = ?",
            )
            .bind(count)
            .bind(i64::from(pin_id))
            .execute(&mut **tx)
            .await
            .map_err(|e| AEGIRNError::Database(format!("pin state update failed: {e}")))?;
        } else {
            sqlx::query(
                "UPDATE evidence_pin_state \
                 SET ref_count = 0, zero_since = COALESCE(zero_since, ?) WHERE pin_id = ?",
            )
            .bind(&now)
            .bind(i64::from(pin_id))
            .execute(&mut **tx)
            .await
            .map_err(|e| AEGIRNError::Database(format!("pin state zero failed: {e}")))?;
        }
    }
    Ok(())
}

/// 将完整证据引用写入字典化存储。调用方必须保证告警事件已在同一事务插入。
pub(crate) async fn persist_alert_references(
    tx: &mut Transaction<'_, Sqlite>,
    batches: &[AlertReferenceBatch],
) -> AEGIRNResult<()> {
    let mut pin_cache: HashMap<String, u32> = HashMap::new();

    for batch in batches {
        let old_blob: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT evidence_ids FROM alert_evidence_ref_v2 WHERE alert_id = ?",
        )
        .bind(batch.alert_id.as_str())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| AEGIRNError::Database(format!("alert evidence bundle read failed: {e}")))?;
        let old_pins: BTreeSet<u32> = match old_blob.as_deref() {
            Some(blob) => decode_pin_blob(blob)?.into_iter().collect(),
            None => BTreeSet::new(),
        };

        let mut pin_ids = Vec::with_capacity(batch.evidence_ids.len());
        let mut seen = HashSet::with_capacity(batch.evidence_ids.len());

        for raw in &batch.evidence_ids {
            let evidence_id = raw.trim().to_ascii_lowercase();
            if evidence_id.is_empty() || !seen.insert(evidence_id.clone()) {
                continue;
            }
            let pin_id = match pin_cache.get(&evidence_id) {
                Some(id) => *id,
                None => {
                    let inserted: Option<i64> = sqlx::query_scalar(
                        "INSERT OR IGNORE INTO evidence_id_map(evidence_id) VALUES (?) RETURNING pin_id",
                    )
                    .bind(evidence_id.as_str())
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(|e| AEGIRNError::Database(format!("evidence dictionary insert failed: {e}")))?;
                    let raw_id = match inserted {
                        Some(id) => id,
                        None => sqlx::query_scalar(
                            "SELECT pin_id FROM evidence_id_map WHERE evidence_id = ?",
                        )
                        .bind(evidence_id.as_str())
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(|e| AEGIRNError::Database(format!("evidence dictionary lookup failed: {e}")))?,
                    };
                    let id = u32::try_from(raw_id).map_err(|_| {
                        AEGIRNError::Database("evidence dictionary id exceeds u32".to_string())
                    })?;
                    pin_cache.insert(evidence_id, id);
                    id
                }
            };
            pin_ids.push(pin_id);
        }

        let new_pins: BTreeSet<u32> = pin_ids.iter().copied().collect();
        for stale in old_pins.difference(&new_pins) {
            sqlx::query("DELETE FROM alert_evidence_index WHERE alert_id = ? AND pin_id = ?")
                .bind(batch.alert_id.as_str())
                .bind(i64::from(*stale))
                .execute(&mut **tx)
                .await
                .map_err(|e| AEGIRNError::Database(format!("alert evidence index prune failed: {e}")))?;
        }

        let blob = encode_pin_blob(&pin_ids);
        sqlx::query(
            "INSERT INTO alert_evidence_ref_v2 (alert_id, alert_time, evidence_ids) VALUES (?, ?, ?) \
             ON CONFLICT(alert_id) DO UPDATE SET \
               alert_time = excluded.alert_time, evidence_ids = excluded.evidence_ids",
        )
        .bind(batch.alert_id.as_str())
        .bind(batch.alert_time)
        .bind(&blob)
        .execute(&mut **tx)
        .await
        .map_err(|e| AEGIRNError::Database(format!("alert evidence bundle insert failed: {e}")))?;

        for pin_id in &new_pins {
            sqlx::query(
                "INSERT OR IGNORE INTO alert_evidence_index (pin_id, alert_id) VALUES (?, ?)",
            )
            .bind(i64::from(*pin_id))
            .bind(batch.alert_id.as_str())
            .execute(&mut **tx)
            .await
            .map_err(|e| AEGIRNError::Database(format!("alert evidence reverse index insert failed: {e}")))?;
        }

        let affected: BTreeSet<u32> = old_pins.union(&new_pins).copied().collect();
        refresh_pin_states(tx, &affected).await?;
    }
    Ok(())
}

/// 事务内按告警 ID 读取完整证据 ID 列表。
pub(crate) async fn alert_evidence_ids_tx(
    tx: &mut Transaction<'_, Sqlite>,
    alert_id: &str,
) -> AEGIRNResult<Vec<String>> {
    let blob: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT evidence_ids FROM alert_evidence_ref_v2 WHERE alert_id = ?",
    )
    .bind(alert_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| AEGIRNError::Database(format!("alert evidence bundle read failed: {e}")))?;
    let Some(blob) = blob else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for pin_id in decode_pin_blob(&blob)? {
        let evidence_id: Option<String> = sqlx::query_scalar(
            "SELECT evidence_id FROM evidence_id_map WHERE pin_id = ?",
        )
        .bind(i64::from(pin_id))
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| AEGIRNError::Database(format!("evidence dictionary read failed: {e}")))?;
        match evidence_id {
            Some(id) => out.push(id),
            None => {
                return Err(AEGIRNError::Database(format!(
                    "evidence dictionary missing pin_id {pin_id}"
                )))
            }
        }
    }
    Ok(out)
}

/// 按告警 ID 读取完整证据 ID 列表（与写入顺序一致）。
pub async fn alert_evidence_ids(db: &Database, alert_id: &str) -> AEGIRNResult<Vec<String>> {
    let pool = db.sqlite_pool().expect("SQLite database");
    let blob: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT evidence_ids FROM alert_evidence_ref_v2 WHERE alert_id = ?",
    )
    .bind(alert_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| AEGIRNError::Database(format!("alert evidence bundle read failed: {e}")))?;
    let Some(blob) = blob else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for pin_id in decode_pin_blob(&blob)? {
        let evidence_id: Option<String> = sqlx::query_scalar(
            "SELECT evidence_id FROM evidence_id_map WHERE pin_id = ?",
        )
        .bind(i64::from(pin_id))
        .fetch_optional(pool)
        .await
        .map_err(|e| AEGIRNError::Database(format!("evidence dictionary read failed: {e}")))?;
        if let Some(id) = evidence_id {
            out.push(id);
        }
    }
    Ok(out)
}

/// 按证据 ID 反查关联告警。
pub async fn alerts_for_evidence(db: &Database, evidence_id: &str) -> AEGIRNResult<Vec<String>> {
    let pool = db.sqlite_pool().expect("SQLite database");
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT i.alert_id FROM alert_evidence_index i \
         JOIN evidence_id_map m ON m.pin_id = i.pin_id \
         WHERE m.evidence_id = ? ORDER BY i.alert_id",
    )
    .bind(evidence_id.trim().to_ascii_lowercase())
    .fetch_all(pool)
    .await
    .map_err(|e| AEGIRNError::Database(format!("alert evidence reverse lookup failed: {e}")))?;
    Ok(rows.into_iter().map(|row| row.0).collect())
}

/// 证据 ID 是否仍被存续告警引用（反向索引存在）。
pub async fn evidence_is_referenced(db: &Database, evidence_id: &str) -> AEGIRNResult<bool> {
    let pool = db.sqlite_pool().expect("SQLite database");
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM alert_evidence_index i \
         JOIN evidence_id_map m ON m.pin_id = i.pin_id WHERE m.evidence_id = ?)",
    )
    .bind(evidence_id.trim().to_ascii_lowercase())
    .fetch_one(pool)
    .await
    .map_err(|e| AEGIRNError::Database(format!("evidence reference probe failed: {e}")))?;
    Ok(exists)
}

/// 重算全部字典条目的引用计数与零引用起点；零引用条目在安全窗开始计时。
pub async fn reconcile_pin_states(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    reconcile_pin_states_tx(&mut tx).await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn reconcile_pin_states_tx(
    tx: &mut Transaction<'_, Sqlite>,
) -> Result<(), sqlx::Error> {
    let now = now_text();
    sqlx::query(
        "INSERT OR IGNORE INTO evidence_pin_state(pin_id, ref_count, zero_since) \
         SELECT m.pin_id, 0, ? FROM evidence_id_map m \
         WHERE NOT EXISTS (SELECT 1 FROM evidence_pin_state s WHERE s.pin_id = m.pin_id)",
    )
    .bind(&now)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "UPDATE evidence_pin_state SET \
           ref_count = (SELECT COUNT(*) FROM alert_evidence_index i WHERE i.pin_id = evidence_pin_state.pin_id), \
           zero_since = CASE \
             WHEN (SELECT COUNT(*) FROM alert_evidence_index i WHERE i.pin_id = evidence_pin_state.pin_id) > 0 THEN NULL \
             ELSE COALESCE(zero_since, ?) \
           END",
    )
    .bind(&now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// 回收已过安全窗且无存续引用的字典条目。
pub async fn gc_unreferenced_pins(
    pool: &SqlitePool,
    safety_cutoff: DateTime<Utc>,
) -> Result<u64, sqlx::Error> {
    let cutoff = safety_cutoff.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    // 单写事务内完成“条件判定 + 删除”：删除谓词再次校验反向索引无引用，
    // 与写入方新增引用/刷新引用计数的事务在 SQLite 写锁上串行化，避免误删新引用。
    let mut tx = pool.begin().await?;
    let result = sqlx::query(
        "DELETE FROM evidence_id_map WHERE pin_id IN ( \
           SELECT s.pin_id FROM evidence_pin_state s \
           WHERE s.ref_count = 0 AND s.zero_since IS NOT NULL AND s.zero_since <= ? \
             AND NOT EXISTS (SELECT 1 FROM alert_evidence_index i WHERE i.pin_id = s.pin_id) \
         )",
    )
    .bind(cutoff)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegirn_app_common::DeviceId;
    use aegirn_event_model::{EventType, Severity, UnifiedEvent};
    use chrono::Utc;

    #[tokio::test]
    async fn dictionary_store_keeps_both_directions_and_cascade() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("evidence.db")).await;
        let alert = UnifiedEvent::new(
            DeviceId::new(),
            EventType::Alert,
            Utc::now(),
            "store-test",
            Severity::Medium,
            serde_json::json!({"rule_id": "x"}),
        );
        let ids: Vec<String> = (0..70).map(|_| uuid::Uuid::new_v4().to_string()).collect();
        let batch = AlertReferenceBatch {
            alert_id: alert.event_id.to_string(),
            alert_time: alert.event_time,
            evidence_ids: ids.clone(),
        };
        let mut tx = db.begin_sqlite().await.unwrap();
        sqlx::query(
            "INSERT INTO security_event (event_id, device_id, event_type, event_time, ingest_time, source, severity, schema_version, payload) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(batch.alert_id.as_str())
        .bind(alert.device_id.to_string())
        .bind("alert")
        .bind(batch.alert_time)
        .bind(alert.ingest_time)
        .bind("store-test")
        .bind(alert.severity as i8)
        .bind(alert.schema_version as i16)
        .bind(alert.payload.to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
        persist_alert_references(&mut tx, &[batch.clone()])
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let forward = alert_evidence_ids(&db, &batch.alert_id).await.unwrap();
        assert_eq!(forward, ids);
        for id in ids.iter().take(3) {
            let reverse = alerts_for_evidence(&db, id).await.unwrap();
            assert_eq!(reverse, vec![batch.alert_id.clone()]);
            assert!(evidence_is_referenced(&db, id).await.unwrap());
        }

        let map_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM evidence_id_map")
            .fetch_one(db.sqlite_pool().unwrap())
            .await
            .unwrap();
        assert_eq!(map_rows, 70, "字典中每个证据 ID 只保存一次");

        // 删除告警事件必须级联清理引用与反向索引；字典条目进入安全窗而非永久保留。
        sqlx::query("DELETE FROM security_event WHERE event_id = ?")
            .bind(batch.alert_id.as_str())
            .execute(db.sqlite_pool().unwrap())
            .await
            .unwrap();
        let bundle_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alert_evidence_ref_v2")
            .fetch_one(db.sqlite_pool().unwrap())
            .await
            .unwrap();
        let index_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alert_evidence_index")
            .fetch_one(db.sqlite_pool().unwrap())
            .await
            .unwrap();
        assert_eq!(bundle_rows, 0);
        assert_eq!(index_rows, 0);

        reconcile_pin_states(db.sqlite_pool().unwrap()).await.unwrap();
        let zero_since: Option<String> = sqlx::query_scalar(
            "SELECT zero_since FROM evidence_pin_state s \
             JOIN evidence_id_map m ON m.pin_id = s.pin_id WHERE m.evidence_id = ?",
        )
        .bind(&ids[0])
        .fetch_one(db.sqlite_pool().unwrap())
        .await
        .unwrap();
        assert!(zero_since.is_some(), "引用清零后必须开始安全窗计时");
        assert!(
            !evidence_is_referenced(&db, &ids[0]).await.unwrap(),
            "删除告警后证据不再有存续引用"
        );

        // 安全窗内不回收；期满后随清理回收。
        let in_window_cutoff =
            Utc::now() - chrono::TimeDelta::seconds(EVIDENCE_PIN_SAFETY_WINDOW_SECS);
        let removed_now = gc_unreferenced_pins(db.sqlite_pool().unwrap(), in_window_cutoff)
            .await
            .unwrap();
        assert_eq!(removed_now, 0, "安全窗内不得回收字典条目");
        let old = Utc::now() - chrono::TimeDelta::hours(25);
        sqlx::query("UPDATE evidence_pin_state SET zero_since = ?")
            .bind(old.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
            .execute(db.sqlite_pool().unwrap())
            .await
            .unwrap();
        let removed = gc_unreferenced_pins(db.sqlite_pool().unwrap(), Utc::now())
            .await
            .unwrap();
        assert_eq!(removed as usize, 70);
        db.close().await;
    }

    #[tokio::test]
    async fn gc_does_not_delete_pin_that_gained_new_reference() {
        use aegirn_event_model::{EventType, Severity};
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("gc_race.db")).await;
        let writer = crate::BatchWriter::new(Default::default()).unwrap();
        let evidence = uuid::Uuid::new_v4().to_string();
        let alert1 = aegirn_event_model::UnifiedEvent::new(
            DeviceId::new(),
            EventType::Alert,
            Utc::now(),
            "gc-race",
            Severity::High,
            serde_json::json!({"rule_id": "r1", "rule_version": "1.0.0", "source_event_ids": [evidence]}),
        );
        writer.write_batch(&db, std::slice::from_ref(&alert1)).await.unwrap();
        let id1 = alert1.event_id.to_string();
        sqlx::query("DELETE FROM security_event WHERE event_id = ?")
            .bind(&id1)
            .execute(db.sqlite_pool().unwrap())
            .await
            .unwrap();
        reconcile_pin_states(db.sqlite_pool().unwrap()).await.unwrap();
        let old = (Utc::now() - chrono::TimeDelta::hours(25))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        sqlx::query("UPDATE evidence_pin_state SET zero_since = ?")
            .bind(&old)
            .execute(db.sqlite_pool().unwrap())
            .await
            .unwrap();

        // 在 GC 判定前新增一条引用同一证据的告警。
        let alert2 = aegirn_event_model::UnifiedEvent::new(
            DeviceId::new(),
            EventType::Alert,
            Utc::now(),
            "gc-race",
            Severity::High,
            serde_json::json!({"rule_id": "r2", "rule_version": "1.0.0", "source_event_ids": [evidence]}),
        );
        writer.write_batch(&db, std::slice::from_ref(&alert2)).await.unwrap();
        let cutoff = (Utc::now() - chrono::TimeDelta::seconds(EVIDENCE_PIN_SAFETY_WINDOW_SECS))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let removed = gc_unreferenced_pins(
            db.sqlite_pool().unwrap(),
            chrono::DateTime::parse_from_rfc3339(&cutoff).unwrap().with_timezone(&Utc),
        )
        .await
        .unwrap();
        assert_eq!(removed, 0, "新增引用后不得误删字典条目");
        let refs = alert_evidence_ids(&db, &alert2.event_id.to_string()).await.unwrap();
        assert_eq!(refs, vec![evidence]);
        db.close().await;
    }
}
