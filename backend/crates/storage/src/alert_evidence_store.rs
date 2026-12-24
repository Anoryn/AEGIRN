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
use serde::Serialize;
use serde_json::Value;
use sqlx::{Sqlite, SqlitePool, Transaction};
use aegirn_app_common::{AEGIRNError, AEGIRNResult};

use crate::alert_version::{content_hash_parts, derive_version, now_text};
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

/// 解码引用 blob 为 pin_id 列表（供回填核对复用）。
pub(crate) fn decode_pin_ids(blob: &[u8]) -> AEGIRNResult<Vec<u32>> {
    decode_pin_blob(blob)
}

fn encode_pin_blob(pin_ids: &[u32]) -> Vec<u8> {
    pin_ids
        .iter()
        .flat_map(|id| id.to_be_bytes().to_vec())
        .collect()
}

fn require_rows(
    result: sqlx::sqlite::SqliteQueryResult,
    expected: u64,
    operation: &str,
) -> AEGIRNResult<()> {
    let actual = result.rows_affected();
    if actual != expected {
        return Err(AEGIRNError::Database(format!(
            "{operation} affected {actual} rows, expected {expected}"
        )));
    }
    Ok(())
}

pub(crate) async fn refresh_pin_states(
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
            let result = sqlx::query(
                "UPDATE evidence_pin_state SET ref_count = ?, zero_since = NULL WHERE pin_id = ?",
            )
            .bind(count)
            .bind(i64::from(pin_id))
            .execute(&mut **tx)
            .await
            .map_err(|e| AEGIRNError::Database(format!("pin state update failed: {e}")))?;
            require_rows(result, 1, "pin state update")?;
        } else {
            let result = sqlx::query(
                "UPDATE evidence_pin_state \
                 SET ref_count = 0, zero_since = COALESCE(zero_since, ?) WHERE pin_id = ?",
            )
            .bind(&now)
            .bind(i64::from(pin_id))
            .execute(&mut **tx)
            .await
            .map_err(|e| AEGIRNError::Database(format!("pin state zero failed: {e}")))?;
            require_rows(result, 1, "pin state zero")?;
        }
    }
    Ok(())
}

/// 从持久化高水位分配器原子分配一个 pin_id。
///
/// - 高水位永久递增，即使字典条目被 GC/清空也不复用旧 pin_id；
/// - 与调用方处于同一 SQLite 写事务（`BEGIN IMMEDIATE`）中，天然串行原子；
/// - `pin_id` 域为 `u32`：分配完 `u32::MAX` 后置 `exhausted=1`，后续分配返回
///   明确错误并由调用方事务整体回滚，绝不回绕或覆盖既有映射。
async fn allocate_pin_id(tx: &mut Transaction<'_, Sqlite>) -> AEGIRNResult<u32> {
    let now = now_text();
    let max_pin = i64::from(u32::MAX);
    let allocated: Option<i64> = sqlx::query_scalar(
        "UPDATE evidence_pin_allocator \
         SET high_water_pin_id = next_pin_id, \
             next_pin_id = next_pin_id + 1, \
             exhausted = CASE WHEN next_pin_id >= ? THEN 1 ELSE 0 END, \
             updated_at = ? \
         WHERE singleton = 1 AND exhausted = 0 \
           AND next_pin_id >= 1 AND next_pin_id <= ? \
         RETURNING high_water_pin_id",
    )
    .bind(max_pin)
    .bind(&now)
    .bind(max_pin)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| AEGIRNError::Database(format!("evidence pin allocator update failed: {e}")))?;
    let Some(raw) = allocated else {
        return Err(AEGIRNError::Database(
            "evidence pin_id range exhausted (u32); refusing to reuse or wrap pin_id".to_string(),
        ));
    };
    u32::try_from(raw)
        .map_err(|_| AEGIRNError::Database(format!("evidence pin allocator returned out-of-range id {raw}")))
}

async fn lookup_pin_id(
    tx: &mut Transaction<'_, Sqlite>,
    evidence_id: &str,
) -> AEGIRNResult<Option<u32>> {
    let existing: Option<i64> =
        sqlx::query_scalar("SELECT pin_id FROM evidence_id_map WHERE evidence_id = ?")
            .bind(evidence_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| AEGIRNError::Database(format!("evidence dictionary lookup failed: {e}")))?;
    match existing {
        None => Ok(None),
        Some(raw) => u32::try_from(raw).map(Some).map_err(|_| {
            AEGIRNError::Database(format!("evidence dictionary id exceeds u32: {raw}"))
        }),
    }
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
                    let id = match lookup_pin_id(tx, &evidence_id).await? {
                        Some(existing) => existing,
                        None => {
                            // 只在字典中确实不存在时分配新 pin_id；高水位持久化，
                            // 不复用已回收的旧 pin_id。
                            let fresh = allocate_pin_id(tx).await?;
                            let inserted = sqlx::query(
                                "INSERT INTO evidence_id_map(pin_id, evidence_id) VALUES (?, ?) \
                                 ON CONFLICT(evidence_id) DO NOTHING",
                            )
                            .bind(i64::from(fresh))
                            .bind(evidence_id.as_str())
                            .execute(&mut **tx)
                            .await
                            .map_err(|e| {
                                AEGIRNError::Database(format!("evidence dictionary insert failed: {e}"))
                            })?;
                            if inserted.rows_affected() == 0 {
                                // 极端并发/迁移竞态：保留已分配高水位（不复用），返回既有 id。
                                lookup_pin_id(tx, &evidence_id).await?.ok_or_else(|| {
                                    AEGIRNError::Database(
                                        "evidence dictionary conflict without existing row".to_string(),
                                    )
                                })?
                            } else {
                                fresh
                            }
                        }
                    };
                    pin_cache.insert(evidence_id, id);
                    id
                }
            };
            pin_ids.push(pin_id);
        }

        let new_pins: BTreeSet<u32> = pin_ids.iter().copied().collect();
        for stale in old_pins.difference(&new_pins) {
            let result = sqlx::query("DELETE FROM alert_evidence_index WHERE alert_id = ? AND pin_id = ?")
                .bind(batch.alert_id.as_str())
                .bind(i64::from(*stale))
                .execute(&mut **tx)
                .await
                .map_err(|e| AEGIRNError::Database(format!("alert evidence index prune failed: {e}")))?;
            require_rows(result, 1, "alert evidence index prune")?;
        }

        let blob = encode_pin_blob(&pin_ids);
        let result = sqlx::query(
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
        require_rows(result, 1, "alert evidence bundle upsert")?;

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
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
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
    let expected: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM evidence_pin_state")
        .fetch_one(&mut **tx)
        .await?;
    let result = sqlx::query(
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
    if result.rows_affected() as i64 != expected {
        return Err(sqlx::Error::Protocol(format!(
            "pin state reconcile affected {} rows, expected {expected}",
            result.rows_affected()
        )));
    }
    Ok(())
}

/// 每个 GC 写事务最多删除的字典条目数（有界写锁持有时间）。
const GC_DELETE_BATCH: usize = 200;
/// 单次调用最多处理的批次数（避免长时间占用后台；剩余由下一轮继续）。
const GC_MAX_BATCHES: usize = 50;

/// 回收已过安全窗且无存续引用的字典条目。
///
/// 先只读挑选少量候选，再在短 `BEGIN IMMEDIATE` 事务中逐条带条件复验删除：
/// - 没有候选时完全不取写锁（避免空清理长期占用 SQLite 单写者）；
/// - 单事务删除上限 `GC_DELETE_BATCH`，批间让出并重新只读挑选；
/// - 删除谓词复验引用计数与反向索引，绝不删除仍被引用的证据。
pub async fn gc_unreferenced_pins(
    pool: &SqlitePool,
    safety_cutoff: DateTime<Utc>,
) -> Result<u64, sqlx::Error> {
    let cutoff = safety_cutoff.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let mut total = 0u64;
    for _ in 0..GC_MAX_BATCHES {
        let candidates: Vec<i64> = sqlx::query_scalar(
            "SELECT s.pin_id FROM evidence_pin_state s \
             WHERE s.ref_count = 0 AND s.zero_since IS NOT NULL AND s.zero_since <= ? \
               AND NOT EXISTS (SELECT 1 FROM alert_evidence_index i WHERE i.pin_id = s.pin_id) \
             ORDER BY s.pin_id LIMIT ?",
        )
        .bind(&cutoff)
        .bind(GC_DELETE_BATCH as i64)
        .fetch_all(pool)
        .await?;
        if candidates.is_empty() {
            break;
        }
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        let mut deleted = 0u64;
        for pin_id in candidates {
            let result = sqlx::query(
                "DELETE FROM evidence_id_map WHERE pin_id = ? \
                 AND EXISTS (SELECT 1 FROM evidence_pin_state s WHERE s.pin_id = evidence_id_map.pin_id \
                   AND s.ref_count = 0 AND s.zero_since IS NOT NULL AND s.zero_since <= ?) \
                 AND NOT EXISTS (SELECT 1 FROM alert_evidence_index i WHERE i.pin_id = evidence_id_map.pin_id)",
            )
            .bind(pin_id)
            .bind(&cutoff)
            .execute(&mut *tx)
            .await?;
            deleted += result.rows_affected();
        }
        tx.commit().await?;
        total += deleted;
        if deleted == 0 {
            break;
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    Ok(total)
}

/// 证据字典/引用/反向索引/状态/分配器的对账报告。
///
/// 只读检查，不做任何静默修正或删除；调用方（Retention/运维）据 `blocks_deletion()`
/// 决定是否暂停危险删除。只有“引用保护所依赖的结构本身损坏”才全局阻断；
/// 源事件缺失、版本/载荷引用不一致等数据缺口只如实报告，普通事件按引用逐条保留
/// （`delete_one_batch` 的 SQL 谓词保护被告警引用的证据），不再因无关缺口停删全部。
#[derive(Debug, Clone, Default, Serialize)]
pub struct EvidenceReconcileReport {
    pub map_rows: u64,
    pub ref_bundles: u64,
    pub index_rows: u64,
    pub scanned_bundles: u64,
    /// 引用束扫描被上限截断。
    pub scan_truncated: bool,
    /// 字典条目缺少 `evidence_pin_state` 行。
    pub missing_pin_states: u64,
    /// `evidence_pin_state` 行缺少字典条目（孤儿状态）。
    pub orphan_pin_states: u64,
    /// 引用计数或 zero_since 与反向索引不一致（可由索引重算，但必须显式暴露）。
    pub state_count_mismatches: u64,
    /// 引用 blob 中引用了字典不存在的 pin_id（缺失引用目标）。
    pub dangling_ref_pins: u64,
    /// 反向索引行缺少字典条目。
    pub orphan_index_map: u64,
    /// 反向索引行缺少对应引用束或告警事件（孤儿记录）。
    pub orphan_index_alert: u64,
    /// 索引中存在但对应告警的引用 blob 未包含该 pin_id。
    pub index_not_in_bundle: u64,
    /// 引用 blob 包含但反向索引缺失该 (pin_id, alert_id)。
    pub missing_reverse_index: u64,
    /// 引用束对应的告警事件不存在。
    pub bundle_without_alert: u64,
    /// 引用 blob 长度非法/无法解码的条数。
    pub corrupt_bundles: u64,
    /// 告警引用束中的证据 ID 在 `security_event` 中找不到对应源事件（按去重后的证据 ID 计数）。
    /// 仅统计**未打 legacy 标记**的告警；legacy 孤儿单独计入 `legacy_missing_events`。
    pub missing_source_events: u64,
    /// 已打 legacy 标记且引用束含缺失源事件的告警数（信息性，不阻断删除）。
    pub legacy_orphan_alerts: u64,
    /// legacy 告警引用束中缺失的不同 evidence_id 数（信息性，不阻断删除）。
    pub legacy_missing_events: u64,
    /// 扫描的告警快照数量（受 `max_bundles` 限制）。
    pub alert_snapshots_scanned: u64,
    /// 告警快照扫描被上限截断。
    pub alert_scan_truncated: bool,
    /// 告警行存在但缺少 `alert_version_state`。
    pub alert_missing_version_state: u64,
    /// `alert_version_state`（非墓碑）对应告警行不存在。
    pub version_state_without_alert: u64,
    /// `alert_version_state` 已标记墓碑但告警行仍存在。
    pub tombstone_with_live_alert: u64,
    /// 告警行与版本状态不一致（accepted_version 或 content_hash 不匹配）。
    pub alert_version_mismatches: u64,
    /// `alert_evidence_ref_v2.alert_time` 与对应告警事件时间不一致。
    pub bundle_alert_time_mismatches: u64,
    /// 告警载荷声明了引用，但缺少证据引用束。
    pub alerts_missing_evidence_bundle: u64,
    /// 告警载荷保留的 `source_event_ids` 未包含在证据引用束中。
    pub alert_payload_ref_mismatches: u64,
    /// 不可恢复的缺失证据登记数（`alert_evidence_missing`）。
    pub unrecoverable_missing: u64,
    pub allocator_missing: u64,
    pub allocator_below_used: u64,
    pub allocator_high_water: u64,
    pub allocator_exhausted: bool,
}

impl EvidenceReconcileReport {
    /// 是否存在**结构性不一致**：引用保护所依赖的字典/引用束/反向索引/分配器结构
    /// 本身损坏时，必须全局阻止删除以免按引用保护失效；其余数据缺口（源事件缺失、
    /// 版本/哈希不一致、载荷引用缺失、扫描截断等）只影响报告与 legacy 归属，
    /// 不再全局阻断——清理路径由 `delete_one_batch` 的 SQL 谓词按引用逐条保留。
    pub fn blocks_deletion(&self) -> bool {
        self.corrupt_bundles > 0
            || self.dangling_ref_pins > 0
            || self.orphan_index_map > 0
            || self.orphan_index_alert > 0
            || self.index_not_in_bundle > 0
            || self.missing_reverse_index > 0
            || self.bundle_without_alert > 0
            || self.allocator_missing > 0
            || self.allocator_below_used > 0
    }

    /// 是否存在任何需要人工关注的发现（含不阻断删除的数据缺口与历史缺失登记）。
    pub fn has_findings(&self) -> bool {
        self.blocks_deletion()
            || self.scan_truncated
            || self.alert_scan_truncated
            || self.missing_pin_states > 0
            || self.orphan_pin_states > 0
            || self.state_count_mismatches > 0
            || self.unrecoverable_missing > 0
            || self.missing_source_events > 0
            || self.alert_missing_version_state > 0
            || self.version_state_without_alert > 0
            || self.tombstone_with_live_alert > 0
            || self.alert_version_mismatches > 0
            || self.bundle_alert_time_mismatches > 0
            || self.alerts_missing_evidence_bundle > 0
            || self.alert_payload_ref_mismatches > 0
    }
}

/// 全量/有界只读对账：检查缺失引用、孤儿记录、计数不一致与不可恢复的缺失证据。
///
/// `max_bundles` 限制扫描的引用束数量（`usize::MAX` 表示全量）；被截断时
/// `scan_truncated=true`（告警快照截断时为 `alert_scan_truncated=true`），
/// 未扫描部分的逐告警反向索引比对不参与结论，因此报告会阻断删除。
pub async fn reconcile_evidence_integrity(
    pool: &SqlitePool,
    max_bundles: usize,
) -> Result<EvidenceReconcileReport, sqlx::Error> {
    let mut report = EvidenceReconcileReport::default();
    // 单一只读事务：字典/引用束/告警/状态必须在同一快照上对账，
    // 避免并发写入的新 pin/新告警造成假阳性（如 alert_payload_ref_mismatches）。
    let mut tx = pool.begin().await?;
    macro_rules! count {
        ($sql:expr) => {{
            let value: i64 = sqlx::query_scalar($sql).fetch_one(&mut *tx).await?;
            value.max(0) as u64
        }};
    }

    report.map_rows = count!("SELECT COUNT(*) FROM evidence_id_map");
    report.ref_bundles = count!("SELECT COUNT(*) FROM alert_evidence_ref_v2");
    report.index_rows = count!("SELECT COUNT(*) FROM alert_evidence_index");
    report.missing_pin_states = count!("SELECT COUNT(*) FROM evidence_id_map m \
         LEFT JOIN evidence_pin_state s ON s.pin_id = m.pin_id WHERE s.pin_id IS NULL");
    report.orphan_pin_states = count!("SELECT COUNT(*) FROM evidence_pin_state s \
         LEFT JOIN evidence_id_map m ON m.pin_id = s.pin_id WHERE m.pin_id IS NULL");
    // 计数一致性在 Rust 侧比对（索引按 pin_id 分组聚合 + pin_state 全量读取），
    // 避免对 10 万 pin 逐行执行相关子查询在写入高峰下数分钟不返回。
    let index_counts: HashMap<i64, i64> =
        sqlx::query_as("SELECT pin_id, COUNT(*) FROM alert_evidence_index GROUP BY pin_id")
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .collect();
    let pin_states: Vec<(i64, i64, Option<String>)> =
        sqlx::query_as("SELECT pin_id, ref_count, zero_since FROM evidence_pin_state")
            .fetch_all(&mut *tx)
            .await?;
    report.state_count_mismatches = pin_states
        .iter()
        .filter(|(pin_id, ref_count, zero_since)| {
            let expected = index_counts.get(pin_id).copied().unwrap_or(0);
            *ref_count != expected
                || (*ref_count > 0 && zero_since.is_some())
                || (*ref_count == 0 && zero_since.is_none())
        })
        .count() as u64;
    report.orphan_index_map = count!("SELECT COUNT(*) FROM alert_evidence_index i \
         LEFT JOIN evidence_id_map m ON m.pin_id = i.pin_id WHERE m.pin_id IS NULL");
    // 先取索引中的不同 alert_id 与引用束集合做差集，再只对缺失告警统计索引行，
    // 避免 1.2M+ 索引行逐行探测引用束主键（实测慢查询数十秒到分钟级）。
    report.orphan_index_alert = count!("SELECT COUNT(*) FROM alert_evidence_index i \
         WHERE i.alert_id IN ( \
           SELECT alert_id FROM alert_evidence_index \
           EXCEPT SELECT alert_id FROM alert_evidence_ref_v2 \
         )");
    report.unrecoverable_missing = count!("SELECT COUNT(*) FROM alert_evidence_missing");

    // 告警主键集合一次加载（约 1 万条），后续版本/引用束/时间一致性全部在内存中比对，
    // 避免 SQLite 把 security_event 连接误选到 idx_type_time 造成每行全表扫描。
    let alert_ids: HashSet<String> =
        sqlx::query_scalar("SELECT event_id FROM security_event WHERE event_type = 'alert'")
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .collect();

    let map_rows: Vec<(i64, String)> =
        sqlx::query_as("SELECT pin_id, evidence_id FROM evidence_id_map")
            .fetch_all(&mut *tx)
            .await?;
    let mut map_set: HashSet<u32> = HashSet::with_capacity(map_rows.len());
    let mut pin_to_evidence: HashMap<u32, String> = HashMap::with_capacity(map_rows.len());
    for (id, evidence_id) in map_rows {
        if let Ok(pin) = u32::try_from(id) {
            map_set.insert(pin);
            pin_to_evidence.insert(pin, evidence_id);
        }
    }

    let allocator: Option<(i64, i64, i64)> = sqlx::query_as(
        "SELECT next_pin_id, high_water_pin_id, exhausted FROM evidence_pin_allocator WHERE singleton = 1",
    )
    .fetch_optional(&mut *tx)
    .await?;
    match allocator {
        None => report.allocator_missing = 1,
        Some((next, high_water, exhausted)) => {
            report.allocator_high_water = high_water.max(0) as u64;
            report.allocator_exhausted = exhausted != 0;
            let used_max = map_set.iter().copied().max().unwrap_or(0) as i64;
            if high_water < used_max || next <= used_max {
                report.allocator_below_used = 1;
            }
        }
    }

    let limit = max_bundles.max(1) as i64;
    let bundles: Vec<(String, DateTime<Utc>, Vec<u8>)> = sqlx::query_as(
        "SELECT alert_id, alert_time, evidence_ids FROM alert_evidence_ref_v2 ORDER BY alert_id LIMIT ?",
    )
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;
    report.scanned_bundles = bundles.len() as u64;
    report.scan_truncated = report.ref_bundles > report.scanned_bundles;

    let mut bundle_pins: HashMap<String, HashSet<u32>> = HashMap::with_capacity(bundles.len());
    let mut bundle_alert_times: HashMap<String, DateTime<Utc>> = HashMap::with_capacity(bundles.len());
    for (alert_id, alert_time, blob) in &bundles {
        if !alert_ids.contains(alert_id) {
            report.bundle_without_alert += 1;
        }
        bundle_alert_times.insert(alert_id.clone(), *alert_time);
        match decode_pin_blob(blob) {
            Ok(pins) => {
                let set: HashSet<u32> = pins.iter().copied().collect();
                for pin in &set {
                    if !map_set.contains(pin) {
                        report.dangling_ref_pins += 1;
                    }
                }
                bundle_pins.insert(alert_id.clone(), set);
            }
            Err(_) => report.corrupt_bundles += 1,
        }
    }

    // 逐告警读取反向索引（只针对本次扫描的告警，分块避免占位符上限）。
    for chunk in bundles.chunks(400) {
        let placeholders = vec!["?"; chunk.len()].join(",");
        let sql = format!(
            "SELECT alert_id, pin_id FROM alert_evidence_index WHERE alert_id IN ({placeholders})"
        );
        let mut query = sqlx::query_as::<_, (String, i64)>(&sql);
        for (alert_id, _, _) in chunk {
            query = query.bind(alert_id.as_str());
        }
        let rows = query.fetch_all(&mut *tx).await?;
        let mut indexed: HashMap<String, HashSet<u32>> = HashMap::new();
        for (alert_id, pin_id) in rows {
            if let Ok(pin) = u32::try_from(pin_id) {
                indexed.entry(alert_id).or_default().insert(pin);
            }
        }
        for (alert_id, _, _) in chunk {
            let Some(expected) = bundle_pins.get(alert_id) else {
                continue;
            };
            let actual = indexed.get(alert_id);
            for pin in expected {
                if !actual.is_some_and(|set| set.contains(pin)) {
                    report.missing_reverse_index += 1;
                }
            }
            if let Some(actual) = actual {
                for pin in actual {
                    if !expected.contains(pin) {
                        report.index_not_in_bundle += 1;
                    }
                }
            }
        }
    }

    // 源事件存在性：扫描到的引用束里每个 pin 解析到证据 ID，必须在 security_event 存在。
    let mut referenced_pins: HashSet<u32> = HashSet::new();
    for pins in bundle_pins.values() {
        referenced_pins.extend(pins.iter().copied());
    }
    let missing_ev_ids: HashSet<String> = sqlx::query_scalar(
        "SELECT m.evidence_id FROM evidence_id_map m \
         LEFT JOIN security_event e ON e.event_id = m.evidence_id \
         WHERE e.event_id IS NULL",
    )
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .collect();
    let legacy_alerts: HashSet<String> =
        sqlx::query_scalar("SELECT alert_id FROM alert_evidence_legacy")
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .collect();
    // 按引用束所属告警区分：非 legacy 缺口计入 missing_source_events（需关注/可修复），
    // 已确认不可恢复并打 legacy 标记的计入 legacy_orphan_alerts / legacy_missing_events。
    let mut non_legacy_missing: HashSet<String> = HashSet::new();
    let mut legacy_missing: HashSet<String> = HashSet::new();
    let mut legacy_orphan_alerts = 0u64;
    for (alert_id, pins) in &bundle_pins {
        let missing_in_bundle: Vec<String> = pins
            .iter()
            .filter_map(|pin| pin_to_evidence.get(pin))
            .filter(|evidence_id| missing_ev_ids.contains(*evidence_id))
            .cloned()
            .collect();
        if missing_in_bundle.is_empty() {
            continue;
        }
        if legacy_alerts.contains(alert_id) {
            legacy_orphan_alerts += 1;
            legacy_missing.extend(missing_in_bundle);
        } else {
            non_legacy_missing.extend(missing_in_bundle);
        }
    }
    report.missing_source_events = non_legacy_missing.len() as u64;
    report.legacy_orphan_alerts = legacy_orphan_alerts;
    report.legacy_missing_events = legacy_missing.len() as u64;

    // 告警版本 / 证据快照与源实体一致性（Rust 侧集合比对，避免慢连接计划）。
    let version_rows: Vec<(String, i64)> =
        sqlx::query_as("SELECT alert_id, tombstone FROM alert_version_state")
            .fetch_all(&mut *tx)
            .await?;
    for (alert_id, tombstone) in &version_rows {
        let live = alert_ids.contains(alert_id);
        if *tombstone != 0 {
            if live {
                report.tombstone_with_live_alert += 1;
            }
        } else if !live {
            report.version_state_without_alert += 1;
        }
    }

    let total_alerts = alert_ids.len() as u64;
    let alerts: Vec<(String, DateTime<Utc>, i8, Value, Option<i64>, Option<String>)> =
        sqlx::query_as(
            "SELECT e.event_id, e.event_time, e.severity, e.payload, \
                    s.accepted_version, s.content_hash \
             FROM security_event e \
             LEFT JOIN alert_version_state s ON s.alert_id = e.event_id \
             WHERE e.event_type = 'alert' ORDER BY e.event_id LIMIT ?",
        )
        .bind(limit)
        .fetch_all(&mut *tx)
        .await?;
    report.alert_snapshots_scanned = alerts.len() as u64;
    report.alert_scan_truncated = total_alerts > report.alert_snapshots_scanned;

    let alert_time_map: HashMap<&str, DateTime<Utc>> = alerts
        .iter()
        .map(|(alert_id, event_time, _, _, _, _)| (alert_id.as_str(), *event_time))
        .collect();
    for (alert_id, bundle_time) in &bundle_alert_times {
        if let Some(actual) = alert_time_map.get(alert_id.as_str()) {
            if actual != bundle_time {
                report.bundle_alert_time_mismatches += 1;
            }
        }
    }

    // 逐告警加载引用束，核对载荷保留引用与快照一致性。
    let mut alert_bundles: HashMap<String, Option<Vec<u8>>> = HashMap::new();
    for chunk in alerts.chunks(400) {
        let placeholders = vec!["?"; chunk.len()].join(",");
        let sql = format!(
            "SELECT alert_id, evidence_ids FROM alert_evidence_ref_v2 WHERE alert_id IN ({placeholders})"
        );
        let mut query = sqlx::query_as::<_, (String, Vec<u8>)>(&sql);
        for (alert_id, _, _, _, _, _) in chunk {
            query = query.bind(alert_id.as_str());
        }
        let rows = query.fetch_all(&mut *tx).await?;
        let mut found: HashMap<String, Vec<u8>> = rows.into_iter().collect();
        for (alert_id, _, _, _, _, _) in chunk {
            alert_bundles.insert(alert_id.clone(), found.remove(alert_id));
        }
    }
    for (alert_id, event_time, severity, payload, accepted_version, stored_hash) in &alerts {
        match (accepted_version, stored_hash) {
            (Some(version), Some(hash)) => {
                let recomputed = content_hash_parts(*event_time, *severity, payload);
                if *version != derive_version(payload) || *hash != recomputed {
                    report.alert_version_mismatches += 1;
                }
            }
            _ => report.alert_missing_version_state += 1,
        }
        let payload_refs: Vec<String> = payload
            .get("source_event_ids")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str())
                    .map(|id| id.trim().to_ascii_lowercase())
                    .filter(|id| !id.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if payload_refs.is_empty() {
            continue;
        }
        match alert_bundles.get(alert_id).and_then(Option::as_ref) {
            None => report.alerts_missing_evidence_bundle += 1,
            Some(blob) => match decode_pin_blob(blob) {
                Ok(pins) => {
                    let bundle_ids: HashSet<String> = pins
                        .into_iter()
                        .filter_map(|pin| pin_to_evidence.get(&pin).cloned())
                        .collect();
                    for referenced in &payload_refs {
                        if !bundle_ids.contains(referenced) {
                            report.alert_payload_ref_mismatches += 1;
                        }
                    }
                }
                Err(_) => {
                    // 已在引用束扫描阶段计为 corrupt_bundles；载荷无法核对也属于异常。
                    report.alert_payload_ref_mismatches += 1;
                }
            },
        }
    }

    tx.commit().await?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegirn_app_common::DeviceId;
    use aegirn_event_model::{EventType, Severity, UnifiedEvent};
    use chrono::Utc;

    #[test]
    fn bounded_scan_truncation_is_reported_but_not_global_block() {
        assert!(
            !EvidenceReconcileReport::default().blocks_deletion(),
            "默认报告不阻断删除"
        );

        // 扫描截断只是“对账范围不完整”的报告项；按引用保护由 DELETE SQL 独立保证，
        // 不再因此全局停删普通事件。
        let mut report = EvidenceReconcileReport::default();
        report.scan_truncated = true;
        assert!(!report.blocks_deletion(), "引用束扫描截断不全局阻断");
        assert!(report.has_findings(), "截断仍需人工关注");

        let mut report = EvidenceReconcileReport::default();
        report.alert_scan_truncated = true;
        assert!(!report.blocks_deletion(), "告警快照扫描截断不全局阻断");
        assert!(report.has_findings());

        // 结构性损坏仍阻断全局删除。
        let mut report = EvidenceReconcileReport::default();
        report.corrupt_bundles = 1;
        assert!(report.blocks_deletion());
        let mut report = EvidenceReconcileReport::default();
        report.missing_reverse_index = 1;
        assert!(report.blocks_deletion());
    }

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

    fn alert_event(rule: &str, version: &str, evidence_ids: &[String]) -> UnifiedEvent {
        UnifiedEvent::new(
            DeviceId::new(),
            EventType::Alert,
            Utc::now(),
            "store-test",
            Severity::High,
            serde_json::json!({
                "rule_id": rule,
                "rule_version": version,
                "source_event_ids": evidence_ids,
            }),
        )
    }

    #[tokio::test]
    async fn pin_id_allocator_is_persistent_and_never_reuses_ids() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("alloc.db")).await;
        let writer = crate::BatchWriter::new(Default::default()).unwrap();
        let pool = db.sqlite_pool().unwrap();

        let evidence1 = uuid::Uuid::new_v4().to_string();
        let alert1 = alert_event("r1", "1.0.0", std::slice::from_ref(&evidence1));
        let alert1_id = alert1.event_id.to_string();
        writer.write_batch(&db, &[alert1]).await.unwrap();
        let pin1: i64 = sqlx::query_scalar("SELECT pin_id FROM evidence_id_map WHERE evidence_id = ?")
            .bind(&evidence1)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(pin1, 1, "first allocated pin_id starts at 1");

        // 删除告警并完成安全窗后的 GC：字典条目清空。
        sqlx::query("DELETE FROM security_event WHERE event_id = ?")
            .bind(&alert1_id)
            .execute(pool)
            .await
            .unwrap();
        reconcile_pin_states(pool).await.unwrap();
        let old = (Utc::now() - chrono::TimeDelta::hours(25))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        sqlx::query("UPDATE evidence_pin_state SET zero_since = ?")
            .bind(&old)
            .execute(pool)
            .await
            .unwrap();
        let removed = gc_unreferenced_pins(pool, Utc::now()).await.unwrap();
        assert_eq!(removed, 1);
        let map_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM evidence_id_map")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(map_rows, 0, "dictionary is empty after GC");

        // 新证据必须获得新的 pin_id，不能复用已回收的 1。
        let evidence2 = uuid::Uuid::new_v4().to_string();
        let alert2 = alert_event("r2", "1.0.0", std::slice::from_ref(&evidence2));
        writer.write_batch(&db, &[alert2]).await.unwrap();
        let pin2: i64 = sqlx::query_scalar("SELECT pin_id FROM evidence_id_map WHERE evidence_id = ?")
            .bind(&evidence2)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(pin2, 2, "pin_id must not be reused after GC");
        let (next, high_water): (i64, i64) = sqlx::query_as(
            "SELECT next_pin_id, high_water_pin_id FROM evidence_pin_allocator WHERE singleton = 1",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(high_water, 2);
        assert_eq!(next, 3);
        db.close().await;
    }

    #[tokio::test]
    async fn pin_id_exhaustion_fails_without_wrapping_or_partial_write() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("exhaust.db")).await;
        let writer = crate::BatchWriter::new(Default::default()).unwrap();
        let pool = db.sqlite_pool().unwrap();
        let max_pin = i64::from(u32::MAX);
        sqlx::query(
            "UPDATE evidence_pin_allocator SET next_pin_id = ?, high_water_pin_id = ?, exhausted = 0 WHERE singleton = 1",
        )
        .bind(max_pin)
        .bind(max_pin - 1)
        .execute(pool)
        .await
        .unwrap();

        let last_evidence = uuid::Uuid::new_v4().to_string();
        let last_alert = alert_event("last", "1.0.0", std::slice::from_ref(&last_evidence));
        writer.write_batch(&db, &[last_alert]).await.unwrap();
        let allocated: i64 = sqlx::query_scalar("SELECT pin_id FROM evidence_id_map WHERE evidence_id = ?")
            .bind(&last_evidence)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(allocated, max_pin, "last valid u32 pin_id is allocatable");
        let (next, exhausted): (i64, i64) = sqlx::query_as(
            "SELECT next_pin_id, exhausted FROM evidence_pin_allocator WHERE singleton = 1",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(next, max_pin + 1);
        assert_eq!(exhausted, 1, "allocator must be durably marked exhausted");

        let before_events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_event")
            .fetch_one(pool)
            .await
            .unwrap();
        let new_evidence = uuid::Uuid::new_v4().to_string();
        let overflow_alert = alert_event("overflow", "1.0.0", std::slice::from_ref(&new_evidence));
        let error = writer.write_batch(&db, &[overflow_alert]).await.unwrap_err();
        assert!(
            error.to_string().contains("exhausted"),
            "range exhaustion must fail explicitly, got: {error}"
        );
        let after_events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_event")
            .fetch_one(pool)
            .await
            .unwrap();
        let map_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM evidence_id_map")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(before_events, after_events, "whole batch must roll back on exhaustion");
        assert_eq!(map_rows, 1, "no partial dictionary row written on exhaustion");
        let (next_after, exhausted_after): (i64, i64) = sqlx::query_as(
            "SELECT next_pin_id, exhausted FROM evidence_pin_allocator WHERE singleton = 1",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(next_after, max_pin + 1);
        assert_eq!(exhausted_after, 1);
        db.close().await;
    }

    #[tokio::test]
    async fn shared_evidence_refcount_tracks_add_update_delete_and_replay() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("refcount.db")).await;
        let writer = crate::BatchWriter::new(Default::default()).unwrap();
        let pool = db.sqlite_pool().unwrap();

        let shared = uuid::Uuid::new_v4().to_string();
        let second = uuid::Uuid::new_v4().to_string();
        let alert1 = alert_event("r1", "1.0.0", std::slice::from_ref(&shared));
        let alert2 = alert_event("r2", "1.0.0", std::slice::from_ref(&shared));
        let alert1_id = alert1.event_id.to_string();
        let alert2_id = alert2.event_id.to_string();
        writer
            .write_batch(&db, &[alert1.clone(), alert2.clone()])
            .await
            .unwrap();
        async fn ref_count(pool: &SqlitePool, evidence_id: String) -> i64 {
            sqlx::query_scalar(
                "SELECT s.ref_count FROM evidence_pin_state s \
                 JOIN evidence_id_map m ON m.pin_id = s.pin_id WHERE m.evidence_id = ?",
            )
            .bind(evidence_id)
            .fetch_one(pool)
            .await
            .unwrap()
        }
        assert_eq!(ref_count(pool, shared.clone()).await, 2, "two alerts share one evidence");

        // 重放同一批：不得重复增加引用计数。
        writer.write_batch(&db, &[alert1.clone(), alert2.clone()]).await.unwrap();
        assert_eq!(ref_count(pool, shared.clone()).await, 2, "replay must be idempotent");

        // 更新 alert2 的证据集：旧引用被剪除，新引用建立，计数准确。
        let mut updated = alert2.clone();
        updated.payload["rule_version"] = serde_json::json!("2.0.0");
        updated.payload["source_event_ids"] = serde_json::json!([second]);
        writer.write_batch(&db, &[updated]).await.unwrap();
        assert_eq!(ref_count(pool, shared.clone()).await, 1, "alert2 no longer references shared");
        assert_eq!(ref_count(pool, second.clone()).await, 1);
        let refs = alert_evidence_ids(&db, &alert2_id).await.unwrap();
        assert_eq!(refs, vec![second.clone()]);

        // 删除 alert1：级联清理反向索引并在同一事务边界重算计数。
        sqlx::query("DELETE FROM security_event WHERE event_id = ?")
            .bind(&alert1_id)
            .execute(pool)
            .await
            .unwrap();
        reconcile_pin_states(pool).await.unwrap();
        assert_eq!(ref_count(pool, shared.clone()).await, 0);
        let zero_since: Option<String> = sqlx::query_scalar(
            "SELECT s.zero_since FROM evidence_pin_state s \
             JOIN evidence_id_map m ON m.pin_id = s.pin_id WHERE m.evidence_id = ?",
        )
        .bind(&shared)
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(zero_since.is_some(), "zero reference must start safety window");
        assert_eq!(ref_count(pool, second.clone()).await, 1);
        db.close().await;
    }

    #[tokio::test]
    async fn reconcile_detects_missing_reverse_and_dangling_and_missing_records() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("reconcile.db")).await;
        let writer = crate::BatchWriter::new(Default::default()).unwrap();
        let pool = db.sqlite_pool().unwrap();
        let source_event = UnifiedEvent::new(
            DeviceId::new(),
            EventType::File,
            Utc::now(),
            "store-test",
            Severity::Low,
            serde_json::json!({}),
        );
        let evidence = source_event.event_id.to_string();
        let alert = alert_event("r1", "1.0.0", std::slice::from_ref(&evidence));
        writer.write_batch(&db, &[source_event, alert]).await.unwrap();

        let clean = reconcile_evidence_integrity(pool, usize::MAX).await.unwrap();
        assert!(!clean.has_findings(), "fresh store must be consistent: {clean:?}");

        // 缺失反向索引。
        sqlx::query("DELETE FROM alert_evidence_index")
            .execute(pool)
            .await
            .unwrap();
        let report = reconcile_evidence_integrity(pool, usize::MAX).await.unwrap();
        assert_eq!(report.missing_reverse_index, 1);
        assert!(report.blocks_deletion(), "missing reverse index must block deletions");

        // 引用 blob 指向字典中不存在的 pin_id。
        let corrupt = encode_pin_blob(&[424242]);
        sqlx::query("UPDATE alert_evidence_ref_v2 SET evidence_ids = ?")
            .bind(&corrupt)
            .execute(pool)
            .await
            .unwrap();
        let report = reconcile_evidence_integrity(pool, usize::MAX).await.unwrap();
        assert_eq!(report.dangling_ref_pins, 1);
        assert!(report.blocks_deletion());

        // 不可恢复的缺失证据登记必须被报告（但不伪装成可修复）。
        sqlx::query(
            "INSERT INTO alert_evidence_missing(alert_id, alert_time, evidence_id, reason, detail, recorded_at) \
             VALUES ('ghost', ?, 'missing-evidence', 'source_event_missing', 'test', ?)",
        )
        .bind(Utc::now())
        .bind(now_text())
        .execute(pool)
        .await
        .unwrap();
        let report = reconcile_evidence_integrity(pool, usize::MAX).await.unwrap();
        assert_eq!(report.unrecoverable_missing, 1);
        db.close().await;
    }

    #[tokio::test]
    async fn reconcile_detects_orphan_index_and_ref_bundle_rows() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("orphans.db")).await;
        let writer = crate::BatchWriter::new(Default::default()).unwrap();
        let pool = db.sqlite_pool().unwrap();
        let source_event = UnifiedEvent::new(
            DeviceId::new(),
            EventType::File,
            Utc::now(),
            "store-test",
            Severity::Low,
            serde_json::json!({}),
        );
        let evidence = source_event.event_id.to_string();
        let alert = alert_event("r1", "1.0.0", std::slice::from_ref(&evidence));
        writer.write_batch(&db, &[source_event, alert]).await.unwrap();
        let pin: i64 = sqlx::query_scalar("SELECT pin_id FROM evidence_id_map LIMIT 1")
            .fetch_one(pool)
            .await
            .unwrap();

        // 用独立连接关闭外键，模拟历史损坏/手工写入的孤儿记录。
        let opts = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(dir.path().join("orphans.db"))
            .foreign_keys(false);
        use sqlx::Connection;
        let mut conn = sqlx::SqliteConnection::connect_with(&opts).await.unwrap();
        sqlx::query("INSERT INTO alert_evidence_index(pin_id, alert_id) VALUES (?, 'ghost-alert')")
            .bind(pin)
            .execute(&mut conn)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO alert_evidence_ref_v2(alert_id, alert_time, evidence_ids) VALUES ('ghost-bundle', ?, ?)",
        )
        .bind(Utc::now())
        .bind(encode_pin_blob(&[pin as u32]))
        .execute(&mut conn)
        .await
        .unwrap();
        let report = reconcile_evidence_integrity(pool, usize::MAX).await.unwrap();
        assert!(report.orphan_index_alert >= 1, "orphan index row detected: {report:?}");
        assert!(report.bundle_without_alert >= 1, "bundle without alert detected: {report:?}");
        assert!(report.blocks_deletion());
        db.close().await;
    }

    fn source_event() -> UnifiedEvent {
        UnifiedEvent::new(
            DeviceId::new(),
            EventType::File,
            Utc::now(),
            "store-test",
            Severity::Low,
            serde_json::json!({}),
        )
    }

    #[tokio::test]
    async fn reconcile_detects_missing_source_events_without_global_block() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("missing-source.db")).await;
        let writer = crate::BatchWriter::new(Default::default()).unwrap();
        let pool = db.sqlite_pool().unwrap();
        // 告警引用一个从未写入 security_event 的证据 ID。
        let missing_evidence = uuid::Uuid::new_v4().to_string();
        let alert = alert_event("r1", "1.0.0", std::slice::from_ref(&missing_evidence));
        writer.write_batch(&db, &[alert]).await.unwrap();

        let report = reconcile_evidence_integrity(pool, usize::MAX).await.unwrap();
        assert_eq!(report.missing_source_events, 1, "missing source event must be detected: {report:?}");
        assert!(
            !report.blocks_deletion(),
            "源事件缺失是数据缺口，不再全局阻断普通事件清理（按引用保留仍生效）"
        );
        assert!(report.has_findings());
        db.close().await;
    }

    #[tokio::test]
    async fn reconcile_detects_alert_version_mismatch_and_tombstone_with_live_alert() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("version.db")).await;
        let writer = crate::BatchWriter::new(Default::default()).unwrap();
        let pool = db.sqlite_pool().unwrap();
        let source = source_event();
        let evidence = source.event_id.to_string();
        let alert = alert_event("r1", "1.0.0", std::slice::from_ref(&evidence));
        let alert_id = alert.event_id.to_string();
        writer.write_batch(&db, &[source, alert]).await.unwrap();
        assert!(
            !reconcile_evidence_integrity(pool, usize::MAX).await.unwrap().has_findings(),
            "fresh version/snapshot must be consistent"
        );

        // 版本状态与告警行快照不一致（accepted_version 被篡改）。
        sqlx::query("UPDATE alert_version_state SET accepted_version = 7 WHERE alert_id = ?")
            .bind(&alert_id)
            .execute(pool)
            .await
            .unwrap();
        let report = reconcile_evidence_integrity(pool, usize::MAX).await.unwrap();
        assert_eq!(report.alert_version_mismatches, 1, "{report:?}");
        assert!(!report.blocks_deletion(), "版本哈希不一致不全局阻断普通事件清理");
        assert!(report.has_findings());

        // 恢复版本后，对存活告警写入墓碑也必须被判为结构性异常。
        sqlx::query("UPDATE alert_version_state SET accepted_version = 1000000 WHERE alert_id = ?")
            .bind(&alert_id)
            .execute(pool)
            .await
            .unwrap();
        crate::alert_version::tombstone_alert(&db, &alert_id).await.unwrap();
        let report = reconcile_evidence_integrity(pool, usize::MAX).await.unwrap();
        assert_eq!(report.tombstone_with_live_alert, 1, "{report:?}");
        assert!(!report.blocks_deletion(), "墓碑异常作为数据缺口报告，不全局阻断");
        assert!(report.has_findings());
        db.close().await;
    }

    #[tokio::test]
    async fn reconcile_detects_evidence_snapshot_mismatches() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("snapshot.db")).await;
        let writer = crate::BatchWriter::new(Default::default()).unwrap();
        let pool = db.sqlite_pool().unwrap();
        let source = source_event();
        let evidence = source.event_id.to_string();
        let alert = alert_event("r1", "1.0.0", std::slice::from_ref(&evidence));
        let alert_id = alert.event_id.to_string();
        writer.write_batch(&db, &[source, alert.clone()]).await.unwrap();

        // 快照引用束被清空，但告警载荷仍声明 source_event_ids -> 双向不一致。
        sqlx::query("UPDATE alert_evidence_ref_v2 SET evidence_ids = ? WHERE alert_id = ?")
            .bind(Vec::<u8>::new())
            .bind(&alert_id)
            .execute(pool)
            .await
            .unwrap();
        let report = reconcile_evidence_integrity(pool, usize::MAX).await.unwrap();
        assert_eq!(report.alert_payload_ref_mismatches, 1, "{report:?}");
        // 清空引用束但反向索引仍在 → 属于结构性不一致（index_not_in_bundle），仍阻断。
        assert!(report.blocks_deletion());

        // 引用束整行缺失：告警载荷有引用但无证据快照。
        sqlx::query("DELETE FROM alert_evidence_ref_v2 WHERE alert_id = ?")
            .bind(&alert_id)
            .execute(pool)
            .await
            .unwrap();
        let report = reconcile_evidence_integrity(pool, usize::MAX).await.unwrap();
        assert_eq!(report.alerts_missing_evidence_bundle, 1, "{report:?}");
        // 外键级联删除了反向索引，只剩“缺引用束”数据缺口 → 报告但不全局阻断。
        assert!(!report.blocks_deletion());
        assert!(report.has_findings());
        db.close().await;
    }

    #[tokio::test]
    async fn corrupt_reference_blob_errors_and_rolls_back_alert_update() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("decode-rollback.db")).await;
        let writer = crate::BatchWriter::new(Default::default()).unwrap();
        let pool = db.sqlite_pool().unwrap();
        let source = source_event();
        let evidence1 = source.event_id.to_string();
        let alert = alert_event("r1", "1.0.0", std::slice::from_ref(&evidence1));
        let alert_id = alert.event_id.to_string();
        writer.write_batch(&db, &[source, alert.clone()]).await.unwrap();

        // 损坏引用 blob（长度非 4 的倍数）：更新必须失败并整体回滚。
        sqlx::query("UPDATE alert_evidence_ref_v2 SET evidence_ids = ? WHERE alert_id = ?")
            .bind(vec![1u8, 2, 3])
            .bind(&alert_id)
            .execute(pool)
            .await
            .unwrap();
        assert!(alert_evidence_ids(&db, &alert_id).await.is_err(), "decode error must surface");
        let evidence2 = uuid::Uuid::new_v4().to_string();
        let mut updated = alert.clone();
        updated.payload["rule_version"] = serde_json::json!("2.0.0");
        updated.payload["source_event_ids"] = serde_json::json!([evidence2]);
        let error = writer.write_batch(&db, &[updated]).await.unwrap_err();
        assert!(error.to_string().contains("corrupt") || error.to_string().contains("bundle"), "{error}");
        let accepted: i64 = sqlx::query_scalar(
            "SELECT accepted_version FROM alert_version_state WHERE alert_id = ?",
        )
        .bind(&alert_id)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(accepted, 1_000_000, "version state must roll back on decode failure");
        let new_rows: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM evidence_id_map WHERE evidence_id = ?")
                .bind(&evidence2)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(new_rows, 0, "no partial dictionary write on decode failure");
        db.close().await;
    }

    #[tokio::test]
    async fn unexpected_rows_affected_rolls_back_reference_prune() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("rows.db")).await;
        let writer = crate::BatchWriter::new(Default::default()).unwrap();
        let pool = db.sqlite_pool().unwrap();
        let source = source_event();
        let evidence1 = source.event_id.to_string();
        let alert = alert_event("r1", "1.0.0", std::slice::from_ref(&evidence1));
        let alert_id = alert.event_id.to_string();
        writer.write_batch(&db, &[source, alert.clone()]).await.unwrap();
        // 人工删除反向索引，模拟存储不一致：旧引用剪除将影响 0 行而非期望 1 行。
        sqlx::query("DELETE FROM alert_evidence_index WHERE alert_id = ?")
            .bind(&alert_id)
            .execute(pool)
            .await
            .unwrap();
        let evidence2 = uuid::Uuid::new_v4().to_string();
        let mut updated = alert.clone();
        updated.payload["rule_version"] = serde_json::json!("2.0.0");
        updated.payload["source_event_ids"] = serde_json::json!([evidence2]);
        let error = writer.write_batch(&db, &[updated]).await.unwrap_err();
        assert!(
            error.to_string().contains("affected 0 rows, expected 1"),
            "unexpected rows_affected must not be ignored: {error}"
        );
        let new_rows: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM evidence_id_map WHERE evidence_id = ?")
                .bind(&evidence2)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(new_rows, 0, "update transaction must roll back");
        let blob: Vec<u8> = sqlx::query_scalar(
            "SELECT evidence_ids FROM alert_evidence_ref_v2 WHERE alert_id = ?",
        )
        .bind(&alert_id)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(decode_pin_blob(&blob).unwrap(), vec![1], "old blob preserved");
        db.close().await;
    }

    #[tokio::test]
    async fn manual_delete_alert_is_idempotent_tombstoned_and_replay_safe() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("delete-alert.db")).await;
        let writer = crate::BatchWriter::new(Default::default()).unwrap();
        let pool = db.sqlite_pool().unwrap();
        let source = source_event();
        let evidence = source.event_id.to_string();
        let alert = alert_event("r1", "1.0.0", std::slice::from_ref(&evidence));
        let alert_id = alert.event_id.to_string();
        writer.write_batch(&db, &[source, alert.clone()]).await.unwrap();

        let first = crate::alert_version::delete_alert(&db, &alert_id).await.unwrap();
        assert!(first.deleted);
        assert!(!first.already_deleted);
        assert_eq!(first.evidence_refs_removed, 1);
        let alerts_left: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
                .bind(&alert_id)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(alerts_left, 0);
        let tombstone: i64 = sqlx::query_scalar(
            "SELECT tombstone FROM alert_version_state WHERE alert_id = ?",
        )
        .bind(&alert_id)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(tombstone, 1, "manual delete must write tombstone");
        let refs_left: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM alert_evidence_ref_v2 WHERE alert_id = ?",
        )
        .bind(&alert_id)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(refs_left, 0);
        let index_left: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM alert_evidence_index WHERE alert_id = ?")
                .bind(&alert_id)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(index_left, 0);
        let state: (i64, Option<String>) = sqlx::query_as(
            "SELECT s.ref_count, s.zero_since FROM evidence_pin_state s JOIN evidence_id_map m ON m.pin_id = s.pin_id WHERE m.evidence_id = ?",
        )
        .bind(&evidence)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(state.0, 0, "reference count reconciled in same transaction");
        assert!(state.1.is_some(), "zero_since started for deleted alert evidence");

        let second = crate::alert_version::delete_alert(&db, &alert_id).await.unwrap();
        assert!(!second.deleted);
        assert!(second.already_deleted, "repeat delete is idempotent");
        assert_eq!(second.evidence_refs_removed, 0);

        // 重放旧告警：墓碑拒绝复活，证据引用不得重新增加。
        let replay = writer.write_batch(&db, &[alert]).await.unwrap();
        assert_eq!(replay.inserted, 0);
        assert!(replay.suppressed_stale >= 1, "tombstone must reject replay");
        let alerts_after: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM security_event WHERE event_id = ?")
                .bind(&alert_id)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(alerts_after, 0);
        let refs_after: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM alert_evidence_ref_v2 WHERE alert_id = ?",
        )
        .bind(&alert_id)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(refs_after, 0);
        db.close().await;
    }

    #[tokio::test]
    async fn gc_zero_since_is_monotonic_across_reconcile_and_reuse() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("gc-monotonic.db")).await;
        let writer = crate::BatchWriter::new(Default::default()).unwrap();
        let pool = db.sqlite_pool().unwrap();
        let shared = uuid::Uuid::new_v4().to_string();
        let alert1 = alert_event("m1", "1.0.0", std::slice::from_ref(&shared));
        let alert2 = alert_event("m2", "1.0.0", std::slice::from_ref(&shared));
        let id1 = alert1.event_id.to_string();
        let id2 = alert2.event_id.to_string();
        writer.write_batch(&db, &[alert1, alert2]).await.unwrap();

        // 删除一条：仍有一条引用，zero_since 必须保持 NULL。
        crate::alert_version::delete_alert(&db, &id1).await.unwrap();
        let row: (i64, Option<String>) = sqlx::query_as(
            "SELECT s.ref_count, s.zero_since FROM evidence_pin_state s JOIN evidence_id_map m ON m.pin_id = s.pin_id WHERE m.evidence_id = ?",
        )
        .bind(&shared)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(row.0, 1);
        assert!(row.1.is_none(), "zero_since must stay NULL while another alert references evidence");

        // 删除最后一条：进入安全窗，记录 zero_since。
        crate::alert_version::delete_alert(&db, &id2).await.unwrap();
        let first_zero: String = sqlx::query_scalar(
            "SELECT s.zero_since FROM evidence_pin_state s JOIN evidence_id_map m ON m.pin_id = s.pin_id WHERE m.evidence_id = ?",
        )
        .bind(&shared)
        .fetch_one(pool)
        .await
        .unwrap();
        // 重复对账/清理不得延后或提前重置 zero_since（COALESCE 单调保持）。
        reconcile_pin_states(pool).await.unwrap();
        reconcile_pin_states(pool).await.unwrap();
        let after_repeat: String = sqlx::query_scalar(
            "SELECT s.zero_since FROM evidence_pin_state s JOIN evidence_id_map m ON m.pin_id = s.pin_id WHERE m.evidence_id = ?",
        )
        .bind(&shared)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(after_repeat, first_zero, "repeat cleanup must not shift zero_since");

        // 安全窗内重新引用：zero_since 清空；再次清零时从新的时刻开始，而非沿用旧值。
        let alert3 = alert_event("m3", "1.0.0", std::slice::from_ref(&shared));
        let id3 = alert3.event_id.to_string();
        writer.write_batch(&db, &[alert3]).await.unwrap();
        let row: (i64, Option<String>) = sqlx::query_as(
            "SELECT s.ref_count, s.zero_since FROM evidence_pin_state s JOIN evidence_id_map m ON m.pin_id = s.pin_id WHERE m.evidence_id = ?",
        )
        .bind(&shared)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(row.0, 1);
        assert!(row.1.is_none(), "new reference clears zero_since");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        crate::alert_version::delete_alert(&db, &id3).await.unwrap();
        let new_zero: String = sqlx::query_scalar(
            "SELECT s.zero_since FROM evidence_pin_state s JOIN evidence_id_map m ON m.pin_id = s.pin_id WHERE m.evidence_id = ?",
        )
        .bind(&shared)
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(new_zero >= first_zero, "zero_since must be monotonic (not earlier)");
        assert!(new_zero > first_zero, "recycled zero window starts at new zero time");
        db.close().await;
    }

    #[tokio::test]
    async fn gc_two_cycle_sla_and_recheck_protects_live_reference() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("gc-two-cycle.db")).await;
        let writer = crate::BatchWriter::new(Default::default()).unwrap();
        let pool = db.sqlite_pool().unwrap();
        let shared = uuid::Uuid::new_v4().to_string();
        let alert1 = alert_event("g1", "1.0.0", std::slice::from_ref(&shared));
        let alert2 = alert_event("g2", "1.0.0", std::slice::from_ref(&shared));
        let id1 = alert1.event_id.to_string();
        let id2 = alert2.event_id.to_string();
        writer.write_batch(&db, &[alert1, alert2]).await.unwrap();

        // 第一周期前：删除一条，另一条仍引用 -> GC 不得删除。
        crate::alert_version::delete_alert(&db, &id1).await.unwrap();
        let window = chrono::TimeDelta::seconds(EVIDENCE_PIN_SAFETY_WINDOW_SECS);
        let cycle1_cutoff = Utc::now() - window;
        assert_eq!(gc_unreferenced_pins(pool, cycle1_cutoff).await.unwrap(), 0);

        // 删除第二条后进入安全窗：模拟第一个完整 GC 周期（窗内不删）。
        crate::alert_version::delete_alert(&db, &id2).await.unwrap();
        assert_eq!(gc_unreferenced_pins(pool, Utc::now() - window).await.unwrap(), 0, "safety window must hold");
        let _zero_before: String = sqlx::query_scalar(
            "SELECT s.zero_since FROM evidence_pin_state s JOIN evidence_id_map m ON m.pin_id = s.pin_id WHERE m.evidence_id = ?",
        )
        .bind(&shared)
        .fetch_one(pool)
        .await
        .unwrap();

        // 篡改 ref_count=0 但反向索引仍存在（残留引用）：删除语句必须重新检查反向索引并拒绝删除。
        let pin: i64 = sqlx::query_scalar("SELECT pin_id FROM evidence_id_map WHERE evidence_id = ?")
            .bind(&shared)
            .fetch_one(pool)
            .await
            .unwrap();
        {
            use sqlx::Connection;
            let opts = sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.path().join("gc-two-cycle.db"))
                .foreign_keys(false);
            let mut conn = sqlx::SqliteConnection::connect_with(&opts).await.unwrap();
            sqlx::query("INSERT INTO alert_evidence_index(pin_id, alert_id) VALUES (?, 'sentinel-alert')")
                .bind(pin)
                .execute(&mut conn)
                .await
                .unwrap();
        }
        let old_text = (Utc::now() - window - chrono::TimeDelta::seconds(1))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        // 注意：zero_since 精度毫秒；cycle2_cutoff = now+1s-window 保证 >= old zero_since。
        sqlx::query("UPDATE evidence_pin_state SET ref_count = 0, zero_since = ? WHERE pin_id = ?")
            .bind(&old_text)
            .bind(pin)
            .execute(pool)
            .await
            .unwrap();
        assert_eq!(
            gc_unreferenced_pins(pool, Utc::now()).await.unwrap(),
            0,
            "delete statement re-checks reverse index and refuses live reference"
        );
        sqlx::query("DELETE FROM alert_evidence_index WHERE alert_id = 'sentinel-alert'")
            .execute(pool)
            .await
            .unwrap();
        // 恢复已过安全窗的 zero_since（模拟时间推进一个安全窗，不改变单调方向）。
        sqlx::query("UPDATE evidence_pin_state SET zero_since = ? WHERE pin_id = ?")
            .bind(&old_text)
            .bind(pin)
            .execute(pool)
            .await
            .unwrap();

        // 第二个完整 GC 周期：安全窗已满 -> 删除一次；再次执行同周期删除幂等为 0。
        let cycle2_cutoff = Utc::now();
        let removed = gc_unreferenced_pins(pool, cycle2_cutoff).await.unwrap();
        assert_eq!(removed, 1, "second cycle reclaims aged zero-reference pin");
        assert_eq!(
            gc_unreferenced_pins(pool, cycle2_cutoff).await.unwrap(),
            0,
            "repeat GC in same cycle is idempotent"
        );
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM evidence_id_map WHERE evidence_id = ?")
            .bind(&shared)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(left, 0);
        db.close().await;
    }

    /// R3-7：证据保护截止时间必须取全部存续引用所需的最大值。
    ///
    /// 现实现语义：保护截止不是逐告警记录的期限，而是由反向索引权威重算——
    /// 只要 `alert_evidence_index` 中仍存在任一存续引用（`ref_count > 0`），
    /// 保护截止为“无限期”（GC 与 Retention DELETE 双重豁免）；仅当全部引用
    /// 消失后才从 `zero_since` 起算 24h 安全窗。该语义是“逐源最大截止”的
    /// 保守上界：关闭一条告警重算出的截止不会低于仍存续引用所需值。
    /// 本测试逐段证明：引用减少不缩短保护、重放幂等、重启后保护持久、
    /// 引用增加只延不减、安全窗差 1 秒 / 恰好到期的时间边界。
    #[tokio::test]
    async fn shared_evidence_protection_takes_max_of_all_surviving_references() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("maxref.db");
        let db = crate::test_support::connect_sqlite(&path).await;
        let writer = crate::BatchWriter::new(Default::default()).unwrap();
        let pool = db.sqlite_pool().unwrap();

        let shared = uuid::Uuid::new_v4().to_string();
        let only2 = uuid::Uuid::new_v4().to_string();
        let alert1 = alert_event("mx1", "1.0.0", std::slice::from_ref(&shared));
        let alert2 = alert_event("mx2", "1.0.0", &[shared.clone(), only2.clone()]);
        let id1 = alert1.event_id.to_string();
        let id2 = alert2.event_id.to_string();
        writer
            .write_batch(&db, &[alert1, alert2.clone()])
            .await
            .unwrap();

        async fn pin_state(pool: &SqlitePool, evidence_id: &str) -> (i64, Option<String>) {
            sqlx::query_as(
                "SELECT s.ref_count, s.zero_since FROM evidence_pin_state s \
                 JOIN evidence_id_map m ON m.pin_id = s.pin_id WHERE m.evidence_id = ?",
            )
            .bind(evidence_id)
            .fetch_one(pool)
            .await
            .unwrap()
        }
        assert_eq!(pin_state(pool, &shared).await, (2, None), "两条告警共享同一证据");
        assert_eq!(pin_state(pool, &only2).await, (1, None));

        // 1) 告警状态变化（关闭 alert1，引用减少）：按反向索引权威重算后共享证据
        //    仍有存续引用，zero_since 保持 NULL；即使以“远超任何安全窗”的截止
        //    时间（now）执行 GC 也不得回收——保护截止 = 全部存续引用的最大值，
        //    不因一条告警关闭而被重算为更短的窗口。
        crate::alert_version::delete_alert(&db, &id1).await.unwrap();
        assert_eq!(
            pin_state(pool, &shared).await,
            (1, None),
            "关闭一条告警不得缩短仍存续引用的保护"
        );
        assert_eq!(pin_state(pool, &only2).await, (1, None));
        assert_eq!(
            gc_unreferenced_pins(pool, Utc::now()).await.unwrap(),
            0,
            "存续引用存在时任何截止时间都不得回收字典条目"
        );

        // 2) 重放同一告警（版本相等，幂等接受）：引用计数与 zero_since 不得漂移。
        writer.write_batch(&db, &[alert2.clone()]).await.unwrap();
        assert_eq!(
            pin_state(pool, &shared).await,
            (1, None),
            "重放不得重复计数或提前进入安全窗"
        );
        assert_eq!(pin_state(pool, &only2).await, (1, None));

        // 3) 重启（重新打开数据库）：保护状态来自持久化的 evidence_pin_state 与
        //    反向索引；Retention 每周期执行的对账重算也不得重置或提前结束保护。
        db.close().await;
        let db = crate::test_support::connect_sqlite(&path).await;
        let pool = db.sqlite_pool().unwrap();
        assert_eq!(
            pin_state(pool, &shared).await,
            (1, None),
            "重启后引用计数必须持久"
        );
        reconcile_pin_states(pool).await.unwrap();
        assert_eq!(
            pin_state(pool, &shared).await,
            (1, None),
            "重启 + 对账不得重置或提前结束保护"
        );
        assert_eq!(gc_unreferenced_pins(pool, Utc::now()).await.unwrap(), 0);
        assert!(evidence_is_referenced(&db, &shared).await.unwrap());

        // 4) 关闭最后一条存续引用：全部引用消失，两条证据同事务进入安全窗
        //    （毫秒精度 zero_since，同一 now）。
        crate::alert_version::delete_alert(&db, &id2).await.unwrap();
        let (shared_count, shared_zero) = pin_state(pool, &shared).await;
        assert_eq!(shared_count, 0);
        let shared_zero = shared_zero.expect("全部引用消失后必须进入安全窗");
        let (_, only2_zero) = pin_state(pool, &only2).await;
        assert_eq!(
            only2_zero.as_deref(),
            Some(shared_zero.as_str()),
            "同一重算事务内 zero_since 时刻一致"
        );

        // 5) 时间边界（差 1 秒）：截止时间早于 zero_since 1 秒 → 两条均不回收。
        let boundary = chrono::DateTime::parse_from_rfc3339(&shared_zero)
            .unwrap()
            .with_timezone(&Utc);
        let one_second_before = boundary - chrono::TimeDelta::seconds(1);
        assert_eq!(
            gc_unreferenced_pins(pool, one_second_before).await.unwrap(),
            0,
            "安全窗差 1 秒不得回收"
        );

        // 6) 引用增加（只延不减）：安全窗内重新引用 shared，其 zero_since 立即
        //    清空并恢复全额保护；only2 未被重新引用，zero_since 保持原值不变。
        let alert3 = alert_event("mx3", "1.0.0", std::slice::from_ref(&shared));
        let id3 = alert3.event_id.to_string();
        writer.write_batch(&db, &[alert3]).await.unwrap();
        assert_eq!(
            pin_state(pool, &shared).await,
            (1, None),
            "新增引用必须清空 zero_since（保护只延不减）"
        );
        assert_eq!(
            pin_state(pool, &only2).await,
            (0, Some(only2_zero.unwrap())),
            "未被重新引用的证据安全窗不受影响"
        );

        // 7) 时间边界（恰好到期）：截止时间恰好等于 only2 的 zero_since → only2
        //    被回收（1 条）；shared 仍被 alert3 存续引用（保护截止为无限期），
        //    即使以远超安全窗的截止时间（now）执行 GC 也不得回收。
        assert_eq!(
            gc_unreferenced_pins(pool, boundary).await.unwrap(),
            1,
            "恰好到期即回收，且不得波及仍被引用的证据"
        );
        let shared_left: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM evidence_id_map WHERE evidence_id = ?")
                .bind(&shared)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(shared_left, 1, "存续引用使保护截止为无限期，任何 cutoff 都不得回收");
        assert_eq!(
            gc_unreferenced_pins(pool, Utc::now()).await.unwrap(),
            0,
            "存续引用存在时 GC 截止时间再晚也不得回收"
        );

        // 8) 关闭 alert3：shared 从新的时刻重新进入安全窗（单调，不沿用旧值），
        //    期满（此处以 now 为已过期截止模拟）后随清理回收。
        crate::alert_version::delete_alert(&db, &id3).await.unwrap();
        let (_, shared_zero2) = pin_state(pool, &shared).await;
        let shared_zero2 = shared_zero2.expect("重新清零后必须重新开始安全窗");
        assert!(
            shared_zero2 > shared_zero,
            "二次清零的 zero_since 必须晚于第一次（单调）"
        );
        assert_eq!(
            gc_unreferenced_pins(pool, Utc::now()).await.unwrap(),
            1,
            "shared 二次安全窗期满后随清理回收"
        );
        db.close().await;
    }
}
