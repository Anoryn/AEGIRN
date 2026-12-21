//! 告警业务版本与删除墓碑。
//!
//! 同一 `alert_id` 的重放只能向前推进：旧版本、已删除告警的重放不得覆盖当前状态；
//! 同版本不同内容记录冲突并隔离，不覆盖已接受内容。

use std::collections::HashMap;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{Sqlite, Transaction};
use aegirn_app_common::{AEGIRNError, AEGIRNResult};
use aegirn_event_model::{EventType, UnifiedEvent};

use crate::alert_evidence_store::AlertReferenceBatch;

pub(crate) fn now_text() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// 从告警载荷推导可比较的业务版本。
///
/// 优先使用显式整数 `alert_version`；否则解析 `rule_version`（如 `1.2.3` →
/// `1_002_003`）。缺失或不可解析时为 0。
pub fn derive_version(payload: &Value) -> i64 {
    if let Some(value) = payload.get("alert_version").and_then(Value::as_i64) {
        return value;
    }
    let Some(raw) = payload.get("rule_version").and_then(Value::as_str) else {
        return 0;
    };
    let mut parts = raw
        .split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .filter_map(|part| part.parse::<i64>().ok());
    let major = parts.next().unwrap_or(0).clamp(0, 1_000_000);
    let minor = parts.next().unwrap_or(0).clamp(0, 999);
    let patch = parts.next().unwrap_or(0).clamp(0, 999);
    major
        .saturating_mul(1_000_000)
        .saturating_add(minor.saturating_mul(1_000))
        .saturating_add(patch)
}

pub fn content_hash(event: &UnifiedEvent) -> String {
    content_hash_parts(event.event_time, event.severity as i8, &event.payload)
}

pub fn content_hash_parts(event_time: DateTime<Utc>, severity: i8, payload: &Value) -> String {
    let canonical = serde_json::to_string(payload).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(event_time.to_rfc3339());
    hasher.update(b"|");
    hasher.update([severity as u8]);
    hasher.update(b"|");
    hasher.update(canonical.as_bytes());
    hex_encode(&hasher.finalize())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[derive(Debug, Default)]
pub(crate) struct VersionScreen {
    pub(crate) events: Vec<UnifiedEvent>,
    pub(crate) references: Vec<AlertReferenceBatch>,
    /// 已存在同 `event_id/event_time` 行但业务版本升级的告警：
    /// INSERT IGNORE 不会覆盖冻结快照，必须显式按版本升级更新快照内容。
    pub(crate) upgraded_alerts: Vec<UnifiedEvent>,
    pub(crate) stale_suppressed: u64,
    pub(crate) conflicts: u64,
    pub(crate) duplicates: u64,
}

async fn load_state(
    tx: &mut Transaction<'_, Sqlite>,
    alert_id: &str,
    event: &UnifiedEvent,
) -> AEGIRNResult<Option<(i64, String, i64)>> {
    let row: Option<(i64, String, i64)> = sqlx::query_as(
        "SELECT accepted_version, content_hash, tombstone FROM alert_version_state WHERE alert_id = ?",
    )
    .bind(alert_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| AEGIRNError::Database(format!("alert version state read failed: {e}")))?;
    if row.is_some() {
        return Ok(row);
    }

    // 兼容升级前已存在的告警行：以最新一条历史行建立初始版本状态。
    let existing: Option<(Value, DateTime<Utc>, i8)> = sqlx::query_as(
        "SELECT payload, event_time, severity FROM security_event \
         WHERE event_id = ? AND event_type = 'alert' ORDER BY event_time DESC LIMIT 1",
    )
    .bind(alert_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| AEGIRNError::Database(format!("existing alert lookup failed: {e}")))?;
    let Some((payload, event_time, severity)) = existing else {
        return Ok(None);
    };
    let version = derive_version(&payload);
    let hash = content_hash_parts(event_time, severity, &payload);
    let now = now_text();
    sqlx::query(
        "INSERT OR IGNORE INTO alert_version_state \
         (alert_id, accepted_version, content_hash, tombstone, updated_at) VALUES (?, ?, ?, 0, ?)",
    )
    .bind(alert_id)
    .bind(version)
    .bind(&hash)
    .bind(&now)
    .execute(&mut **tx)
    .await
    .map_err(|e| AEGIRNError::Database(format!("alert version state init failed: {e}")))?;
    let _ = event;
    Ok(Some((version, hash, 0)))
}

/// 在事务内筛掉旧版本、删除后重放与同版本异内容冲突，只保留可接受的新告警。
pub(crate) async fn screen_alert_versions(
    tx: &mut Transaction<'_, Sqlite>,
    events: &[UnifiedEvent],
    references: &[AlertReferenceBatch],
) -> AEGIRNResult<VersionScreen> {
    let mut ref_by_alert: HashMap<&str, &AlertReferenceBatch> = HashMap::new();
    for batch in references {
        ref_by_alert.insert(batch.alert_id.as_str(), batch);
    }
    let mut screen = VersionScreen::default();
    let now = now_text();

    for event in events {
        if event.event_type != EventType::Alert {
            screen.events.push(event.clone());
            continue;
        }
        let alert_id = event.event_id.to_string();
        let version = derive_version(&event.payload);
        let hash = content_hash(event);

        let state = load_state(tx, &alert_id, event).await?;
        let prior_version = state.as_ref().map(|(version, _, _)| *version);
        let accept = match state {
            None => true,
            Some((accepted_version, accepted_hash, tombstone)) => {
                if tombstone != 0 {
                    screen.stale_suppressed += 1;
                    false
                } else if version < accepted_version {
                    screen.stale_suppressed += 1;
                    false
                } else if version == accepted_version {
                    if hash == accepted_hash {
                        screen.duplicates += 1;
                    } else {
                        record_conflict(
                            tx,
                            &alert_id,
                            version,
                            accepted_version,
                            &hash,
                            &accepted_hash,
                            &now,
                        )
                        .await?;
                        screen.conflicts += 1;
                    }
                    false
                } else {
                    true
                }
            }
        };
        if !accept {
            continue;
        }

        let result = sqlx::query(
            "INSERT INTO alert_version_state \
             (alert_id, accepted_version, content_hash, tombstone, updated_at) \
             VALUES (?, ?, ?, 0, ?) \
             ON CONFLICT(alert_id) DO UPDATE SET \
               accepted_version = excluded.accepted_version, \
               content_hash = excluded.content_hash, \
               tombstone = 0, \
               updated_at = excluded.updated_at",
        )
        .bind(&alert_id)
        .bind(version)
        .bind(&hash)
        .bind(&now)
        .execute(&mut **tx)
        .await
        .map_err(|e| AEGIRNError::Database(format!("alert version state write failed: {e}")))?;
        if result.rows_affected() != 1 {
            return Err(AEGIRNError::Database(format!(
                "alert version state write affected {} rows, expected 1",
                result.rows_affected()
            )));
        }

        screen.events.push(event.clone());
        // 已有同主键行的版本升级：标记为显式快照升级；旧版本/同版本不会进入该列表。
        if let Some(accepted_version) = prior_version {
            if version > accepted_version {
                screen.upgraded_alerts.push(event.clone());
            }
        }
        if let Some(batch) = ref_by_alert.get(alert_id.as_str()) {
            screen.references.push((*batch).clone());
        }
    }
    Ok(screen)
}

async fn record_conflict(
    tx: &mut Transaction<'_, Sqlite>,
    alert_id: &str,
    incoming_version: i64,
    accepted_version: i64,
    incoming_hash: &str,
    accepted_hash: &str,
    now: &str,
) -> AEGIRNResult<()> {
    let result = sqlx::query(
        "INSERT INTO alert_version_conflict \
         (alert_id, incoming_version, accepted_version, incoming_hash, accepted_hash, detected_at) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(alert_id)
    .bind(incoming_version)
    .bind(accepted_version)
    .bind(incoming_hash)
    .bind(accepted_hash)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(|e| AEGIRNError::Database(format!("alert version conflict record failed: {e}")))?;
    if result.rows_affected() != 1 {
        return Err(AEGIRNError::Database(format!(
            "alert version conflict record affected {} rows, expected 1",
            result.rows_affected()
        )));
    }
    Ok(())
}

/// 告警被删除时写入墓碑（同事务调用）。重放旧版本不会复活该告警。
pub(crate) async fn tombstone_alert_tx(
    tx: &mut Transaction<'_, Sqlite>,
    alert_id: &str,
    payload: &Value,
) -> AEGIRNResult<()> {
    let derived = derive_version(payload);
    let now = now_text();
    let result = sqlx::query(
        "INSERT INTO alert_version_state \
         (alert_id, accepted_version, content_hash, tombstone, updated_at) \
         VALUES (?, ?, '', 1, ?) \
         ON CONFLICT(alert_id) DO UPDATE SET \
           accepted_version = MAX(alert_version_state.accepted_version, excluded.accepted_version), \
           tombstone = 1, \
           updated_at = excluded.updated_at",
    )
    .bind(alert_id)
    .bind(derived)
    .bind(&now)
    .execute(&mut **tx)
    .await
    .map_err(|e| AEGIRNError::Database(format!("alert tombstone write failed: {e}")))?;
    if result.rows_affected() != 1 {
        return Err(AEGIRNError::Database(format!(
            "alert tombstone write affected {} rows, expected 1",
            result.rows_affected()
        )));
    }
    // 告警被删除/过期时同步清理 legacy 标记行，避免遗留孤儿标记。
    sqlx::query("DELETE FROM alert_evidence_legacy WHERE alert_id = ?")
        .bind(alert_id)
        .execute(&mut **tx)
        .await
        .map_err(|e| AEGIRNError::Database(format!("legacy marker cleanup failed: {e}")))?;
    Ok(())
}

/// 手动删除告警的结果（幂等语义：重复删除返回 deleted=false/already_deleted=true）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AlertDeleteOutcome {
    pub alert_id: String,
    pub deleted: bool,
    pub already_deleted: bool,
    pub evidence_refs_removed: u64,
}

/// 单事务手动删除告警：写入墓碑、删除告警事件（级联清理引用束/反向索引）、
/// 重算受影响证据的引用计数与零引用安全窗。重复删除幂等且不覆盖墓碑。
pub async fn delete_alert(
    db: &crate::Database,
    alert_id: &str,
) -> AEGIRNResult<AlertDeleteOutcome> {
    db.sqlite_pool()
        .ok_or_else(|| AEGIRNError::Database("SQLite store unavailable".to_string()))?;
    let mut tx = db.begin_immediate_sqlite().await?;
    let rows: Vec<(Value,)> = sqlx::query_as(
        "SELECT payload FROM security_event WHERE event_id = ? AND event_type = 'alert' ORDER BY event_time DESC",
    )
    .bind(alert_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| AEGIRNError::Database(format!("alert payload lookup failed: {e}")))?;
    if rows.is_empty() {
        tx.commit()
            .await
            .map_err(|e| AEGIRNError::Database(format!("alert delete commit failed: {e}")))?;
        return Ok(AlertDeleteOutcome {
            alert_id: alert_id.to_string(),
            deleted: false,
            already_deleted: true,
            evidence_refs_removed: 0,
        });
    }
    let payload = rows.first().map(|(value,)| value.clone()).unwrap_or(Value::Null);
    let refs_before: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM alert_evidence_index WHERE alert_id = ?",
    )
    .bind(alert_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| AEGIRNError::Database(format!("alert evidence ref count failed: {e}")))?;

    tombstone_alert_tx(&mut tx, alert_id, &payload).await?;
    let result = sqlx::query(
        "DELETE FROM security_event WHERE event_id = ? AND event_type = 'alert'",
    )
    .bind(alert_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| AEGIRNError::Database(format!("alert delete failed: {e}")))?;
    if result.rows_affected() as usize != rows.len() {
        return Err(AEGIRNError::Database(format!(
            "alert delete affected {} rows, expected {}",
            result.rows_affected(),
            rows.len()
        )));
    }
    crate::alert_evidence_store::reconcile_pin_states_tx(&mut tx)
        .await
        .map_err(|e| AEGIRNError::Database(format!("alert delete pin reconcile failed: {e}")))?;
    tx.commit()
        .await
        .map_err(|e| AEGIRNError::Database(format!("alert delete commit failed: {e}")))?;
    Ok(AlertDeleteOutcome {
        alert_id: alert_id.to_string(),
        deleted: true,
        already_deleted: false,
        evidence_refs_removed: refs_before.max(0) as u64,
    })
}

/// 对已持久化告警写入墓碑（供删除流程/测试使用）。
pub async fn tombstone_alert(db: &crate::Database, alert_id: &str) -> AEGIRNResult<()> {
    let pool = db
        .sqlite_pool()
        .ok_or_else(|| AEGIRNError::Database("SQLite store unavailable".to_string()))?;
    let payload: Option<(Value,)> = sqlx::query_as(
        "SELECT payload FROM security_event WHERE event_id = ? AND event_type = 'alert' \
         ORDER BY event_time DESC LIMIT 1",
    )
    .bind(alert_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| AEGIRNError::Database(format!("alert payload lookup failed: {e}")))?;
    let payload = payload.map(|(value,)| value).unwrap_or(Value::Null);
    let mut tx = db.begin_immediate_sqlite().await?;
    tombstone_alert_tx(&mut tx, alert_id, &payload).await?;
    tx.commit()
        .await
        .map_err(|e| AEGIRNError::Database(format!("alert tombstone commit failed: {e}")))?;
    Ok(())
}
