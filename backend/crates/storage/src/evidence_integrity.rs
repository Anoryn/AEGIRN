//! 告警证据完整性（P3）。
//!
//! 告警载荷中的 `source_event_ids` 指向原始事件。原始事件可能因为容量保护、
//! 保留期到期或历史悬空而无法查询 —— 此时必须**如实标注**，不得把缺失伪装成完整。
//!
//! 判定口径（在读取时实时计算，避免写入时的过期结论）：
//! - `complete`：全部引用事件均可查询；
//! - `partial`：部分引用事件可查询；
//! - `missing`：全部引用事件均查不到；
//! - `unknown`：告警本身未携带引用（无引用不等于缺失）。
//!
//! 有界性：单次查询的告警数与每个告警参与核对的引用数都有上限，
//! 超出部分不参与核对并在结果中显式标记 `references_truncated`。

use std::collections::HashSet;

use serde::Serialize;
use tracing::warn;

use crate::database::Database;

/// 单次核对参与的最大告警数。
pub const MAX_ALERTS_PER_CHECK: usize = 200;
/// 单个告警参与核对的最大引用数。
pub const MAX_REFS_PER_ALERT: usize = 64;
/// 单条 SQL 的 IN 占位符上限。
const ID_CHUNK: usize = 400;

/// 证据完整性状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceStatus {
    Complete,
    Partial,
    Missing,
    /// 告警未携带任何引用：既不宣称完整，也不判定缺失。
    Unknown,
}

/// 单条告警的证据核对结果。
#[derive(Debug, Clone, Serialize)]
pub struct EvidenceVerdict {
    pub alert_id: String,
    pub status: EvidenceStatus,
    /// 参与核对的引用数（上限 `MAX_REFS_PER_ALERT`）。
    pub referenced: usize,
    /// 可查询到的引用数。
    pub found: usize,
    /// 查不到的引用数。
    pub missing: usize,
    /// 载荷中的引用总数（可能大于 `referenced`）。
    pub declared: usize,
    /// 因上限未参与核对的引用数。
    pub references_truncated: bool,
}

/// 纯函数：由「引用数 / 命中数」判定状态。便于单测覆盖边界。
pub fn classify(referenced: usize, found: usize) -> EvidenceStatus {
    if referenced == 0 {
        return EvidenceStatus::Unknown;
    }
    if found >= referenced {
        EvidenceStatus::Complete
    } else if found == 0 {
        EvidenceStatus::Missing
    } else {
        EvidenceStatus::Partial
    }
}

/// 从告警载荷提取引用 ID 列表（字符串原样返回，合法 UUID 由数据库比对）。
pub fn references_of(payload: &serde_json::Value) -> Vec<String> {
    payload
        .get("source_event_ids")
        .and_then(|value| value.as_array())
        .map(|array| {
            array
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// 载荷声明的引用总数。
///
/// 压缩后的告警只保留前 64 条 ID，但通过 `source_event_ids_total` 保留真实总数。
/// 完整性核对必须按原始声明数记账，不能把压缩后的数组长度误当成完整证据量。
pub fn declared_reference_count(payload: &serde_json::Value) -> usize {
    let retained = references_of(payload).len();
    let declared = payload
        .get("source_event_ids_total")
        .and_then(|value| value.as_u64())
        .unwrap_or(0) as usize;
    retained.max(declared)
}

/// 核对一批告警的证据完整性。
///
/// `alerts` 为 `(alert_id, payload)` 列表，最多核对 [`MAX_ALERTS_PER_CHECK`] 条。
/// 返回顺序与输入一致。数据库不可用时不返回结论（错误上抛），不伪造状态。
pub async fn check_alerts(
    db: &Database,
    alerts: &[(String, serde_json::Value)],
) -> Result<Vec<EvidenceVerdict>, sqlx::Error> {
    match db.inner() {
        crate::dialect::DbInner::Sqlite(pool) => check_alerts_impl(pool, alerts).await,
    }
}

async fn check_alerts_impl<DB: sqlx::Database>(
    pool: &sqlx::Pool<DB>,
    alerts: &[(String, serde_json::Value)],
) -> Result<Vec<EvidenceVerdict>, sqlx::Error>
where
    for<'a> DB::Arguments<'a>: sqlx::IntoArguments<'a, DB>,
    for<'r> usize: sqlx::ColumnIndex<DB::Row>,
    for<'a> String: sqlx::Decode<'a, DB> + sqlx::Type<DB>,
    for<'a> &'a str: sqlx::Encode<'a, DB> + sqlx::Type<DB>,
    for<'c> &'c mut DB::Connection: sqlx::Executor<'c, Database = DB>,
{
    let alerts = &alerts[..alerts.len().min(MAX_ALERTS_PER_CHECK)];
    let mut wanted = HashSet::new();
    let mut per_alert = Vec::with_capacity(alerts.len());
    for (_, payload) in alerts {
        let retained = references_of(payload);
        let declared = declared_reference_count(payload);
        let take = retained.len().min(MAX_REFS_PER_ALERT);
        for id in retained.iter().take(take) {
            wanted.insert(id.clone());
        }
        per_alert.push((take, declared));
    }
    let ids: Vec<String> = wanted.into_iter().collect();
    let mut existing = HashSet::with_capacity(ids.len());
    for chunk in ids.chunks(ID_CHUNK) {
        let placeholders = vec!["?"; chunk.len()].join(",");
        let sql = format!("SELECT event_id FROM security_event WHERE event_id IN ({placeholders})");
        let mut query = sqlx::query_as::<_, (String,)>(&sql);
        for id in chunk {
            query = query.bind(id.as_str());
        }
        for (event_id,) in query.fetch_all(pool).await? {
            existing.insert(event_id);
        }
    }
    let mut out = Vec::with_capacity(alerts.len());
    for (index, (alert_id, payload)) in alerts.iter().enumerate() {
        let retained = references_of(payload);
        let (checked, total) = per_alert[index];
        let found = retained
            .iter()
            .take(checked)
            .filter(|id| existing.contains(*id))
            .count();
        out.push(EvidenceVerdict {
            alert_id: alert_id.clone(),
            status: classify(checked, found),
            referenced: checked,
            found,
            missing: checked.saturating_sub(found),
            declared: total,
            references_truncated: total > checked,
        });
    }
    Ok(out)
}

pub async fn sample_recent(
    db: &Database,
    sample: usize,
) -> Result<Vec<EvidenceVerdict>, sqlx::Error> {
    match db.inner() {
        crate::dialect::DbInner::Sqlite(pool) => sample_recent_impl(pool, sample).await,
    }
}

async fn sample_recent_impl<DB: sqlx::Database>(
    pool: &sqlx::Pool<DB>,
    sample: usize,
) -> Result<Vec<EvidenceVerdict>, sqlx::Error>
where
    for<'a> DB::Arguments<'a>: sqlx::IntoArguments<'a, DB>,
    for<'r> usize: sqlx::ColumnIndex<DB::Row>,
    for<'a> String: sqlx::Decode<'a, DB> + sqlx::Type<DB>,
    for<'a> serde_json::Value: sqlx::Decode<'a, DB> + sqlx::Type<DB>,
    u32: for<'a> sqlx::Encode<'a, DB> + sqlx::Type<DB>,
    for<'a> &'a str: sqlx::Encode<'a, DB> + sqlx::Type<DB>,
    for<'c> &'c mut DB::Connection: sqlx::Executor<'c, Database = DB>,
{
    let sample = sample.clamp(1, MAX_ALERTS_PER_CHECK);
    let rows: Vec<(String, serde_json::Value)> = sqlx::query_as(
        "SELECT event_id, payload FROM security_event \
         WHERE event_type = 'alert' ORDER BY event_time DESC LIMIT ?",
    )
    .bind(sample as u32)
    .fetch_all(pool)
    .await?;
    if rows.is_empty() {
        warn!("no alert rows available for evidence integrity sampling");
    }
    check_alerts_impl(pool, &rows).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_covers_all_boundaries() {
        assert_eq!(classify(0, 0), EvidenceStatus::Unknown);
        assert_eq!(classify(3, 3), EvidenceStatus::Complete);
        assert_eq!(classify(3, 2), EvidenceStatus::Partial);
        assert_eq!(classify(3, 1), EvidenceStatus::Partial);
        assert_eq!(classify(3, 0), EvidenceStatus::Missing);
        // 防御性：命中数超过引用数不应变成非 Complete。
        assert_eq!(classify(2, 5), EvidenceStatus::Complete);
    }

    #[test]
    fn references_are_extracted_without_fabrication() {
        let payload = serde_json::json!({
            "source_event_ids": ["a", 42, "b"],
            "aggregation": {"triggers": 3}
        });
        assert_eq!(references_of(&payload), vec!["a".to_string(), "b".to_string()]);
        assert!(references_of(&serde_json::json!({})).is_empty());
        assert!(references_of(&serde_json::json!({"source_event_ids": null})).is_empty());
    }

    #[test]
    fn compressed_payload_reports_original_reference_count() {
        let payload = serde_json::json!({
            "source_event_ids": ["a", "b"],
            "source_event_ids_total": 500,
            "source_event_ids_truncated": true
        });
        assert_eq!(references_of(&payload).len(), 2);
        assert_eq!(declared_reference_count(&payload), 500);
        assert_eq!(
            declared_reference_count(&serde_json::json!({"source_event_ids": ["a"]})),
            1
        );
    }
}
