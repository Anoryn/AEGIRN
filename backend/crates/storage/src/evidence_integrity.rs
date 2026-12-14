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
use sqlx::MySqlPool;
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

/// 核对一批告警的证据完整性。
///
/// `alerts` 为 `(alert_id, payload)` 列表，最多核对 [`MAX_ALERTS_PER_CHECK`] 条。
/// 返回顺序与输入一致。数据库不可用时不返回结论（错误上抛），不伪造状态。
pub async fn check_alerts(
    db: &Database,
    alerts: &[(String, serde_json::Value)],
) -> Result<Vec<EvidenceVerdict>, sqlx::Error> {
    let alerts = &alerts[..alerts.len().min(MAX_ALERTS_PER_CHECK)];

    // 1) 汇总需要核对的事件 ID（去重、有界）。
    let mut wanted: HashSet<String> = HashSet::new();
    let mut per_alert: Vec<(usize, usize)> = Vec::with_capacity(alerts.len());
    for (_, payload) in alerts {
        let declared = references_of(payload);
        let take = declared.len().min(MAX_REFS_PER_ALERT);
        for id in declared.iter().take(take) {
            wanted.insert(id.clone());
        }
        per_alert.push((take, declared.len()));
    }

    // 2) 分块查询实际存在的事件 ID。
    let ids: Vec<String> = wanted.into_iter().collect();
    let mut existing: HashSet<String> = HashSet::with_capacity(ids.len());
    for chunk in ids.chunks(ID_CHUNK) {
        let placeholders = vec!["?"; chunk.len()].join(",");
        let sql = format!("SELECT event_id FROM security_event WHERE event_id IN ({placeholders})");
        let mut query = sqlx::query_as::<_, (String,)>(&sql);
        for id in chunk {
            query = query.bind(id);
        }
        for (event_id,) in query.fetch_all(pool_of(db)).await? {
            existing.insert(event_id);
        }
    }

    // 3) 逐告警汇总。
    let mut out = Vec::with_capacity(alerts.len());
    for (index, (alert_id, payload)) in alerts.iter().enumerate() {
        let declared = references_of(payload);
        let (checked, total) = per_alert[index];
        let found = declared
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

/// 整库级别的悬空引用抽样统计（只读、有界），用于运维判断证据链健康度。
///
/// `sample` 为参与抽样的最近告警数（上限 [`MAX_ALERTS_PER_CHECK`]）。
pub async fn sample_recent(
    db: &Database,
    sample: usize,
) -> Result<Vec<EvidenceVerdict>, sqlx::Error> {
    let sample = sample.clamp(1, MAX_ALERTS_PER_CHECK);
    let rows: Vec<(String, serde_json::Value)> = sqlx::query_as(
        "SELECT event_id, payload FROM security_event \
         WHERE event_type = 'alert' ORDER BY event_time DESC LIMIT ?",
    )
    .bind(sample as u32)
    .fetch_all(pool_of(db))
    .await?;
    if rows.is_empty() {
        warn!("no alert rows available for evidence integrity sampling");
    }
    check_alerts(db, &rows).await
}

fn pool_of(db: &Database) -> &MySqlPool {
    db.pool()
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

    /// 真实数据核对（只读）：对现存告警抽样判定证据完整性。
    ///
    /// **只执行 SELECT**，不执行迁移、不写入、不删除。运行：
    /// `cargo test -p aegirn-storage --lib -- --ignored evidence_integrity_probe --nocapture`
    #[tokio::test]
    #[ignore = "reads the live database (SELECT only); run explicitly with --ignored"]
    async fn evidence_integrity_probe_on_real_data() {
        let Ok(url) = std::env::var("AEGIRN_DATABASE_URL") else {
            eprintln!("SKIP: AEGIRN_DATABASE_URL not set");
            return;
        };
        // 直接建连，刻意跳过 test_support::connect —— 那里会执行迁移。
        let db = crate::database::Database::connect(&url, 1, std::time::Duration::from_secs(5))
            .await
            .expect("connect");
        let verdicts = sample_recent(&db, 60).await.expect("sample");
        let mut complete = 0;
        let mut partial = 0;
        let mut missing = 0;
        let mut unknown = 0;
        let mut refs = 0usize;
        let mut found = 0usize;
        for verdict in &verdicts {
            match verdict.status {
                EvidenceStatus::Complete => complete += 1,
                EvidenceStatus::Partial => partial += 1,
                EvidenceStatus::Missing => missing += 1,
                EvidenceStatus::Unknown => unknown += 1,
            }
            refs += verdict.referenced;
            found += verdict.found;
            if verdict.status != EvidenceStatus::Complete {
                eprintln!(
                    "  alert {} status={:?} refs={} found={} declared={}",
                    verdict.alert_id, verdict.status, verdict.referenced, verdict.found,
                    verdict.declared
                );
            }
        }
        eprintln!(
            "sampled={} complete={} partial={} missing={} unknown={} refs={} found={}",
            verdicts.len(),
            complete,
            partial,
            missing,
            unknown,
            refs,
            found
        );
        db.close().await;
    }
}
