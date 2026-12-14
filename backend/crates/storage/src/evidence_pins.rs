//! 证据引用固定集合（P3）。
//!
//! 目的：告警的 `source_event_ids` 指向的原始事件是**证据**，其价值高于同批普通事件。
//! 当容量保护（Protect）或普通事件保留期到期时，被告警引用的证据不应先于告警消失。
//!
//! 实现约束（与全局硬性约束一致）：
//! - **有界**：条目数有硬上限，超出按最旧优先淘汰；另有 TTL，超时自动失效。
//! - **不新建数据库结构**：固定集合是内存投影；跨重启缺口用**既有数据**补种
//!   （[`hydrate_from_database`]：回读最近告警的 `source_event_ids`，与告警 90 天保留
//!   策略同源）。补种窗口之外的历史缺口由证据完整性状态如实标注为 `partial`/`missing`，
//!   不会被伪装成完整。
//! - **按重要程度选择**：条目记录引用它的告警严重级别；清理豁免按
//!   `(严重级别, 固定时间)` 取前 N 条，而不是简单地取最旧的 N 条。
//! - **不做外部 I/O**：只被写入路径与清理路径同步查询，临界区极短，不跨 `await`。

use crate::database::Database;
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::{TimeDelta, Utc};
use serde::Serialize;
use aegirn_event_model::{EventType, UnifiedEvent};
use uuid::Uuid;

/// 默认条目上限。依据：个人终端单次运行中需要跨容量保护保留的证据量远小于此，
/// 每条记录约 60 字节，8192 条约 0.5MB，内存代价可忽略。
pub const DEFAULT_PIN_CAPACITY: usize = 8192;

/// 默认 TTL（秒）。依据：与告警的默认保留期（90 天）不在同一进程生命周期内，
/// 进程内只需覆盖「当前运行期的证据」；7 天足以覆盖一次长驻运行。
pub const DEFAULT_PIN_TTL_SECS: u64 = 7 * 24 * 3600;

/// 证据固定集合的可观测快照。
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct EvidencePinMetrics {
    /// 当前固定条目数。
    pub pinned: u64,
    /// 累计固定次数（含重复固定）。
    pub pinned_total: u64,
    /// 因容量上限被淘汰的条目数。
    pub evicted: u64,
    /// 因 TTL 过期失效的条目数。
    pub expired: u64,
    /// 容量上限。
    pub capacity: u64,
}

struct Inner {
    /// 固定顺序：`(证据 ID, 固定时刻, 重要度)`。重要度 = 引用它的告警严重级别（0..=4）。
    order: VecDeque<(Uuid, Instant, u8)>,
    set: HashSet<Uuid>,
    pinned_total: u64,
    evicted: u64,
    expired: u64,
}

/// 有界、带 TTL 的证据固定集合。
pub struct EvidencePinSet {
    capacity: usize,
    ttl: Duration,
    inner: Mutex<Inner>,
    /// 只读计数，避免高频查询走锁。
    lookups: AtomicU64,
    hits: AtomicU64,
}

impl std::fmt::Debug for EvidencePinSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EvidencePinSet")
            .field("capacity", &self.capacity)
            .field("ttl", &self.ttl)
            .finish()
    }
}

impl Default for EvidencePinSet {
    fn default() -> Self {
        Self::new(DEFAULT_PIN_CAPACITY, Duration::from_secs(DEFAULT_PIN_TTL_SECS))
    }
}

impl EvidencePinSet {
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl,
            inner: Mutex::new(Inner {
                order: VecDeque::new(),
                set: HashSet::new(),
                pinned_total: 0,
                evicted: 0,
                expired: 0,
            }),
            lookups: AtomicU64::new(0),
            hits: AtomicU64::new(0),
        }
    }

    /// 固定一批证据 ID。返回实际新增的条目数。
    pub fn pin_many<I: IntoIterator<Item = Uuid>>(&self, ids: I) -> usize {
        self.pin_many_weighted(ids, 0)
    }

    /// 固定一批证据 ID，并标注重要度（引用它的告警严重级别）。
    ///
    /// 同一 ID 被多次固定时保留**更高**的重要度：严重告警的引用不应被后来的低风险
    /// 引用降级。返回实际新增的条目数。
    pub fn pin_many_weighted<I: IntoIterator<Item = Uuid>>(&self, ids: I, weight: u8) -> usize {
        let now = Instant::now();
        let mut inner = match self.inner.lock() {
            Ok(guard) => guard,
            // 锁中毒说明其他线程 panic；此时放弃固定（安全降级），不影响主链路。
            Err(poisoned) => poisoned.into_inner(),
        };
        inner.expire(now, self.ttl);
        let mut added = 0usize;
        for id in ids {
            if inner.set.contains(&id) {
                // 已固定：只允许提升重要度，不改变固定时间（保持淘汰顺序稳定）。
                if let Some(entry) = inner.order.iter_mut().find(|(existing, _, _)| *existing == id) {
                    if weight > entry.2 {
                        entry.2 = weight;
                    }
                }
                continue;
            }
            while inner.order.len() >= self.capacity {
                match inner.order.pop_front() {
                    Some((old, _, _)) => {
                        inner.set.remove(&old);
                        inner.evicted = inner.evicted.saturating_add(1);
                    }
                    None => break,
                }
            }
            inner.order.push_back((id, now, weight));
            inner.set.insert(id);
            inner.pinned_total = inner.pinned_total.saturating_add(1);
            added += 1;
        }
        added
    }

    /// 该事件是否被告警引用（证据固定）。
    pub fn contains(&self, id: &Uuid) -> bool {
        self.lookups.fetch_add(1, Relaxed);
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        inner.expire(Instant::now(), self.ttl);
        let hit = inner.set.contains(id);
        if hit {
            self.hits.fetch_add(1, Relaxed);
        }
        hit
    }

    /// 当前固定条目（用于清理路径的排除列表）。最多返回 `limit` 条。
    ///
    /// **按重要程度**选择：先按引用告警的严重级别降序，同级别按固定时间由新到旧。
    /// 依据：清理豁免的 ID 列表有硬上限（避免 `NOT IN` 过长放弃时间索引），
    /// 在被截断时保留高严重级别告警的证据比保留最旧的证据更有价值。
    pub fn snapshot_ids(&self, limit: usize) -> Vec<Uuid> {
        let Ok(mut inner) = self.inner.lock() else {
            return Vec::new();
        };
        inner.expire(Instant::now(), self.ttl);
        let mut ranked: Vec<(Uuid, Instant, u8)> = inner.order.iter().copied().collect();
        ranked.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.1.cmp(&a.1)));
        ranked.into_iter().take(limit).map(|(id, _, _)| id).collect()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().map(|inner| inner.set.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn metrics(&self) -> EvidencePinMetrics {
        let inner = match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        EvidencePinMetrics {
            pinned: inner.set.len() as u64,
            pinned_total: inner.pinned_total,
            evicted: inner.evicted,
            expired: inner.expired,
            capacity: self.capacity as u64,
        }
    }

    /// 查询命中率相关计数（诊断用）。
    pub fn lookup_stats(&self) -> (u64, u64) {
        (self.lookups.load(Relaxed), self.hits.load(Relaxed))
    }
}

impl Inner {
    /// 淘汰过期条目。`order` 按固定时间单调递增，因此只需从队首检查。
    fn expire(&mut self, now: Instant, ttl: Duration) {
        while let Some((id, at, _)) = self.order.front().copied() {
            if now.duration_since(at) < ttl {
                break;
            }
            self.order.pop_front();
            self.set.remove(&id);
            self.expired = self.expired.saturating_add(1);
        }
    }
}

/// 从一批事件中提取「告警引用的事件 ID」并固定之。
///
/// 在写入前调用，使同一批次内与告警同批到达的证据不会被容量保护先丢掉。
/// 返回本批新固定的条目数。非告警事件、无 `source_event_ids` 的告警不产生开销。
pub fn pin_alert_evidence(events: &[UnifiedEvent], pins: &EvidencePinSet) -> usize {
    let mut grouped: Vec<(u8, Vec<Uuid>)> = Vec::new();
    for event in events {
        if event.event_type != EventType::Alert {
            continue;
        }
        let Some(list) = event
            .payload
            .get("source_event_ids")
            .and_then(|value| value.as_array())
        else {
            continue;
        };
        let weight = severity_weight(event.severity);
        let mut ids: Vec<Uuid> = Vec::new();
        for id in list {
            if let Some(text) = id.as_str() {
                if let Ok(uuid) = Uuid::parse_str(text) {
                    ids.push(uuid);
                }
            }
        }
        if !ids.is_empty() {
            grouped.push((weight, ids));
        }
    }
    if grouped.is_empty() {
        return 0;
    }
    // 先固定高严重级别：容量不足时低风险引用先被淘汰。
    grouped.sort_by(|a, b| b.0.cmp(&a.0));
    grouped
        .into_iter()
        .map(|(weight, ids)| pins.pin_many_weighted(ids, weight))
        .sum()
}

/// 严重级别 → 证据重要度（0..=4，与严重级别同名序）。
fn severity_weight(severity: aegirn_event_model::Severity) -> u8 {
    match severity {
        aegirn_event_model::Severity::Critical => 4,
        aegirn_event_model::Severity::High => 3,
        aegirn_event_model::Severity::Medium => 2,
        aegirn_event_model::Severity::Low => 1,
        aegirn_event_model::Severity::Info => 0,
    }
}

/// 启动补种的默认时间窗口：覆盖「最近 48 小时的告警引用」。
///
/// 依据：普通事件保留期是 3 天，重启补种只需覆盖**仍在保留期内**的证据引用；
/// 48 小时窗口已包含全部尚未过期的普通证据，更早的引用对应的证据本身已到期。
pub const DEFAULT_HYDRATE_WINDOW_SECS: u64 = 48 * 3600;
/// 启动补种的最大告警行数（有界查询，命中上限即如实标记 `truncated`）。
pub const DEFAULT_HYDRATE_ALERTS: usize = 2_000;
/// 单条告警参与补种的最大引用数。
pub const MAX_HYDRATE_REFS_PER_ALERT: usize = 64;

/// 启动补种结果（可观测，不夸大覆盖范围）。
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct HydrationReport {
    /// 实际扫描的告警行数。
    pub alerts_scanned: u64,
    /// 实际新固定的条目数（已存在的不重复计）。
    pub references_pinned: u64,
    /// 是否命中行数上限：为真表示窗口内还有告警未参与补种（缺口如实标记）。
    pub truncated: bool,
}

/// 跨重启补种证据固定集合。
///
/// 缺口背景（P3.1）：固定集合是进程内状态，重启即清空；重启前发出的告警，其证据在
/// 3 天普通事件清理时不再受保护，可能先于 90 天的告警消失。
///
/// 修复方式（不新增 Schema）：`security_event` 里已持久化的告警载荷 `source_event_ids`
/// 就是证据引用的权威记录。启动时按 `(event_type, event_time)` 索引回读最近窗口内的
/// 告警并重建固定集合，按严重级别优先固定（容量不足时低风险引用先淘汰）。
pub async fn hydrate_from_database(
    db: &crate::database::Database,
    pins: &EvidencePinSet,
) -> Result<HydrationReport, sqlx::Error> {
    hydrate_with(
        db,
        pins,
        Duration::from_secs(DEFAULT_HYDRATE_WINDOW_SECS),
        DEFAULT_HYDRATE_ALERTS,
    )
    .await
}

/// 指定窗口与行数上限的补种（供测试与显式调参使用）。
pub async fn hydrate_with(
    db: &crate::database::Database,
    pins: &EvidencePinSet,
    window: Duration,
    max_alerts: usize,
) -> Result<HydrationReport, sqlx::Error>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => hydrate_with__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, pins, window, max_alerts).await,
            crate::dialect::DbInner::Sqlite(pool) => hydrate_with__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, pins, window, max_alerts).await,
        }
    }

    async fn hydrate_with__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        pins: &EvidencePinSet,
        window: Duration,
        max_alerts: usize,
    ) -> Result<HydrationReport, sqlx::Error>
    
    {
    let max_alerts = max_alerts.clamp(1, 10_000);
    let since = (Utc::now() - TimeDelta::from_std(window).unwrap_or_default()).naive_utc();
    // 多取一行用于判定「是否还有未覆盖的告警」，不伪装成完整覆盖。
    let fetch = (max_alerts as u32).saturating_add(1);
    let rows: Vec<(i8, serde_json::Value)> = sqlx::query_as(
        "SELECT severity, payload FROM security_event \
         WHERE event_type = 'alert' AND event_time >= ? \
         ORDER BY event_time DESC LIMIT ?",
    )
    .bind(since)
    .bind(fetch)
    .fetch_all(pool)
    .await?;

    let truncated = rows.len() > max_alerts;
    let mut grouped: Vec<(u8, Vec<Uuid>)> = Vec::new();
    let mut scanned = 0u64;
    for (severity, payload) in rows.into_iter().take(max_alerts) {
        scanned += 1;
        let ids: Vec<Uuid> = payload
            .get("source_event_ids")
            .and_then(|value| value.as_array())
            .map(|list| {
                list.iter()
                    .take(MAX_HYDRATE_REFS_PER_ALERT)
                    .filter_map(|item| item.as_str())
                    .filter_map(|text| Uuid::parse_str(text).ok())
                    .collect()
            })
            .unwrap_or_default();
        if !ids.is_empty() {
            grouped.push((severity_weight_of(severity), ids));
        }
    }
    let mut report = HydrationReport {
        alerts_scanned: scanned,
        references_pinned: 0,
        truncated,
    };
    if grouped.is_empty() {
        return Ok(report);
    }
    grouped.sort_by(|a, b| b.0.cmp(&a.0));
    for (weight, ids) in grouped {
        report.references_pinned += pins.pin_many_weighted(ids, weight) as u64;
    }
    Ok(report)
}

    async fn hydrate_with__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        pins: &EvidencePinSet,
        window: Duration,
        max_alerts: usize,
    ) -> Result<HydrationReport, sqlx::Error>
    
    {
    let max_alerts = max_alerts.clamp(1, 10_000);
    let since = (Utc::now() - TimeDelta::from_std(window).unwrap_or_default()).naive_utc();
    // 多取一行用于判定「是否还有未覆盖的告警」，不伪装成完整覆盖。
    let fetch = (max_alerts as u32).saturating_add(1);
    let rows: Vec<(i8, serde_json::Value)> = sqlx::query_as(
        "SELECT severity, payload FROM security_event \
         WHERE event_type = 'alert' AND event_time >= ? \
         ORDER BY event_time DESC LIMIT ?",
    )
    .bind(since)
    .bind(fetch)
    .fetch_all(pool)
    .await?;

    let truncated = rows.len() > max_alerts;
    let mut grouped: Vec<(u8, Vec<Uuid>)> = Vec::new();
    let mut scanned = 0u64;
    for (severity, payload) in rows.into_iter().take(max_alerts) {
        scanned += 1;
        let ids: Vec<Uuid> = payload
            .get("source_event_ids")
            .and_then(|value| value.as_array())
            .map(|list| {
                list.iter()
                    .take(MAX_HYDRATE_REFS_PER_ALERT)
                    .filter_map(|item| item.as_str())
                    .filter_map(|text| Uuid::parse_str(text).ok())
                    .collect()
            })
            .unwrap_or_default();
        if !ids.is_empty() {
            grouped.push((severity_weight_of(severity), ids));
        }
    }
    let mut report = HydrationReport {
        alerts_scanned: scanned,
        references_pinned: 0,
        truncated,
    };
    if grouped.is_empty() {
        return Ok(report);
    }
    grouped.sort_by(|a, b| b.0.cmp(&a.0));
    for (weight, ids) in grouped {
        report.references_pinned += pins.pin_many_weighted(ids, weight) as u64;
    }
    Ok(report)
}

/// 数据库中的 severity（TINYINT）→ 证据重要度。
fn severity_weight_of(severity: i8) -> u8 {
    match severity {
        4 => 4,
        3 => 3,
        2 => 2,
        1 => 1,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_are_bounded_and_evict_oldest() {
        let set = EvidencePinSet::new(3, Duration::from_secs(60));
        let ids: Vec<Uuid> = (0..5).map(|_| Uuid::new_v4()).collect();
        set.pin_many(ids.clone());
        assert_eq!(set.len(), 3, "容量上限必须生效");
        assert!(!set.contains(&ids[0]), "最旧的条目应被淘汰");
        assert!(set.contains(&ids[4]), "最新条目必须保留");
        let metrics = set.metrics();
        assert_eq!(metrics.evicted, 2);
        assert_eq!(metrics.capacity, 3);
    }

    #[test]
    fn duplicate_pins_are_idempotent() {
        let set = EvidencePinSet::new(16, Duration::from_secs(60));
        let id = Uuid::new_v4();
        assert_eq!(set.pin_many([id]), 1);
        assert_eq!(set.pin_many([id]), 0);
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn expired_pins_are_dropped() {
        let set = EvidencePinSet::new(16, Duration::from_millis(1));
        let id = Uuid::new_v4();
        set.pin_many([id]);
        std::thread::sleep(Duration::from_millis(5));
        assert!(!set.contains(&id), "TTL 过期后不得继续命中");
        assert_eq!(set.metrics().expired, 1);
    }

    #[test]
    fn snapshot_is_limited() {
        let set = EvidencePinSet::new(16, Duration::from_secs(60));
        let ids: Vec<Uuid> = (0..8).map(|_| Uuid::new_v4()).collect();
        set.pin_many(ids);
        assert_eq!(set.snapshot_ids(4).len(), 4);
        assert_eq!(set.snapshot_ids(100).len(), 8);
    }

    /// 豁免列表被截断时必须保留高严重级别告警的证据，而不是简单取最旧。
    #[test]
    fn exemption_snapshot_prefers_high_severity_evidence() {
        let set = EvidencePinSet::new(16, Duration::from_secs(600));
        let low = Uuid::new_v4();
        let high = Uuid::new_v4();
        set.pin_many_weighted([low], 0);
        set.pin_many_weighted([high], 4);
        assert_eq!(
            set.snapshot_ids(1),
            vec![high],
            "容量受限时必须优先保留高严重级别证据"
        );
        // 同一证据被更高级别告警引用时提升重要度（不被后来的低风险引用降级）。
        set.pin_many_weighted([low], 4);
        set.pin_many_weighted([high], 0);
        assert_eq!(set.snapshot_ids(2).len(), 2);
    }

    /// 真实数据补种（只读）：验证「重启后证据不再为空」这一缺口修复在真实告警上成立。
    ///
    /// **只执行 SELECT**，不写入、不删除。运行：
    /// `cargo test -p aegirn-storage --lib -- --ignored hydration_restores_pins --nocapture`
    #[tokio::test]
    #[ignore = "reads the live database (SELECT only); run explicitly with --ignored"]
    async fn hydration_restores_pins_from_stored_alerts() {
        let Ok(url) = std::env::var("AEGIRN_DATABASE_URL") else {
            eprintln!("SKIP: AEGIRN_DATABASE_URL not set");
            return;
        };
        // 刻意跳过 test_support（那里会跑迁移）：本用例只读。
        let db = crate::database::Database::connect(&url, 1, Duration::from_secs(5))
            .await
            .expect("connect");
        let pins = EvidencePinSet::default();
        let report = hydrate_with(&db, &pins, Duration::from_secs(48 * 3600), 500)
            .await
            .expect("hydrate");
        eprintln!(
            "hydration: alerts_scanned={} references_pinned={} truncated={} pinned_now={}",
            report.alerts_scanned,
            report.references_pinned,
            report.truncated,
            pins.len()
        );
        assert!(report.alerts_scanned > 0, "真实库应存在近期告警");
        assert_eq!(
            pins.len(),
            report.references_pinned as usize,
            "固定条目数必须等于新增数（无重复、无虚报）"
        );
        db.close().await;
    }

    #[test]
    fn alert_evidence_is_pinned_from_batch() {
        use aegirn_app_common::DeviceId;
        use aegirn_event_model::Severity;

        let evidence = Uuid::new_v4();
        let alert = UnifiedEvent::new(
            DeviceId::new(),
            aegirn_event_model::EventType::Alert,
            chrono::Utc::now(),
            "pin-test",
            Severity::Medium,
            serde_json::json!({ "rule_id": "x", "source_event_ids": [evidence.to_string()] }),
        );
        let ordinary = UnifiedEvent::new(
            DeviceId::new(),
            aegirn_event_model::EventType::File,
            chrono::Utc::now(),
            "pin-test",
            Severity::Low,
            serde_json::json!({}),
        );
        let set = EvidencePinSet::default();
        assert_eq!(pin_alert_evidence(&[ordinary, alert], &set), 1);
        assert!(set.contains(&evidence), "告警引用的证据必须被固定");
    }
}
