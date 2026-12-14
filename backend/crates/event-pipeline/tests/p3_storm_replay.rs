//! P3 告警风暴治理的**真实数据回放**（只读）。
//!
//! 目的：用数据库里真实存在的历史告警事件，离线重放 P3 聚合层，量化
//! 「治理前（每条命中一条告警）→ 治理后（每主体每冷却期一条聚合告警）」的差异。
//!
//! 口径声明（避免把离线回放冒充生产运行）：
//! - 本探针**只执行 SELECT**，不写入、不删除任何数据；
//! - 输入是真实的 `security_event` 告警行（rule_id / 主体 / 时间 / 严重级别）；
//! - 回放不经过采集器与 WAL，因此它验证的是**聚合策略本身**的抑制效果，
//!   不代表一次完整生产运行；
//! - 输出同时给出每条规则的原始条数与聚合后条数，不做任何平滑或估算。
//!
//! 运行：
//! ```text
//! AEGIRN_DATABASE_URL=... cargo test -p aegirn-event-pipeline --test p3_storm_replay \
//!     -- --ignored --nocapture
//! ```

use std::collections::BTreeMap;

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::mysql::MySqlPoolOptions;
use sqlx::MySqlPool;
use aegirn_app_common::{DeviceId, InstanceId};
use aegirn_event_model::{EventType, Severity, UnifiedEvent};
use aegirn_event_pipeline::{AlertAggregationConfig, AlertAggregator};

#[tokio::test]
#[ignore = "reads the live database (SELECT only); run explicitly with --ignored"]
async fn replay_real_alerts_through_aggregator() {
    let Ok(url) = std::env::var("AEGIRN_DATABASE_URL") else {
        eprintln!("SKIP: AEGIRN_DATABASE_URL not set");
        return;
    };
    let pool: MySqlPool = MySqlPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("connect");

    // 只读：取全部告警行的最小字段集（不取 payload，避免放大传输）。
    let rows: Vec<(String, String, Option<String>, i8, DateTime<Utc>)> = sqlx::query_as(
        "SELECT CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.rule_id')) AS CHAR), \
                event_id, process_instance_id, severity, event_time \
         FROM security_event WHERE event_type = 'alert' \
         ORDER BY event_time ASC",
    )
    .fetch_all(&pool)
    .await
    .expect("select alerts");

    eprintln!("real alert rows replayed: {}", rows.len());
    if rows.is_empty() {
        return;
    }

    let device = DeviceId::new();
    let mut aggregator = AlertAggregator::new(AlertAggregationConfig::default());
    let mut raw: BTreeMap<String, u64> = BTreeMap::new();
    let mut emitted: BTreeMap<String, u64> = BTreeMap::new();
    let mut cursor: Option<DateTime<Utc>> = None;

    for (rule_id, event_id, instance, severity, at) in &rows {
        *raw.entry(rule_id.clone()).or_insert(0) += 1;
        let severity = match severity {
            4 => Severity::Critical,
            3 => Severity::High,
            2 => Severity::Medium,
            1 => Severity::Low,
            _ => Severity::Info,
        };
        let instance = instance
            .as_deref()
            .and_then(|text| uuid::Uuid::parse_str(text).ok())
            .map(InstanceId::from_uuid);
        let payload = serde_json::json!({
            "rule_id": rule_id,
            "rule_version": "replay",
            "risk_level": "medium",
            "reason": "replay",
            "confidence": 0.5,
            "evidence": {},
            "source_event_ids": [event_id],
            "detected_at": at,
            "source_event_time": at,
        });
        let mut alert = UnifiedEvent::new(
            device,
            EventType::Alert,
            *at,
            "p3-replay",
            severity,
            payload,
        );
        alert.process_instance_id = instance;
        alert.event_time = *at;
        let result = aggregator.offer(alert, *at);
        for produced in result.closed {
            *emitted
                .entry(
                    produced
                        .payload
                        .get("rule_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                        .to_string(),
                )
                .or_insert(0) += 1;
        }
        cursor = Some(*at);
    }

    // 收口：把最后一个冷却周期也输出（否则末尾一段不会计入）。
    if let Some(last) = cursor {
        for produced in aggregator.flush_due(last + TimeDelta::days(1)) {
            *emitted
                .entry(
                    produced
                        .payload
                        .get("rule_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                        .to_string(),
                )
                .or_insert(0) += 1;
        }
    }

    let metrics = aggregator.metrics();
    eprintln!(
        "aggregation metrics: raw_triggers={} alerts_emitted={} aggregated={} \
cooldown_suppressed={} dedup_suppressed={} forced_flushes={} active_buckets={}",
        metrics.raw_triggers,
        metrics.alerts_emitted,
        metrics.aggregated_triggers,
        metrics.cooldown_suppressed,
        metrics.dedup_suppressed,
        metrics.forced_flushes,
        metrics.active_buckets
    );
    eprintln!("{:<32} {:>8} {:>8} {:>10}", "rule_id", "raw", "emitted", "suppress%");
    let mut total_raw = 0u64;
    let mut total_emitted = 0u64;
    for (rule_id, count) in &raw {
        let after = emitted.get(rule_id).copied().unwrap_or(0);
        total_raw += count;
        total_emitted += after;
        let ratio = if *count == 0 {
            0.0
        } else {
            (1.0 - after as f64 / *count as f64) * 100.0
        };
        eprintln!("{rule_id:<32} {count:>8} {after:>8} {ratio:>9.2}%");
    }
    eprintln!(
        "{:<32} {:>8} {:>8} {:>9.2}%",
        "TOTAL",
        total_raw,
        total_emitted,
        if total_raw == 0 {
            0.0
        } else {
            (1.0 - total_emitted as f64 / total_raw as f64) * 100.0
        }
    );

    pool.close().await;
}
