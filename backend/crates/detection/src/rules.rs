//! 第一批网络 / DNS 检测规则（M5-C）。
//!
//! 所有规则只消费有界窗口中的紧凑观测事实；不凭单个 IP/域名定罪，
//! 不把 DNS 失败单独当攻击，不把进程归因失败当恶意证据，不描述为内容检测。

use std::collections::HashSet;

use chrono::Utc;
use serde_json::json;
use usp_event_model::{EventType, UnifiedEvent};

use crate::context::{DetectionContext, Observation, ObservationKind};
use crate::model::{DetectionRule, RiskLevel, RuleHit, RuleMeta};
use crate::thresholds::Thresholds;

const NETWORK_TYPES: &[EventType] = &[EventType::Network];
const DNS_TYPES: &[EventType] = &[EventType::Dns];
const RULE_VERSION: &str = "1.0.0";

fn base_meta(
    id: &str,
    name: &str,
    risk_level: RiskLevel,
    event_types: &'static [EventType],
) -> RuleMeta {
    RuleMeta {
        id: id.to_string(),
        name: name.to_string(),
        version: RULE_VERSION.to_string(),
        risk_level,
        enabled: true,
        event_types,
    }
}

macro_rules! define_rule {
    ($name:ident, $id:expr, $title:expr, $risk:expr, $types:expr) => {
        #[doc = concat!("规则 `", $id, "`。")]
        pub struct $name {
            meta: RuleMeta,
        }

        impl $name {
            pub fn new() -> Self {
                Self::with_version(RULE_VERSION)
            }

            /// 允许显式指定版本，供版本追踪与灰度测试使用。
            pub fn with_version(version: impl Into<String>) -> Self {
                let mut meta = base_meta($id, $title, $risk, $types);
                meta.version = version.into();
                Self { meta }
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }
    };
}

define_rule!(
    HighConnRateRule,
    "net.high_conn_rate",
    "单进程短时高频连接",
    RiskLevel::Medium,
    NETWORK_TYPES
);
define_rule!(
    ManyUniqueIpsRule,
    "net.many_unique_ips",
    "单进程短时大量不同目标 IP",
    RiskLevel::Low,
    NETWORK_TYPES
);
define_rule!(
    ManyUniqueDomainsRule,
    "dns.many_unique_domains",
    "单进程短时查询大量不同域名",
    RiskLevel::Low,
    DNS_TYPES
);
define_rule!(
    HighFailureRatioRule,
    "dns.high_failure_ratio",
    "DNS 查询失败率异常升高",
    RiskLevel::Low,
    DNS_TYPES
);
define_rule!(
    HighQueryRateRule,
    "dns.high_query_rate",
    "单进程异常高频 DNS 查询",
    RiskLevel::Low,
    DNS_TYPES
);
define_rule!(
    QueryThenConnectRule,
    "dns.query_then_connect",
    "DNS 应答 IP 与连接目标可关联",
    RiskLevel::Low,
    &[EventType::Network, EventType::Dns]
);
define_rule!(
    SuspiciousComboRule,
    "net.suspicious_combo",
    "单进程异常连接行为组合",
    RiskLevel::Medium,
    NETWORK_TYPES
);

fn hit(
    meta: &RuleMeta,
    reason: String,
    confidence: f64,
    evidence: serde_json::Value,
    source_event_ids: Vec<Uuid>,
    source_event_time: chrono::DateTime<Utc>,
) -> Vec<RuleHit> {
    vec![RuleHit {
        rule_id: meta.id.clone(),
        rule_version: meta.version.clone(),
        risk_level: meta.risk_level,
        reason,
        confidence,
        evidence,
        source_event_ids,
        detected_at: Utc::now(),
        source_event_time,
    }]
}

use uuid::Uuid;

fn network_obs<'a>(obs: &'a [Observation]) -> Vec<&'a Observation> {
    obs.iter()
        .filter(|o| o.kind == ObservationKind::Network)
        .collect()
}

fn dns_obs<'a>(obs: &'a [Observation]) -> Vec<&'a Observation> {
    obs.iter()
        .filter(|o| o.kind == ObservationKind::Dns)
        .collect()
}

fn sample_values(
    ctx: &DetectionContext,
    event: &UnifiedEvent,
    hashes: impl Iterator<Item = u64>,
) -> Vec<String> {
    hashes
        .take(crate::thresholds::EVIDENCE_SAMPLE_LIMIT)
        .filter_map(|hash| ctx.resolve(event, hash).map(|s| s.to_string()))
        .collect::<Vec<_>>()
}

fn earliest(obs: &[&Observation], fallback: chrono::DateTime<Utc>) -> chrono::DateTime<Utc> {
    obs.iter().map(|o| o.event_time).min().unwrap_or(fallback)
}

impl DetectionRule for HighConnRateRule {
    fn meta(&self) -> &RuleMeta {
        &self.meta
    }

    fn evaluate(&self, event: &UnifiedEvent, ctx: &DetectionContext) -> Vec<RuleHit> {
        if event.event_type != EventType::Network {
            return Vec::new();
        }
        let all = ctx.observations_for_event(event);
        let net = network_obs(&all);
        let count = net.len();
        let threshold = Thresholds::NET_HIGH_CONN_RATE;
        if count < threshold {
            return Vec::new();
        }
        let samples = sample_values(ctx, event, net.iter().map(|o| o.value_hash));
        let evidence = json!({
            "window_secs": ctx.config().window_secs,
            "connection_count": count,
            "threshold": threshold,
            "sample_remote_addrs": samples,
        });
        hit(
            &self.meta,
            format!(
                "{}秒窗口内网络连接 {count} 次，达到阈值 {threshold}（典型终端峰值 < 50 次/分钟）；低置信度，需人工研判",
                ctx.config().window_secs
            ),
            Thresholds::CONF_HIGH_CONN_RATE,
            evidence,
            net.iter().map(|o| o.event_id).collect(),
            earliest(&net, event.event_time),
        )
    }
}

impl DetectionRule for ManyUniqueIpsRule {
    fn meta(&self) -> &RuleMeta {
        &self.meta
    }

    fn evaluate(&self, event: &UnifiedEvent, ctx: &DetectionContext) -> Vec<RuleHit> {
        if event.event_type != EventType::Network {
            return Vec::new();
        }
        let all = ctx.observations_for_event(event);
        let net = network_obs(&all);
        let unique: HashSet<u64> = net.iter().map(|o| o.value_hash).collect();
        let count = unique.len();
        let threshold = Thresholds::NET_MANY_UNIQUE_IPS;
        if count < threshold {
            return Vec::new();
        }
        let samples = sample_values(ctx, event, unique.iter().copied());
        let evidence = json!({
            "window_secs": ctx.config().window_secs,
            "unique_ip_count": count,
            "threshold": threshold,
            "sample_remote_addrs": samples,
        });
        hit(
            &self.meta,
            format!(
                "{}秒窗口内连接 {count} 个不同远端 IP，达到阈值 {threshold}（可能为扫描或批量探测线索）；低置信度，需人工研判",
                ctx.config().window_secs
            ),
            Thresholds::CONF_MANY_UNIQUE_IPS,
            evidence,
            net.iter().map(|o| o.event_id).collect(),
            earliest(&net, event.event_time),
        )
    }
}

impl DetectionRule for ManyUniqueDomainsRule {
    fn meta(&self) -> &RuleMeta {
        &self.meta
    }

    fn evaluate(&self, event: &UnifiedEvent, ctx: &DetectionContext) -> Vec<RuleHit> {
        if event.event_type != EventType::Dns {
            return Vec::new();
        }
        let all = ctx.observations_for_event(event);
        let dns = dns_obs(&all);
        let unique: HashSet<u64> = dns.iter().map(|o| o.value_hash).collect();
        let count = unique.len();
        let threshold = Thresholds::DNS_MANY_UNIQUE_DOMAINS;
        if count < threshold {
            return Vec::new();
        }
        let samples = sample_values(ctx, event, unique.iter().copied());
        let evidence = json!({
            "window_secs": ctx.config().window_secs,
            "unique_domain_count": count,
            "threshold": threshold,
            "sample_domains": samples,
        });
        hit(
            &self.meta,
            format!(
                "{}秒窗口内查询 {count} 个不同域名，达到阈值 {threshold}（域名枚举线索，域名本身不代表恶意）；低置信度，需人工研判",
                ctx.config().window_secs
            ),
            Thresholds::CONF_MANY_UNIQUE_DOMAINS,
            evidence,
            dns.iter().map(|o| o.event_id).collect(),
            earliest(&dns, event.event_time),
        )
    }
}

impl DetectionRule for HighFailureRatioRule {
    fn meta(&self) -> &RuleMeta {
        &self.meta
    }

    fn evaluate(&self, event: &UnifiedEvent, ctx: &DetectionContext) -> Vec<RuleHit> {
        if event.event_type != EventType::Dns {
            return Vec::new();
        }
        let all = ctx.observations_for_event(event);
        let dns = dns_obs(&all);
        let total = dns.len();
        let min_samples = Thresholds::DNS_FAILURE_MIN_SAMPLES;
        if total < min_samples {
            return Vec::new();
        }
        // 仅 `failure` 计入失败；`timeout` 可能是配对产物，`no_records` 合并多种语义。
        let failures = dns
            .iter()
            .filter(|o| o.status == Thresholds::DNS_STATUS_FAILURE)
            .count();
        let no_records = dns
            .iter()
            .filter(|o| o.status == Thresholds::DNS_STATUS_NO_RECORDS)
            .count();
        let timeouts = dns
            .iter()
            .filter(|o| o.status == Thresholds::DNS_STATUS_TIMEOUT)
            .count();
        let ratio = failures as f64 / total as f64;
        let threshold = Thresholds::DNS_FAILURE_RATIO;
        if ratio < threshold {
            return Vec::new();
        }
        let evidence = json!({
            "window_secs": ctx.config().window_secs,
            "total_queries": total,
            "failure_count": failures,
            "no_records_count": no_records,
            "timeout_count": timeouts,
            "failure_ratio": (ratio * 1000.0).round() / 1000.0,
            "ratio_threshold": threshold,
            "min_samples": min_samples,
        });
        hit(
            &self.meta,
            format!(
                "{}秒窗口内 DNS 失败率 {:.0}% 达到阈值 {:.0}%（样本 {} >= {}）；DNS 失败本身不足以定罪，低置信度，需人工研判",
                ctx.config().window_secs,
                ratio * 100.0,
                threshold * 100.0,
                total,
                min_samples
            ),
            Thresholds::CONF_HIGH_FAILURE_RATIO,
            evidence,
            dns.iter().map(|o| o.event_id).collect(),
            earliest(&dns, event.event_time),
        )
    }
}

impl DetectionRule for HighQueryRateRule {
    fn meta(&self) -> &RuleMeta {
        &self.meta
    }

    fn evaluate(&self, event: &UnifiedEvent, ctx: &DetectionContext) -> Vec<RuleHit> {
        if event.event_type != EventType::Dns {
            return Vec::new();
        }
        let all = ctx.observations_for_event(event);
        let dns = dns_obs(&all);
        let count = dns.len();
        let threshold = Thresholds::DNS_HIGH_QUERY_RATE;
        if count < threshold {
            return Vec::new();
        }
        let samples = sample_values(ctx, event, dns.iter().map(|o| o.value_hash));
        let evidence = json!({
            "window_secs": ctx.config().window_secs,
            "query_count": count,
            "threshold": threshold,
            "sample_domains": samples,
        });
        hit(
            &self.meta,
            format!(
                "{}秒窗口内 DNS 查询 {count} 次，达到阈值 {threshold}（高频查询线索，不覆盖加密 DNS）；低置信度，需人工研判",
                ctx.config().window_secs
            ),
            Thresholds::CONF_HIGH_QUERY_RATE,
            evidence,
            dns.iter().map(|o| o.event_id).collect(),
            earliest(&dns, event.event_time),
        )
    }
}

impl DetectionRule for QueryThenConnectRule {
    fn meta(&self) -> &RuleMeta {
        &self.meta
    }

    fn evaluate(&self, event: &UnifiedEvent, ctx: &DetectionContext) -> Vec<RuleHit> {
        let all = ctx.observations_for_event(event);
        let net = network_obs(&all);
        let dns = dns_obs(&all);
        let lag = Thresholds::QUERY_THEN_CONNECT_MAX_LAG_SECS;
        let pair = match event.event_type {
            EventType::Network => {
                let Some(current) = net.iter().find(|o| o.event_id == event.event_id) else {
                    return Vec::new();
                };
                dns.iter()
                    .find(|d| {
                        let delta = current.event_time.signed_duration_since(d.event_time).num_seconds();
                        delta >= 0
                            && delta <= lag
                            && (d.aux_hash == current.value_hash || d.aux_hash2 == current.value_hash)
                    })
                    .map(|d| ((*d).clone(), (*current).clone()))
            }
            EventType::Dns => {
                let Some(current) = dns.iter().find(|o| o.event_id == event.event_id) else {
                    return Vec::new();
                };
                net.iter()
                    .find(|n| {
                        let delta = n.event_time.signed_duration_since(current.event_time).num_seconds();
                        delta >= 0
                            && delta <= lag
                            && (current.aux_hash == n.value_hash || current.aux_hash2 == n.value_hash)
                    })
                    .map(|n| ((*current).clone(), (*n).clone()))
            }
            _ => None,
        };
        let Some((query, connect)) = pair else {
            return Vec::new();
        };
        let domain = ctx.resolve(event, query.value_hash).unwrap_or("<unknown>").to_string();
        let ip = ctx.resolve(event, connect.value_hash).unwrap_or("<unknown>").to_string();
        let lag_seconds = connect.event_time.signed_duration_since(query.event_time).num_seconds();
        let evidence = json!({
            "domain": domain,
            "answer_ip": ip,
            "lag_seconds": lag_seconds,
            "max_lag_seconds": lag,
            "query_event_id": query.event_id.to_string(),
            "connect_event_id": connect.event_id.to_string(),
        });
        hit(
            &self.meta,
            format!(
                "DNS 查询应答 IP 与后续连接目标一致（滞后 {lag_seconds} 秒，上限 {lag} 秒）；仅表明解析结果被使用，不能证明恶意，低置信度，需人工研判"
            ),
            Thresholds::CONF_QUERY_THEN_CONNECT,
            evidence,
            vec![query.event_id, connect.event_id],
            query.event_time.min(connect.event_time),
        )
    }
}

impl DetectionRule for SuspiciousComboRule {
    fn meta(&self) -> &RuleMeta {
        &self.meta
    }

    fn evaluate(&self, event: &UnifiedEvent, ctx: &DetectionContext) -> Vec<RuleHit> {
        if event.event_type != EventType::Network {
            return Vec::new();
        }
        let all = ctx.observations_for_event(event);
        let net = network_obs(&all);
        let conn_count = net.len();
        let unique_ips: HashSet<u64> = net.iter().map(|o| o.value_hash).collect();
        let unique_ports: HashSet<u16> = net.iter().map(|o| o.remote_port).collect();

        let conn_signal = conn_count
            >= ((Thresholds::NET_HIGH_CONN_RATE as f64 * Thresholds::COMBO_CONN_RATIO).ceil() as usize);
        let ip_signal = unique_ips.len()
            >= ((Thresholds::NET_MANY_UNIQUE_IPS as f64 * Thresholds::COMBO_IP_RATIO).ceil() as usize);
        let port_signal = unique_ports.len() >= Thresholds::COMBO_PORT_DIVERSITY;
        let signals = usize::from(conn_signal) + usize::from(ip_signal) + usize::from(port_signal);
        if signals < Thresholds::COMBO_MIN_SIGNALS {
            return Vec::new();
        }
        let conn_target = (Thresholds::NET_HIGH_CONN_RATE as f64 * Thresholds::COMBO_CONN_RATIO).ceil() as usize;
        let ip_target = (Thresholds::NET_MANY_UNIQUE_IPS as f64 * Thresholds::COMBO_IP_RATIO).ceil() as usize;
        let evidence = json!({
            "window_secs": ctx.config().window_secs,
            "connection_count": conn_count,
            "connection_signal_threshold": conn_target,
            "unique_ip_count": unique_ips.len(),
            "ip_signal_threshold": ip_target,
            "unique_port_count": unique_ports.len(),
            "port_signal_threshold": Thresholds::COMBO_PORT_DIVERSITY,
            "signals_met": signals,
            "signals_required": Thresholds::COMBO_MIN_SIGNALS,
        });
        hit(
            &self.meta,
            format!(
                "{}秒窗口内同时满足 {signals} 项弱信号（连接频次/远端 IP 数/远端端口数，需 >= {}）；仍需人工研判",
                ctx.config().window_secs,
                Thresholds::COMBO_MIN_SIGNALS
            ),
            Thresholds::CONF_SUSPICIOUS_COMBO,
            evidence,
            net.iter().map(|o| o.event_id).collect(),
            earliest(&net, event.event_time),
        )
    }
}

/// 默认规则集，顺序固定，便于 API 展示与规则风暴上限控制。
pub fn default_rules() -> Vec<Box<dyn DetectionRule>> {
    vec![
        Box::new(HighConnRateRule::new()),
        Box::new(ManyUniqueIpsRule::new()),
        Box::new(ManyUniqueDomainsRule::new()),
        Box::new(HighFailureRatioRule::new()),
        Box::new(HighQueryRateRule::new()),
        Box::new(QueryThenConnectRule::new()),
        Box::new(SuspiciousComboRule::new()),
    ]
}
