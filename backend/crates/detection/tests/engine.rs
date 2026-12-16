//! 检测引擎正式测试：全部使用固定基准时间构造事件，不 sleep、不访问数据库。

use std::panic::AssertUnwindSafe;

use chrono::{DateTime, TimeZone, Utc};
use serde_json::json;
use aegirn_app_common::{DeviceId, InstanceId};
use aegirn_detection::model::{
    ConnectionExclusion, DirectionClass, DirectionExclusion, EndpointExclusion, EndpointSide,
    IpNet, NetworkExclusionPolicy, PortMatch,
};
use aegirn_detection::rules::HighConnRateRule;
use aegirn_detection::{
    default_rules, DetectionContext, DetectionRule, DetectorConfig, ObservationKind,
    RiskEventPayloadExt, RiskLevel, RuleHit, RuleMeta, Thresholds,
};
use aegirn_event_model::{EventType, Severity, UnifiedEvent};
use uuid::Uuid;

fn base() -> DateTime<Utc> {
    Utc.timestamp_opt(1_700_000_000, 0).unwrap()
}

fn config() -> DetectorConfig {
    DetectorConfig {
        max_subjects: 128,
        window_events: 512,
        // 窗口足够大，使阈值测试仅受计数约束；窗口边界由单独用例覆盖。
        window_secs: 600,
        max_rules_per_event: 32,
    }
}

fn net_payload(
    remote: &str,
    port: u16,
    completeness: &[&str],
    attribution: &str,
) -> serde_json::Value {
    json!({
        "protocol": "tcp",
        "local_addr": "10.0.0.1",
        "local_port": 51000,
        "remote_addr": remote,
        "remote_port": port,
        "direction": "outbound",
        "bytes_sent": 10,
        "bytes_recv": 20,
        "state": "connect",
        "completeness": completeness,
        "pid": 4242,
        "collector": {"provider":"test","event_id":1,"event_version":1,"conn_id":null,"attribution":attribution}
    })
}

fn dns_payload(
    domain: &str,
    answers: &[&str],
    status: &str,
    completeness: &[&str],
    attribution: &str,
) -> serde_json::Value {
    json!({
        "query_name": domain,
        "query_type": "A",
        "answer_ips": answers,
        "response_code": 0,
        "duration_ms": 1,
        "query_status": status,
        "completeness": completeness,
        "pid": 4242,
        "collector": {"provider":"test","event_id":2,"event_version":1,"status_code":null,"attribution":attribution}
    })
}

fn net_event(
    device: DeviceId,
    instance: InstanceId,
    time: DateTime<Utc>,
    remote: &str,
    port: u16,
) -> UnifiedEvent {
    let mut event = UnifiedEvent::new(
        device,
        EventType::Network,
        time,
        "test.network",
        Severity::Info,
        net_payload(remote, port, &[], "live_instance"),
    );
    event.process_instance_id = Some(instance);
    event
}

fn dns_event(
    device: DeviceId,
    instance: InstanceId,
    time: DateTime<Utc>,
    domain: &str,
    answers: &[&str],
    status: &str,
) -> UnifiedEvent {
    let mut event = UnifiedEvent::new(
        device,
        EventType::Dns,
        time,
        "test.dns",
        Severity::Info,
        dns_payload(domain, answers, status, &[], "live_instance"),
    );
    event.process_instance_id = Some(instance);
    event
}

fn hits_by_rule<'a>(hits: &'a [RuleHit], rule_id: &str) -> Vec<&'a RuleHit> {
    hits.iter().filter(|h| h.rule_id == rule_id).collect()
}

#[test]
fn threshold_boundary_high_conn_rate() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let threshold = Thresholds::NET_HIGH_CONN_RATE;
    for (count, should_hit) in [
        (threshold - 1, false),
        (threshold, true),
        (threshold + 1, true),
    ] {
        let mut ctx = DetectionContext::new(config());
        let mut hits = Vec::new();
        for i in 0..count {
            hits.extend(ctx.observe_and_evaluate(&net_event(
                device,
                instance,
                base() + chrono::Duration::seconds(i as i64),
                "203.0.113.10",
                443,
            )));
        }
        assert_eq!(
            !hits_by_rule(&hits, "net.high_conn_rate").is_empty(),
            should_hit
        );
    }
}

#[test]
fn missing_fields_and_unattributed_are_skipped() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let mut ctx = DetectionContext::new(config());

    // completeness 标记 remote_addr 缺失：不得当作恶意证据。
    for i in 0..Thresholds::NET_HIGH_CONN_RATE {
        let mut event = net_event(
            device,
            instance,
            base() + chrono::Duration::seconds(i as i64),
            "",
            0,
        );
        event.payload = net_payload("", 0, &["remote_addr", "remote_port"], "live_instance");
        assert!(ctx.observe_and_evaluate(&event).is_empty());
    }

    // 有 PID 但未归因（unmatched）：整条事件跳过。
    for i in 0..Thresholds::NET_HIGH_CONN_RATE {
        let mut event = net_event(
            device,
            instance,
            base() + chrono::Duration::seconds(100 + i as i64),
            "203.0.113.10",
            443,
        );
        event.process_instance_id = None;
        event.payload = net_payload("203.0.113.10", 443, &["process_instance"], "unmatched");
        assert!(ctx.observe_and_evaluate(&event).is_empty());
    }
    assert_eq!(ctx.metrics().events_observed, 0);
}

#[test]
fn time_window_boundary() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let mut cfg = config();
    cfg.window_secs = 60;
    let threshold = Thresholds::NET_HIGH_CONN_RATE;

    // 旧事件与当前事件相差 61s，落在窗口外，不命中。
    let mut ctx = DetectionContext::new(cfg);
    for _ in 0..threshold {
        ctx.observe_and_evaluate(&net_event(device, instance, base(), "203.0.113.10", 443));
    }
    let outside = ctx.observe_and_evaluate(&net_event(
        device,
        instance,
        base() + chrono::Duration::seconds(61),
        "203.0.113.10",
        443,
    ));
    assert!(hits_by_rule(&outside, "net.high_conn_rate").is_empty());

    // 恰好相差 window_secs（delta == 60）时计入窗口，命中。
    let mut ctx = DetectionContext::new(cfg);
    for _ in 0..threshold {
        ctx.observe_and_evaluate(&net_event(device, instance, base(), "203.0.113.10", 443));
    }
    let inside = ctx.observe_and_evaluate(&net_event(
        device,
        instance,
        base() + chrono::Duration::seconds(60),
        "203.0.113.10",
        443,
    ));
    assert_eq!(hits_by_rule(&inside, "net.high_conn_rate").len(), 1);
}

#[test]
fn dns_failure_ratio_requires_min_samples() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let threshold = Thresholds::DNS_FAILURE_MIN_SAMPLES;

    // 样本 < 20：即使 100% 失败也不评估失败率（第 19 条本身仍不满最小样本）。
    let mut ctx = DetectionContext::new(config());
    let mut few = Vec::new();
    for i in 0..threshold - 1 {
        few = ctx.observe_and_evaluate(&dns_event(
            device,
            instance,
            base() + chrono::Duration::seconds(i as i64),
            &format!("small{i}.example.com"),
            &[],
            "failure",
        ));
    }
    assert!(hits_by_rule(&few, "dns.high_failure_ratio").is_empty());

    // 恰好 20 条样本、12 条失败：ratio = 0.6 达到阈值。
    let mut ctx = DetectionContext::new(config());
    for i in 0..threshold {
        let status = if i < 12 { "failure" } else { "success" };
        ctx.observe_and_evaluate(&dns_event(
            device,
            instance,
            base() + chrono::Duration::seconds(i as i64),
            &format!("ratio{i}.example.com"),
            &[],
            status,
        ));
    }
    let hit = ctx.observe_and_evaluate(&dns_event(
        device,
        instance,
        base() + chrono::Duration::seconds(30),
        "ratio.example.com",
        &[],
        "failure",
    ));
    assert_eq!(hits_by_rule(&hit, "dns.high_failure_ratio").len(), 1);
    assert!(hits_by_rule(&hit, "dns.high_failure_ratio")[0].confidence < 0.7);

    // timeout / no_records 不计入失败：20 条 timeout 不得命中。
    let mut ctx = DetectionContext::new(config());
    for i in 0..threshold {
        ctx.observe_and_evaluate(&dns_event(
            device,
            instance,
            base() + chrono::Duration::seconds(i as i64),
            &format!("timeout{i}.example.com"),
            &[],
            "timeout",
        ));
    }
    let timeout_hits = ctx.observe_and_evaluate(&dns_event(
        device,
        instance,
        base() + chrono::Duration::seconds(30),
        "timeout.example.com",
        &[],
        "timeout",
    ));
    assert!(hits_by_rule(&timeout_hits, "dns.high_failure_ratio").is_empty());
}

#[test]
fn dns_frequency_and_domain_diversity_rules() {
    let device = DeviceId::new();
    let instance = InstanceId::new();

    // 120 条相同域名查询：命中高频查询，不命中多域名。
    let mut ctx = DetectionContext::new(config());
    for i in 0..Thresholds::DNS_HIGH_QUERY_RATE {
        ctx.observe_and_evaluate(&dns_event(
            device,
            instance,
            base() + chrono::Duration::seconds(i as i64),
            "same.example.com",
            &[],
            "success",
        ));
    }
    let hit = ctx.observe_and_evaluate(&dns_event(
        device,
        instance,
        base() + chrono::Duration::seconds(200),
        "same.example.com",
        &[],
        "success",
    ));
    assert_eq!(hits_by_rule(&hit, "dns.high_query_rate").len(), 1);
    assert!(hits_by_rule(&hit, "dns.many_unique_domains").is_empty());

    // 80 个不同域名：命中多域名（阈值-1 不命中）。
    for (n, expect) in [
        (Thresholds::DNS_MANY_UNIQUE_DOMAINS - 1, false),
        (Thresholds::DNS_MANY_UNIQUE_DOMAINS, true),
    ] {
        let mut ctx = DetectionContext::new(config());
        for i in 0..n {
            ctx.observe_and_evaluate(&dns_event(
                device,
                instance,
                base() + chrono::Duration::seconds(i as i64),
                &format!("d{i}.example.com"),
                &[],
                "success",
            ));
        }
        let hits = ctx.observe_and_evaluate(&dns_event(
            device,
            instance,
            base() + chrono::Duration::seconds(300),
            // 复用已有域名，保证不同域名总数恰好为 n。
            "d0.example.com",
            &[],
            "success",
        ));
        assert_eq!(
            !hits_by_rule(&hits, "dns.many_unique_domains").is_empty(),
            expect
        );
    }
}

#[test]
fn query_then_connect_lag_boundary_and_low_confidence() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let lag = Thresholds::QUERY_THEN_CONNECT_MAX_LAG_SECS;

    for (delay, expect) in [(lag, true), (lag + 1, false)] {
        let mut ctx = DetectionContext::new(config());
        ctx.observe_and_evaluate(&dns_event(
            device,
            instance,
            base(),
            "resolved.example.com.",
            &["203.0.113.77"],
            "success",
        ));
        let hits = ctx.observe_and_evaluate(&net_event(
            device,
            instance,
            base() + chrono::Duration::seconds(delay),
            "203.0.113.77",
            443,
        ));
        let matched = hits_by_rule(&hits, "dns.query_then_connect");
        assert_eq!(!matched.is_empty(), expect);
        if let Some(matched) = matched.first() {
            assert!(matched.confidence < 0.7);
            assert!(matched.reason.contains("人工研判"));
            assert_eq!(matched.source_event_ids.len(), 2);
            assert_eq!(matched.evidence["answer_ip"], "203.0.113.77");
        }
    }
}

#[test]
fn suspicious_combo_requires_multiple_weak_signals() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let mut ctx = DetectionContext::new(config());
    let conn_target =
        (Thresholds::NET_HIGH_CONN_RATE as f64 * Thresholds::COMBO_CONN_RATIO).ceil() as usize;
    let ip_target =
        (Thresholds::NET_MANY_UNIQUE_IPS as f64 * Thresholds::COMBO_IP_RATIO).ceil() as usize;
    let port_target = Thresholds::COMBO_PORT_DIVERSITY;

    // 高频连接（conn_target 条）+ 多 IP（ip_target 个）+ 多端口（port_target 个）。
    let n = conn_target.max(ip_target).max(port_target);
    for i in 0..n {
        let remote = format!("198.51.100.{}", (i % ip_target) + 1);
        let port = 1000 + (i % port_target) as u16;
        ctx.observe_and_evaluate(&net_event(
            device,
            instance,
            base() + chrono::Duration::seconds(i as i64),
            &remote,
            port,
        ));
    }
    let hits = ctx.observe_and_evaluate(&net_event(
        device,
        instance,
        base() + chrono::Duration::seconds(100),
        "198.51.100.1",
        1000,
    ));
    let combo = hits_by_rule(&hits, "net.suspicious_combo");
    assert_eq!(combo.len(), 1);
    assert_eq!(combo[0].evidence["signals_met"], 3);
    assert!(combo[0].confidence >= 0.7);
}

#[test]
fn single_weak_signal_does_not_trigger_combo() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let mut ctx = DetectionContext::new(config());
    // 高频但只有一个 IP、一个端口：不满足组合规则（仍可能命中高频单规则）。
    for i in 0..Thresholds::NET_HIGH_CONN_RATE {
        ctx.observe_and_evaluate(&net_event(
            device,
            instance,
            base() + chrono::Duration::seconds(i as i64),
            "203.0.113.10",
            443,
        ));
    }
    let hits = ctx.observe_and_evaluate(&net_event(
        device,
        instance,
        base() + chrono::Duration::seconds(120),
        "203.0.113.10",
        443,
    ));
    assert!(hits_by_rule(&hits, "net.suspicious_combo").is_empty());
}

#[test]
fn out_of_order_events_are_sorted_by_event_time() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let threshold = Thresholds::NET_HIGH_CONN_RATE;
    let mut cfg = config();
    cfg.window_secs = 1_000;
    let mut ctx = DetectionContext::new(cfg);

    // 逆序投递：窗口仍按 event_time 排序评估。
    for i in (0..threshold).rev() {
        ctx.observe_and_evaluate(&net_event(
            device,
            instance,
            base() + chrono::Duration::seconds(i as i64),
            "203.0.113.10",
            443,
        ));
    }
    let hits = ctx.observe_and_evaluate(&net_event(
        device,
        instance,
        base() + chrono::Duration::seconds(threshold as i64),
        "203.0.113.10",
        443,
    ));
    let matched = hits_by_rule(&hits, "net.high_conn_rate");
    assert_eq!(matched.len(), 1);
    assert!(matched[0].evidence["sample_remote_addrs"]
        .as_array()
        .is_some_and(|a| !a.is_empty()));
    assert_eq!(matched[0].source_event_ids.len(), threshold + 1);
}

#[test]
fn dedup_key_is_stable_and_repeated_event_is_idempotent() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let threshold = Thresholds::NET_HIGH_CONN_RATE;

    // 固定 event_id，确保两个独立上下文处理的是完全相同的事件序列。
    let events: Vec<UnifiedEvent> = (0..threshold)
        .map(|i| {
            let mut event = net_event(
                device,
                instance,
                base() + chrono::Duration::seconds(i as i64),
                "203.0.113.10",
                443,
            );
            event.event_id = Uuid::from_u128(0x1234_5678_9abc_def0_0000_0000_0000_0001 + i as u128);
            event
        })
        .collect();

    let mut first_ctx = DetectionContext::new(config());
    let mut first_key = None;
    for (index, event) in events.iter().enumerate() {
        let hits = first_ctx.observe_and_evaluate(event);
        if index == threshold - 1 {
            let matched = hits_by_rule(&hits, "net.high_conn_rate");
            assert_eq!(matched.len(), 1);
            first_key = Some(matched[0].dedup_key(60));
        }
    }
    // 同一事件重复处理不产生第二条命中。
    assert!(first_ctx
        .observe_and_evaluate(events.last().unwrap())
        .is_empty());

    let mut second_ctx = DetectionContext::new(config());
    let mut second_key = None;
    for (index, event) in events.iter().enumerate() {
        let hits = second_ctx.observe_and_evaluate(event);
        if index == threshold - 1 {
            second_key = Some(hits_by_rule(&hits, "net.high_conn_rate")[0].dedup_key(60));
        }
    }
    assert_eq!(first_key.unwrap(), second_key.unwrap());
}

#[test]
fn rule_version_change_is_tracked() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let mut ctx = DetectionContext::with_rules(
        config(),
        vec![Box::new(HighConnRateRule::with_version("2.1.0"))],
    );
    for i in 0..Thresholds::NET_HIGH_CONN_RATE {
        ctx.observe_and_evaluate(&net_event(
            device,
            instance,
            base() + chrono::Duration::seconds(i as i64),
            "203.0.113.10",
            443,
        ));
    }
    let hits = ctx.observe_and_evaluate(&net_event(
        device,
        instance,
        base() + chrono::Duration::seconds(100),
        "203.0.113.10",
        443,
    ));
    let matched = &hits_by_rule(&hits, "net.high_conn_rate")[0];
    assert_eq!(matched.rule_version, "2.1.0");
    assert_eq!(ctx.rule_metas()[0].version, "2.1.0");
    assert_ne!(matched.dedup_key(60), {
        let mut other = (*matched).clone();
        other.rule_version = "1.0.0".to_string();
        other.dedup_key(60)
    });
}

struct PanicRule {
    meta: RuleMeta,
}

impl PanicRule {
    fn new() -> Self {
        Self {
            meta: RuleMeta {
                id: "test.panic".to_string(),
                name: "panic".to_string(),
                version: "0.0.1".to_string(),
                risk_level: RiskLevel::Low,
                enabled: true,
                event_types: &[EventType::Network],
            },
        }
    }
}

impl DetectionRule for PanicRule {
    fn meta(&self) -> &RuleMeta {
        &self.meta
    }

    fn evaluate(&self, _event: &UnifiedEvent, _ctx: &DetectionContext) -> Vec<RuleHit> {
        panic!("deliberate rule failure");
    }
}

#[test]
fn panicking_rule_is_isolated() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let mut ctx = DetectionContext::with_rules(
        config(),
        vec![
            Box::new(PanicRule::new()),
            Box::new(HighConnRateRule::new()),
        ],
    );
    // catch_unwind 在本测试内再包一层，确保 panic 不会逃逸进程。
    let result = AssertUnwindSafe(|| {
        for i in 0..Thresholds::NET_HIGH_CONN_RATE {
            ctx.observe_and_evaluate(&net_event(
                device,
                instance,
                base() + chrono::Duration::seconds(i as i64),
                "203.0.113.10",
                443,
            ));
        }
        ctx.observe_and_evaluate(&net_event(
            device,
            instance,
            base() + chrono::Duration::seconds(100),
            "203.0.113.10",
            443,
        ))
    });
    let hits = result();
    assert_eq!(hits_by_rule(&hits, "net.high_conn_rate").len(), 1);
    assert!(ctx.metrics().rule_errors >= 1);
}

#[test]
fn overload_evicts_oldest_subjects_and_stays_bounded() {
    let mut cfg = config();
    cfg.max_subjects = 2;
    cfg.window_events = 3;
    let mut ctx = DetectionContext::new(cfg);
    let device = DeviceId::new();

    for subject in 0..50 {
        let instance = InstanceId::new();
        for seq in 0..10 {
            ctx.observe_and_evaluate(&net_event(
                device,
                instance,
                base() + chrono::Duration::seconds(seq),
                &format!("192.0.2.{}", (subject % 250) + 1),
                443,
            ));
        }
    }
    let metrics = ctx.metrics();
    assert!(metrics.subjects_tracked <= 2);
    assert!(metrics.subjects_evicted >= 48);
    assert!(metrics.observations_dropped > 0);
}

#[test]
fn max_rules_per_event_is_enforced() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let mut cfg = config();
    cfg.max_rules_per_event = 1;
    let mut ctx = DetectionContext::new(cfg);
    for i in 0..=Thresholds::NET_HIGH_CONN_RATE {
        let per_event = ctx
            .observe_and_evaluate(&net_event(
                device,
                instance,
                base() + chrono::Duration::seconds(i as i64),
                "203.0.113.10",
                443,
            ))
            .len();
        assert!(
            per_event <= 1,
            "max_rules_per_event=1 must cap rule execution"
        );
    }
}

#[test]
fn rule_metadata_is_readable() {
    let ctx = DetectionContext::new(config());
    let metas = ctx.rule_metas();
    assert_eq!(metas.len(), 10, "7 network/dns + 3 process");
    assert!(metas.iter().all(|m| m.enabled && !m.version.is_empty()));
    assert_eq!(default_rules().len(), 10, "7 network/dns + 3 process");
    let high = metas.iter().find(|m| m.id == "net.high_conn_rate").unwrap();
    assert_eq!(high.event_types, &[EventType::Network]);
    assert_eq!(high.risk_level, RiskLevel::Medium);
}

#[test]
fn rule_hit_converts_to_risk_payload_and_alert() {
    let device = DeviceId::new();
    let time = base() + chrono::Duration::seconds(7);
    let ids = vec![Uuid::new_v4(), Uuid::new_v4()];
    let hit = RuleHit {
        rule_id: "net.high_conn_rate".to_string(),
        rule_version: "1.0.0".to_string(),
        risk_level: RiskLevel::Medium,
        reason: "test".to_string(),
        confidence: 0.65,
        evidence: json!({"connection_count": 100}),
        source_event_ids: ids.clone(),
        detected_at: time,
        source_event_time: time,
    };

    let payload = hit.to_risk_payload();
    assert_eq!(payload.rule_id, "net.high_conn_rate");
    assert_eq!(payload.rule_version, "1.0.0");
    assert_eq!(payload.risk_level, "medium");
    assert_eq!(payload.source_event_ids.len(), 2);
    assert_eq!(payload.confidence, 0.65);
    assert_eq!(payload.evidence["connection_count"], 100);

    let alert = hit.into_alert_event(device, None, 60);
    assert_eq!(alert.event_type, EventType::Alert);
    assert_eq!(alert.severity, Severity::Medium);
    assert_eq!(alert.source, "detection.engine");
    assert_eq!(alert.dedup_key.as_deref(), Some(hit.dedup_key(60).as_str()));
}

#[test]
fn observation_kind_and_window_are_bounded() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let mut cfg = config();
    cfg.window_events = 2;
    let mut ctx = DetectionContext::new(cfg);
    for i in 0..10 {
        ctx.observe_and_evaluate(&net_event(
            device,
            instance,
            base() + chrono::Duration::seconds(i as i64),
            &format!("192.0.2.{}", i + 1),
            443,
        ));
    }
    let observations = ctx.observations_for_event(&net_event(
        device,
        instance,
        base() + chrono::Duration::seconds(20),
        "192.0.2.255",
        443,
    ));
    assert_eq!(observations.len(), 2);
    assert!(observations
        .iter()
        .all(|o| o.kind == ObservationKind::Network));
    assert_eq!(ctx.metrics().observations_dropped, 8);
}

// ---------------------------------------------------------------------------
// R5-6：网络告警排除规则（流量范围收敛：方向 / 端点 / 连接实例）
// ---------------------------------------------------------------------------

/// 可完全定制 payload 的网络事件（方向 / 端点 / 连接实例 / PID / 连接标识）。
fn net_event_with_payload(
    device: DeviceId,
    instance: InstanceId,
    time: DateTime<Utc>,
    payload: serde_json::Value,
) -> UnifiedEvent {
    let mut event = UnifiedEvent::new(
        device,
        EventType::Network,
        time,
        "test.network",
        Severity::Info,
        payload,
    );
    event.process_instance_id = Some(instance);
    event
}

#[allow(clippy::too_many_arguments)]
fn net_payload_ext(
    direction: &str,
    local_addr: &str,
    local_port: u16,
    remote_addr: &str,
    remote_port: u16,
    state: &str,
    pid: Option<u32>,
    conn_id: Option<&str>,
) -> serde_json::Value {
    json!({
        "protocol": "tcp",
        "local_addr": local_addr,
        "local_port": local_port,
        "remote_addr": remote_addr,
        "remote_port": remote_port,
        "direction": direction,
        "bytes_sent": 1,
        "bytes_recv": 1,
        "state": state,
        "completeness": [],
        "pid": pid,
        "collector": {"provider":"test","event_id":1,"event_version":1,"conn_id":conn_id,"attribution":"live_instance"}
    })
}

fn fixed_conn_payload(local_port: u16, pid: u32, conn_id: Option<&str>) -> serde_json::Value {
    net_payload_ext(
        "outbound",
        "10.0.0.1",
        local_port,
        "93.184.216.34",
        443,
        "connect",
        Some(pid),
        conn_id,
    )
}

#[test]
fn network_exclusion_direction_distinguishes_inbound_outbound() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let mut policy = NetworkExclusionPolicy::default();
    policy.directions.push(DirectionExclusion {
        direction: DirectionClass::Inbound,
        id: Some("inbound-noise".into()),
    });

    // 出站事件不属于入站排除：照常产生规则命中。
    let mut ctx = DetectionContext::new(config());
    ctx.set_network_exclusion_policy(policy.clone());
    assert_eq!(ctx.exclusion_policy().directions.len(), 1);
    let mut hits = Vec::new();
    for i in 0..Thresholds::NET_HIGH_CONN_RATE {
        hits.extend(ctx.observe_and_evaluate(&net_event_with_payload(
            device,
            instance,
            base() + chrono::Duration::seconds(i as i64),
            net_payload_ext("outbound", "10.0.0.1", 51000, "203.0.113.10", 443, "connect", Some(4242), None),
        )));
    }
    assert!(!hits_by_rule(&hits, "net.high_conn_rate").is_empty());
    assert_eq!(ctx.metrics().network_events_excluded, 0);
    assert_eq!(ctx.metrics().network_shadow_marked, 0);

    // 入站事件全部被抑制并计数（suppressed 计数）。
    let mut ctx = DetectionContext::new(config());
    ctx.set_network_exclusion_policy(policy.clone());
    for i in 0..Thresholds::NET_HIGH_CONN_RATE {
        assert!(ctx
            .observe_and_evaluate(&net_event_with_payload(
                device,
                instance,
                base() + chrono::Duration::seconds(i as i64),
                net_payload_ext("inbound", "10.0.0.1", 445, "198.51.100.9", 51000, "accept", Some(4242), None),
            ))
            .is_empty());
    }
    assert_eq!(
        ctx.metrics().network_events_excluded,
        Thresholds::NET_HIGH_CONN_RATE as u64
    );

    // 方向缺失/未知不推断：Unknown 不属于 Inbound，不排除。
    let mut ctx = DetectionContext::new(config());
    ctx.set_network_exclusion_policy(policy);
    let mut hits = Vec::new();
    for i in 0..Thresholds::NET_HIGH_CONN_RATE {
        hits.extend(ctx.observe_and_evaluate(&net_event_with_payload(
            device,
            instance,
            base() + chrono::Duration::seconds(i as i64),
            net_payload_ext("", "10.0.0.1", 51000, "203.0.113.11", 443, "observed", Some(4242), None),
        )));
    }
    assert!(!hits_by_rule(&hits, "net.high_conn_rate").is_empty());
    assert_eq!(ctx.metrics().network_events_excluded, 0);
}

#[test]
fn network_exclusion_endpoint_exact_cidr_and_no_overmatch() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let mut policy = NetworkExclusionPolicy::default();
    policy.endpoints.push(EndpointExclusion {
        side: EndpointSide::Remote,
        addr: Some(IpNet::parse("198.51.100.5").unwrap()),
        port: Some(PortMatch::parse("443").unwrap()),
        direction: None,
        id: Some("known-updater".into()),
    });
    policy.endpoints.push(EndpointExclusion {
        side: EndpointSide::Remote,
        addr: Some(IpNet::parse("203.0.113.0/25").unwrap()),
        port: Some(PortMatch::parse("8443").unwrap()),
        direction: None,
        id: Some("telemetry-subnet".into()),
    });
    // 本地端点独立匹配：不得与远程判定混淆。
    policy.endpoints.push(EndpointExclusion {
        side: EndpointSide::Local,
        addr: Some(IpNet::parse("10.0.0.9").unwrap()),
        port: None,
        direction: None,
        id: Some("local-observer".into()),
    });

    let run = |policy: &NetworkExclusionPolicy,
               payload: serde_json::Value|
     -> (Vec<RuleHit>, u64) {
        let mut ctx = DetectionContext::new(config());
        ctx.set_network_exclusion_policy(policy.clone());
        let mut hits = Vec::new();
        for i in 0..Thresholds::NET_HIGH_CONN_RATE {
            hits.extend(ctx.observe_and_evaluate(&net_event_with_payload(
                device,
                instance,
                base() + chrono::Duration::seconds(i as i64),
                payload.clone(),
            )));
        }
        (hits, ctx.metrics().network_events_excluded)
    };

    // 精确命中：远端 198.51.100.5:443 全部抑制并计数。
    let (hits, excluded) = run(
        &policy,
        net_payload_ext("outbound", "10.0.0.1", 51000, "198.51.100.5", 443, "connect", Some(4242), None),
    );
    assert!(hits_by_rule(&hits, "net.high_conn_rate").is_empty());
    assert_eq!(excluded, Thresholds::NET_HIGH_CONN_RATE as u64);

    // 不误伤 1：同一 IP 但不同端口不被排除。
    let (hits, excluded) = run(
        &policy,
        net_payload_ext("outbound", "10.0.0.1", 51000, "198.51.100.5", 8443, "connect", Some(4242), None),
    );
    assert!(!hits_by_rule(&hits, "net.high_conn_rate").is_empty());
    assert_eq!(excluded, 0);

    // 不误伤 2：同一端口但不同 IP 不被排除。
    let (hits, excluded) = run(
        &policy,
        net_payload_ext("outbound", "10.0.0.1", 51000, "198.51.100.6", 443, "connect", Some(4242), None),
    );
    assert!(!hits_by_rule(&hits, "net.high_conn_rate").is_empty());
    assert_eq!(excluded, 0);

    // CIDR 命中：203.0.113.10 在 /25 内，抑制。
    let (_, excluded) = run(
        &policy,
        net_payload_ext("outbound", "10.0.0.1", 51000, "203.0.113.10", 8443, "connect", Some(4242), None),
    );
    assert_eq!(excluded, Thresholds::NET_HIGH_CONN_RATE as u64);

    // CIDR 不误伤：203.0.113.200 在 /25 外，不排除。
    let (hits, excluded) = run(
        &policy,
        net_payload_ext("outbound", "10.0.0.1", 51000, "203.0.113.200", 8443, "connect", Some(4242), None),
    );
    assert!(!hits_by_rule(&hits, "net.high_conn_rate").is_empty());
    assert_eq!(excluded, 0);

    // 本地端点命中：local_addr 精确匹配即排除（remote 任意）。
    let (_, excluded) = run(
        &policy,
        net_payload_ext("outbound", "10.0.0.9", 51000, "198.51.100.6", 443, "connect", Some(4242), None),
    );
    assert_eq!(excluded, Thresholds::NET_HIGH_CONN_RATE as u64);

    // 本地端点不误伤：local_addr 不匹配则不排除。
    let (hits, excluded) = run(
        &policy,
        net_payload_ext("outbound", "10.0.0.10", 51000, "198.51.100.6", 443, "connect", Some(4242), None),
    );
    assert!(!hits_by_rule(&hits, "net.high_conn_rate").is_empty());
    assert_eq!(excluded, 0);
}

#[test]
fn default_policy_does_not_whitelist_private_ranges_or_anything() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let mut ctx = DetectionContext::new(config());
    assert!(ctx.exclusion_policy().is_empty());

    // 混合 RFC1918 私网与公网目标：默认策略零排除，全部按正常规则评估。
    let remotes = ["10.10.10.10", "192.168.1.55", "172.16.0.9", "203.0.113.10"];
    let mut hits = Vec::new();
    for i in 0..Thresholds::NET_HIGH_CONN_RATE + 4 {
        hits.extend(ctx.observe_and_evaluate(&net_event_with_payload(
            device,
            instance,
            base() + chrono::Duration::seconds(i as i64),
            net_payload_ext(
                "outbound",
                "10.0.0.1",
                51000,
                remotes[(i as usize) % remotes.len()],
                443,
                "connect",
                Some(4242),
                None,
            ),
        )));
    }
    assert!(!hits_by_rule(&hits, "net.high_conn_rate").is_empty());
    let metrics = ctx.metrics();
    assert_eq!(metrics.network_events_excluded, 0);
    assert_eq!(metrics.network_shadow_marked, 0);
}

#[test]
fn connection_instance_exclusion_tuple_pid_conn_id_and_window() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let mut policy = NetworkExclusionPolicy::default();
    policy.connections.push(ConnectionExclusion {
        protocol: Some("tcp".into()),
        local_addr: Some(IpNet::parse("10.0.0.1").unwrap()),
        local_port: Some(50000),
        remote_addr: Some(IpNet::parse("93.184.216.34").unwrap()),
        remote_port: Some(443),
        conn_id: Some("conn-abc".into()),
        pid: Some(1000),
        valid_from: base(),
        window_secs: 60,
        id: Some("incident-42".into()),
    });
    let mut ctx = DetectionContext::new(config());
    ctx.set_network_exclusion_policy(policy);

    let mut feed = |ctx: &mut DetectionContext,
                    at: DateTime<Utc>,
                    payload: serde_json::Value| {
        ctx.observe_and_evaluate(&net_event_with_payload(device, instance, at, payload))
    };

    // 窗口内、五元组 + PID + conn_id 全匹配：抑制并计数。
    for i in 0..3u64 {
        assert!(feed(
            &mut ctx,
            base() + chrono::Duration::seconds(i as i64),
            fixed_conn_payload(50000, 1000, Some("conn-abc"))
        )
        .is_empty());
    }
    assert_eq!(ctx.metrics().network_events_excluded, 3);

    // 本地端口变化 = 新连接实例：不被旧排除命中。
    feed(
        &mut ctx,
        base() + chrono::Duration::seconds(10),
        fixed_conn_payload(50001, 1000, Some("conn-abc")),
    );
    assert_eq!(ctx.metrics().network_events_excluded, 3);

    // PID 复用后由另一进程建立的同五元组连接（PID 不匹配）：不被旧排除命中。
    feed(
        &mut ctx,
        base() + chrono::Duration::seconds(11),
        fixed_conn_payload(50000, 2000, Some("conn-abc")),
    );
    assert_eq!(ctx.metrics().network_events_excluded, 3);

    // 连接复用标识变化（conn_id 不同）：不被旧排除命中。
    feed(
        &mut ctx,
        base() + chrono::Duration::seconds(12),
        fixed_conn_payload(50000, 1000, Some("conn-def")),
    );
    assert_eq!(ctx.metrics().network_events_excluded, 3);

    // 时间窗过期（第 61 秒）：排除不再生效。
    feed(
        &mut ctx,
        base() + chrono::Duration::seconds(61),
        fixed_conn_payload(50000, 1000, Some("conn-abc")),
    );
    assert_eq!(ctx.metrics().network_events_excluded, 3);
}

#[test]
fn connection_instance_exclusion_stops_after_connection_close() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let mut policy = NetworkExclusionPolicy::default();
    policy.connections.push(ConnectionExclusion {
        protocol: Some("tcp".into()),
        local_addr: Some(IpNet::parse("10.0.0.1").unwrap()),
        local_port: Some(50000),
        remote_addr: Some(IpNet::parse("93.184.216.34").unwrap()),
        remote_port: Some(443),
        conn_id: None,
        pid: None,
        valid_from: base(),
        window_secs: 3600,
        id: Some("long-lived-conn".into()),
    });
    let mut ctx = DetectionContext::new(config());
    ctx.set_network_exclusion_policy(policy);

    // 关闭前：同五元组事件被抑制。
    assert!(ctx
        .observe_and_evaluate(&net_event_with_payload(
            device,
            instance,
            base() + chrono::Duration::seconds(10),
            fixed_conn_payload(50000, 1000, None),
        ))
        .is_empty());
    assert_eq!(ctx.metrics().network_events_excluded, 1);

    // 连接关闭事件本身仍属于该连接实例：被抑制。
    assert!(ctx
        .observe_and_evaluate(&net_event_with_payload(
            device,
            instance,
            base() + chrono::Duration::seconds(20),
            net_payload_ext("outbound", "10.0.0.1", 50000, "93.184.216.34", 443, "closed", Some(1000), None),
        ))
        .is_empty());
    assert_eq!(ctx.metrics().network_events_excluded, 2);

    // 关闭后复用同一五元组的新连接（端口复用 / PID 复用后重连）：
    // 不被旧排除误伤（排除必须是"特定连接实例在某时间窗内"）。
    ctx.observe_and_evaluate(&net_event_with_payload(
        device,
        instance,
        base() + chrono::Duration::seconds(30),
        fixed_conn_payload(50000, 1000, None),
    ));
    assert_eq!(ctx.metrics().network_events_excluded, 2);
}

#[test]
fn network_exclusion_shadow_mode_marks_without_suppressing() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let mut policy = NetworkExclusionPolicy::default();
    policy.endpoints.push(EndpointExclusion {
        side: EndpointSide::Remote,
        addr: Some(IpNet::parse("198.51.100.5").unwrap()),
        port: Some(PortMatch::parse("443").unwrap()),
        direction: None,
        id: Some("known-updater".into()),
    });

    // 影子模式：命中照常产生，证据追加 exclusion_shadow 标记并保留完整检测上下文。
    policy.shadow_only = true;
    let mut ctx = DetectionContext::new(config());
    ctx.set_network_exclusion_policy(policy.clone());
    let mut hits = Vec::new();
    for i in 0..Thresholds::NET_HIGH_CONN_RATE {
        hits.extend(ctx.observe_and_evaluate(&net_event_with_payload(
            device,
            instance,
            base() + chrono::Duration::seconds(i as i64),
            net_payload_ext("outbound", "10.0.0.1", 51000, "198.51.100.5", 443, "connect", Some(4242), Some("conn-9")),
        )));
    }
    let high = hits_by_rule(&hits, "net.high_conn_rate");
    assert!(!high.is_empty(), "影子模式不得抑制真实命中");
    assert!(
        high.iter().all(|h| h.evidence.get("exclusion_shadow").is_some()),
        "每条命中都必须带影子标记"
    );
    let shadow = &high[0].evidence["exclusion_shadow"];
    assert_eq!(shadow["shadow"], true);
    assert_eq!(shadow["kind"], "endpoint");
    assert_eq!(shadow["id"], "known-updater");
    assert_eq!(shadow["remote_addr"], "198.51.100.5");
    assert_eq!(shadow["remote_port"], 443);
    assert_eq!(shadow["local_addr"], "10.0.0.1");
    assert_eq!(shadow["local_port"], 51000);
    assert_eq!(shadow["direction"], "outbound");
    assert_eq!(shadow["pid"], 4242);
    assert_eq!(shadow["conn_id"], "conn-9");
    assert!(shadow["process_instance_id"].is_string());
    // 行为/目的地址等检测上下文仍在原证据中。
    assert!(high[0].evidence.get("sample_remote_addrs").is_some());
    let metrics = ctx.metrics();
    assert_eq!(metrics.network_events_excluded, 0);
    assert!(metrics.network_shadow_marked >= 1);

    // 对照组：同一策略关闭影子后，命中被抑制并计数。
    policy.shadow_only = false;
    let mut ctx = DetectionContext::new(config());
    ctx.set_network_exclusion_policy(policy);
    let mut hits = Vec::new();
    for i in 0..Thresholds::NET_HIGH_CONN_RATE {
        hits.extend(ctx.observe_and_evaluate(&net_event_with_payload(
            device,
            instance,
            base() + chrono::Duration::seconds(i as i64),
            net_payload_ext("outbound", "10.0.0.1", 51000, "198.51.100.5", 443, "connect", Some(4242), Some("conn-9")),
        )));
    }
    assert!(hits_by_rule(&hits, "net.high_conn_rate").is_empty());
    assert_eq!(
        ctx.metrics().network_events_excluded,
        Thresholds::NET_HIGH_CONN_RATE as u64
    );
    assert_eq!(ctx.metrics().network_shadow_marked, 0);
}
