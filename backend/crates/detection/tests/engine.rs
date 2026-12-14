//! 检测引擎正式测试：全部使用固定基准时间构造事件，不 sleep、不访问数据库。

use std::panic::AssertUnwindSafe;

use chrono::{DateTime, TimeZone, Utc};
use serde_json::json;
use aegirn_app_common::{DeviceId, InstanceId};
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
            base() + chrono::Duration::seconds(i),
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
