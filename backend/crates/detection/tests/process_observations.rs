//! P2 Process 观测类型的定向测试。只验证观测能力，不引入 P3 规则。

use chrono::Utc;
use serde_json::json;
use aegirn_app_common::{CorrelationId, DeviceId, InstanceId};
use aegirn_detection::{
    default_rules, DetectionContext, DetectorConfig, ObservationKind, ProcessObservationKind,
};
use aegirn_event_model::{EventType, ProcessAction, ProcessPayload, Severity, UnifiedEvent};

fn config() -> DetectorConfig {
    DetectorConfig {
        window_secs: 60,
        window_events: 64,
        max_rules_per_event: 8,
        ..DetectorConfig::default()
    }
}

fn process_payload(action: ProcessAction, complete_path: bool) -> ProcessPayload {
    let exit_status = matches!(action, ProcessAction::Exit).then_some(0);
    ProcessPayload {
        action,
        pid: 4321,
        parent_pid: None,
        image_path: if complete_path {
            "C:\\Windows\\System32\\svchost.exe".to_string()
        } else {
            String::new()
        },
        command_line: None,
        user_name: None,
        signature_status: 0,
        signer: None,
        sha256: None,
        process_name: Some("svchost.exe".to_string()),
        user_sid: None,
        session_id: None,
        exit_status,
        completeness: vec![],
        collector: None,
    }
}

fn process_event(
    device: DeviceId,
    instance: InstanceId,
    parent: Option<InstanceId>,
    correlation: CorrelationId,
    action: ProcessAction,
    complete_path: bool,
) -> UnifiedEvent {
    let mut event = UnifiedEvent::new(
        device,
        EventType::Process,
        Utc::now(),
        "p2-test",
        Severity::Info,
        json!(process_payload(action, complete_path)),
    );
    event.process_instance_id = Some(instance);
    event.parent_instance_id = parent;
    event.correlation_id = Some(correlation);
    event
}

fn other_event(device: DeviceId, instance: InstanceId, kind: EventType) -> UnifiedEvent {
    let payload = if kind == EventType::Network {
        json!({
            "protocol": "tcp", "local_addr": "10.0.0.1", "local_port": 51000,
            "remote_addr": "8.8.8.8", "remote_port": 443, "direction": "outbound",
            "bytes_sent": 10, "bytes_recv": 20, "state": "connect",
            "completeness": [], "pid": 4242,
            "collector": {"provider":"test","event_id":1,"event_version":1,"conn_id":null,"attribution":"live_instance"}
        })
    } else {
        json!({
            "query_name": "example.com", "query_type": "A", "answer_ips": [],
            "response_code": 0, "duration_ms": 1, "query_status": "success",
            "completeness": [], "pid": 4242,
            "collector": {"provider":"test","event_id":2,"event_version":1,"status_code":null,"attribution":"live_instance"}
        })
    };
    let mut event = UnifiedEvent::new(device, kind, Utc::now(), "p2-test", Severity::Info, payload);
    event.process_instance_id = Some(instance);
    event
}

#[test]
fn start_exit_and_parent_child_observations() {
    let device = DeviceId::new();
    let root = InstanceId::new();
    let child = InstanceId::new();
    let correlation = CorrelationId::new();
    let mut ctx = DetectionContext::with_rules(config(), default_rules());

    let start = process_event(
        device,
        child,
        Some(root),
        correlation,
        ProcessAction::Start,
        true,
    );
    assert!(
        ctx.observe_and_evaluate(&start).is_empty(),
        "P2 adds no rules"
    );
    let observed = ctx.process_observations_for_event(&start);
    assert_eq!(observed.len(), 2, "Start + ParentChild");
    assert!(observed
        .iter()
        .any(|o| o.kind == ProcessObservationKind::Start && o.instance_id == child));
    let relation = observed
        .iter()
        .find(|o| o.kind == ProcessObservationKind::ParentChild)
        .unwrap();
    assert_eq!(relation.parent_instance_id, Some(root));
    assert_eq!(relation.correlation_id, Some(correlation));
    assert_eq!(relation.instance_id, child);
    assert!(relation.image_path.is_some());

    let exit = process_event(
        device,
        child,
        Some(root),
        correlation,
        ProcessAction::Exit,
        true,
    );
    ctx.observe_and_evaluate(&exit);
    let observed = ctx.process_observations_for_event(&exit);
    assert!(observed
        .iter()
        .any(|o| o.kind == ProcessObservationKind::Exit && o.instance_id == child));
    // 通用观测链也包含 Process 类型，且与专项观测并存。
    assert!(ctx
        .observations_for_event(&exit)
        .iter()
        .any(|o| o.kind == ObservationKind::Process));
}

#[test]
fn duplicate_observation_is_idempotent() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let mut ctx = DetectionContext::with_rules(config(), default_rules());
    let event = process_event(
        device,
        instance,
        None,
        CorrelationId::new(),
        ProcessAction::Start,
        true,
    );
    ctx.observe_and_evaluate(&event);
    ctx.observe_and_evaluate(&event);
    assert_eq!(ctx.process_observations_for_event(&event).len(), 1);
    assert_eq!(ctx.metrics().events_observed, 1);
}

#[test]
fn instance_isolation_and_missing_fields() {
    let device = DeviceId::new();
    let first = InstanceId::new();
    let second = InstanceId::new();
    let mut ctx = DetectionContext::with_rules(config(), default_rules());
    let a = process_event(
        device,
        first,
        None,
        CorrelationId::new(),
        ProcessAction::Start,
        true,
    );
    // 缺失路径不是恶意证据：保留观测但路径为空。
    let b = process_event(
        device,
        second,
        None,
        CorrelationId::new(),
        ProcessAction::Start,
        false,
    );
    ctx.observe_and_evaluate(&a);
    ctx.observe_and_evaluate(&b);
    let observed_a = ctx.process_observations_for_event(&a);
    let observed_b = ctx.process_observations_for_event(&b);
    assert_eq!(observed_a.len(), 1);
    assert_eq!(observed_b.len(), 1);
    assert_eq!(observed_a[0].instance_id, first);
    assert_eq!(observed_b[0].instance_id, second);
    assert!(observed_a[0].image_path.is_some());
    assert!(
        observed_b[0].image_path.is_none(),
        "missing path kept empty"
    );

    // 归因缺失的事件完全跳过。
    let mut unattributed = process_event(
        device,
        InstanceId::new(),
        None,
        CorrelationId::new(),
        ProcessAction::Start,
        true,
    );
    unattributed.process_instance_id = None;
    ctx.observe_and_evaluate(&unattributed);
    assert!(ctx.process_observations_for_event(&unattributed).is_empty());
}

#[test]
fn process_observations_do_not_disturb_network_dns() {
    let device = DeviceId::new();
    let instance = InstanceId::new();
    let mut ctx = DetectionContext::with_rules(config(), default_rules());
    let network = other_event(device, instance, EventType::Network);
    let dns = other_event(device, instance, EventType::Dns);
    ctx.observe_and_evaluate(&network);
    ctx.observe_and_evaluate(&dns);
    ctx.observe_and_evaluate(&process_event(
        device,
        instance,
        None,
        CorrelationId::new(),
        ProcessAction::Start,
        true,
    ));
    let kinds: Vec<_> = ctx
        .observations_for_event(&network)
        .iter()
        .map(|o| o.kind)
        .collect();
    assert!(kinds.contains(&ObservationKind::Network), "{kinds:?}");
    assert!(kinds.contains(&ObservationKind::Dns), "{kinds:?}");
    assert!(kinds.contains(&ObservationKind::Process), "{kinds:?}");
    assert_eq!(ctx.metrics().events_observed, 3);
    assert_eq!(ctx.metrics().rule_errors, 0);
}
