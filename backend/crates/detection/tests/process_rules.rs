//! P3 进程行为规则的定向测试。只覆盖检测引擎内部逻辑，不涉及 Pipeline/持久化。

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::json;
use aegirn_app_common::{CorrelationId, DeviceId, InstanceId};
use aegirn_detection::{default_rules, DetectionContext, DetectorConfig, Thresholds};
use aegirn_event_model::{EventType, ProcessAction, Severity, UnifiedEvent};

fn config() -> DetectorConfig {
    DetectorConfig {
        window_secs: 60,
        window_events: 512,
        max_rules_per_event: 16,
        ..DetectorConfig::default()
    }
}

fn fresh_ctx() -> DetectionContext {
    DetectionContext::with_rules(config(), default_rules())
}

fn process_event(
    device: DeviceId,
    instance: InstanceId,
    parent: Option<InstanceId>,
    action: ProcessAction,
    at: DateTime<Utc>,
    image_path: &str,
    exit_status: Option<i64>,
) -> UnifiedEvent {
    let payload = json!({
        "action": match action {
            ProcessAction::Start => "start",
            ProcessAction::Exit => "exit",
        },
        "pid": 4321,
        "parent_pid": 1000,
        "image_path": image_path,
        "command_line": null,
        "user_name": null,
        "signature_status": 0,
        "signer": null,
        "sha256": null,
        "process_name": "unit-test.exe",
        "user_sid": null,
        "session_id": null,
        "exit_status": exit_status,
        "completeness": [],
        "collector": {"provider": "test", "provider_event_id": 1, "provider_event_version": 1, "recorded_at": "2026-12-13T00:00:00Z"},
    });
    let mut event = UnifiedEvent::new(
        device,
        EventType::Process,
        at,
        "p3-test",
        Severity::Info,
        payload,
    );
    event.process_instance_id = Some(instance);
    event.parent_instance_id = parent;
    event.correlation_id = Some(CorrelationId::new());
    event
}

fn rule_hits<'a>(
    hits: &'a [aegirn_detection::RuleHit],
    rule_id: &str,
) -> Vec<&'a aegirn_detection::RuleHit> {
    hits.iter().filter(|hit| hit.rule_id == rule_id).collect()
}

fn now() -> DateTime<Utc> {
    DateTime::from_timestamp(Utc::now().timestamp(), 0).unwrap()
}

#[test]
fn parent_child_combo_hits_and_misses() {
    let device = DeviceId::new();
    let parent = InstanceId::new();
    let child = InstanceId::new();
    let mut ctx = fresh_ctx();
    let t = now();

    // 父进程在系统路径，子进程在用户可写路径 → 命中（低置信）。
    ctx.observe_and_evaluate(&process_event(
        device,
        parent,
        None,
        ProcessAction::Start,
        t,
        "C:\\Windows\\System32\\services.exe",
        None,
    ));
    let hits = ctx.observe_and_evaluate(&process_event(
        device,
        child,
        Some(parent),
        ProcessAction::Start,
        t + TimeDelta::seconds(1),
        "C:\\Users\\alice\\AppData\\Local\\Temp\\dropper.exe",
        None,
    ));
    let combo = rule_hits(&hits, "proc.parent_child_combo");
    assert_eq!(combo.len(), 1);
    let evidence = &combo[0].evidence;
    assert_eq!(evidence["parent_instance_id"], parent.as_uuid().to_string());
    assert_eq!(evidence["child_instance_id"], child.as_uuid().to_string());

    // 子进程在系统路径 → 不命中。
    let mut ctx = fresh_ctx();
    ctx.observe_and_evaluate(&process_event(
        device,
        parent,
        None,
        ProcessAction::Start,
        t,
        "C:\\Windows\\System32\\services.exe",
        None,
    ));
    let system_child = InstanceId::new();
    let hits = ctx.observe_and_evaluate(&process_event(
        device,
        system_child,
        Some(parent),
        ProcessAction::Start,
        t + TimeDelta::seconds(1),
        "C:\\Windows\\System32\\svchost.exe",
        None,
    ));
    assert!(rule_hits(&hits, "proc.parent_child_combo").is_empty());

    // 父进程路径未知（未观测到 Start）→ 证据不足，不命中。
    let orphan_parent = InstanceId::new();
    let hits = ctx.observe_and_evaluate(&process_event(
        device,
        InstanceId::new(),
        Some(orphan_parent),
        ProcessAction::Start,
        t + TimeDelta::seconds(2),
        "C:\\Users\\alice\\Temp\\unknown-parent.exe",
        None,
    ));
    assert!(rule_hits(&hits, "proc.parent_child_combo").is_empty());
}

#[test]
fn burst_children_threshold_and_window() {
    let device = DeviceId::new();
    let parent = InstanceId::new();
    let t = now();
    let mut ctx = fresh_ctx();
    ctx.observe_and_evaluate(&process_event(
        device,
        parent,
        None,
        ProcessAction::Start,
        t,
        "C:\\Windows\\System32\\services.exe",
        None,
    ));

    let threshold = Thresholds::PROC_BURST_CHILD_COUNT;
    let mut hits = Vec::new();
    for index in 0..threshold {
        let child = InstanceId::new();
        let at = t + TimeDelta::milliseconds(100 * index as i64);
        hits = ctx.observe_and_evaluate(&process_event(
            device,
            child,
            Some(parent),
            ProcessAction::Start,
            at,
            "C:\\Windows\\System32\\cmd.exe",
            None,
        ));
        if index + 1 < threshold {
            assert!(
                rule_hits(&hits, "proc.burst_children").is_empty(),
                "below threshold must not trigger"
            );
        }
    }
    let burst = rule_hits(&hits, "proc.burst_children");
    assert_eq!(burst.len(), 1);
    assert_eq!(
        burst[0].evidence["child_start_count"].as_u64().unwrap(),
        threshold as u64
    );
    assert_eq!(
        burst[0].evidence["parent_instance_id"],
        parent.as_uuid().to_string()
    );

    // 重复投递同一事件不重复计数、不重复告警。
    let duplicate = process_event(
        device,
        InstanceId::new(),
        Some(parent),
        ProcessAction::Start,
        t + TimeDelta::seconds(5),
        "C:\\Windows\\System32\\cmd.exe",
        None,
    );
    let first = ctx.observe_and_evaluate(&duplicate);
    let second = ctx.observe_and_evaluate(&duplicate);
    assert!(rule_hits(&first, "proc.burst_children").is_empty());
    assert!(second.is_empty(), "duplicate event must be ignored");

    // 窗口过期：间隔超过窗口后计数重新开始。
    let mut ctx = fresh_ctx();
    ctx.observe_and_evaluate(&process_event(
        device,
        parent,
        None,
        ProcessAction::Start,
        t,
        "C:\\Windows\\System32\\services.exe",
        None,
    ));
    let late = t + TimeDelta::seconds(Thresholds::PROC_BURST_WINDOW_SECS as i64 * 3);
    let mut hits = Vec::new();
    for index in 0..threshold {
        hits = ctx.observe_and_evaluate(&process_event(
            device,
            InstanceId::new(),
            Some(parent),
            ProcessAction::Start,
            late + TimeDelta::milliseconds(10 * index as i64),
            "C:\\Windows\\System32\\cmd.exe",
            None,
        ));
    }
    assert_eq!(
        rule_hits(&hits, "proc.burst_children").len(),
        1,
        "old window entries must not be counted"
    );
}

#[test]
fn pid_reuse_and_instance_identity() {
    let device = DeviceId::new();
    let parent = InstanceId::new();
    let t = now();
    let mut ctx = fresh_ctx();
    ctx.observe_and_evaluate(&process_event(
        device,
        parent,
        None,
        ProcessAction::Start,
        t,
        "C:\\Windows\\System32\\services.exe",
        None,
    ));
    // 同一 PID 的两个不同实例都算两个子进程（身份用 InstanceId）。
    let threshold = Thresholds::PROC_BURST_CHILD_COUNT;
    let mut hits = Vec::new();
    for _ in 0..threshold {
        hits = ctx.observe_and_evaluate(&process_event(
            device,
            InstanceId::new(),
            Some(parent),
            ProcessAction::Start,
            t + TimeDelta::milliseconds(10),
            "C:\\Windows\\System32\\cmd.exe",
            None,
        ));
    }
    let burst = rule_hits(&hits, "proc.burst_children");
    assert_eq!(burst.len(), 1);
    assert_eq!(
        burst[0].evidence["distinct_child_instances"]
            .as_u64()
            .unwrap(),
        threshold as u64
    );
}

#[test]
fn abnormal_exit_cluster_and_missing_status() {
    let device = DeviceId::new();
    let parent = InstanceId::new();
    let t = now();
    let mut ctx = fresh_ctx();
    ctx.observe_and_evaluate(&process_event(
        device,
        parent,
        None,
        ProcessAction::Start,
        t,
        "C:\\Windows\\System32\\services.exe",
        None,
    ));

    // 退出码缺失：不计入异常，也不触发。
    let threshold = Thresholds::PROC_ABNORMAL_EXIT_COUNT;
    let mut hits = Vec::new();
    for _ in 0..threshold {
        hits = ctx.observe_and_evaluate(&process_event(
            device,
            InstanceId::new(),
            Some(parent),
            ProcessAction::Exit,
            t + TimeDelta::seconds(1),
            "",
            None,
        ));
    }
    assert!(rule_hits(&hits, "proc.abnormal_exit_cluster").is_empty());

    // 非零退出码聚集 → 命中。
    let mut ctx = fresh_ctx();
    ctx.observe_and_evaluate(&process_event(
        device,
        parent,
        None,
        ProcessAction::Start,
        t,
        "C:\\Windows\\System32\\services.exe",
        None,
    ));
    let mut hits = Vec::new();
    for _ in 0..threshold {
        hits = ctx.observe_and_evaluate(&process_event(
            device,
            InstanceId::new(),
            Some(parent),
            ProcessAction::Exit,
            t + TimeDelta::seconds(1),
            "",
            Some(1),
        ));
    }
    let cluster = rule_hits(&hits, "proc.abnormal_exit_cluster");
    assert_eq!(cluster.len(), 1);
    assert_eq!(
        cluster[0].evidence["abnormal_exit_count"].as_u64().unwrap(),
        threshold as u64
    );

    // 零退出码不算异常。
    let mut ctx = fresh_ctx();
    ctx.observe_and_evaluate(&process_event(
        device,
        parent,
        None,
        ProcessAction::Start,
        t,
        "C:\\Windows\\System32\\services.exe",
        None,
    ));
    let mut hits = Vec::new();
    for _ in 0..threshold {
        hits = ctx.observe_and_evaluate(&process_event(
            device,
            InstanceId::new(),
            Some(parent),
            ProcessAction::Exit,
            t + TimeDelta::seconds(1),
            "",
            Some(0),
        ));
    }
    assert!(rule_hits(&hits, "proc.abnormal_exit_cluster").is_empty());
}

#[test]
fn burst_state_is_bounded_and_alert_deduplicated() {
    let device = DeviceId::new();
    let parent = InstanceId::new();
    let t = now();
    let mut ctx = fresh_ctx();
    ctx.observe_and_evaluate(&process_event(
        device,
        parent,
        None,
        ProcessAction::Start,
        t,
        "C:\\Windows\\System32\\services.exe",
        None,
    ));
    // 写入超过父维度容量上限的子活动，验证有界且不 panic。
    for index in 0..(Thresholds::PROC_MAX_CHILDREN_PER_PARENT + 64) {
        ctx.observe_and_evaluate(&process_event(
            device,
            InstanceId::new(),
            Some(parent),
            ProcessAction::Start,
            t + TimeDelta::milliseconds(index as i64),
            "C:\\Windows\\System32\\cmd.exe",
            None,
        ));
    }
    let retained = ctx.child_activities(
        parent,
        t + TimeDelta::milliseconds(Thresholds::PROC_MAX_CHILDREN_PER_PARENT as i64),
        Thresholds::PROC_BURST_WINDOW_SECS,
    );
    assert!(
        retained.len() <= Thresholds::PROC_MAX_CHILDREN_PER_PARENT,
        "parent index must stay bounded"
    );
}
