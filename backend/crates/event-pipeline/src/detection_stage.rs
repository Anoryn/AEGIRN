//! Detection Stage：把检测引擎接入持久化批处理。
//!
//! 设计要点（P4 / P3 修订）：
//! - 单实例 `DetectionContext`，随调度器生命周期存在，规则状态与去重状态不丢失；
//! - 只在批量路径（非 ETW 回调热路径）执行，不访问 MySQL；
//! - `EventType::Alert` 一律跳过，防止告警再次进入检测造成递归；
//! - 告警事件使用**确定性** event_id 与 event_time（活跃事件时间），
//!   使 WAL 重放与重复批次在 `INSERT IGNORE` 下天然幂等；
//! - 单批告警数量有界，超出计数丢弃，绝不无界增长；
//! - **P3**：所有候选告警先经过 [`AlertAggregator`] 聚合与冷却，
//!   把「同一规则 × 同一主体 × 时间窗」的重复命中收敛为一条告警，
//!   同时保留真实触发次数与有界证据引用（详见 `alert_aggregator` 模块文档）。

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;

use chrono::Utc;
use serde::Serialize;
use aegirn_app_common::RuntimePolicy;
use aegirn_detection::{DetectionContext, DetectorConfig};
use aegirn_event_model::{EventType, RiskEventPayload, UnifiedEvent};
use uuid::Uuid;

use crate::alert_aggregator::{
    AlertAggregationConfig, AlertAggregationMetrics, AlertAggregator,
};

/// 告警事件 ID 的固定命名空间。变更即代表告警幂等语义变化，需评估历史数据。
const ALERT_NAMESPACE: Uuid = Uuid::from_u128(0x8a41_c7e2_5b6d_4f19_a0d3_6e58_2c71_b49f);

#[derive(Default)]
struct DetectionCounters {
    events_scanned: AtomicU64,
    alerts_generated: AtomicU64,
    alerts_dropped: AtomicU64,
    detection_errors: AtomicU64,
    /// 最近一次普通告警截断的 Unix 毫秒时间戳（0 = 从未截断）。
    last_truncation_at_ms: AtomicI64,
}

/// 单批普通告警截断记录（供持久化层写耐久丢弃记录，普通告警不再静默丢弃）。
///
/// Critical 告警**无条件保留**、不进入截断；本结构只描述普通告警超出
/// `max_alerts_per_batch` 的部分。
#[derive(Debug, Clone)]
pub struct TruncationNotice {
    /// 本批被截断的普通告警数。
    pub dropped_ordinary: u64,
    /// 本批无条件保留的 Critical 告警数。
    pub critical_kept: usize,
    /// 本批保留的普通告警数。
    pub ordinary_kept: usize,
    /// 生效的批量上限（含批次余量 room 约束后的实际值）。
    pub limit: usize,
}

impl TruncationNotice {
    pub fn detail(&self) -> String {
        format!(
            "ordinary alerts truncated by max_alerts_per_batch: dropped={}, critical_kept={}, ordinary_kept={}, limit={}",
            self.dropped_ordinary, self.critical_kept, self.ordinary_kept, self.limit
        )
    }
}

/// 检测阶段指标（只读快照，供 API 与日志使用）。
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct DetectionStageMetrics {
    pub events_scanned: u64,
    pub alerts_generated: u64,
    pub alerts_dropped: u64,
    pub detection_errors: u64,
    /// 最近一次普通告警截断时间（Unix 毫秒；0 = 从未截断）。截断不再静默。
    pub last_truncation_at_ms: i64,
    /// 聚合层指标（原始触发、聚合、冷却抑制、强冲、去重）。
    pub aggregation: AlertAggregationMetrics,
}

/// 检测阶段：拥有唯一一个检测引擎实例与唯一一个告警聚合器。
pub struct DetectionStage {
    ctx: DetectionContext,
    max_alerts_per_batch: usize,
    aggregator: AlertAggregator,
    counters: DetectionCounters,
    /// 共享运行时防护策略：暂停期间不产出任何新告警（含聚合到期输出）。
    policy: Arc<RuntimePolicy>,
    /// 最近一次 scan 产生的截断记录；由持久化层取走并写耐久丢弃记录。
    pending_truncation: Option<TruncationNotice>,
    /// 仅测试用：向下一次 scan 注入已构造的告警（验证批量超限/Critical 跨批路径）。
    #[cfg(test)]
    injected_alerts: Vec<UnifiedEvent>,
}

impl DetectionStage {
    pub fn new(config: DetectorConfig, max_alerts_per_batch: usize) -> Self {
        Self::with_aggregation(
            config,
            max_alerts_per_batch,
            AlertAggregationConfig::default(),
        )
    }

    /// 使用显式聚合配置构造。配置非法时退回默认值（不静默接受越界参数）。
    pub fn with_aggregation(
        config: DetectorConfig,
        max_alerts_per_batch: usize,
        aggregation: AlertAggregationConfig,
    ) -> Self {
        let aggregation = if aggregation.validate() {
            aggregation
        } else {
            AlertAggregationConfig::default()
        };
        Self {
            ctx: DetectionContext::new(config),
            max_alerts_per_batch: max_alerts_per_batch.max(1),
            aggregator: AlertAggregator::new(aggregation),
            counters: DetectionCounters::default(),
            policy: Arc::new(RuntimePolicy::default()),
            pending_truncation: None,
            #[cfg(test)]
            injected_alerts: Vec::new(),
        }
    }

    /// 注入共享运行时防护策略（仅服务装配期调用一次）。
    pub fn with_policy(mut self, policy: Arc<RuntimePolicy>) -> Self {
        self.policy = policy;
        self
    }

    #[cfg(test)]
    pub(crate) fn inject_alerts_for_test(&mut self, alerts: Vec<UnifiedEvent>) {
        self.injected_alerts = alerts;
    }

    pub fn max_alerts_per_batch(&self) -> usize {
        self.max_alerts_per_batch
    }

    pub fn metrics(&self) -> DetectionStageMetrics {
        DetectionStageMetrics {
            events_scanned: self.counters.events_scanned.load(Relaxed),
            alerts_generated: self.counters.alerts_generated.load(Relaxed),
            alerts_dropped: self.counters.alerts_dropped.load(Relaxed),
            detection_errors: self
                .counters
                .detection_errors
                .load(Relaxed)
                .saturating_add(self.ctx.metrics().rule_errors),
            last_truncation_at_ms: self.counters.last_truncation_at_ms.load(Relaxed),
            aggregation: self.aggregator.metrics(),
        }
    }

    /// 取走最近一次 scan 的普通告警截断记录（如有）。
    ///
    /// 持久化层在每次 scan 后调用：截断的普通告警必须写出耐久丢弃记录
    /// （`record_drop`），不允许静默消失。
    pub fn take_truncation_notice(&mut self) -> Option<TruncationNotice> {
        self.pending_truncation.take()
    }

    /// 输出所有已到期的聚合周期。调度器每个批次都应调用（保证聚合窗口准时收口）。
    /// 暂停期间不输出：到期周期保留至恢复后再冲出口，避免暂停期仍写告警。
    pub fn flush_due(&mut self, now: chrono::DateTime<Utc>) -> Vec<UnifiedEvent> {
        if self.policy.paused() {
            return Vec::new();
        }
        self.aggregator.flush_due(now)
    }

    /// 扫描一批事件，返回可追加到同批的告警事件。
    ///
    /// `room` 是本批还能追加的事件数（受批量上限约束），告警总数再受
    /// `max_alerts_per_batch` 限制；超出部分只计数不生成。
    /// 候选告警统一进入聚合器：单次触发的高风险告警立即返回，
    /// 阈值类规则的重复命中在窗口内合并，到期后再返回。
    pub fn scan(&mut self, events: &[UnifiedEvent], room: usize) -> Vec<UnifiedEvent> {
        let now = Utc::now();
        // 每次扫描重新生成本批截断记录（持久化层在 scan 后立即取走）。
        self.pending_truncation = None;
        // 全局暂停：不评估规则、不产出新告警，也不冲出口任何聚合/暂存告警。
        // 原始事件仍由持久化层照常处理；恢复后的下一批立即继续工作。
        if self.policy.paused() {
            return Vec::new();
        }
        let limit = self.max_alerts_per_batch.min(room);
        let mut seen: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
        let mut candidates: Vec<UnifiedEvent> = Vec::new();
        // 即使本批无剩余空间（room=0），仍然扫描事件以维持规则状态一致；
        // 只对告警输出限流，超出的命中计为 dropped。
        for event in events {
            // 告警不再进入检测（防递归）；审计事件不参与规则评估。
            if matches!(event.event_type, EventType::Alert) {
                continue;
            }
            self.counters.events_scanned.fetch_add(1, Relaxed);
            let hits = self.ctx.observe_and_evaluate(event);
            for hit in hits {
                let window = self.ctx.config().window_secs;
                let dedup_key = hit.dedup_key(window);
                let alert_id = Uuid::new_v5(
                    &ALERT_NAMESPACE,
                    format!("{}/{}", hit.rule_id, dedup_key).as_bytes(),
                );
                if !seen.insert(alert_id) {
                    continue; // 同一批次内重复命中
                }
                match self.build_alert(event, &hit, alert_id, &dedup_key) {
                    Some(alert) => candidates.push(alert),
                    None => {
                        self.counters.detection_errors.fetch_add(1, Relaxed);
                    }
                }
            }
        }

        let mut alerts: Vec<UnifiedEvent> = Vec::new();
        for candidate in candidates {
            let result = self.aggregator.offer(candidate, now);
            alerts.extend(result.closed);
        }
        alerts.extend(self.aggregator.flush_due(now));
        #[cfg(test)]
        if !self.injected_alerts.is_empty() {
            alerts.extend(std::mem::take(&mut self.injected_alerts));
        }

        let (alerts, notice) = select_alerts_within_limit(alerts, limit);
        self.counters
            .alerts_dropped
            .fetch_add(notice.as_ref().map_or(0, |n| n.dropped_ordinary), Relaxed);
        if let Some(notice) = notice {
            // 截断不再静默：登记时间戳并保留本批截断明细，
            // 由持久化层写耐久丢弃记录（record_drop），可查询、可告警。
            self.counters
                .last_truncation_at_ms
                .store(now.timestamp_millis(), Relaxed);
            self.pending_truncation = Some(notice);
        }
        self.counters
            .alerts_generated
            .fetch_add(alerts.len() as u64, Relaxed);
        alerts
    }

    /// RuleHit → 标准 Alert 事件。事件时间取 `source_event_time`（确定性，重放幂等）。
    fn build_alert(
        &self,
        trigger: &UnifiedEvent,
        hit: &aegirn_detection::RuleHit,
        alert_id: Uuid,
        dedup_key: &str,
    ) -> Option<UnifiedEvent> {
        let payload = RiskEventPayload {
            rule_id: hit.rule_id.clone(),
            rule_version: hit.rule_version.clone(),
            risk_level: hit.risk_level.to_string(),
            reason: hit.reason.clone(),
            confidence: hit.confidence,
            evidence: hit.evidence.clone(),
            source_event_ids: hit
                .source_event_ids
                .iter()
                .map(|id| id.to_string())
                .collect(),
            detected_at: hit.detected_at,
            source_event_time: hit.source_event_time,
        };
        let value = serde_json::to_value(&payload).ok()?;
        let mut alert = UnifiedEvent::alert(
            trigger.device_id,
            hit.source_event_time,
            value,
            hit.risk_level.to_severity(),
            trigger.correlation_id,
        );
        alert.event_id = alert_id;
        alert.event_time = hit.source_event_time;
        alert.process_instance_id = trigger.process_instance_id;
        alert.parent_instance_id = trigger.parent_instance_id;
        alert.dedup_key = Some(format!("alert:{}", dedup_key));
        Some(alert)
    }
}

/// 按批量上限筛选告警：Critical 无条件保留；普通告警只能使用 `limit` 中
/// 除去 Critical 后的剩余配额，超出部分被截断并返回截断记录。
fn select_alerts_within_limit(
    alerts: Vec<UnifiedEvent>,
    limit: usize,
) -> (Vec<UnifiedEvent>, Option<TruncationNotice>) {
    if alerts.len() <= limit {
        return (alerts, None);
    }
    let mut critical = Vec::new();
    let mut ordinary = Vec::new();
    for alert in alerts {
        if alert.severity == aegirn_event_model::Severity::Critical {
            critical.push(alert);
        } else {
            ordinary.push(alert);
        }
    }
    let ordinary_budget = limit.saturating_sub(critical.len());
    let dropped = ordinary.len().saturating_sub(ordinary_budget);
    ordinary.truncate(ordinary_budget);
    let notice = (dropped > 0).then(|| TruncationNotice {
        dropped_ordinary: dropped as u64,
        critical_kept: critical.len(),
        ordinary_kept: ordinary.len(),
        limit,
    });
    let mut kept = critical;
    kept.extend(ordinary);
    (kept, notice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeDelta, Utc};
    use serde_json::json;
    use aegirn_app_common::{CorrelationId, DeviceId, InstanceId};
    use aegirn_event_model::{ProcessAction, Severity};

    fn process_event(
        device: DeviceId,
        instance: InstanceId,
        parent: Option<InstanceId>,
        action: ProcessAction,
        at: chrono::DateTime<Utc>,
        path: &str,
        exit_status: Option<i64>,
    ) -> UnifiedEvent {
        let payload = json!({
            "action": match action { ProcessAction::Start => "start", ProcessAction::Exit => "exit" },
            "pid": 4321, "parent_pid": 1000, "image_path": path,
            "command_line": null, "user_name": null, "signature_status": 0,
            "signer": null, "sha256": null, "process_name": "p4.exe",
            "user_sid": null, "session_id": null, "exit_status": exit_status,
            "completeness": [],
            "collector": {"provider":"test","provider_event_id":1,"provider_event_version":1,"recorded_at":"2026-12-13T00:00:00Z"}
        });
        let mut event = UnifiedEvent::new(
            device,
            EventType::Process,
            at,
            "p4-test",
            Severity::Info,
            payload,
        );
        event.process_instance_id = Some(instance);
        event.parent_instance_id = parent;
        event.correlation_id = Some(CorrelationId::new());
        event
    }

    #[test]
    fn parent_child_rule_produces_deterministic_alert() {
        let device = DeviceId::new();
        let parent = InstanceId::new();
        let mut stage = DetectionStage::new(DetectorConfig::default(), 32);
        let t = Utc::now();
        let parent_event = process_event(
            device,
            parent,
            None,
            ProcessAction::Start,
            t,
            "C:\\Windows\\System32\\services.exe",
            None,
        );
        assert!(stage.scan(&[parent_event.clone()], 64).is_empty());
        let child_event = process_event(
            device,
            InstanceId::new(),
            Some(parent),
            ProcessAction::Start,
            t + TimeDelta::seconds(1),
            "C:\\Users\\alice\\AppData\\Local\\Temp\\dropper.exe",
            None,
        );
        let first = stage.scan(&[child_event.clone()], 64);
        assert_eq!(first.len(), 1, "parent-child combo should alert");
        assert_eq!(first[0].event_type, EventType::Alert);
        let payload: RiskEventPayload = serde_json::from_value(first[0].payload.clone()).unwrap();
        assert_eq!(payload.rule_id, "proc.parent_child_combo");
        assert_eq!(payload.source_event_time, first[0].event_time);
        // 同一进程内重复事件被引擎去重抑制，不产生第二条告警。
        let replay = stage.scan(&[child_event.clone()], 64);
        assert!(replay.is_empty(), "engine dedup suppresses duplicate hit");
        // 进程重启（新引擎状态）后重放同一事件，生成的告警 ID/时间必须一致（DB 幂等）。
        let mut fresh = DetectionStage::new(DetectorConfig::default(), 32);
        fresh.scan(&[parent_event], 64);
        let regenerated = fresh.scan(&[child_event], 64);
        assert_eq!(regenerated.len(), 1);
        assert_eq!(regenerated[0].event_id, first[0].event_id);
        assert_eq!(regenerated[0].event_time, first[0].event_time);
    }

    #[test]
    fn alert_events_are_never_rescanned() {
        let device = DeviceId::new();
        let mut stage = DetectionStage::new(DetectorConfig::default(), 32);
        let mut alert = UnifiedEvent::alert(
            device,
            Utc::now(),
            json!({"rule_id": "proc.parent_child_combo", "reason": "x"}),
            Severity::High,
            None,
        );
        alert.event_id = Uuid::new_v4();
        assert!(
            stage.scan(&[alert], 64).is_empty(),
            "alert must not recurse"
        );
        assert_eq!(stage.metrics().events_scanned, 0);
    }

    #[test]
    fn alert_volume_is_bounded_per_batch() {
        let device = DeviceId::new();
        let parent = InstanceId::new();
        let t = Utc::now();
        let mut stage = DetectionStage::new(DetectorConfig::default(), 2);
        stage.scan(
            &[process_event(
                device,
                parent,
                None,
                ProcessAction::Start,
                t,
                "C:\\Windows\\System32\\services.exe",
                None,
            )],
            64,
        );
        // 让同一父实例创建多个用户目录子进程，触发多条组合告警，验证单批上限。
        for index in 0..8 {
            let event = process_event(
                device,
                InstanceId::new(),
                Some(parent),
                ProcessAction::Start,
                t + TimeDelta::milliseconds(10 * index),
                &format!("C:\\Users\\alice\\AppData\\Local\\Temp\\x{index}.exe"),
                None,
            );
            let alerts = stage.scan(&[event], 64);
            assert!(alerts.len() <= 2, "per-batch alert cap must hold");
        }
    }

    /// 普通告警截断不再静默：产生可取走的截断记录，Critical 全保留。
    #[test]
    fn truncation_produces_observable_notice_and_keeps_critical() {
        let device = DeviceId::new();
        let parent = InstanceId::new();
        let t = Utc::now();
        let mut stage = DetectionStage::new(DetectorConfig::default(), 2);
        // 预热父实例状态。
        stage.scan(
            &[process_event(
                device,
                parent,
                None,
                ProcessAction::Start,
                t,
                "C:\\Windows\\System32\\services.exe",
                None,
            )],
            64,
        );
        // 单批 8 个子进程事件（Low/Medium 风险 → 非 Critical，可截断）：
        // 上限 2，候选超过 2 的部分必须产出截断记录。
        let mut batch = Vec::new();
        for index in 0..8 {
            batch.push(process_event(
                device,
                InstanceId::new(),
                Some(parent),
                ProcessAction::Start,
                t + TimeDelta::milliseconds(10 * index),
                &format!("C:\\Users\\alice\\AppData\\Local\\Temp\\t{index}.exe"),
                None,
            ));
        }
        let alerts = stage.scan(&batch, 64);
        let notice = stage
            .take_truncation_notice()
            .expect("高频触发必须产生可观测的截断记录");
        assert!(notice.dropped_ordinary > 0);
        assert_eq!(notice.limit, 2);
        assert!(notice.detail().contains("max_alerts_per_batch"));
        assert_eq!(
            alerts.len(),
            notice.critical_kept + notice.ordinary_kept,
            "返回的告警 = 保留的 Critical + 配额内普通告警"
        );
        let metrics = stage.metrics();
        assert!(metrics.last_truncation_at_ms > 0, "截断时间戳必须登记");
        assert_eq!(
            metrics.alerts_dropped, notice.dropped_ordinary,
            "alerts_dropped 与截断记录一致（Critical 不计入）"
        );
        // take 是一次性取走：再取应为空。
        assert!(stage.take_truncation_notice().is_none());
    }

    #[test]
    fn critical_alerts_are_never_dropped_and_use_quota_first() {
        let make = |severity: Severity, index: usize| {
            let mut event = UnifiedEvent::new(
                DeviceId::new(),
                EventType::Alert,
                Utc::now(),
                "truncation-test",
                severity,
                serde_json::json!({"rule_id": format!("r{index}")}),
            );
            event.event_id = Uuid::new_v4();
            event
        };
        let mut input = Vec::new();
        for i in 0..3 {
            input.push(make(Severity::Critical, i));
        }
        for i in 0..5 {
            input.push(make(Severity::Medium, 100 + i));
        }
        let (kept, notice) = select_alerts_within_limit(input, 2);
        let notice = notice.expect("ordinary alerts beyond quota must be reported");
        assert_eq!(notice.critical_kept, 3, "all critical alerts kept");
        assert_eq!(notice.ordinary_kept, 0, "critical consumes the whole quota");
        assert_eq!(notice.dropped_ordinary, 5);
        assert_eq!(kept.len(), 3, "critical alerts are never dropped");
        assert!(kept.iter().all(|alert| alert.severity == Severity::Critical));
    }

    #[test]
    fn paused_policy_suppresses_alerts_and_resumes_after_unpause() {
        use aegirn_app_common::ProtectionFlags;

        let policy = Arc::new(RuntimePolicy::default());
        let device = DeviceId::new();
        let parent = InstanceId::new();
        let t = Utc::now();
        let mut stage =
            DetectionStage::new(DetectorConfig::default(), 32).with_policy(policy.clone());
        let parent_event = process_event(
            device,
            parent,
            None,
            ProcessAction::Start,
            t,
            "C:\\Windows\\System32\\services.exe",
            None,
        );
        let child_event = process_event(
            device,
            InstanceId::new(),
            Some(parent),
            ProcessAction::Start,
            t + TimeDelta::seconds(1),
            "C:\\Users\\alice\\AppData\\Local\\Temp\\dropper.exe",
            None,
        );

        policy.replace(ProtectionFlags {
            paused: true,
            ..ProtectionFlags::default()
        });
        assert!(stage.scan(&[parent_event.clone()], 64).is_empty());
        assert!(
            stage.scan(&[child_event.clone()], 64).is_empty(),
            "paused detection must not emit alerts"
        );
        assert_eq!(
            stage.metrics().events_scanned,
            0,
            "paused detection must not evaluate rules"
        );

        // 恢复后：同一对事件正常产出告警。
        policy.replace(ProtectionFlags::default());
        assert!(stage.scan(&[parent_event], 64).is_empty());
        let alerts = stage.scan(&[child_event], 64);
        assert_eq!(alerts.len(), 1, "detection must resume after unpausing");
        assert_eq!(alerts[0].event_type, EventType::Alert);
    }

    #[test]
    fn paused_policy_suppresses_due_aggregated_output() {
        use aegirn_app_common::ProtectionFlags;

        let policy = Arc::new(RuntimePolicy::default());
        let device = DeviceId::new();
        let parent = InstanceId::new();
        let t = Utc::now();
        // 60s 聚合窗口：首次命中只打开聚合周期，不立即输出告警。
        let aggregation = AlertAggregationConfig {
            high_bucket_secs: 60,
            medium_bucket_secs: 60,
            low_bucket_secs: 60,
            ..AlertAggregationConfig::default()
        };
        let mut stage =
            DetectionStage::with_aggregation(DetectorConfig::default(), 32, aggregation)
                .with_policy(policy.clone());
        let parent_event = process_event(
            device,
            parent,
            None,
            ProcessAction::Start,
            t,
            "C:\\Windows\\System32\\services.exe",
            None,
        );
        let child_event = process_event(
            device,
            InstanceId::new(),
            Some(parent),
            ProcessAction::Start,
            t + TimeDelta::seconds(1),
            "C:\\Users\\alice\\AppData\\Local\\Temp\\aggregated.exe",
            None,
        );
        assert!(stage.scan(&[parent_event], 64).is_empty());
        assert!(
            stage.scan(&[child_event], 64).is_empty(),
            "delayed aggregation window must hold the alert open"
        );
        assert!(
            stage.metrics().aggregation.active_buckets >= 1,
            "an aggregation bucket must be open"
        );

        let due = t + TimeDelta::seconds(120);
        policy.replace(ProtectionFlags {
            paused: true,
            ..ProtectionFlags::default()
        });
        assert!(
            stage.flush_due(due).is_empty(),
            "paused detection must not flush due aggregated alerts"
        );
        assert!(
            stage.metrics().aggregation.active_buckets >= 1,
            "aggregation state is retained while paused"
        );

        policy.replace(ProtectionFlags::default());
        let flushed = stage.flush_due(due);
        assert_eq!(flushed.len(), 1, "aggregated alert must flush after resuming");
        assert_eq!(flushed[0].event_type, EventType::Alert);
    }
}
