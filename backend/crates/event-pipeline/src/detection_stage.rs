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

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use chrono::Utc;
use serde::Serialize;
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
}

/// 检测阶段指标（只读快照，供 API 与日志使用）。
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct DetectionStageMetrics {
    pub events_scanned: u64,
    pub alerts_generated: u64,
    pub alerts_dropped: u64,
    pub detection_errors: u64,
    /// 聚合层指标（原始触发、聚合、冷却抑制、强冲、去重）。
    pub aggregation: AlertAggregationMetrics,
}

/// 检测阶段：拥有唯一一个检测引擎实例与唯一一个告警聚合器。
pub struct DetectionStage {
    ctx: DetectionContext,
    max_alerts_per_batch: usize,
    aggregator: AlertAggregator,
    counters: DetectionCounters,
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
        }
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
            aggregation: self.aggregator.metrics(),
        }
    }

    /// 输出所有已到期的聚合周期。调度器每个批次都应调用（保证聚合窗口准时收口）。
    pub fn flush_due(&mut self, now: chrono::DateTime<Utc>) -> Vec<UnifiedEvent> {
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

        if alerts.len() > limit {
            // 关键告警首报不受批量上限截断：先保留全部 Critical，再用剩余配额
            // 保留普通告警（普通告警超限部分才计入 dropped）。
            let mut critical = Vec::new();
            let mut ordinary = Vec::new();
            for alert in alerts {
                if alert.severity == aegirn_event_model::Severity::Critical {
                    critical.push(alert);
                } else {
                    ordinary.push(alert);
                }
            }
            let dropped = ordinary.len().saturating_sub(limit);
            ordinary.truncate(limit);
            self.counters
                .alerts_dropped
                .fetch_add(dropped as u64, Relaxed);
            let mut kept = critical;
            kept.extend(ordinary);
            alerts = kept;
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
}
