//! 跨维度行为关联阶段（P2）：把 [`aegirn_correlation::BehaviorCorrelator`] 接入持久化批处理。
//!
//! 设计要点（与 `detection_stage` 保持一致的口径）：
//! - 只在批量路径执行，ETW 回调热路径不承担关联成本；
//! - `EventType::Alert` 一律跳过，防止告警再次进入关联造成递归；
//! - 告警事件使用**确定性** `event_id`（UUIDv5：规则 + 证据集）与确定性 `event_time`
//!   （行为链终点），使 WAL 重放与重复批次在 `INSERT IGNORE` 下天然幂等；
//! - 单批告警数量有界，超出只计数不生成；
//! - 无 `process_instance_id` 的事件不参与关联，只计入 `unattributed`（不猜身份）；
//! - **P3**：候选告警经 [`crate::alert_aggregator::AlertAggregator`] 聚合与冷却，
//!   同一进程实例在冷却期内的重复组合只保留一条告警（证据与触发次数保留）。

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;

use chrono::Utc;
use serde::Serialize;
use aegirn_app_common::{CorrelationId, DeviceId, InstanceId, RuntimePolicy};
use aegirn_correlation::{
    BehaviorConfig, BehaviorCorrelator, BehaviorHit, BehaviorRisk, Observation, ObservationKind,
};
use aegirn_event_model::{
    DnsPayload, EventType, FileOperation, FilePayload, NetworkPayload, ProcessAction,
    ProcessPayload, RiskEventPayload, Severity, UnifiedEvent,
};
use uuid::Uuid;

use crate::alert_aggregator::{AlertAggregationConfig, AlertAggregationMetrics, AlertAggregator};

/// 行为告警 ID 的固定命名空间。变更即代表告警幂等语义变化，需评估历史数据。
const ALERT_NAMESPACE: Uuid = Uuid::from_u128(0x2f6b_9c14_87d3_4a05_b7e2_51cc_90af_3d68);

#[derive(Default)]
struct BehaviorCounters {
    observations: AtomicU64,
    unattributed: AtomicU64,
    hits: AtomicU64,
    alerts_emitted: AtomicU64,
    alerts_dropped: AtomicU64,
    alerts_deferred: AtomicU64,
}

/// 行为阶段指标（只读快照）。部分字段用于运维排查，API 侧按需读取。
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct BehaviorStageMetrics {
    pub observations: u64,
    pub unattributed: u64,
    pub hits: u64,
    pub alerts_emitted: u64,
    pub alerts_dropped: u64,
    /// 因满批暂存、待下一批写出的告警数（有界，不丢）。
    pub alerts_deferred: u64,
    pub late_skipped: u64,
    pub subjects_evicted: u64,
    pub observations_dropped: u64,
    /// 当前活跃关联主体数（有界）。
    pub active_subjects: u64,
    /// 聚合层指标。
    pub aggregation: AlertAggregationMetrics,
}

/// 行为阶段普通告警丢弃/截断记录（供持久化层写耐久丢弃记录）。
#[derive(Debug, Clone)]
pub struct BehaviorDropNotice {
    pub dropped_ordinary: u64,
    pub limit: usize,
    pub pending_capacity: usize,
}

impl BehaviorDropNotice {
    pub fn detail(&self) -> String {
        format!(
            "ordinary behavior alerts dropped: dropped={}, limit={}, pending_capacity={}",
            self.dropped_ordinary, self.limit, self.pending_capacity
        )
    }
}

/// 行为关联阶段：拥有唯一一个关联引擎实例与唯一一个告警聚合器。
pub struct BehaviorStage {
    correlator: BehaviorCorrelator,
    max_alerts_per_batch: usize,
    /// 满批时暂存的告警（上限 `max_alerts_per_batch`，下一批优先写出）。
    pending: VecDeque<UnifiedEvent>,
    aggregator: AlertAggregator,
    counters: BehaviorCounters,
    pending_notice: Option<BehaviorDropNotice>,
    /// 共享运行时防护策略：行为关联被关闭（含全局暂停）时不产出任何告警。
    policy: Arc<RuntimePolicy>,
}

impl BehaviorStage {
    pub fn new(config: BehaviorConfig, max_alerts_per_batch: usize) -> Self {
        Self::with_aggregation(config, max_alerts_per_batch, AlertAggregationConfig::default())
    }

    /// 使用显式聚合配置构造；非法配置退回默认值。
    pub fn with_aggregation(
        config: BehaviorConfig,
        max_alerts_per_batch: usize,
        aggregation: AlertAggregationConfig,
    ) -> Self {
        let aggregation = if aggregation.validate() {
            aggregation
        } else {
            AlertAggregationConfig::default()
        };
        Self {
            correlator: BehaviorCorrelator::new(config),
            max_alerts_per_batch: max_alerts_per_batch.max(1),
            pending: VecDeque::new(),
            aggregator: AlertAggregator::new(aggregation),
            counters: BehaviorCounters::default(),
            pending_notice: None,
            policy: Arc::new(RuntimePolicy::default()),
        }
    }

    /// 注入共享运行时防护策略（仅服务装配期调用一次）。
    pub fn with_policy(mut self, policy: Arc<RuntimePolicy>) -> Self {
        self.policy = policy;
        self
    }

    /// 取走最近一次 scan 的普通告警丢弃记录（持久化层写耐久 drop_record）。
    pub fn take_drop_notice(&mut self) -> Option<BehaviorDropNotice> {
        self.pending_notice.take()
    }

    pub fn max_alerts_per_batch(&self) -> usize {
        self.max_alerts_per_batch
    }

    pub fn config(&self) -> &BehaviorConfig {
        self.correlator.config()
    }

    /// 估算阶段保留状态字节数（关联引擎全量状态 + 暂存告警及其负载），
    /// 不含聚合器（其本身有独立配置上限）。用于 F5 全局内存上界与并发峰值计量。
    pub fn retained_state_bytes(&self) -> usize {
        let pending_payload: usize = self
            .pending
            .iter()
            .map(|alert| alert.payload.to_string().len())
            .sum();
        self.correlator.retained_bytes()
            + self.pending.capacity() * std::mem::size_of::<UnifiedEvent>()
            + pending_payload
    }

    pub fn metrics(&self) -> BehaviorStageMetrics {
        let stats = self.correlator.stats();
        BehaviorStageMetrics {
            observations: self.counters.observations.load(Relaxed),
            unattributed: self.counters.unattributed.load(Relaxed),
            hits: stats.hits,
            alerts_emitted: self.counters.alerts_emitted.load(Relaxed),
            alerts_dropped: self.counters.alerts_dropped.load(Relaxed),
            alerts_deferred: self.counters.alerts_deferred.load(Relaxed),
            late_skipped: stats.late_skipped,
            subjects_evicted: stats.subjects_evicted,
            observations_dropped: stats.observations_dropped,
            active_subjects: stats.subjects,
            aggregation: self.aggregator.metrics(),
        }
    }

    /// 输出所有已到期的聚合周期。调度器每个批次都应调用。
    /// 行为关联被关闭（含全局暂停）时不输出，周期保留至恢复后再收口。
    pub fn flush_due(&mut self, now: chrono::DateTime<Utc>) -> Vec<UnifiedEvent> {
        if !self.policy.behavior_correlation_enabled() {
            return Vec::new();
        }
        self.aggregator.flush_due(now)
    }

    /// 关联一批事件，返回可追加到同批的告警事件。
    ///
    /// `room` 是本批还能追加的事件数；告警总数同时受 `max_alerts_per_batch` 限制。
    pub fn scan(&mut self, events: &[UnifiedEvent], room: usize) -> Vec<UnifiedEvent> {
        let now = Utc::now();
        self.pending_notice = None;
        // 行为关联关闭（或全局暂停）：不消费观测、不输出暂存告警、也不聚合输出。
        // 原始事件仍由持久化层照常落库；开关恢复后的下一批立即继续工作。
        if !self.policy.behavior_correlation_enabled() {
            return Vec::new();
        }
        let max_pending = self.max_alerts_per_batch;
        let limit = self.max_alerts_per_batch.min(room);
        let mut alerts: Vec<UnifiedEvent> = Vec::new();
        let mut dropped_ordinary = 0u64;
        // 先补发上一批因满批暂存的告警：满批不应导致告警永久丢失。
        // Critical 暂存不受普通配额限制，必须补发。
        while let Some(front) = self.pending.front() {
            let critical = front.severity == Severity::Critical;
            if alerts.len() < limit || critical {
                if let Some(alert) = self.pending.pop_front() {
                    alerts.push(alert);
                }
            } else {
                break;
            }
        }
        let push_alert = |alert: UnifiedEvent,
                              alerts: &mut Vec<UnifiedEvent>,
                              pending: &mut VecDeque<UnifiedEvent>,
                              counters: &BehaviorCounters,
                              dropped_ordinary: &mut u64| {
            if alert.severity == Severity::Critical {
                // 关键告警不得因普通告警批次/待发上限丢失，无条件保留。
                counters.alerts_emitted.fetch_add(1, Relaxed);
                alerts.push(alert);
            } else if alerts.len() < limit {
                counters.alerts_emitted.fetch_add(1, Relaxed);
                alerts.push(alert);
            } else if pending.len() < max_pending {
                counters.alerts_deferred.fetch_add(1, Relaxed);
                pending.push_back(alert);
            } else {
                counters.alerts_dropped.fetch_add(1, Relaxed);
                *dropped_ordinary += 1;
            }
        };
        for event in events {
            if matches!(event.event_type, EventType::Alert) {
                continue;
            }
            let Some(observation) = observation_from(event) else {
                // 只统计"本该可关联但缺身份/缺字段"的候选，避免把无关类型算成失配。
                if is_correlatable(&event.event_type) {
                    self.counters.unattributed.fetch_add(1, Relaxed);
                }
                continue;
            };
            self.counters.observations.fetch_add(1, Relaxed);
            for hit in self.correlator.observe(observation) {
                self.counters.hits.fetch_add(1, Relaxed);
                let Some(alert) = build_alert(event.device_id, &hit) else {
                    self.counters.alerts_dropped.fetch_add(1, Relaxed);
                    dropped_ordinary += 1;
                    continue;
                };
                // 聚合层：同一实例同一规则在冷却期内的重复组合被合并（计数与证据保留）。
                let outcome = self.aggregator.offer(alert, now);
                for alert in outcome.closed {
                    push_alert(
                        alert,
                        &mut alerts,
                        &mut self.pending,
                        &self.counters,
                        &mut dropped_ordinary,
                    );
                }
            }
        }
        if dropped_ordinary > 0 {
            self.pending_notice = Some(BehaviorDropNotice {
                dropped_ordinary,
                limit,
                pending_capacity: max_pending,
            });
        }
        alerts
    }
}

fn is_correlatable(event_type: &EventType) -> bool {
    matches!(
        event_type,
        EventType::Process | EventType::File | EventType::Network | EventType::Dns
    )
}

/// `UnifiedEvent` → 观测。返回 `None` 表示该事件不参与行为关联。
fn observation_from(event: &UnifiedEvent) -> Option<Observation> {
    let subject = event.process_instance_id?.as_uuid();
    let mut observation = Observation::new(subject, event.event_time, ObservationKind::ProcessStart);
    observation.event_id = event.event_id;
    observation.correlation = event.correlation_id.map(|id| id.as_uuid());

    match event.event_type {
        EventType::Process => {
            let payload: ProcessPayload = serde_json::from_value(event.payload.clone()).ok()?;
            if payload.action != ProcessAction::Start {
                return None;
            }
            observation.kind = ObservationKind::ProcessStart;
        }
        EventType::File => {
            let payload: FilePayload = serde_json::from_value(event.payload.clone()).ok()?;
            observation.kind = match payload.operation {
                FileOperation::Create | FileOperation::Modify | FileOperation::Write => {
                    ObservationKind::FileWrite
                }
                FileOperation::Delete => ObservationKind::FileDelete,
                // 读取/打开/关闭/重命名/属性变更不构成"写入"证据。
                _ => return None,
            };
            if payload.path.trim().is_empty() {
                return None;
            }
            observation.file_path = Some(payload.path);
        }
        EventType::Network => {
            let payload: NetworkPayload = serde_json::from_value(event.payload.clone()).ok()?;
            if payload.remote_addr.trim().is_empty() {
                return None;
            }
            // 只把"由本机发起的连接/数据报发送"当作外联行为；入向连接不算。
            if !matches!(payload.direction.as_str(), "outbound" | "datagram_send") {
                return None;
            }
            observation.kind = ObservationKind::NetworkConnect;
            observation.remote_addr = Some(payload.remote_addr);
            observation.remote_port = Some(payload.remote_port);
        }
        EventType::Dns => {
            let payload: DnsPayload = serde_json::from_value(event.payload.clone()).ok()?;
            if payload.query_name.trim().is_empty() {
                return None;
            }
            observation.kind = ObservationKind::DnsQuery;
            observation.query_name = Some(payload.query_name);
            observation.answer_ips = payload.answer_ips;
        }
        _ => return None,
    }
    Some(observation)
}

fn severity_of(risk: BehaviorRisk) -> Severity {
    match risk {
        BehaviorRisk::High => Severity::High,
        BehaviorRisk::Medium => Severity::Medium,
        BehaviorRisk::Low => Severity::Low,
    }
}

/// 行为命中 → 标准 Alert 事件（确定性 ID 与事件时间，重放幂等）。
fn build_alert(device: DeviceId, hit: &BehaviorHit) -> Option<UnifiedEvent> {
    // 幂等键必须落进 `dedup_key VARCHAR(128)`：证据集可能很长（三段链 3 个 UUID），
    // 直接拼接会超过列宽并被存储层判为非法输入（实测 119 条因此进入死信）。
    // 因此用「规则 + 主体 + 证据集」的确定性散列（UUIDv5）作为身份，键长恒为 49 字节。
    let identity = format!("{}/{}", hit.rule_id, hit.dedup_key());
    let alert_id = Uuid::new_v5(&ALERT_NAMESPACE, identity.as_bytes());
    let dedup_key = format!("alert:beh/{alert_id}");
    let payload = RiskEventPayload {
        rule_id: hit.rule_id.to_string(),
        rule_version: hit.rule_version.to_string(),
        risk_level: hit.risk.as_str().to_string(),
        reason: hit.reason.clone(),
        confidence: f64::from(hit.confidence) / 100.0,
        evidence: serde_json::to_value(&hit.evidence).ok()?,
        source_event_ids: hit
            .source_event_ids
            .iter()
            .map(|id| id.to_string())
            .collect(),
        detected_at: hit.anchor,
        source_event_time: hit.window_start,
    };
    let value = serde_json::to_value(&payload).ok()?;
    let mut alert = UnifiedEvent::alert(
        device,
        hit.anchor,
        value,
        severity_of(hit.risk),
        hit.correlation.map(CorrelationId::from_uuid),
    );
    alert.event_id = alert_id;
    alert.event_time = hit.anchor;
    alert.process_instance_id = Some(InstanceId::from_uuid(hit.subject));
    alert.dedup_key = Some(dedup_key);
    Some(alert)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Utc};
    use serde_json::json;

    fn t(seconds: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + seconds, 0).unwrap()
    }

    fn event(
        instance: Option<InstanceId>,
        event_type: EventType,
        at: DateTime<Utc>,
        payload: serde_json::Value,
    ) -> UnifiedEvent {
        let mut event = UnifiedEvent::new(
            DeviceId::new(),
            event_type,
            at,
            "p2-test",
            Severity::Info,
            payload,
        );
        event.process_instance_id = instance;
        event.correlation_id = instance.map(|_| CorrelationId::new());
        event
    }

    fn file_event(instance: InstanceId, at: DateTime<Utc>, path: &str) -> UnifiedEvent {
        event(
            Some(instance),
            EventType::File,
            at,
            json!({
                "operation": "write", "path": path, "raw_path": null,
                "old_path": null, "old_raw_path": null, "object_id": null,
                "sha256": null, "size": null, "signature_status": 0,
                "risk_tags": [], "completeness": []
            }),
        )
    }

    fn network_event(instance: InstanceId, at: DateTime<Utc>, remote: &str) -> UnifiedEvent {
        event(
            Some(instance),
            EventType::Network,
            at,
            json!({
                "protocol": "tcp", "local_addr": "10.0.0.5", "local_port": 50000,
                "remote_addr": remote, "remote_port": 443, "direction": "outbound",
                "bytes_sent": 0, "bytes_recv": 0, "state": "connect",
                "pid": 4242, "completeness": []
            }),
        )
    }

    #[test]
    fn file_then_external_connect_emits_one_deterministic_alert() {
        let instance = InstanceId::new();
        let mut stage = BehaviorStage::new(BehaviorConfig::default(), 16);
        let file = file_event(instance, t(0), "C:\\Users\\a\\dropper.exe");
        assert!(stage.scan(&[file.clone()], 16).is_empty());
        let connect = network_event(instance, t(10), "203.0.113.7");
        let alerts = stage.scan(std::slice::from_ref(&connect), 16);
        assert_eq!(alerts.len(), 1);
        let alert = &alerts[0];
        assert_eq!(alert.event_type, EventType::Alert);
        assert_eq!(alert.event_time, t(10), "事件时间必须是链终点（确定性）");
        assert_eq!(alert.process_instance_id, Some(instance));
        let dedup_key = alert.dedup_key.as_deref().unwrap();
        assert!(dedup_key.starts_with("alert:beh/"));
        assert!(
            dedup_key.len() <= 128 && dedup_key.is_ascii(),
            "dedup_key 必须满足 storage 列约束: {dedup_key}"
        );
        let payload: RiskEventPayload = serde_json::from_value(alert.payload.clone()).unwrap();
        assert_eq!(payload.rule_id, "beh.file_then_connect.v1");
        assert_eq!(payload.source_event_ids.len(), 2);
        assert_eq!(payload.source_event_ids[0], file.event_id.to_string());
        assert!(alert.event_id != Uuid::nil());

        // 同一事件重放（批次重投）：确定性 event_id + dedup_key 不变（库层 INSERT IGNORE 幂等）。
        let replay = stage.scan(std::slice::from_ref(&connect), 16);
        assert!(replay.is_empty(), "重复投递不得再生成告警");

        let metrics = stage.metrics();
        assert_eq!(metrics.alerts_emitted, 1);
        assert!(metrics.active_subjects <= 1);
    }

    #[test]
    fn events_without_instance_are_not_correlated() {
        let mut stage = BehaviorStage::new(BehaviorConfig::default(), 16);
        let connect = event(
            None,
            EventType::Network,
            t(0),
            json!({
                "protocol": "tcp", "local_addr": "10.0.0.5", "local_port": 50000,
                "remote_addr": "203.0.113.7", "remote_port": 443, "direction": "outbound",
                "bytes_sent": 0, "bytes_recv": 0, "state": "connect",
                "pid": 1, "completeness": []
            }),
        );
        assert!(stage.scan(&[connect], 16).is_empty());
        let metrics = stage.metrics();
        assert_eq!(metrics.observations, 0, "缺身份的事件不建观测");
        assert_eq!(metrics.unattributed, 1);
    }

    #[test]
    fn inbound_connections_do_not_chain() {
        let instance = InstanceId::new();
        let mut stage = BehaviorStage::new(BehaviorConfig::default(), 16);
        stage.scan(&[file_event(instance, t(0), "C:\\a.exe")], 16);
        let inbound = event(
            Some(instance),
            EventType::Network,
            t(5),
            json!({
                "protocol": "tcp", "local_addr": "10.0.0.5", "local_port": 443,
                "remote_addr": "203.0.113.7", "remote_port": 50000, "direction": "inbound",
                "bytes_sent": 0, "bytes_recv": 0, "state": "accept",
                "pid": 4242, "completeness": []
            }),
        );
        assert!(stage.scan(&[inbound], 16).is_empty());
    }

    #[test]
    fn read_only_file_operations_do_not_chain() {
        let instance = InstanceId::new();
        let mut stage = BehaviorStage::new(BehaviorConfig::default(), 16);
        let read = event(
            Some(instance),
            EventType::File,
            t(0),
            json!({
                "operation": "read", "path": "C:\\a.txt", "raw_path": null,
                "old_path": null, "old_raw_path": null, "object_id": null,
                "sha256": null, "size": null, "signature_status": 0,
                "risk_tags": [], "completeness": []
            }),
        );
        stage.scan(&[read], 16);
        assert!(stage.scan(&[network_event(instance, t(5), "203.0.113.7")], 16).is_empty());
    }

    #[test]
    fn alerts_never_reenter_the_engine() {
        let mut stage = BehaviorStage::new(BehaviorConfig::default(), 16);
        let alert = event(
            Some(InstanceId::new()),
            EventType::Alert,
            t(0),
            json!({"rule_id": "x", "rule_version": "1", "risk_level": "low"}),
        );
        assert!(stage.scan(&[alert], 16).is_empty());
        assert_eq!(stage.metrics().observations, 0);
    }

    #[test]
    fn alert_output_is_bounded_by_batch_room() {
        let mut stage = BehaviorStage::new(BehaviorConfig::default(), 16);
        let mut events = Vec::new();
        for index in 0..8 {
            let instance = InstanceId::new();
            events.push(file_event(instance, t(index * 10), "C:\\a.exe"));
            events.push(network_event(instance, t(index * 10 + 1), "203.0.113.7"));
        }
        let alerts = stage.scan(&events, 3);
        assert!(alerts.len() <= 3, "room 必须被遵守");
        let metrics = stage.metrics();
        assert_eq!(metrics.alerts_dropped, 0, "满批应暂存而不是丢弃");
        assert!(metrics.alerts_deferred > 0, "暂存计数必须前进");

        // 下一批有余量时先补发暂存告警：满批不得让告警永久消失。
        let recovered = stage.scan(&[], 16);
        assert!(!recovered.is_empty(), "暂存告警必须补发");
        assert!(recovered.len() <= 8);
    }

    #[test]
    fn dns_answer_chain_reaches_alert_payload() {
        let instance = InstanceId::new();
        let mut stage = BehaviorStage::new(BehaviorConfig::default(), 16);
        let dns = event(
            Some(instance),
            EventType::Dns,
            t(0),
            json!({
                "query_name": "c2.example.com", "query_type": "A",
                "answer_ips": ["203.0.113.9"], "response_code": 0, "duration_ms": 3,
                "query_status": "success", "completeness": [], "pid": 4242
            }),
        );
        stage.scan(&[dns], 16);
        let alerts = stage.scan(&[network_event(instance, t(2), "203.0.113.9")], 16);
        assert_eq!(alerts.len(), 1);
        let payload: RiskEventPayload = serde_json::from_value(alerts[0].payload.clone()).unwrap();
        assert_eq!(payload.rule_id, "beh.dns_then_connect.v1");
        assert!(payload.confidence >= 0.8);
        let evidence = &payload.evidence;
        assert_eq!(evidence["sequence"], json!(["dns", "network"]));
        assert_eq!(evidence["algorithm_version"], json!("p2.1"));
    }

    /// 三段链（进程启动 → 写文件 → 外联）最容易把幂等键撑出 `dedup_key` 列宽，
    /// 这里直接盯住存储列约束，避免再次把合法告警送进死信。
    #[test]
    fn three_stage_chain_alert_has_storage_safe_identifiers() {
        let instance = InstanceId::new();
        let mut stage = BehaviorStage::new(BehaviorConfig::default(), 16);
        let start = event(
            Some(instance),
            EventType::Process,
            t(0),
            json!({
                "action": "start", "pid": 4321, "parent_pid": 1000,
                "image_path": "C:////Temp////beh.exe", "command_line": null,
                "user_name": null, "signature_status": 0, "signer": null,
                "sha256": null, "process_name": "beh.exe", "completeness": []
            }),
        );
        stage.scan(&[start], 16);
        stage.scan(&[file_event(instance, t(5), "C:////Temp////beh.tmp")], 16);
        let alerts = stage.scan(&[network_event(instance, t(10), "203.0.113.12")], 16);
        let chain = alerts
            .iter()
            .find(|alert| {
                serde_json::from_value::<RiskEventPayload>(alert.payload.clone())
                    .map(|payload| payload.rule_id == "beh.exec_file_connect.v1")
                    .unwrap_or(false)
            })
            .expect("三段链必须产出告警");
        let key = chain.dedup_key.as_deref().unwrap();
        assert!(key.len() <= 128, "dedup_key 超列宽: {} 字节", key.len());
        assert!(key.is_ascii(), "dedup_key 必须是 ASCII: {key}");
        assert!(chain.source.chars().count() <= 64);
        let payload: RiskEventPayload = serde_json::from_value(chain.payload.clone()).unwrap();
        assert_eq!(payload.source_event_ids.len(), 3);
        assert_eq!(payload.risk_level, "high");
        assert!((payload.confidence - 0.75).abs() < f64::EPSILON);
    }

    #[test]
    fn window_boundary_is_inclusive_at_limit() {
        let instance = InstanceId::new();
        let mut stage = BehaviorStage::new(BehaviorConfig::default(), 16);
        // 恰好 300 秒（等于窗口）应成立。
        stage.scan(&[file_event(instance, t(0), "C:\\a.exe")], 16);
        assert_eq!(
            stage.scan(&[network_event(instance, t(300), "203.0.113.7")], 16).len(),
            1
        );
        // 301 秒超出窗口。
        let instance = InstanceId::new();
        stage.scan(&[file_event(instance, t(0), "C:\\b.exe")], 16);
        assert!(stage
            .scan(&[network_event(instance, t(301), "203.0.113.7")], 16)
            .is_empty());
    }

    #[test]
    fn pending_overflow_produces_durable_drop_notice() {
        let mut stage = BehaviorStage::new(BehaviorConfig::default(), 1);
        let mut events = Vec::new();
        for index in 0..6 {
            let instance = InstanceId::new();
            events.push(file_event(instance, t(index * 10), "C:\\a.exe"));
            events.push(network_event(instance, t(index * 10 + 1), "203.0.113.7"));
        }
        // room=0：告警只能进入容量为 1 的待发队列，超出部分的普通告警必须记入
        // 截断/丢弃通知（供持久化层写 drop_record），不能静默消失。
        let alerts = stage.scan(&events, 0);
        assert!(alerts.is_empty());
        let notice = stage
            .take_drop_notice()
            .expect("pending overflow must produce a drop notice");
        assert!(notice.dropped_ordinary > 0);
        assert!(notice.detail().contains("behavior"));
        assert!(stage.take_drop_notice().is_none());
        assert!(stage.metrics().alerts_dropped > 0);
    }

    // ---- F5：全局上限、PID 复用、异常退出、并发与多进程实测 ----

    fn f5_tight_behavior_config() -> BehaviorConfig {
        BehaviorConfig {
            max_subjects: 8,
            max_observations_per_subject: 8,
            max_dedup_entries: 64,
            max_scan_per_observation: 8,
            ..BehaviorConfig::default()
        }
    }

    #[cfg(windows)]
    fn f5_peak_working_set_bytes() -> Option<u64> {
        use windows_sys::Win32::System::ProcessStatus::{
            GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
        };
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        unsafe {
            let mut counters: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
            counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
            if GetProcessMemoryInfo(
                GetCurrentProcess(),
                &mut counters,
                std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ) == 0
            {
                return None;
            }
            Some(counters.PeakWorkingSetSize as u64)
        }
    }

    #[cfg(not(windows))]
    fn f5_peak_working_set_bytes() -> Option<u64> {
        None
    }

    struct F5Report {
        retained: usize,
        subjects: u64,
        alerts: usize,
        peak: Option<u64>,
    }

    fn f5_run_bounded_workload(instances: usize) -> F5Report {
        let mut stage = BehaviorStage::with_aggregation(
            f5_tight_behavior_config(),
            16,
            AlertAggregationConfig::default(),
        );
        let long_path = format!("C:\\{}", "x".repeat(8_000));
        let long_remote = format!("{}203.0.113.7", "9".repeat(2_000));
        let answers: Vec<String> = (0..300)
            .map(|index| format!("{}-{index}", "5".repeat(120)))
            .collect();
        let mut alerts = 0usize;
        for index in 0..instances {
            let instance = InstanceId::new();
            let base_sec = (index as i64 % 100) * 20;
            for step in 0..10i64 {
                let at = t(base_sec + step);
                alerts += stage.scan(&[file_event(instance, at, &long_path)], 16).len();
                if step % 3 == 0 {
                    alerts += stage
                        .scan(&[network_event(instance, at, &long_remote)], 16)
                        .len();
                }
                if step == 4 {
                    let dns = event(
                        Some(instance),
                        EventType::Dns,
                        at,
                        json!({
                            "query_name": long_path.as_str(), "query_type": "A",
                            "answer_ips": answers.as_slice(), "response_code": 0, "duration_ms": 1,
                            "query_status": "success", "completeness": [], "pid": 4242
                        }),
                    );
                    alerts += stage.scan(&[dns], 16).len();
                }
            }
            // 异常退出事件不进入行为关联，也不得放大状态。
            let exit = event(
                Some(instance),
                EventType::Process,
                t(base_sec + 20),
                json!({
                    "action": "exit", "pid": 4321, "parent_pid": 1000,
                    "image_path": long_path.as_str(), "command_line": null,
                    "user_name": null, "signature_status": 0, "signer": null,
                    "sha256": null, "process_name": "beh.exe", "completeness": [],
                    "exit_status": 1
                }),
            );
            alerts += stage.scan(&[exit], 16).len();
        }
        let metrics = stage.metrics();
        F5Report {
            retained: stage.retained_state_bytes(),
            subjects: metrics.active_subjects,
            alerts,
            peak: f5_peak_working_set_bytes(),
        }
    }

    /// F5：多实例 + 超长字段 + PID 复用 + 淘汰后的全局状态上限（不是单容器有界）。
    #[test]
    fn f5_global_state_bounded_with_pid_reuse_and_oversized_fields() {
        let report = f5_run_bounded_workload(64);
        assert!(report.subjects <= 8, "active subjects must be capped");
        let limit = 2 * 1024 * 1024;
        assert!(
            report.retained <= limit,
            "global stage retained state {} > {}",
            report.retained,
            limit
        );
        let mut stage = BehaviorStage::with_aggregation(
            f5_tight_behavior_config(),
            16,
            AlertAggregationConfig::default(),
        );
        let long_path = format!("C:\\{}", "x".repeat(20_000));
        for index in 0..64i64 {
            let instance = InstanceId::new();
            for step in 0..12i64 {
                stage.scan(
                    &[file_event(instance, t(index * 20 + step), &long_path)],
                    16,
                );
            }
        }
        let metrics = stage.metrics();
        assert!(metrics.active_subjects <= 8);
        assert!(metrics.subjects_evicted >= 56, "eviction count must advance");
        assert!(metrics.observations_dropped > 0, "per-subject cap must evict");
        assert!(stage.retained_state_bytes() <= limit);
    }

    /// F5：PID 复用但 InstanceId 不同的两个进程不得跨实例成链/告警。
    #[test]
    fn f5_pid_reuse_across_instance_ids_does_not_cross_alert() {
        let instance_a = InstanceId::new();
        let instance_b = InstanceId::new();
        let mut stage = BehaviorStage::new(BehaviorConfig::default(), 16);
        assert!(stage
            .scan(&[file_event(instance_a, t(0), "C:\\a.exe")], 16)
            .is_empty());
        let alerts = stage.scan(&[network_event(instance_b, t(5), "203.0.113.7")], 16);
        assert!(alerts.is_empty(), "相同 PID 不得跨进程实例关联");
        assert_eq!(stage.metrics().active_subjects, 2);
    }

    /// F5：固定 4 线程并发处理固定规模事件，聚合状态总量仍受全局上限约束。
    #[test]
    fn f5_concurrent_stages_state_total_is_bounded() {
        const THREADS: usize = 4;
        const INSTANCES_PER_THREAD: usize = 120;
        let handles: Vec<_> = (0..THREADS)
            .map(|_| std::thread::spawn(move || f5_run_bounded_workload(INSTANCES_PER_THREAD)))
            .collect();
        let mut total_retained = 0usize;
        for handle in handles {
            let report = handle.join().expect("worker thread panicked");
            assert!(report.subjects <= 8);
            assert!(report.retained <= 2 * 1024 * 1024);
            total_retained += report.retained;
        }
        assert!(total_retained <= THREADS * 2 * 1024 * 1024);
    }

    /// F5 多进程 worker：仅在父测试注入环境变量时执行有界负载并输出实测报告。
    #[test]
    fn f5_multiprocess_worker_emits_bounded_memory_report() {
        if std::env::var("AEGIRN_F5_WORKER").as_deref() != Ok("1") {
            return;
        }
        let report = f5_run_bounded_workload(300);
        println!(
            "F5_WORKER_REPORT retained={} subjects={} alerts={} peak={}",
            report.retained,
            report.subjects,
            report.alerts,
            report.peak.unwrap_or(0)
        );
    }

    /// F5 多进程：固定 3 个真实 OS 子进程并行运行负载，统计各自真实峰值工作集
    /// 与保留状态字节，验证跨进程规模下每进程仍有界（非单容器/单进程假证明）。
    #[test]
    fn f5_multiprocess_peak_memory_and_state_are_bounded() {
        const PROCESSES: usize = 3;
        let exe = std::env::current_exe().expect("current_exe");
        let worker =
            "behavior_stage::tests::f5_multiprocess_worker_emits_bounded_memory_report";
        let mut children = Vec::new();
        for _ in 0..PROCESSES {
            let child = std::process::Command::new(&exe)
                .args(["--exact", worker, "--nocapture", "--test-threads=1"])
                .env("AEGIRN_F5_WORKER", "1")
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("spawn f5 worker process");
            children.push(child);
        }
        let mut total_retained = 0usize;
        for child in children {
            let output = child.wait_with_output().expect("wait f5 worker");
            assert!(
                output.status.success(),
                "worker failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            let line = stdout
                .lines()
                .find(|line| line.contains("F5_WORKER_REPORT "))
                .unwrap_or_else(|| panic!("missing worker report in stdout: {stdout}"));
            let report_part = line
                .split_once("F5_WORKER_REPORT ")
                .map(|(_, rest)| rest)
                .unwrap_or("");
            let mut retained = None;
            let mut subjects = None;
            let mut peak = None;
            for field in report_part.split_whitespace() {
                let Some((key, value)) = field.split_once('=') else {
                    continue;
                };
                match key {
                    "retained" => retained = value.parse::<usize>().ok(),
                    "subjects" => subjects = value.parse::<u64>().ok(),
                    "peak" => peak = value.parse::<u64>().ok(),
                    _ => {}
                }
            }
            let retained = retained.expect("retained field");
            assert!(retained <= 2 * 1024 * 1024, "retained={retained}");
            let subjects = subjects.expect("subjects field");
            assert!(subjects <= 8, "subjects={subjects}");
            if let Some(peak) = peak {
                assert!(peak > 0, "peak working set must be measured");
                assert!(
                    peak <= 512 * 1024 * 1024,
                    "child peak working set {peak} exceeds 512 MiB"
                );
            }
            total_retained += retained;
        }
        assert!(total_retained <= PROCESSES * 2 * 1024 * 1024);
    }

    #[test]
    fn disabled_behavior_correlation_suppresses_alerts_and_resumes() {
        use aegirn_app_common::ProtectionFlags;

        let policy = Arc::new(RuntimePolicy::default());
        let mut stage = BehaviorStage::new(BehaviorConfig::default(), 16).with_policy(policy.clone());
        let instance = InstanceId::new();
        policy.replace(ProtectionFlags {
            behavior_correlation: false,
            ..ProtectionFlags::default()
        });
        assert!(stage
            .scan(&[file_event(instance, t(0), "C:\\Users\\a\\dropper.exe")], 16)
            .is_empty());
        let connect = network_event(instance, t(10), "203.0.113.7");
        assert!(
            stage.scan(&[connect], 16).is_empty(),
            "disabled behavior correlation must not emit alerts"
        );
        assert_eq!(
            stage.metrics().observations,
            0,
            "disabled stage must not consume observations"
        );

        // 重新启用：新的行为链正常产出告警。
        policy.replace(ProtectionFlags::default());
        let fresh = InstanceId::new();
        assert!(stage
            .scan(&[file_event(fresh, t(20), "C:\\Users\\a\\dropper.exe")], 16)
            .is_empty());
        let alerts = stage.scan(&[network_event(fresh, t(25), "203.0.113.7")], 16);
        assert_eq!(alerts.len(), 1, "behavior correlation must resume after re-enabling");
    }

    #[test]
    fn paused_policy_suppresses_pending_and_aggregated_behavior_alerts_until_resumed() {
        use aegirn_app_common::ProtectionFlags;

        let policy = Arc::new(RuntimePolicy::default());
        let mut stage = BehaviorStage::new(BehaviorConfig::default(), 16).with_policy(policy.clone());
        let instance = InstanceId::new();
        assert!(stage
            .scan(&[file_event(instance, t(0), "C:\\Users\\a\\dropper.exe")], 16)
            .is_empty());
        // room=0：告警进入暂存队列而不是输出。
        assert!(stage
            .scan(&[network_event(instance, t(10), "203.0.113.7")], 0)
            .is_empty());
        assert!(stage.metrics().alerts_deferred > 0);

        policy.replace(ProtectionFlags {
            paused: true,
            ..ProtectionFlags::default()
        });
        assert!(
            stage.scan(&[], 16).is_empty(),
            "paused stage must not emit deferred alerts"
        );
        assert!(
            stage
                .flush_due(Utc::now() + chrono::TimeDelta::hours(1))
                .is_empty(),
            "paused stage must not flush due aggregated alerts"
        );

        // 恢复后暂存告警补发，且状态未被清空。
        policy.replace(ProtectionFlags::default());
        let resumed = stage.scan(&[], 16);
        assert_eq!(resumed.len(), 1, "deferred alert must be emitted after resuming");
    }
}
