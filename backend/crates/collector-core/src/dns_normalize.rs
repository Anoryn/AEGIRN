//! DNS 查询事件标准化：原始开始/结束事件 → 一条 `UnifiedEvent`（阶段 3 / M3-B）。
//!
//! 设计要点（与 M2/M3-A 保持一致，避免多套语义）：
//! - **一次查询一条事件**：开始（3006/3016）与结束（3008/3018）按
//!   `(pid, 归一化查询名, query_type)` 配对，合并为一条事件，而不是两条；
//! - **四态区分**：`success` / `no_records` / `failure` / `timeout`（见 [`QueryState`]）；
//! - **保留原始查询名**：不大小写化、不做 IDN 转码、不去掉末尾点；归一化副本只用于配对；
//! - **不伪造应答地址**：结果为缺失或空时 `answer_ips` 为空数组并标记 `answer_ips`；
//! - **配对超时仍产出一条 `timeout` 事件**：查询发生了本身是事实，不能丢；
//! - 事件 ID 由「设备 + PID + 归一化查询名 + 查询类型 + 开始时间 + 序号」确定性派生，
//!   同一域名的两次不同查询得到不同 ID（开始时间或序号不同）。

use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use aegirn_app_common::{DeviceId, AEGIRNError, AEGIRNResult};
use aegirn_event_model::{
    DnsCollectorMetadata, DnsPayload, EventType, Severity, UnifiedEvent,
};
use uuid::Uuid;

use crate::dns_event::{
    dns_fields, normalize_query_name, query_type_name, QueryPhase, QueryState, RawDnsEvent,
    ETW_DNS_PROVIDER, ETW_DNS_SOURCE,
};
use crate::file_normalize::ProcessAttribution;
use crate::sink::SubmitOutcome;

/// 事件 ID 的固定命名空间。与进程/文件/网络事件命名空间不同，避免跨类型碰撞。
const DNS_EVENT_NAMESPACE: Uuid = Uuid::from_u128(0x7c4e_2b19_5d83_4a6f_9e21_c05b_38df_6a47);

/// 配对键：PID + 归一化查询名 + 查询类型。**归一化副本只在内存中使用**。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct QueryKey {
    pid: u32,
    name: String,
    query_type: u16,
}

impl QueryKey {
    fn of(event: &RawDnsEvent) -> Self {
        Self {
            pid: event.pid,
            name: event.normalized_query_name(),
            query_type: event.query_type,
        }
    }
}

/// 挂起的开始事件。
#[derive(Debug, Clone)]
struct PendingStart {
    started_at: DateTime<Utc>,
    raw: RawDnsEvent,
}

/// 已配对（或超时/未配对）的查询。至少包含开始或结束事件之一。
#[derive(Debug, Clone)]
pub struct PairedQuery {
    /// 开始事件；配对超时缺失时为 `None`（超时仍有开始事件）。
    pub start: Option<RawDnsEvent>,
    /// 结束事件；超时或未配对完成时为 `None`。
    pub end: Option<RawDnsEvent>,
    pub state: QueryState,
    /// 分发任务内的单调序号，保证同一微秒内的两次查询也不碰撞。
    pub sequence: u64,
    /// 查询耗时（毫秒）。未配对到开始事件时为 `None`（不得猜测）。
    pub duration_ms: Option<u64>,
}

impl PairedQuery {
    /// 主事件：结束事件优先（它携带结果），否则开始事件。
    fn primary(&self) -> Option<&RawDnsEvent> {
        self.end.as_ref().or(self.start.as_ref())
    }

    pub fn query_name(&self) -> Option<&str> {
        self.primary().map(|event| event.query_name.as_str())
    }

    pub fn query_type(&self) -> Option<u16> {
        self.primary().map(|event| event.query_type)
    }

    pub fn pid(&self) -> Option<u32> {
        self.primary().map(|event| event.pid)
    }

    /// 事件时间取查询开始时间（超时的"开始"同样真实存在）。
    pub fn event_time(&self) -> Option<DateTime<Utc>> {
        self.start
            .as_ref()
            .or(self.end.as_ref())
            .map(|event| event.event_time())
    }
}

/// 查询配对状态机。**只在单个分发任务内按序调用**（`&mut self`，无内部锁）。
///
/// 语义要求（逐条对应任务书）：
/// 1. 开始与结束按 `(pid, 归一化查询名, query_type)` 配对；
/// 2. 配对窗口内出现重复的开始事件（例如 3006 后紧跟同一查询的 3016，或缓存命中导致的
///    重复事件）**不视为新查询**，仍归到同一次查询；
/// 3. 配对超时产出 `Timeout` 事件，而不是丢弃；
/// 4. 没有开始事件的结束事件同样产出事件（事实已发生），只是耗时标记缺失。
#[derive(Debug)]
pub struct DnsQueryPairer {
    pending: HashMap<QueryKey, PendingStart>,
    capacity: usize,
    sequence: u64,
}

impl DnsQueryPairer {
    /// `capacity` 是并发挂起查询的上限：超出时把最早的挂起查询按超时产出，
    /// 而不是丢弃（`pair_timeout_miss` 会随之增加，便于发现异常）。
    pub fn new(capacity: usize) -> Self {
        Self {
            pending: HashMap::new(),
            capacity: capacity.max(1),
            sequence: 0,
        }
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// 处理一条原始事件，返回本次应当产出的事件（0..=2 条）。
    pub fn observe(
        &mut self,
        raw: RawDnsEvent,
        now: DateTime<Utc>,
        timeout: Duration,
    ) -> Vec<PairedQuery> {
        // 先推进时间：过期的开始事件必须先以 timeout 结案，避免被后续同名查询"认领"。
        let mut out = self.expire(now, timeout);
        let key = QueryKey::of(&raw);
        match raw.phase {
            QueryPhase::Start => {
                if self.pending.contains_key(&key) {
                    // 同一配对窗口内的重复开始：属于同一次查询，不新建查询、不产出事件。
                    return out;
                }
                if self.pending.len() >= self.capacity {
                    if let Some(evicted) = self.evict_oldest(now) {
                        out.push(evicted);
                    }
                }
                self.pending.insert(
                    key,
                    PendingStart {
                        started_at: raw.event_time(),
                        raw,
                    },
                );
            }
            QueryPhase::Complete => {
                let state = raw.state();
                match self.pending.remove(&key) {
                    Some(pending) => {
                        let duration_ms = Some(elapsed_ms(pending.started_at, raw.event_time()));
                        out.push(self.emit(Some(pending.raw), Some(raw), state, duration_ms));
                    }
                    None => {
                        // 未配对到开始事件：仍然是"一次查询的结束"，保留事件但耗时缺失。
                        out.push(self.emit(None, Some(raw), state, None));
                    }
                }
            }
        }
        out
    }

    /// 把超过配对窗口的挂起查询按超时产出。
    pub fn expire(&mut self, now: DateTime<Utc>, timeout: Duration) -> Vec<PairedQuery> {
        let expired: Vec<QueryKey> = self
            .pending
            .iter()
            .filter(|(_, pending)| {
                let waited = now.signed_duration_since(pending.started_at);
                waited.num_milliseconds() >= timeout.as_millis() as i64
            })
            .map(|(key, _)| key.clone())
            .collect();
        let mut out = Vec::with_capacity(expired.len());
        for key in expired {
            if let Some(pending) = self.pending.remove(&key) {
                let duration_ms = Some(elapsed_ms(pending.started_at, now));
                out.push(self.emit(Some(pending.raw), None, QueryState::Timeout, duration_ms));
            }
        }
        out
    }

    /// 停止采集时排空挂起查询：每个都按超时产出（查询确实发生过）。
    pub fn drain(&mut self, now: DateTime<Utc>) -> Vec<PairedQuery> {
        let keys: Vec<QueryKey> = self.pending.keys().cloned().collect();
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(pending) = self.pending.remove(&key) {
                let duration_ms = Some(elapsed_ms(pending.started_at, now));
                out.push(self.emit(Some(pending.raw), None, QueryState::Timeout, duration_ms));
            }
        }
        out
    }

    fn evict_oldest(&mut self, now: DateTime<Utc>) -> Option<PairedQuery> {
        let oldest = self
            .pending
            .iter()
            .min_by_key(|(_, pending)| pending.started_at)
            .map(|(key, _)| key.clone())?;
        let pending = self.pending.remove(&oldest)?;
        let duration_ms = Some(elapsed_ms(pending.started_at, now));
        Some(self.emit(Some(pending.raw), None, QueryState::Timeout, duration_ms))
    }

    fn emit(
        &mut self,
        start: Option<RawDnsEvent>,
        end: Option<RawDnsEvent>,
        state: QueryState,
        duration_ms: Option<u64>,
    ) -> PairedQuery {
        self.sequence = self.sequence.saturating_add(1);
        PairedQuery {
            start,
            end,
            state,
            sequence: self.sequence,
            duration_ms,
        }
    }
}

/// 两个时间点之间的毫秒差。时钟回拨时返回 0，不产生负耗时。
fn elapsed_ms(started_at: DateTime<Utc>, ended_at: DateTime<Utc>) -> u64 {
    let delta = ended_at.signed_duration_since(started_at).num_milliseconds();
    u64::try_from(delta).unwrap_or(0)
}

/// 已完成归因、等待标准化的 DNS 查询事件。
#[derive(Debug, Clone)]
pub struct ResolvedDnsEvent {
    pub query: PairedQuery,
    pub process: ProcessAttribution,
}

/// DNS 事件标准化器。无内部可变状态，可在线程间共享。
#[derive(Debug, Clone)]
pub struct DnsEventNormalizer {
    device_id: DeviceId,
    source: &'static str,
}

impl DnsEventNormalizer {
    pub fn new(device_id: DeviceId) -> Self {
        Self {
            device_id,
            source: ETW_DNS_SOURCE,
        }
    }

    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// 稳定事件 ID。键：设备 + PID + 归一化查询名 + 查询类型 + 开始时间（微秒）+ 序号。
    ///
    /// 序号保证"同一微秒内同一域名的两次查询"也不碰撞；开始时间保证不同时刻的
    /// 同名查询彼此不同。
    pub fn event_id(device_id: DeviceId, query: &PairedQuery) -> Uuid {
        let started_at = query
            .start
            .as_ref()
            .or(query.end.as_ref())
            .map(|event| event.event_time().timestamp_micros())
            .unwrap_or(0);
        let name = query
            .query_name()
            .map(normalize_query_name)
            .unwrap_or_else(|| "-".to_string());
        let query_type = query.query_type().unwrap_or(0);
        let pid = query.pid().unwrap_or(0);
        let name = format!(
            "aegirn/dns-event/{}/{}/{}/{}/{}/{}",
            device_id, pid, name, query_type, started_at, query.sequence
        );
        Uuid::new_v5(&DNS_EVENT_NAMESPACE, name.as_bytes())
    }

    /// 构造统一事件。
    pub fn normalize(&self, resolved: &ResolvedDnsEvent) -> AEGIRNResult<UnifiedEvent> {
        let query = &resolved.query;
        let Some(event_time) = query.event_time() else {
            return Err(AEGIRNError::Internal(
                "dns query has neither start nor end event".to_string(),
            ));
        };
        let payload = self.payload(resolved);
        let mut event = UnifiedEvent::new(
            self.device_id,
            EventType::Dns,
            event_time,
            self.source,
            Severity::Info,
            serde_json::to_value(&payload).map_err(|error| {
                AEGIRNError::Internal(format!("dns payload serialization failed: {error}"))
            })?,
        );
        event.event_id = Self::event_id(self.device_id, query);
        event.process_instance_id = resolved.process.instance_id();
        event.correlation_id = resolved.process.correlation();
        Ok(event)
    }

    fn payload(&self, resolved: &ResolvedDnsEvent) -> DnsPayload {
        let query = &resolved.query;
        let mut missing: Vec<&'static str> = Vec::new();
        for event in [query.start.as_ref(), query.end.as_ref()].into_iter().flatten() {
            for field in &event.missing {
                push(&mut missing, field);
            }
        }

        // 应答地址只来自结束事件的 `QueryResults`：缺失或为空即为空数组 + 标记，
        // 绝不用 127.0.0.1 / 0.0.0.0 之类占位值顶替。
        let answers: Vec<String> = query
            .end
            .as_ref()
            .map(|event| event.results.clone())
            .unwrap_or_default();
        if answers.is_empty() {
            push(&mut missing, dns_fields::ANSWER_IPS);
        }

        let status_code = query.end.as_ref().and_then(|event| event.status_code);
        if status_code.is_none() {
            push(&mut missing, dns_fields::RESPONSE_CODE);
        }
        let query_type = query.query_type().unwrap_or(0);
        if query_type == 0 {
            push(&mut missing, dns_fields::QUERY_TYPE);
        }
        if query.duration_ms.is_none() {
            push(&mut missing, dns_fields::DURATION);
        }
        if query.pid().is_none() {
            push(&mut missing, dns_fields::CLIENT_PID);
        }
        if !resolved.process.is_matched() {
            push(&mut missing, dns_fields::PROCESS_INSTANCE);
        }

        let mut completeness: Vec<String> = missing.iter().map(|field| field.to_string()).collect();
        completeness.sort();
        completeness.dedup();

        DnsPayload {
            // 原样保留：不大小写化、不去末尾点、不做 IDN 转码。
            query_name: query.query_name().unwrap_or_default().to_string(),
            query_type: query_type_name(query_type),
            answer_ips: answers,
            response_code: status_code
                .map(|code| u16::try_from(code).unwrap_or(u16::MAX))
                .unwrap_or(0),
            duration_ms: query.duration_ms.unwrap_or(0),
            query_status: query.state.as_str().to_string(),
            completeness,
            collector: Some(DnsCollectorMetadata {
                provider: ETW_DNS_PROVIDER.to_string(),
                event_id: query
                    .end
                    .as_ref()
                    .or(query.start.as_ref())
                    .map(|event| event.event_id)
                    .unwrap_or(0),
                event_version: query
                    .end
                    .as_ref()
                    .or(query.start.as_ref())
                    .map(|event| event.event_version)
                    .unwrap_or(0),
                status_code,
                attribution: resolved.process.as_str().to_string(),
            }),
            pid: query.pid(),
        }
    }
}

fn push(missing: &mut Vec<&'static str>, field: &'static str) {
    if !missing.contains(&field) {
        missing.push(field);
    }
}

/// DNS 事件下游边界（流水线接入层实现）。
#[async_trait]
pub trait DnsEventSink: Send + Sync {
    async fn submit(&self, event: ResolvedDnsEvent) -> AEGIRNResult<SubmitOutcome>;
    fn name(&self) -> &'static str;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_event::{EVENT_DNS_QUERY_COMPLETE, EVENT_DNS_QUERY_START};
    use chrono::TimeZone;
    use aegirn_app_common::{CorrelationId, InstanceId};

    const TIMEOUT: Duration = Duration::from_millis(5_000);

    fn at(second: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 11, 10, 0, second).unwrap()
    }

    fn start(name: &str, query_type: u16, second: u32) -> RawDnsEvent {
        RawDnsEvent {
            event_id: EVENT_DNS_QUERY_START,
            event_version: 0,
            pid: 4242,
            query_name: name.to_string(),
            query_type,
            status_code: None,
            results: Vec::new(),
            timestamp: at(second),
            phase: QueryPhase::Start,
            missing: Vec::new(),
        }
    }

    fn complete(name: &str, query_type: u16, status: u32, results: &[&str], second: u32) -> RawDnsEvent {
        RawDnsEvent {
            event_id: EVENT_DNS_QUERY_COMPLETE,
            event_version: 0,
            pid: 4242,
            query_name: name.to_string(),
            query_type,
            status_code: Some(status),
            results: results.iter().map(|value| value.to_string()).collect(),
            timestamp: at(second),
            phase: QueryPhase::Complete,
            missing: Vec::new(),
        }
    }

    fn resolved(query: PairedQuery) -> ResolvedDnsEvent {
        ResolvedDnsEvent {
            query,
            process: ProcessAttribution::Live {
                instance_id: InstanceId::new(),
                correlation: CorrelationId::new(),
            },
        }
    }

    #[test]
    fn start_and_complete_collapse_into_one_event() {
        let mut pairer = DnsQueryPairer::new(64);
        assert!(pairer
            .observe(start("WWW.Example.COM.", 1, 0), at(0), TIMEOUT)
            .is_empty());
        let out = pairer.observe(
            complete("WWW.Example.COM.", 1, 0, &["203.0.113.9"], 1),
            at(1),
            TIMEOUT,
        );
        assert_eq!(out.len(), 1, "开始/结束必须合并为一条事件");
        let query = &out[0];
        assert_eq!(query.state, QueryState::Success);
        assert_eq!(query.duration_ms, Some(1_000));
        assert!(query.start.is_some() && query.end.is_some());
        assert_eq!(pairer.pending_len(), 0);
    }

    #[test]
    fn duplicate_start_in_the_window_is_the_same_query() {
        // 3006 之后同一查询又来了 3016（或缓存命中导致的重复事件）：仍是一次查询。
        let mut pairer = DnsQueryPairer::new(64);
        assert!(pairer.observe(start("localhost", 1, 0), at(0), TIMEOUT).is_empty());
        let out = pairer.observe(start("localhost", 1, 1), at(1), TIMEOUT);
        assert!(out.is_empty(), "重复的开始事件不得产出新查询");
        assert_eq!(pairer.pending_len(), 1);
        let out = pairer.observe(complete("localhost", 1, 0, &["127.0.0.1"], 2), at(2), TIMEOUT);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].start.as_ref().map(|e| e.timestamp), Some(at(0)));
    }

    #[test]
    fn pairing_timeout_still_produces_a_timeout_event() {
        let mut pairer = DnsQueryPairer::new(64);
        assert!(pairer.observe(start("example.com", 1, 0), at(0), TIMEOUT).is_empty());
        // 6 秒后仍未收到结束事件。
        let out = pairer.expire(at(6), TIMEOUT);
        assert_eq!(out.len(), 1, "超时也必须产出一条事件");
        assert_eq!(out[0].state, QueryState::Timeout);
        assert!(out[0].end.is_none());
        assert_eq!(out[0].duration_ms, Some(6_000));
        assert_eq!(pairer.pending_len(), 0);
    }

    #[test]
    fn expired_query_is_not_adopted_by_a_later_same_name_query() {
        let mut pairer = DnsQueryPairer::new(64);
        assert!(pairer.observe(start("example.com", 1, 0), at(0), TIMEOUT).is_empty());
        // 第二条同名查询到达时，第一条已超时：必须先结案再开新查询。
        let out = pairer.observe(start("example.com", 1, 7), at(7), TIMEOUT);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].state, QueryState::Timeout);
        assert_eq!(pairer.pending_len(), 1);
    }

    #[test]
    fn empty_results_are_marked_never_fabricated() {
        let mut pairer = DnsQueryPairer::new(64);
        let _ = pairer.observe(start("example.com", 1, 0), at(0), TIMEOUT);
        let out = pairer.observe(complete("example.com", 1, 0, &[], 1), at(1), TIMEOUT);
        let normalizer = DnsEventNormalizer::new(DeviceId::new());
        let built = normalizer.normalize(&resolved(out[0].clone())).unwrap();
        let payload: DnsPayload = serde_json::from_value(built.payload).unwrap();
        assert_eq!(payload.answer_ips, Vec::<String>::new());
        assert!(payload.completeness.contains(&"answer_ips".to_string()));
        assert_eq!(payload.query_status, "no_records");
    }

    #[test]
    fn original_query_name_and_type_are_preserved() {
        let mut pairer = DnsQueryPairer::new(64);
        let _ = pairer.observe(start("WWW.Example.COM.", 28, 0), at(0), TIMEOUT);
        let out = pairer.observe(complete("WWW.Example.COM.", 28, 0, &["2001:db8::1"], 1), at(1), TIMEOUT);
        let normalizer = DnsEventNormalizer::new(DeviceId::new());
        let built = normalizer.normalize(&resolved(out[0].clone())).unwrap();
        let payload: DnsPayload = serde_json::from_value(built.payload).unwrap();
        assert_eq!(payload.query_name, "WWW.Example.COM.", "不得小写化或去掉末尾点");
        assert_eq!(payload.query_type, "AAAA");
        assert_eq!(payload.answer_ips, vec!["2001:db8::1".to_string()]);
        assert_eq!(payload.response_code, 0);
        assert!(!payload.completeness.contains(&"answer_ips".to_string()));
    }

    #[test]
    fn same_name_queried_twice_yields_two_event_ids() {
        let normalizer = DnsEventNormalizer::new(DeviceId::new());
        let mut pairer = DnsQueryPairer::new(64);
        let _ = pairer.observe(start("example.com", 1, 0), at(0), TIMEOUT);
        let first = pairer.observe(complete("example.com", 1, 0, &["203.0.113.9"], 1), at(1), TIMEOUT);
        let _ = pairer.observe(start("example.com", 1, 2), at(2), TIMEOUT);
        let second = pairer.observe(complete("example.com", 1, 0, &["203.0.113.9"], 3), at(3), TIMEOUT);
        let a = normalizer.normalize(&resolved(first[0].clone())).unwrap();
        let b = normalizer.normalize(&resolved(second[0].clone())).unwrap();
        assert_ne!(a.event_id, b.event_id, "两次不同查询必须是不同事件");
        assert_eq!(a.event_id, normalizer.normalize(&resolved(first[0].clone())).unwrap().event_id);
        assert_eq!(a.event_type, EventType::Dns);
        assert_eq!(a.source, ETW_DNS_SOURCE);
    }

    #[test]
    fn unpaired_complete_keeps_the_event_and_marks_the_missing_duration() {
        let mut pairer = DnsQueryPairer::new(64);
        let out = pairer.observe(complete("example.com", 1, 9701, &[], 1), at(1), TIMEOUT);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].state, QueryState::Failure);
        assert_eq!(out[0].duration_ms, None);
        let normalizer = DnsEventNormalizer::new(DeviceId::new());
        let built = normalizer.normalize(&resolved(out[0].clone())).unwrap();
        let payload: DnsPayload = serde_json::from_value(built.payload).unwrap();
        assert_eq!(payload.query_status, "failure");
        assert_eq!(payload.duration_ms, 0);
        assert!(payload.completeness.contains(&"duration_ms".to_string()));
        assert!(payload.completeness.contains(&"answer_ips".to_string()));
    }

    #[test]
    fn timeout_payload_marks_answers_and_status_unknown() {
        let mut pairer = DnsQueryPairer::new(64);
        let _ = pairer.observe(start("example.com", 1, 0), at(0), TIMEOUT);
        let out = pairer.expire(at(6), TIMEOUT);
        let normalizer = DnsEventNormalizer::new(DeviceId::new());
        let built = normalizer.normalize(&resolved(out[0].clone())).unwrap();
        let payload: DnsPayload = serde_json::from_value(built.payload).unwrap();
        assert_eq!(payload.query_status, "timeout");
        assert!(payload.answer_ips.is_empty());
        assert!(payload.completeness.contains(&"answer_ips".to_string()));
        assert!(payload.completeness.contains(&"response_code".to_string()));
    }

    #[test]
    fn unmatched_process_is_marked_not_invented() {
        let mut pairer = DnsQueryPairer::new(64);
        let out = pairer.observe(complete("example.com", 1, 0, &["203.0.113.9"], 1), at(1), TIMEOUT);
        let normalizer = DnsEventNormalizer::new(DeviceId::new());
        let built = normalizer
            .normalize(&ResolvedDnsEvent {
                query: out[0].clone(),
                process: ProcessAttribution::Unmatched,
            })
            .unwrap();
        assert!(built.process_instance_id.is_none());
        let payload: DnsPayload = serde_json::from_value(built.payload).unwrap();
        assert!(payload.completeness.contains(&"process_instance".to_string()));
        assert_eq!(payload.collector.unwrap().attribution, "unmatched");
    }

    #[test]
    fn pending_queries_are_drained_as_timeouts_on_shutdown() {
        let mut pairer = DnsQueryPairer::new(64);
        let _ = pairer.observe(start("a.example.com", 1, 0), at(0), TIMEOUT);
        let _ = pairer.observe(start("b.example.com", 1, 0), at(0), TIMEOUT);
        let drained = pairer.drain(at(1));
        assert_eq!(drained.len(), 2);
        assert!(drained.iter().all(|query| query.state == QueryState::Timeout));
        assert_eq!(pairer.pending_len(), 0);
    }

    #[test]
    fn pending_capacity_evicts_the_oldest_as_timeout() {
        let mut pairer = DnsQueryPairer::new(1);
        let _ = pairer.observe(start("a.example.com", 1, 0), at(0), TIMEOUT);
        let out = pairer.observe(start("b.example.com", 1, 1), at(1), TIMEOUT);
        assert_eq!(out.len(), 1, "超容量时最早的查询必须结案而不是被丢弃");
        assert_eq!(out[0].state, QueryState::Timeout);
        assert_eq!(pairer.pending_len(), 1);
    }
}
