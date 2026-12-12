//! 有界检测上下文：每主体固定容量环形窗口 + 主体数上限 + 规则隔离执行。

use std::collections::{HashMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};

use chrono::{DateTime, Utc};
use serde::Serialize;
use usp_app_common::{DeviceId, InstanceId};
use usp_event_model::{DnsPayload, EventType, NetworkPayload, UnifiedEvent};
use uuid::Uuid;

use crate::model::{DetectionRule, DetectorConfig, RuleHit, RuleMeta};
use crate::thresholds::{self, Thresholds};

/// 窗口内一条紧凑观测记录。仅保存计数/关联所需字段，不含原始负载内容。
#[derive(Debug, Clone, PartialEq)]
pub struct Observation {
    pub event_id: Uuid,
    pub event_time: DateTime<Utc>,
    pub kind: ObservationKind,
    /// 网络：归一化远端 IP 的哈希；DNS：归一化查询域名的哈希。
    pub value_hash: u64,
    /// DNS：首个应答 IP 哈希；网络：未使用（0）。
    pub aux_hash: u64,
    /// DNS：第二个应答 IP 哈希；网络：未使用（0）。
    pub aux_hash2: u64,
    /// DNS 四态编码；网络：0。
    pub status: u8,
    /// 网络远端端口；DNS：0。
    pub remote_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ObservationKind {
    Network,
    Dns,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SubjectKey {
    device: DeviceId,
    instance: InstanceId,
}

impl SubjectKey {
    fn from_event(event: &UnifiedEvent) -> Option<Self> {
        Some(Self {
            device: event.device_id,
            instance: event.process_instance_id?,
        })
    }
}

struct SubjectWindow {
    /// 最近一次活动时间，用于淘汰最旧（最不活跃）主体。
    seq: u64,
    events: VecDeque<Observation>,
    /// (哈希, 原文截断) 的有界样本，供证据与 query_then_connect 关联展示。
    strings: Vec<(u64, String)>,
}

impl SubjectWindow {
    fn new(capacity: usize) -> Self {
        Self {
            seq: 0,
            events: VecDeque::with_capacity(capacity),
            strings: Vec::with_capacity(thresholds::MAX_STORED_STRINGS_PER_SUBJECT),
        }
    }
}

/// 引擎运行指标（只读）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct DetectorMetrics {
    pub events_observed: u64,
    pub subjects_tracked: usize,
    pub subjects_evicted: u64,
    pub observations_dropped: u64,
    pub hits_accepted: u64,
    pub hits_deduplicated: u64,
    pub rule_errors: u64,
}

/// 有界状态 + 规则执行器。
pub struct DetectionContext {
    config: DetectorConfig,
    rules: Vec<Box<dyn DetectionRule>>,
    windows: HashMap<SubjectKey, SubjectWindow>,
    seq: u64,
    seen: VecDeque<String>,
    metrics: DetectorMetrics,
}

impl DetectionContext {
    /// 使用默认规则集构造上下文。
    pub fn new(config: DetectorConfig) -> Self {
        Self::with_rules(config, crate::default_rules())
    }

    /// 使用自定义规则集构造上下文（供测试、灰度发布与规则版本验证）。
    pub fn with_rules(config: DetectorConfig, rules: Vec<Box<dyn DetectionRule>>) -> Self {
        Self {
            config: config.sanitized(),
            rules,
            windows: HashMap::new(),
            seq: 0,
            seen: VecDeque::with_capacity(thresholds::MAX_SEEN_DEDUP.min(64)),
            metrics: DetectorMetrics::default(),
        }
    }

    pub fn config(&self) -> &DetectorConfig {
        &self.config
    }

    pub fn rule_metas(&self) -> Vec<RuleMeta> {
        self.rules.iter().map(|r| r.meta().clone()).collect()
    }

    pub fn metrics(&self) -> DetectorMetrics {
        let mut metrics = self.metrics;
        metrics.subjects_tracked = self.windows.len();
        metrics
    }

    /// 观测当前事件（若有界条件不满足则跳过），随后执行适用规则并去重。
    /// 顺序无关：窗口按 `event_time` 排序后交给规则评估。
    pub fn observe_and_evaluate(&mut self, event: &UnifiedEvent) -> Vec<RuleHit> {
        if !self.observe(event) {
            return Vec::new();
        }

        // 规则只读上下文；下面两个不可变借用互不冲突，循环结束后才能修改指标。
        let ctx: &DetectionContext = &*self;
        let mut candidates = Vec::new();
        let mut errors = 0u64;
        for rule in ctx.rules.iter().take(ctx.config.max_rules_per_event) {
            let meta = rule.meta();
            if !meta.enabled || !meta.event_types.contains(&event.event_type) {
                continue;
            }
            match catch_unwind(AssertUnwindSafe(|| rule.evaluate(event, ctx))) {
                Ok(hits) => candidates.extend(hits),
                Err(_) => {
                    errors = errors.saturating_add(1);
                    tracing::error!(rule_id = %meta.id, "detection rule panicked; isolated");
                }
            }
        }
        self.metrics.rule_errors = self.metrics.rule_errors.saturating_add(errors);

        let mut accepted = Vec::new();
        for hit in candidates {
            let key = hit.dedup_key(self.config.window_secs);
            if self.seen.contains(&key) {
                self.metrics.hits_deduplicated = self.metrics.hits_deduplicated.saturating_add(1);
                continue;
            }
            if self.seen.len() >= thresholds::MAX_SEEN_DEDUP {
                self.seen.pop_front();
            }
            self.seen.push_back(key);
            accepted.push(hit);
        }
        self.metrics.hits_accepted = self
            .metrics
            .hits_accepted
            .saturating_add(accepted.len() as u64);
        accepted
    }

    /// 当前事件主体的窗口观测，按 `event_time` 升序（同时间按 event_id 稳定）排列。
    /// 只返回 `[event_time - window_secs, event_time]` 内的记录，天然支持乱序事件。
    pub fn observations_for_event(&self, event: &UnifiedEvent) -> Vec<Observation> {
        let Some(key) = SubjectKey::from_event(event) else {
            return Vec::new();
        };
        let Some(window) = self.windows.get(&key) else {
            return Vec::new();
        };
        let mut result: Vec<Observation> = window
            .events
            .iter()
            .filter(|obs| {
                let delta = event.event_time.signed_duration_since(obs.event_time).num_seconds();
                delta >= 0 && delta <= self.config.window_secs as i64
            })
            .cloned()
            .collect();
        result.sort_by(|a, b| {
            a.event_time
                .cmp(&b.event_time)
                .then_with(|| a.event_id.as_bytes().cmp(b.event_id.as_bytes()))
        });
        result
    }

    /// 取主体窗口内某哈希对应的原文样本（用于证据/关联展示，不参与定罪）。
    pub fn resolve(&self, event: &UnifiedEvent, hash: u64) -> Option<&str> {
        let key = SubjectKey::from_event(event)?;
        let window = self.windows.get(&key)?;
        window
            .strings
            .iter()
            .find(|(h, _)| *h == hash)
            .map(|(_, s)| s.as_str())
    }

    /// 有界写入。返回是否已在窗口内记录该事件。
    fn observe(&mut self, event: &UnifiedEvent) -> bool {
        let Some(key) = SubjectKey::from_event(event) else {
            return false; // 进程归因失败：不进入主体窗口，避免把缺失归因当证据
        };
        if !is_attributable(event) || !is_field_complete(event) {
            return false;
        }
        let Some((observation, strings)) = build_observation(event) else {
            return false;
        };

        self.seq = self.seq.saturating_add(1);
        let capacity = self.config.window_events;

        if let Some(window) = self.windows.get_mut(&key) {
            // 同一 event_id 重复投递视为同一事实，不重复入窗（幂等）。
            if window.events.iter().any(|o| o.event_id == event.event_id) {
                return false;
            }
            window.seq = self.seq;
            if window.events.len() >= capacity {
                window.events.pop_front();
                self.metrics.observations_dropped = self.metrics.observations_dropped.saturating_add(1);
            }
            window.events.push_back(observation);
            store_strings(window, strings);
        } else {
            if self.windows.len() >= self.config.max_subjects {
                let victim = self.windows.iter().min_by_key(|(_, w)| w.seq).map(|(k, _)| *k);
                if let Some(victim) = victim {
                    self.windows.remove(&victim);
                    self.metrics.subjects_evicted = self.metrics.subjects_evicted.saturating_add(1);
                }
            }
            let mut window = SubjectWindow::new(capacity);
            window.seq = self.seq;
            window.events.push_back(observation);
            store_strings(&mut window, strings);
            self.windows.insert(key, window);
        }
        self.metrics.events_observed = self.metrics.events_observed.saturating_add(1);
        true
    }
}

fn store_strings(window: &mut SubjectWindow, strings: Vec<(u64, String)>) {
    for (hash, text) in strings {
        if window.strings.iter().any(|(h, _)| *h == hash) {
            continue;
        }
        if window.strings.len() >= thresholds::MAX_STORED_STRINGS_PER_SUBJECT {
            window.strings.remove(0);
        }
        window.strings.push((hash, text));
    }
}

/// 读取 payload 中的 `completeness` 与 `collector.attribution`。
fn payload_meta(event: &UnifiedEvent) -> (Vec<String>, Option<String>) {
    let completeness = event
        .payload
        .get("completeness")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let attribution = event
        .payload
        .get("collector")
        .and_then(|v| v.get("attribution"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    (completeness, attribution)
}

/// 进程归因失败（`unmatched`/`mismatch` 或 completeness 标记）不得作为恶意证据，直接跳过。
fn is_attributable(event: &UnifiedEvent) -> bool {
    let (completeness, attribution) = payload_meta(event);
    if completeness.iter().any(|s| s == "process_instance") {
        return false;
    }
    !matches!(
        attribution.as_deref(),
        Some("unmatched") | Some("mismatch")
    )
}

/// 规则必需字段缺失时跳过该事件，绝不把缺失推断为恶意。
/// 注意：这里只检查"任何规则都必需"的字段；各规则自己再检查专项字段。
fn is_field_complete(event: &UnifiedEvent) -> bool {
    match event.event_type {
        EventType::Network => {
            let Ok(payload) = serde_json::from_value::<NetworkPayload>(event.payload.clone()) else {
                return false;
            };
            !payload.remote_addr.is_empty()
                && payload.remote_port != 0
                && !payload.completeness.iter().any(|s| {
                    s == "remote_addr" || s == "remote_port" || s == "process_instance"
                })
        }
        EventType::Dns => {
            let Ok(payload) = serde_json::from_value::<DnsPayload>(event.payload.clone()) else {
                return false;
            };
            !payload.query_name.is_empty()
                && !payload.completeness.iter().any(|s| {
                    s == "query_name" || s == "query_status" || s == "process_instance"
                })
        }
        _ => false,
    }
}

fn hash_bytes(text: &str) -> u64 {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    let digest = hasher.finalize();
    u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

fn normalize_domain(text: &str) -> String {
    text.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn normalize_ip(text: &str) -> String {
    text.trim().to_string()
}

fn clipped(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(thresholds::MAX_STORED_STRING_BYTES));
    for (index, ch) in text.chars().enumerate() {
        if index >= thresholds::MAX_STORED_STRING_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

fn build_observation(event: &UnifiedEvent) -> Option<(Observation, Vec<(u64, String)>)> {
    let mut strings = Vec::new();
    let observation = match event.event_type {
        EventType::Network => {
            let payload = serde_json::from_value::<NetworkPayload>(event.payload.clone()).ok()?;
            let ip = normalize_ip(&payload.remote_addr);
            let hash = hash_bytes(&ip);
            strings.push((hash, clipped(&ip)));
            Observation {
                event_id: event.event_id,
                event_time: event.event_time,
                kind: ObservationKind::Network,
                value_hash: hash,
                aux_hash: 0,
                aux_hash2: 0,
                status: 0,
                remote_port: payload.remote_port,
            }
        }
        EventType::Dns => {
            let payload = serde_json::from_value::<DnsPayload>(event.payload.clone()).ok()?;
            let domain = normalize_domain(&payload.query_name);
            let hash = hash_bytes(&domain);
            strings.push((hash, clipped(&domain)));
            let mut aux_hash = 0;
            let mut aux_hash2 = 0;
            for (index, ip) in payload.answer_ips.iter().take(2).enumerate() {
                let normalized = normalize_ip(ip);
                let ip_hash = hash_bytes(&normalized);
                strings.push((ip_hash, clipped(&normalized)));
                if index == 0 {
                    aux_hash = ip_hash;
                } else {
                    aux_hash2 = ip_hash;
                }
            }
            Observation {
                event_id: event.event_id,
                event_time: event.event_time,
                kind: ObservationKind::Dns,
                value_hash: hash,
                aux_hash,
                aux_hash2,
                status: dns_status(&payload.query_status),
                remote_port: 0,
            }
        }
        _ => return None,
    };
    Some((observation, strings))
}

fn dns_status(status: &str) -> u8 {
    match status {
        "success" => Thresholds::DNS_STATUS_SUCCESS,
        "no_records" => Thresholds::DNS_STATUS_NO_RECORDS,
        "failure" => Thresholds::DNS_STATUS_FAILURE,
        "timeout" => Thresholds::DNS_STATUS_TIMEOUT,
        _ => Thresholds::DNS_STATUS_UNKNOWN,
    }
}
