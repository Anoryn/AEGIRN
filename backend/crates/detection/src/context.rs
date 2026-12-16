//! 有界检测上下文：每主体固定容量环形窗口 + 主体数上限 + 规则隔离执行。

use std::collections::{HashMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::json;
use aegirn_app_common::{CorrelationId, DeviceId, InstanceId};
use aegirn_event_model::{
    DnsPayload, EventType, NetworkPayload, ProcessAction, ProcessPayload, UnifiedEvent,
};
use uuid::Uuid;

use crate::model::{
    ConnectionExclusion, DetectionRule, DetectorConfig, EndpointExclusion, EndpointSide,
    NetworkExclusionPolicy, RuleHit, RuleMeta,
};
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
    Process,
}

/// 进程行为观测类别。父子关系在 Start 事件且具备父实例时单独追加一条。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ProcessObservationKind {
    Start,
    Exit,
    ParentChild,
}

/// 统一进程行为观测。身份只用 `InstanceId`，PID 不作为标识；
/// 所有字段来自事件外层可信关联或采集器已取得的字段，缺失字段存 None，绝不推断恶意。
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessObservation {
    pub event_id: Uuid,
    pub event_time: DateTime<Utc>,
    pub kind: ProcessObservationKind,
    pub instance_id: InstanceId,
    pub parent_instance_id: Option<InstanceId>,
    pub correlation_id: Option<CorrelationId>,
    /// 已采集到的可执行文件绝对路径（截断保存）；缺失为 None。
    pub image_path: Option<String>,
    /// 路径哈希，供后续有界关联使用。
    pub path_hash: u64,
    /// 退出码是否为非零（仅 Exit 且退出码存在时 Some）；缺失绝不视为异常。
    pub abnormal_exit: Option<bool>,
}

/// 父实例下的子活动记录（启动/退出），供父维度统计规则使用；全量有界。
#[derive(Debug, Clone, PartialEq)]
pub struct ChildActivity {
    pub child_instance: InstanceId,
    pub event_id: Uuid,
    pub kind: ProcessObservationKind,
    /// 仅 Exit 且退出码存在时为 Some；缺失退出码不参与异常统计。
    pub abnormal_exit: Option<bool>,
    pub event_time: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SubjectKey {
    device: DeviceId,
    instance: InstanceId,
}

/// 连接关闭跟踪键：设备 + 五元组。用于防止关闭后复用同一五元组的新连接
/// 被旧的连接实例排除误伤。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ClosedConnKey {
    device: DeviceId,
    protocol: String,
    local_addr: String,
    local_port: u16,
    remote_addr: String,
    remote_port: u16,
}

/// 排除命中记录：只携带归因所需的最小信息，供指标与影子模式标记使用。
#[derive(Debug, Clone, PartialEq)]
struct ExclusionMatch {
    /// `direction` / `endpoint` / `connection`。
    kind: &'static str,
    id: String,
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
    /// 进程行为观测（与 events 同容量上限，独立有界，不影响 Network/DNS 规则）。
    process_events: VecDeque<ProcessObservation>,
    /// (哈希, 原文截断) 的有界样本，供证据与 query_then_connect 关联展示。
    strings: Vec<(u64, String)>,
}

impl SubjectWindow {
    fn new(capacity: usize) -> Self {
        Self {
            seq: 0,
            events: VecDeque::with_capacity(capacity),
            process_events: VecDeque::with_capacity(capacity),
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
    /// R5-6：被排除策略抑制的网络事件数（影子模式不计入）。
    pub network_events_excluded: u64,
    /// R5-6：影子模式下被标记但未抑制的命中条数。
    pub network_shadow_marked: u64,
}

/// 有界状态 + 规则执行器。
pub struct DetectionContext {
    config: DetectorConfig,
    rules: Vec<Box<dyn DetectionRule>>,
    /// R5-6：网络告警排除策略（配置化；默认为空，不做任何排除）。
    exclusion_policy: NetworkExclusionPolicy,
    /// R5-6：五元组最近一次关闭时间，有界（见 `NET_CLOSED_CONN_TRACK_MAX`）。
    closed_conns: HashMap<ClosedConnKey, (u64, DateTime<Utc>)>,
    windows: HashMap<SubjectKey, SubjectWindow>,
    /// 父实例 -> (最近活动序号, 有界子活动)。供父维度统计规则使用。
    parent_children: HashMap<InstanceId, (u64, VecDeque<ChildActivity>)>,
    /// 实例 -> (最近序号, 最近一次 Start 观测)，供父子路径组合规则使用。
    instance_starts: HashMap<InstanceId, (u64, ProcessObservation)>,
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
            exclusion_policy: NetworkExclusionPolicy::default(),
            closed_conns: HashMap::new(),
            windows: HashMap::new(),
            parent_children: HashMap::new(),
            instance_starts: HashMap::new(),
            seq: 0,
            seen: VecDeque::with_capacity(thresholds::MAX_SEEN_DEDUP.min(64)),
            metrics: DetectorMetrics::default(),
        }
    }

    pub fn config(&self) -> &DetectorConfig {
        &self.config
    }

    /// 设置网络告警排除策略（R5-6）。策略先经 `sanitized` 收敛到有界配置。
    pub fn set_network_exclusion_policy(&mut self, policy: NetworkExclusionPolicy) {
        self.exclusion_policy = policy.sanitized();
    }

    pub fn exclusion_policy(&self) -> &NetworkExclusionPolicy {
        &self.exclusion_policy
    }

    pub fn rule_metas(&self) -> Vec<RuleMeta> {
        self.rules.iter().map(|r| r.meta().clone()).collect()
    }

    pub fn metrics(&self) -> DetectorMetrics {
        let mut metrics = self.metrics;
        metrics.subjects_tracked = self.windows.len();
        metrics
    }

    /// 估算当前保留状态占用的结构体 + 堆缓冲字节数，覆盖**所有**主体窗口、
    /// 父子/实例索引与去重环（用于全局上限测试，而非单个容器有界）。
    /// 不含规则实现持有的临时分配与分配器元数据。
    pub fn retained_bytes(&self) -> usize {
        let mut bytes = 0usize;
        bytes += self.windows.capacity()
            * (std::mem::size_of::<SubjectKey>() + std::mem::size_of::<SubjectWindow>() + 1);
        for window in self.windows.values() {
            bytes += window.events.capacity() * std::mem::size_of::<Observation>();
            bytes += window.process_events.capacity() * std::mem::size_of::<ProcessObservation>();
            for observation in &window.process_events {
                bytes += observation.image_path.as_ref().map_or(0, |s| s.capacity());
            }
            bytes += window.strings.capacity() * std::mem::size_of::<(u64, String)>();
            for (_, text) in &window.strings {
                bytes += text.capacity();
            }
        }
        bytes += self.parent_children.capacity()
            * (std::mem::size_of::<InstanceId>()
                + std::mem::size_of::<(u64, VecDeque<ChildActivity>)>()
                + 1);
        for (_, (_, activities)) in &self.parent_children {
            bytes += activities.capacity() * std::mem::size_of::<ChildActivity>();
        }
        bytes += self.instance_starts.capacity()
            * (std::mem::size_of::<InstanceId>()
                + std::mem::size_of::<(u64, ProcessObservation)>()
                + 1);
        for (_, (_, observation)) in &self.instance_starts {
            bytes += observation.image_path.as_ref().map_or(0, |s| s.capacity());
        }
        bytes += self.closed_conns.capacity()
            * (std::mem::size_of::<ClosedConnKey>()
                + std::mem::size_of::<(u64, DateTime<Utc>)>()
                + 1);
        for (key, _) in &self.closed_conns {
            bytes += key.protocol.capacity() + key.local_addr.capacity() + key.remote_addr.capacity();
        }
        bytes += self.seen.capacity() * std::mem::size_of::<String>();
        for key in &self.seen {
            bytes += key.capacity();
        }
        bytes
    }

    /// 观测当前事件（若有界条件不满足则跳过），随后执行适用规则并去重。
    /// 顺序无关：窗口按 `event_time` 排序后交给规则评估。
    ///
    /// R5-6：网络事件先过配置化排除策略——
    /// - 抑制模式：跳过规则评估并计数（事件仍入窗，保留关联上下文）；
    /// - 影子模式：不抑制，命中规则的证据追加 `exclusion_shadow` 标记并计数，
    ///   证据中保留进程、目的地址、端口、方向等完整检测上下文。
    pub fn observe_and_evaluate(&mut self, event: &UnifiedEvent) -> Vec<RuleHit> {
        if !self.observe(event) {
            return Vec::new();
        }
        self.record_connection_close(event);

        let mut shadow_exclusion = None;
        if event.event_type == EventType::Network && !self.exclusion_policy.is_empty() {
            if let Some(matched) = self.match_network_exclusion(event) {
                if self.exclusion_policy.shadow_only {
                    shadow_exclusion = Some(matched);
                } else {
                    self.metrics.network_events_excluded =
                        self.metrics.network_events_excluded.saturating_add(1);
                    return Vec::new();
                }
            }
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

        // 影子模式：只标记不抑制，计数并保留完整检测上下文到告警证据。
        if let Some(matched) = shadow_exclusion {
            for hit in &mut candidates {
                annotate_exclusion_shadow(hit, event, &matched);
            }
            self.metrics.network_shadow_marked = self
                .metrics
                .network_shadow_marked
                .saturating_add(candidates.len() as u64);
        }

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
                let delta = event
                    .event_time
                    .signed_duration_since(obs.event_time)
                    .num_seconds();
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

    /// 当前主体窗口内的进程行为观测（含 Start/Exit/ParentChild），按时间与事件序稳定。
    /// 只返回 `[event_time - window_secs, event_time]` 内的记录。
    pub fn process_observations_for_event(&self, event: &UnifiedEvent) -> Vec<ProcessObservation> {
        let Some(key) = SubjectKey::from_event(event) else {
            return Vec::new();
        };
        let Some(window) = self.windows.get(&key) else {
            return Vec::new();
        };
        let mut result: Vec<ProcessObservation> = window
            .process_events
            .iter()
            .filter(|obs| {
                let delta = event
                    .event_time
                    .signed_duration_since(obs.event_time)
                    .num_seconds();
                delta >= 0 && delta <= self.config.window_secs as i64
            })
            .cloned()
            .collect();
        result.sort_by(|a, b| {
            a.event_time
                .cmp(&b.event_time)
                .then_with(|| a.event_id.as_bytes().cmp(b.event_id.as_bytes()))
                .then_with(|| (a.kind as u8).cmp(&(b.kind as u8)))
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

    // ---- R5-6：网络告警排除 ----

    /// 记录连接关闭事件（`state == "closed"`），供连接实例排除识别五元组复用。
    /// 有界：超过 `NET_CLOSED_CONN_TRACK_MAX` 淘汰最旧记录。
    fn record_connection_close(&mut self, event: &UnifiedEvent) {
        if event.event_type != EventType::Network {
            return;
        }
        let Ok(payload) = serde_json::from_value::<NetworkPayload>(event.payload.clone()) else {
            return;
        };
        if payload.state != "closed" || payload.local_addr.is_empty() || payload.remote_addr.is_empty() {
            return;
        }
        let key = ClosedConnKey {
            device: event.device_id,
            protocol: payload.protocol.to_ascii_lowercase(),
            local_addr: payload.local_addr.clone(),
            local_port: payload.local_port,
            remote_addr: payload.remote_addr.clone(),
            remote_port: payload.remote_port,
        };
        self.seq = self.seq.saturating_add(1);
        let seq = self.seq;
        let entry = self.closed_conns.entry(key).or_insert((seq, event.event_time));
        entry.0 = seq;
        if event.event_time > entry.1 {
            entry.1 = event.event_time;
        }
        if self.closed_conns.len() > Thresholds::NET_CLOSED_CONN_TRACK_MAX {
            if let Some(victim) = self
                .closed_conns
                .iter()
                .min_by_key(|(_, (order, _))| *order)
                .map(|(key, _)| key.clone())
            {
                self.closed_conns.remove(&victim);
            }
        }
    }

    /// 该五元组最近一次关闭时间（若有）。
    fn last_close_time(&self, event: &UnifiedEvent, payload: &NetworkPayload) -> Option<DateTime<Utc>> {
        let key = ClosedConnKey {
            device: event.device_id,
            protocol: payload.protocol.to_ascii_lowercase(),
            local_addr: payload.local_addr.clone(),
            local_port: payload.local_port,
            remote_addr: payload.remote_addr.clone(),
            remote_port: payload.remote_port,
        };
        self.closed_conns.get(&key).map(|(_, time)| *time)
    }

    /// 网络事件排除匹配：方向 → 端点 → 连接实例，按配置顺序取首个命中。
    fn match_network_exclusion(&self, event: &UnifiedEvent) -> Option<ExclusionMatch> {
        let policy = &self.exclusion_policy;
        let payload = serde_json::from_value::<NetworkPayload>(event.payload.clone()).ok()?;
        let direction = crate::model::DirectionClass::parse(&payload.direction);
        for entry in &policy.directions {
            if entry.direction == direction {
                return Some(ExclusionMatch {
                    kind: "direction",
                    id: entry.id.clone().unwrap_or_default(),
                });
            }
        }
        for entry in &policy.endpoints {
            if endpoint_entry_matches(entry, direction, &payload) {
                return Some(ExclusionMatch {
                    kind: "endpoint",
                    id: entry.id.clone().unwrap_or_default(),
                });
            }
        }
        for entry in &policy.connections {
            if self.connection_entry_matches(entry, event, &payload) {
                return Some(ExclusionMatch {
                    kind: "connection",
                    id: entry.id.clone().unwrap_or_default(),
                });
            }
        }
        None
    }

    /// 连接实例条目匹配：
    /// - `Some` 字段必须与事件精确一致（五元组 / conn_id / PID）；
    /// - 仅在 `[valid_from, valid_from + window_secs]` 时间窗内生效；
    /// - 同五元组在关闭事件之后出现的新连接（端口复用 / PID 复用后重连）
    ///   不再命中旧排除（关闭事件本身不受此约束）。
    fn connection_entry_matches(
        &self,
        entry: &ConnectionExclusion,
        event: &UnifiedEvent,
        payload: &NetworkPayload,
    ) -> bool {
        if let Some(protocol) = &entry.protocol {
            if !protocol.eq_ignore_ascii_case(&payload.protocol) {
                return false;
            }
        }
        if let Some(net) = &entry.local_addr {
            if !net.contains(&payload.local_addr) {
                return false;
            }
        }
        if let Some(port) = entry.local_port {
            if port != payload.local_port {
                return false;
            }
        }
        if let Some(net) = &entry.remote_addr {
            if !net.contains(&payload.remote_addr) {
                return false;
            }
        }
        if let Some(port) = entry.remote_port {
            if port != payload.remote_port {
                return false;
            }
        }
        if let Some(expected) = &entry.conn_id {
            let actual = payload
                .collector
                .as_ref()
                .and_then(|c| c.conn_id.as_deref());
            match actual {
                Some(conn_id) if conn_id == expected => {}
                _ => return false,
            }
        }
        if let Some(pid) = entry.pid {
            if payload.pid != Some(pid) {
                return false;
            }
        }
        let window_end =
            entry.valid_from + chrono::Duration::seconds(entry.window_secs as i64);
        if event.event_time < entry.valid_from || event.event_time > window_end {
            return false;
        }
        if payload.state != "closed" {
            if let Some(close_time) = self.last_close_time(event, payload) {
                if event.event_time > close_time {
                    return false;
                }
            }
        }
        true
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
        let process_obs = build_process_observations(event);
        let mut added: Vec<ProcessObservation> = Vec::new();

        if let Some(window) = self.windows.get_mut(&key) {
            // 同一 event_id 重复投递视为同一事实，不重复入窗（幂等）。
            if window.events.iter().any(|o| o.event_id == event.event_id) {
                return false;
            }
            window.seq = self.seq;
            if window.events.len() >= capacity {
                window.events.pop_front();
                self.metrics.observations_dropped =
                    self.metrics.observations_dropped.saturating_add(1);
            }
            window.events.push_back(observation);
            store_strings(window, strings);
            store_process_observations(
                &mut window.process_events,
                process_obs.as_deref(),
                capacity,
                &mut self.metrics.observations_dropped,
                &mut added,
            );
        } else {
            if self.windows.len() >= self.config.max_subjects {
                let victim = self
                    .windows
                    .iter()
                    .min_by_key(|(_, w)| w.seq)
                    .map(|(k, _)| *k);
                if let Some(victim) = victim {
                    self.windows.remove(&victim);
                    self.metrics.subjects_evicted = self.metrics.subjects_evicted.saturating_add(1);
                }
            }
            let mut window = SubjectWindow::new(capacity);
            window.seq = self.seq;
            window.events.push_back(observation);
            store_strings(&mut window, strings);
            store_process_observations(
                &mut window.process_events,
                process_obs.as_deref(),
                capacity,
                &mut self.metrics.observations_dropped,
                &mut added,
            );
            self.windows.insert(key, window);
        }
        for observation in &added {
            self.index_process_activity(observation);
        }
        self.metrics.events_observed = self.metrics.events_observed.saturating_add(1);
        true
    }

    /// 维护父/实例维度的有界索引：子活动按父聚合，Start 观测按实例保留最近一条。
    fn index_process_activity(&mut self, observation: &ProcessObservation) {
        let seq = self.seq;
        if observation.kind == ProcessObservationKind::Start {
            if self.instance_starts.len() >= Thresholds::PROC_MAX_INDEXED_PARENTS
                && !self.instance_starts.contains_key(&observation.instance_id)
            {
                if let Some(victim) = self
                    .instance_starts
                    .iter()
                    .min_by_key(|(_, (order, _))| *order)
                    .map(|(key, _)| *key)
                {
                    self.instance_starts.remove(&victim);
                }
            }
            self.instance_starts
                .insert(observation.instance_id, (seq, observation.clone()));
        }
        let Some(parent) = observation.parent_instance_id else {
            return;
        };
        if self.parent_children.len() >= Thresholds::PROC_MAX_INDEXED_PARENTS
            && !self.parent_children.contains_key(&parent)
        {
            if let Some(victim) = self
                .parent_children
                .iter()
                .min_by_key(|(_, (order, _))| *order)
                .map(|(key, _)| *key)
            {
                self.parent_children.remove(&victim);
            }
        }
        let entry = self
            .parent_children
            .entry(parent)
            .or_insert_with(|| (seq, VecDeque::new()));
        entry.0 = seq;
        if entry
            .1
            .iter()
            .any(|a| a.event_id == observation.event_id && a.kind == observation.kind)
        {
            return;
        }
        if entry.1.len() >= Thresholds::PROC_MAX_CHILDREN_PER_PARENT {
            entry.1.pop_front();
        }
        entry.1.push_back(ChildActivity {
            child_instance: observation.instance_id,
            event_id: observation.event_id,
            kind: observation.kind,
            abnormal_exit: observation.abnormal_exit,
            event_time: observation.event_time,
        });
    }

    /// 父实例在窗口内的子活动（启动/退出）。
    pub fn child_activities(
        &self,
        parent: InstanceId,
        at: DateTime<Utc>,
        window_secs: u64,
    ) -> Vec<ChildActivity> {
        let Some((_, activities)) = self.parent_children.get(&parent) else {
            return Vec::new();
        };
        activities
            .iter()
            .filter(|activity| {
                let delta = at.signed_duration_since(activity.event_time).num_seconds();
                delta >= 0 && delta <= window_secs as i64
            })
            .cloned()
            .collect()
    }

    /// 指定实例在窗口内的最近一次 Start 观测（含已退出实例；窗口过期则不返回）。
    pub fn process_start_for_instance(
        &self,
        instance: InstanceId,
        at: DateTime<Utc>,
        window_secs: u64,
    ) -> Option<ProcessObservation> {
        let (_, observation) = self.instance_starts.get(&instance)?;
        let delta = at
            .signed_duration_since(observation.event_time)
            .num_seconds();
        (delta >= 0 && delta <= window_secs as i64).then(|| observation.clone())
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
    !matches!(attribution.as_deref(), Some("unmatched") | Some("mismatch"))
}

/// 规则必需字段缺失时跳过该事件，绝不把缺失推断为恶意。
/// 注意：这里只检查"任何规则都必需"的字段；各规则自己再检查专项字段。
fn is_field_complete(event: &UnifiedEvent) -> bool {
    match event.event_type {
        EventType::Network => {
            let Ok(payload) = serde_json::from_value::<NetworkPayload>(event.payload.clone())
            else {
                return false;
            };
            !payload.remote_addr.is_empty()
                && payload.remote_port != 0
                && !payload
                    .completeness
                    .iter()
                    .any(|s| s == "remote_addr" || s == "remote_port" || s == "process_instance")
        }
        EventType::Dns => {
            let Ok(payload) = serde_json::from_value::<DnsPayload>(event.payload.clone()) else {
                return false;
            };
            !payload.query_name.is_empty()
                && !payload
                    .completeness
                    .iter()
                    .any(|s| s == "query_name" || s == "query_status" || s == "process_instance")
        }
        EventType::Process => {
            // 只需可解析且带有效 action；路径/SID 等缺失不算恶意证据。
            serde_json::from_value::<ProcessPayload>(event.payload.clone()).is_ok()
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

/// 按 UTF-8 **字节**上限截断（不切断多字节字符），保证每条缓存字符串的
/// 实际字节数不超过 `MAX_STORED_STRING_BYTES`（而非按字符数放大 4 倍）。
fn clipped(text: &str) -> String {
    let max_bytes = thresholds::MAX_STORED_STRING_BYTES;
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

/// 构造进程行为观测：Start/Exit 各一条；Start 且有父实例时追加 ParentChild 一条。
/// 身份全部来自事件外层可信字段，缺失字段一律留空，不作为恶意证据。
fn build_process_observations(event: &UnifiedEvent) -> Option<Vec<ProcessObservation>> {
    let payload = serde_json::from_value::<ProcessPayload>(event.payload.clone()).ok()?;
    let instance_id = event.process_instance_id?;
    let path = payload.image_path.trim();
    let path_hash = hash_bytes(path);
    let image_path = (!path.is_empty()).then(|| clipped(path));
    let base = || ProcessObservation {
        event_id: event.event_id,
        event_time: event.event_time,
        kind: match payload.action {
            ProcessAction::Start => ProcessObservationKind::Start,
            ProcessAction::Exit => ProcessObservationKind::Exit,
        },
        instance_id,
        parent_instance_id: event.parent_instance_id,
        correlation_id: event.correlation_id,
        image_path: image_path.clone(),
        path_hash,
        abnormal_exit: match payload.action {
            ProcessAction::Exit => payload.exit_status.map(|code| code != 0),
            ProcessAction::Start => None,
        },
    };
    let mut observations = vec![base()];
    if matches!(payload.action, ProcessAction::Start) && event.parent_instance_id.is_some() {
        let mut relation = base();
        relation.kind = ProcessObservationKind::ParentChild;
        observations.push(relation);
    }
    Some(observations)
}

/// 进程观测与通用窗口同容量、同幂等口径（event_id + kind）。
fn store_process_observations(
    events: &mut VecDeque<ProcessObservation>,
    observations: Option<&[ProcessObservation]>,
    capacity: usize,
    dropped: &mut u64,
    added: &mut Vec<ProcessObservation>,
) {
    let Some(observations) = observations else {
        return;
    };
    for observation in observations {
        if events.iter().any(|existing| {
            existing.event_id == observation.event_id && existing.kind == observation.kind
        }) {
            continue;
        }
        if events.len() >= capacity {
            events.pop_front();
            *dropped += 1;
        }
        events.push_back(observation.clone());
        added.push(observation.clone());
    }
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
        EventType::Process => {
            let payload = serde_json::from_value::<ProcessPayload>(event.payload.clone()).ok()?;
            let path = payload.image_path.trim();
            let hash = hash_bytes(path);
            if !path.is_empty() {
                strings.push((hash, clipped(path)));
            }
            Observation {
                event_id: event.event_id,
                event_time: event.event_time,
                kind: ObservationKind::Process,
                value_hash: hash,
                aux_hash: 0,
                aux_hash2: 0,
                status: match payload.action {
                    ProcessAction::Start => 1,
                    ProcessAction::Exit => 2,
                },
                remote_port: 0,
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

/// 端点排除条目匹配：
/// - `side` 指定匹配本地 / 远程端点（`Any` 表示任一端点命中即算）；
/// - `addr`（精确 IP 或 CIDR）与 `port`（精确或范围）均为可选，`Some` 才参与匹配；
/// - `direction` 可选，对事件归一化方向进一步收敛。
/// 本地与远程端点分开判定，绝不把远程地址误判成本地端点。
fn endpoint_entry_matches(
    entry: &EndpointExclusion,
    direction: crate::model::DirectionClass,
    payload: &NetworkPayload,
) -> bool {
    let endpoint_hit = |addr: &str, port: u16| -> bool {
        entry
            .addr
            .as_ref()
            .map_or(true, |net| net.contains(addr))
            && entry.port.map_or(true, |matcher| matcher.contains(port))
    };
    let side_hit = match entry.side {
        EndpointSide::Local => endpoint_hit(&payload.local_addr, payload.local_port),
        EndpointSide::Remote => endpoint_hit(&payload.remote_addr, payload.remote_port),
        EndpointSide::Any => {
            endpoint_hit(&payload.local_addr, payload.local_port)
                || endpoint_hit(&payload.remote_addr, payload.remote_port)
        }
    };
    side_hit && entry.direction.map_or(true, |allowed| allowed == direction)
}

/// 影子模式标记：在命中证据中追加 `exclusion_shadow`，保留进程、目的地址、端口、
/// 方向、连接实例等完整检测上下文，便于人工研判与下游审计；不改变命中本身。
fn annotate_exclusion_shadow(hit: &mut RuleHit, event: &UnifiedEvent, matched: &ExclusionMatch) {
    let Ok(payload) = serde_json::from_value::<NetworkPayload>(event.payload.clone()) else {
        return;
    };
    let Some(obj) = hit.evidence.as_object_mut() else {
        return;
    };
    obj.insert(
        "exclusion_shadow".to_string(),
        json!({
            "shadow": true,
            "kind": matched.kind,
            "id": matched.id,
            "process_instance_id": event.process_instance_id.map(|i| i.to_string()),
            "protocol": payload.protocol,
            "direction": payload.direction,
            "local_addr": payload.local_addr,
            "local_port": payload.local_port,
            "remote_addr": payload.remote_addr,
            "remote_port": payload.remote_port,
            "state": payload.state,
            "pid": payload.pid,
            "conn_id": payload.collector.as_ref().and_then(|c| c.conn_id.clone()),
        }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;
    use serde_json::json;

    fn base() -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap()
    }

    fn net_event(
        device: DeviceId,
        instance: InstanceId,
        at: DateTime<Utc>,
        remote: &str,
    ) -> UnifiedEvent {
        let mut event = UnifiedEvent::new(
            device,
            EventType::Network,
            at,
            "f5-test",
            aegirn_event_model::Severity::Info,
            json!({
                "protocol": "tcp",
                "local_addr": "10.0.0.1",
                "local_port": 51000,
                "remote_addr": remote,
                "remote_port": 443,
                "direction": "outbound",
                "bytes_sent": 1,
                "bytes_recv": 2,
                "state": "connect",
                "completeness": []
            }),
        );
        event.process_instance_id = Some(instance);
        event
    }

    fn dns_event(
        device: DeviceId,
        instance: InstanceId,
        at: DateTime<Utc>,
        query: &str,
        answers: &[String],
    ) -> UnifiedEvent {
        let mut event = UnifiedEvent::new(
            device,
            EventType::Dns,
            at,
            "f5-test",
            aegirn_event_model::Severity::Info,
            json!({
                "query_name": query,
                "query_type": "A",
                "answer_ips": answers,
                "response_code": 0,
                "duration_ms": 1,
                "query_status": "success",
                "completeness": []
            }),
        );
        event.process_instance_id = Some(instance);
        event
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
        let mut event = UnifiedEvent::new(
            device,
            EventType::Process,
            at,
            "f5-test",
            aegirn_event_model::Severity::Info,
            json!({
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
                "process_name": "f5.exe",
                "user_sid": null,
                "session_id": null,
                "exit_status": exit_status,
                "completeness": []
            }),
        );
        event.process_instance_id = Some(instance);
        event.parent_instance_id = parent;
        event
    }

    /// F5：全局（多主体 × 多容器）内存/状态上限 + 多字节字符串按字节截断，
    /// 持续超量输入后 retained_bytes 不随运行时间线性增长。
    #[test]
    fn f5_global_state_bounded_and_strings_clipped_by_bytes() {
        let cfg = DetectorConfig {
            max_subjects: 8,
            window_events: 16,
            window_secs: 600,
            max_rules_per_event: 1,
        };
        let mut ctx = DetectionContext::with_rules(cfg, Vec::new());
        let device = DeviceId::new();
        let big = "路".repeat(1024); // 3072 字节，远超 96 字节上限

        for subject in 0..48usize {
            let instance = InstanceId::new();
            for step in 0..24i64 {
                let at = base() + TimeDelta::seconds(step + subject as i64 * 30);
                match step % 4 {
                    0 => {
                        let remote = format!("{big}-{subject}-{step}");
                        ctx.observe_and_evaluate(&net_event(device, instance, at, &remote));
                    }
                    1 => {
                        let domain = format!("{big}-{subject}-{step}.example");
                        let answers = vec![format!("{big}a"), format!("{big}b")];
                        ctx.observe_and_evaluate(&dns_event(
                            device, instance, at, &domain, &answers,
                        ));
                    }
                    2 => {
                        let path = format!("C:\\{big}\\{subject}-{step}.exe");
                        ctx.observe_and_evaluate(&process_event(
                            device,
                            instance,
                            None,
                            ProcessAction::Start,
                            at,
                            &path,
                            None,
                        ));
                    }
                    _ => {
                        let path = format!("C:\\{big}\\{subject}-{step}.exe");
                        ctx.observe_and_evaluate(&process_event(
                            device,
                            instance,
                            None,
                            ProcessAction::Exit,
                            at,
                            &path,
                            Some(1),
                        ));
                    }
                }
            }
        }

        let metrics = ctx.metrics();
        assert!(metrics.subjects_tracked <= 8, "global subjects cap");
        assert!(metrics.subjects_evicted >= 40, "old subjects must be evicted");
        assert!(metrics.observations_dropped > 0);

        assert_eq!(ctx.windows.len(), 8);
        for window in ctx.windows.values() {
            assert!(window.events.len() <= 16);
            assert!(window.process_events.len() <= 16);
            assert!(window.strings.len() <= thresholds::MAX_STORED_STRINGS_PER_SUBJECT);
            for (_, text) in &window.strings {
                assert!(
                    text.len() <= thresholds::MAX_STORED_STRING_BYTES,
                    "stored string must be clipped by bytes, got {} bytes",
                    text.len()
                );
                assert!(text.capacity() <= thresholds::MAX_STORED_STRING_BYTES);
            }
            for observation in &window.process_events {
                if let Some(path) = &observation.image_path {
                    assert!(path.len() <= thresholds::MAX_STORED_STRING_BYTES);
                }
            }
        }
        assert!(ctx.parent_children.len() <= Thresholds::PROC_MAX_INDEXED_PARENTS);
        assert!(ctx.instance_starts.len() <= Thresholds::PROC_MAX_INDEXED_PARENTS);
        for (_, (_, activities)) in &ctx.parent_children {
            assert!(activities.len() <= Thresholds::PROC_MAX_CHILDREN_PER_PARENT);
        }
        assert!(ctx.seen.len() <= thresholds::MAX_SEEN_DEDUP);

        let limit = 2 * 1024 * 1024;
        let saturated = ctx.retained_bytes();
        assert!(saturated <= limit, "global retained bytes {saturated} > {limit}");

        // 继续压入固定规模新主体，验证淘汰后全局占用不线性增长。
        for subject in 48..96usize {
            let instance = InstanceId::new();
            for step in 0..12i64 {
                let at = base() + TimeDelta::seconds(step + subject as i64 * 30);
                let remote = format!("{big}-{subject}-{step}");
                ctx.observe_and_evaluate(&net_event(device, instance, at, &remote));
            }
        }
        assert!(ctx.windows.len() <= 8);
        let after = ctx.retained_bytes();
        assert!(
            after <= limit,
            "retained bytes must stay globally bounded after eviction, got {after}"
        );
        assert!(
            after <= saturated + 256 * 1024,
            "state grew beyond bounded steady-state: {saturated} -> {after}"
        );
    }

    /// F5：PID 复用 + 淘汰 + 异常退出下，每父实例 256 环与全局实例索引仍有界且互不串扰。
    #[test]
    fn f5_pid_reuse_eviction_and_abnormal_exit_rings_are_bounded() {
        let cfg = DetectorConfig {
            max_subjects: 4,
            window_events: 8,
            window_secs: 3600,
            max_rules_per_event: 1,
        };
        let mut ctx = DetectionContext::with_rules(cfg, Vec::new());
        let device = DeviceId::new();
        let path = "C:\\Windows\\System32\\f5.exe";

        let mut parents = Vec::new();
        let mut created_children: HashMap<InstanceId, Vec<InstanceId>> = HashMap::new();
        let mut tick = 0i64;
        for _ in 0..4 {
            let parent = InstanceId::new();
            parents.push(parent);
            ctx.observe_and_evaluate(&process_event(
                device,
                parent,
                None,
                ProcessAction::Start,
                base(),
                path,
                None,
            ));
            let mut children = Vec::new();
            for _ in 0..(Thresholds::PROC_MAX_CHILDREN_PER_PARENT + 40) {
                let child = InstanceId::new();
                children.push(child);
                tick += 1;
                let at = base() + TimeDelta::milliseconds(tick);
                ctx.observe_and_evaluate(&process_event(
                    device,
                    child,
                    Some(parent),
                    ProcessAction::Start,
                    at,
                    path,
                    None,
                ));
                ctx.observe_and_evaluate(&process_event(
                    device,
                    child,
                    Some(parent),
                    ProcessAction::Exit,
                    at,
                    path,
                    Some(1),
                ));
            }
            created_children.insert(parent, children);
        }

        assert!(ctx.windows.len() <= 4);
        assert_eq!(ctx.parent_children.len(), 4, "all parents indexed independently");
        for (_, (_, activities)) in &ctx.parent_children {
            assert!(activities.len() <= Thresholds::PROC_MAX_CHILDREN_PER_PARENT);
        }
        let at = base() + TimeDelta::milliseconds(tick + 10);
        for parent in &parents {
            let activities = ctx.child_activities(*parent, at, Thresholds::PROC_MAX_CHILDREN_PER_PARENT as u64 * 10);
            assert!(activities.len() <= Thresholds::PROC_MAX_CHILDREN_PER_PARENT);
            assert!(!activities.is_empty());
            let known = &created_children[parent];
            for activity in &activities {
                // 同一 PID 被大量复用，但子活动严格按 parent InstanceId 隔离。
                assert!(known.contains(&activity.child_instance));
                match activity.kind {
                    ProcessObservationKind::Exit => {
                        assert_eq!(activity.abnormal_exit, Some(true), "异常退出码必须保留");
                    }
                    _ => assert_eq!(activity.abnormal_exit, None, "非退出不得伪造异常"),
                }
            }
        }

        // 大量 Start 推高实例索引，验证全局 4096 上限与最旧淘汰。
        let mut first_instance = None;
        let mut last_instance = InstanceId::new();
        let start_tick = tick;
        for index in 0..(Thresholds::PROC_MAX_INDEXED_PARENTS + 64) {
            let instance = InstanceId::new();
            if index == 0 {
                first_instance = Some(instance);
            }
            last_instance = instance;
            let at = base() + TimeDelta::milliseconds(start_tick + index as i64);
            ctx.observe_and_evaluate(&process_event(
                device,
                instance,
                None,
                ProcessAction::Start,
                at,
                path,
                None,
            ));
        }
        assert!(ctx.instance_starts.len() <= Thresholds::PROC_MAX_INDEXED_PARENTS);
        assert_eq!(ctx.instance_starts.len(), Thresholds::PROC_MAX_INDEXED_PARENTS);
        let at_end = base() + TimeDelta::milliseconds(start_tick + 5_000);
        assert!(
            ctx.process_start_for_instance(first_instance.unwrap(), at_end, 86_400)
                .is_none(),
            "oldest instance start must be evicted"
        );
        assert!(
            ctx.process_start_for_instance(last_instance, at_end, 86_400)
                .is_some(),
            "latest instance start must remain indexed"
        );
        let limit = 8 * 1024 * 1024;
        assert!(
            ctx.retained_bytes() <= limit,
            "retained bytes exceeded global bound: {}",
            ctx.retained_bytes()
        );
    }

    #[test]
    fn f5_clipped_keeps_utf8_boundary_and_byte_cap() {
        let text = "a".repeat(95) + "路";
        let clipped_text = clipped(&text);
        assert!(clipped_text.len() <= thresholds::MAX_STORED_STRING_BYTES);
        assert!(clipped_text.is_char_boundary(clipped_text.len()));
        assert_eq!(clipped_text, "a".repeat(95));

        let ascii = "b".repeat(200);
        assert_eq!(
            clipped(&ascii).len(),
            thresholds::MAX_STORED_STRING_BYTES
        );
    }
}
