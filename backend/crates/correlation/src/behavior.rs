//! 跨维度行为关联引擎（P2）。
//!
//! 与既有 `attribution` / `lineage` 模块的分工：
//! - 那些模块回答"这条事件属于哪个进程/这条链上有哪些事件"（单一实体回溯）；
//! - 本模块回答"同一个进程实例在有限时间窗内是否连续做了 A → B → C"（行为链识别）。
//!
//! 三条硬规则：
//! 1. **身份优先**：只有携带 `process_instance_id` 的观测才参与关联。缺失身份时宁可
//!    不判（`unattributed` 计数），也不用 PID/时间近似去猜 —— PID 会被复用。
//! 2. **事件时间**：所有窗口判定用事件自带时间，不使用到达顺序；迟到超出容忍窗口的
//!    观测只入库计数、不追溯成链（避免用后来的数据改写历史结论）。
//! 3. **有界**：活跃主体数、单主体观测数、去重集合、单次回溯扫描量全部有上限；
//!    超出即按最旧淘汰并计数，绝不让状态随运行时间线性增长。
//!
//! 置信度语义：`confidence` 是 0..=100 的整数百分比，随证据强度递减；
//! 只有身份 + 时间 + 类型序列三者齐备才可能给出高分，仅"时间相邻"不足以成链。

use std::collections::{HashMap, HashSet, VecDeque};

use chrono::{DateTime, TimeDelta, Utc};
use serde::Serialize;
use uuid::Uuid;

/// 行为关联算法语义版本。规则窗口/匹配条件变化时必须递增。
pub const BEHAVIOR_ALGORITHM_VERSION: &str = "p2.1";

/// 单条观测可持久化到有界状态中的字段上限（按字节截断，UTF-8 安全）。
/// 规则只依赖非空与地址等值，截断不改变判定语义，但封死了超长路径/应答列表
/// 在 `max_subjects * max_observations_per_subject` 放大后的全局内存上界。
const MAX_STORED_PATH_BYTES: usize = 260;
const MAX_STORED_ADDR_BYTES: usize = 64;
const MAX_STORED_QUERY_BYTES: usize = 255;
const MAX_STORED_ANSWER_IPS: usize = 16;
const MAX_STORED_ANSWER_IP_BYTES: usize = 64;

/// 配置硬上限：去重集合本身也不能由非法配置放大为无界内存。
const HARD_MAX_SUBJECTS: usize = 1_000_000;
const HARD_MAX_DEDUP_ENTRIES: usize = 1_000_000;

/// 观测维度。与事件类型一一对应，但语义更窄（只有可参与行为链的处置才建观测）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationKind {
    ProcessStart,
    FileWrite,
    FileDelete,
    NetworkConnect,
    DnsQuery,
}

impl ObservationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProcessStart => "process_start",
            Self::FileWrite => "file_write",
            Self::FileDelete => "file_delete",
            Self::NetworkConnect => "network_connect",
            Self::DnsQuery => "dns_query",
        }
    }
}

/// 观测的维度标签（用于"多维度并发"规则与证据序列）。
pub fn dimension_of(kind: ObservationKind) -> &'static str {
    match kind {
        ObservationKind::ProcessStart => "process",
        ObservationKind::FileWrite | ObservationKind::FileDelete => "file",
        ObservationKind::NetworkConnect => "network",
        ObservationKind::DnsQuery => "dns",
    }
}

/// 单条观测。由调用方（event-pipeline）从 `UnifiedEvent` 投影而来，
/// 本 crate 不依赖事件模型，保持纯关联逻辑可单测。
#[derive(Debug, Clone)]
pub struct Observation {
    pub event_id: Uuid,
    /// 进程实例标识：**唯一身份**。缺失则本观测不参与关联。
    pub subject: Uuid,
    /// 进程谱系标识（可选，仅随结果透出，不参与匹配）。
    pub correlation: Option<Uuid>,
    pub at: DateTime<Utc>,
    pub kind: ObservationKind,
    pub file_path: Option<String>,
    pub remote_addr: Option<String>,
    pub remote_port: Option<u16>,
    pub query_name: Option<String>,
    pub answer_ips: Vec<String>,
}

impl Observation {
    pub fn new(subject: Uuid, at: DateTime<Utc>, kind: ObservationKind) -> Self {
        Self {
            event_id: Uuid::nil(),
            subject,
            correlation: None,
            at,
            kind,
            file_path: None,
            remote_addr: None,
            remote_port: None,
            query_name: None,
            answer_ips: Vec::new(),
        }
    }
}

/// 风险等级（与 `RiskEventPayload.risk_level` 文本口径一致）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BehaviorRisk {
    Low,
    Medium,
    High,
}

impl BehaviorRisk {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// 可解释证据。字段全部来自真实观测值，不含推测内容。
#[derive(Debug, Clone, Serialize)]
pub struct BehaviorEvidence {
    /// 关联依据标识（稳定字符串，供 UI 与审计使用）。
    pub basis: Vec<&'static str>,
    /// 参与关联的维度序列（按事件时间升序）。
    pub sequence: Vec<&'static str>,
    pub file_path: Option<String>,
    pub remote_addr: Option<String>,
    pub remote_port: Option<u16>,
    pub query_name: Option<String>,
    pub answer_ips: Vec<String>,
    /// 行为链跨度（秒）。
    pub window_secs: i64,
    pub algorithm_version: &'static str,
}

/// 一条行为链命中。
#[derive(Debug, Clone, Serialize)]
pub struct BehaviorHit {
    pub rule_id: &'static str,
    pub rule_version: &'static str,
    /// 关联主体（进程实例）。
    pub subject: Uuid,
    pub correlation: Option<Uuid>,
    /// 行为链终点事件时间（确定性锚点，重放可复现）。
    pub anchor: DateTime<Utc>,
    pub window_start: DateTime<Utc>,
    pub window_end: DateTime<Utc>,
    /// 涉及的事件类型（维度），去重后按出现顺序。
    pub event_types: Vec<&'static str>,
    /// 触发该链的原始事件 ID（按时间升序）。
    pub source_event_ids: Vec<Uuid>,
    pub risk: BehaviorRisk,
    /// 0..=100，整数避免浮点参与幂等键。
    pub confidence: u8,
    /// 人类可读原因。
    pub reason: String,
    pub evidence: BehaviorEvidence,
    /// 幂等身份：默认由证据集派生；会话型规则（时间桶/链起点）会覆盖它，
    /// 避免同一行为在窗口内被每个新事件重复计为新命中。
    pub identity: String,
}

impl BehaviorHit {
    /// 幂等键：`(规则, 主体, 证据身份)`。同一证据重复投递得到同一键。
    pub fn dedup_key(&self) -> String {
        self.identity.clone()
    }
}

/// 引擎配置。全部字段有界且带默认值。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BehaviorConfig {
    /// 活跃关联主体上限。
    pub max_subjects: usize,
    /// 单主体保留的观测数上限。
    pub max_observations_per_subject: usize,
    /// 观测保留/规则回溯的最大跨度（秒）。
    pub max_window_secs: i64,
    /// 迟到容忍：超出后不追溯成链（秒）。
    pub late_tolerance_secs: i64,
    /// 文件写入 → 外部连接 的窗口（秒）。
    pub file_to_network_secs: i64,
    /// DNS 查询 → 连接 的窗口（秒）。
    pub dns_to_network_secs: i64,
    /// 进程启动 → 文件 → 连接 的整链窗口（秒）。
    pub exec_chain_secs: i64,
    /// 多维度并发窗口（秒）。
    pub burst_secs: i64,
    /// 去重集合上限（条）。
    pub max_dedup_entries: usize,
    /// 单次 `observe` 最多回溯的观测数（限制最坏复杂度）。
    pub max_scan_per_observation: usize,
}

impl Default for BehaviorConfig {
    fn default() -> Self {
        Self {
            max_subjects: 4_096,
            max_observations_per_subject: 64,
            max_window_secs: 900,
            late_tolerance_secs: 30,
            file_to_network_secs: 300,
            dns_to_network_secs: 300,
            exec_chain_secs: 600,
            burst_secs: 120,
            max_dedup_entries: 8_192,
            max_scan_per_observation: 32,
        }
    }
}

impl BehaviorConfig {
    /// 配置自检：任何一项越界都视为装配错误，而不是在运行时静默降级。
    pub fn validate(&self) -> bool {
        self.max_subjects > 0
            && self.max_subjects <= HARD_MAX_SUBJECTS
            && self.max_observations_per_subject >= 4
            && self.max_observations_per_subject <= 4_096
            && self.max_window_secs > 0
            && self.max_window_secs <= 86_400
            && self.late_tolerance_secs >= 0
            && self.late_tolerance_secs < self.max_window_secs
            && self.file_to_network_secs > 0
            && self.file_to_network_secs <= self.max_window_secs
            && self.dns_to_network_secs > 0
            && self.dns_to_network_secs <= self.max_window_secs
            && self.exec_chain_secs > 0
            && self.exec_chain_secs <= self.max_window_secs
            && self.burst_secs > 0
            && self.burst_secs <= self.max_window_secs
            && self.max_dedup_entries >= 64
            && self.max_dedup_entries <= HARD_MAX_DEDUP_ENTRIES
            && self.max_scan_per_observation >= 4
            && self.max_scan_per_observation <= self.max_observations_per_subject
    }

    /// 归一化到硬上限：即使调用方未先 `validate()`，运行时状态也始终有界。
    pub fn sanitized(mut self) -> Self {
        self.max_subjects = self.max_subjects.clamp(1, HARD_MAX_SUBJECTS);
        self.max_observations_per_subject = self.max_observations_per_subject.clamp(4, 4_096);
        self.max_window_secs = self.max_window_secs.clamp(1, 86_400);
        self.late_tolerance_secs = self
            .late_tolerance_secs
            .clamp(0, self.max_window_secs.saturating_sub(1));
        self.file_to_network_secs = self.file_to_network_secs.clamp(1, self.max_window_secs);
        self.dns_to_network_secs = self.dns_to_network_secs.clamp(1, self.max_window_secs);
        self.exec_chain_secs = self.exec_chain_secs.clamp(1, self.max_window_secs);
        self.burst_secs = self.burst_secs.clamp(1, self.max_window_secs);
        self.max_dedup_entries = self.max_dedup_entries.clamp(64, HARD_MAX_DEDUP_ENTRIES);
        self.max_scan_per_observation = self
            .max_scan_per_observation
            .clamp(4, self.max_observations_per_subject);
        self
    }
}

/// 运行计数（只读快照，供 API/日志）。
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct BehaviorStats {
    pub observations: u64,
    pub unattributed: u64,
    pub late_skipped: u64,
    pub subjects: u64,
    pub subjects_evicted: u64,
    pub observations_dropped: u64,
    pub hits: u64,
    pub hits_suppressed: u64,
}

struct SubjectState {
    observations: VecDeque<Observation>,
    last_seen: DateTime<Utc>,
}

/// 跨维度行为关联器。
pub struct BehaviorCorrelator {
    config: BehaviorConfig,
    subjects: HashMap<Uuid, SubjectState>,
    seen: HashSet<String>,
    seen_order: VecDeque<String>,
    stats: BehaviorStats,
}

impl BehaviorCorrelator {
    pub fn new(config: BehaviorConfig) -> Self {
        Self {
            config: config.sanitized(),
            subjects: HashMap::new(),
            seen: HashSet::new(),
            seen_order: VecDeque::new(),
            stats: BehaviorStats::default(),
        }
    }

    pub fn config(&self) -> &BehaviorConfig {
        &self.config
    }

    pub fn stats(&self) -> BehaviorStats {
        BehaviorStats {
            subjects: self.subjects.len() as u64,
            ..self.stats
        }
    }

    /// 估算当前保留状态占用的结构体 + 堆缓冲字节数，覆盖全部主体观测、
    /// 去重集合与顺序环（用于全局内存上限测试，而非单个容器有界）。
    pub fn retained_bytes(&self) -> usize {
        let mut bytes = 0usize;
        bytes += self.subjects.capacity()
            * (std::mem::size_of::<Uuid>() + std::mem::size_of::<SubjectState>() + 1);
        for state in self.subjects.values() {
            bytes += state.observations.capacity() * std::mem::size_of::<Observation>();
            for observation in &state.observations {
                bytes += observation.file_path.as_ref().map_or(0, |s| s.capacity());
                bytes += observation.remote_addr.as_ref().map_or(0, |s| s.capacity());
                bytes += observation.query_name.as_ref().map_or(0, |s| s.capacity());
                bytes += observation.answer_ips.capacity() * std::mem::size_of::<String>();
                for ip in &observation.answer_ips {
                    bytes += ip.capacity();
                }
            }
        }
        bytes += self.seen.capacity() * std::mem::size_of::<String>();
        for key in &self.seen {
            bytes += key.capacity();
        }
        bytes += self.seen_order.capacity() * std::mem::size_of::<String>();
        for key in &self.seen_order {
            bytes += key.capacity();
        }
        bytes
    }

    /// 观测一条事件，返回本次新建立的行为链。
    ///
    /// 语义要点：
    /// - 当前观测**先入库再评估**，但评估只看 `at <= 当前` 的历史观测，故不会自我匹配；
    /// - 迟到观测（`at` 早于该主体已见最大时间超过容忍窗）只入库、不评估；
    /// - 同一 `(规则, 主体, 证据集)` 只返回一次（进程内去重，库层另有 `INSERT IGNORE`）。
    pub fn observe(&mut self, mut observation: Observation) -> Vec<BehaviorHit> {
        sanitize_observation(&mut observation);
        self.stats.observations += 1;
        let subject = observation.subject;
        let at = observation.at;

        if !self.subjects.contains_key(&subject) {
            self.evict_if_needed();
        }
        let capacity = self.config.max_observations_per_subject;
        let late_tolerance = TimeDelta::seconds(self.config.late_tolerance_secs);
        let horizon = at - TimeDelta::seconds(self.config.max_window_secs);
        let mut dropped = 0u64;
        let late;
        {
            let state = self.subjects.entry(subject).or_insert(SubjectState {
                observations: VecDeque::new(),
                last_seen: at,
            });
            late = at + late_tolerance < state.last_seen;
            state.last_seen = state.last_seen.max(at);

            // 有界插入：按事件时间就位，超出上限淘汰最旧。
            let mut inserted = false;
            for index in 0..state.observations.len() {
                if state.observations[index].at > at {
                    state.observations.insert(index, observation.clone());
                    inserted = true;
                    break;
                }
            }
            if !inserted {
                state.observations.push_back(observation.clone());
            }
            while state.observations.len() > capacity {
                state.observations.pop_front();
                dropped += 1;
            }
            // 过期淘汰：只保留窗口内的观测，状态不随时间增长。
            while state
                .observations
                .front()
                .is_some_and(|oldest| oldest.at < horizon)
            {
                state.observations.pop_front();
            }
        }
        self.stats.observations_dropped += dropped;

        if late {
            self.stats.late_skipped += 1;
            return Vec::new();
        }

        let hits = self.evaluate(subject);
        self.stats.hits += hits.len() as u64;
        hits
    }

    /// 主体表超出上限时淘汰最久未活动者。
    fn evict_if_needed(&mut self) {
        if self.subjects.len() < self.config.max_subjects {
            return;
        }
        let victim = self
            .subjects
            .iter()
            .min_by_key(|(_, state)| state.last_seen)
            .map(|(subject, _)| *subject);
        if let Some(victim) = victim {
            self.subjects.remove(&victim);
            self.stats.subjects_evicted += 1;
        }
    }

    fn remember(&mut self, key: String) -> bool {
        if self.seen.contains(&key) {
            self.stats.hits_suppressed += 1;
            return false;
        }
        self.seen.insert(key.clone());
        self.seen_order.push_back(key);
        while self.seen_order.len() > self.config.max_dedup_entries {
            if let Some(oldest) = self.seen_order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        true
    }

    /// 规则评估：只以"最近一条观测"为链的终点，避免同一链被每个后续事件重复触发。
    fn evaluate(&mut self, subject: Uuid) -> Vec<BehaviorHit> {
        let candidates = {
            let Some(state) = self.subjects.get(&subject) else {
                return Vec::new();
            };
            let Some(anchor) = state.observations.back().cloned() else {
                return Vec::new();
            };
            // 只用最近的、时间不大于锚点的历史观测做回溯（有界扫描）。
            let history: Vec<Observation> = state
                .observations
                .iter()
                .rev()
                .skip(1)
                .take(self.config.max_scan_per_observation)
                .cloned()
                .collect();

            let mut candidates: Vec<BehaviorHit> = Vec::new();
            match anchor.kind {
                ObservationKind::NetworkConnect => {
                    if let Some(hit) = self.file_then_connect(&anchor, &history) {
                        candidates.push(hit);
                    }
                    if let Some(hit) = self.dns_then_connect(&anchor, &history) {
                        candidates.push(hit);
                    }
                    if let Some(hit) = self.exec_chain(&anchor, &history) {
                        candidates.push(hit);
                    }
                }
                ObservationKind::FileWrite | ObservationKind::DnsQuery => {
                    if let Some(hit) = self.multi_vector_burst(&anchor, &history) {
                        candidates.push(hit);
                    }
                }
                _ => {}
            }
            candidates
        };

        let mut fresh = Vec::new();
        for hit in candidates {
            if self.remember(hit.dedup_key()) {
                fresh.push(hit);
            }
        }
        fresh
    }

    /// 规则 1：进程实例写入文件后，在窗口内建立**外部**连接。
    ///
    /// 回环与私网直连不算"外联"，避免本机自测流量刷出告警；判断只依据采集到的地址字面值。
    fn file_then_connect(
        &self,
        anchor: &Observation,
        history: &[Observation],
    ) -> Option<BehaviorHit> {
        let remote = anchor.remote_addr.as_deref()?;
        if is_local_address(remote) {
            return None;
        }
        let window = TimeDelta::seconds(self.config.file_to_network_secs);
        let earlier = history.iter().rev().find(|observation| {
            observation.kind == ObservationKind::FileWrite
                && observation.at <= anchor.at
                && anchor.at - observation.at <= window
                && observation.file_path.as_deref().is_some_and(|path| !path.is_empty())
        })?;
        Some(self.build_hit(
            "beh.file_then_connect.v1",
            "1.0.0",
            anchor,
            &[earlier, anchor],
            BehaviorRisk::Medium,
            60,
            format!(
                "进程实例写入 {} 后 {} 秒内建立外部连接 {}:{}",
                earlier.file_path.as_deref().unwrap_or(""),
                (anchor.at - earlier.at).num_seconds(),
                remote,
                anchor.remote_port.unwrap_or(0)
            ),
            vec![
                "instance_id_match",
                "event_time_sequence",
                "within_window",
            ],
        ))
    }

    /// 规则 2：进程实例查询域名后，在窗口内连接到**应答地址**或任一外部地址。
    ///
    /// 连接到该域名应答列表中的地址时给高分；仅有身份+时间关系时给低分并标注为推测。
    fn dns_then_connect(&self, anchor: &Observation, history: &[Observation]) -> Option<BehaviorHit> {
        let remote = anchor.remote_addr.as_deref()?;
        if is_local_address(remote) {
            return None;
        }
        let window = TimeDelta::seconds(self.config.dns_to_network_secs);
        let earlier = history.iter().rev().find(|observation| {
            observation.kind == ObservationKind::DnsQuery
                && observation.at <= anchor.at
                && anchor.at - observation.at <= window
                && observation.query_name.as_deref().is_some_and(|name| !name.is_empty())
        })?;
        let answered = earlier
            .answer_ips
            .iter()
            .any(|ip| ip.eq_ignore_ascii_case(remote));
        // 无应答地址却仍连接：只有身份+时间，证据不足，**不生成**告警（宁可漏报，不可虚报）。
        if !answered {
            return None;
        }
        Some(self.build_hit(
            "beh.dns_then_connect.v1",
            "1.0.0",
            anchor,
            &[earlier, anchor],
            BehaviorRisk::Medium,
            85,
            format!(
                "进程实例查询 {} 后 {} 秒内连接该域名应答地址 {}:{}",
                earlier.query_name.as_deref().unwrap_or(""),
                (anchor.at - earlier.at).num_seconds(),
                remote,
                anchor.remote_port.unwrap_or(0)
            ),
            vec![
                "instance_id_match",
                "dns_answer_contains_remote_addr",
                "within_window",
            ],
        ))
    }

    /// 规则 3：进程启动 → 写文件 → 外联，三段在同一实例内按时间连续发生。
    fn exec_chain(&self, anchor: &Observation, history: &[Observation]) -> Option<BehaviorHit> {
        let remote = anchor.remote_addr.as_deref()?;
        if is_local_address(remote) {
            return None;
        }
        let window = TimeDelta::seconds(self.config.exec_chain_secs);
        let file = history.iter().find(|observation| {
            observation.kind == ObservationKind::FileWrite
                && anchor.at - observation.at <= window
                && observation.file_path.as_deref().is_some_and(|path| !path.is_empty())
        })?;
        let start = history.iter().find(|observation| {
            observation.kind == ObservationKind::ProcessStart
                && observation.at <= file.at
                && file.at - observation.at <= window
        })?;
        let mut hit = self.build_hit(
            "beh.exec_file_connect.v1",
            "1.0.0",
            anchor,
            &[start, file, anchor],
            BehaviorRisk::High,
            75,
            format!(
                "进程实例启动后写入 {} 并建立外部连接 {}:{}（跨度 {} 秒）",
                file.file_path.as_deref().unwrap_or(""),
                remote,
                anchor.remote_port.unwrap_or(0),
                (anchor.at - start.at).num_seconds()
            ),
            vec![
                "instance_id_match",
                "event_time_sequence",
                "three_stage_chain",
                "within_window",
            ],
        );
        // 身份 = 启动事件 + 目标端点：同一执行链重复外联同一目标只算一次，
        // 但不同目标各自成条（避免把多次外联压成一条而丢失事实）。
        hit.identity = format!(
            "beh.exec_file_connect.v1/{}/{}/{}:{}",
            anchor.subject,
            start.event_id,
            remote,
            anchor.remote_port.unwrap_or(0)
        );
        Some(hit)
    }

    /// 规则 4：同一实例在短窗口内同时出现文件、网络、DNS 三个维度。
    ///
    /// 单看"多维度"不足以定性，因此风险为 Medium、置信度中等，需外部证据 corroborate。
    fn multi_vector_burst(&self, anchor: &Observation, history: &[Observation]) -> Option<BehaviorHit> {
        let window = TimeDelta::seconds(self.config.burst_secs);
        let mut file: Option<&Observation> = None;
        let mut network: Option<&Observation> = None;
        let mut dns: Option<&Observation> = None;
        for observation in history.iter().chain(std::iter::once(anchor)) {
            if anchor.at - observation.at > window {
                continue;
            }
            match observation.kind {
                ObservationKind::FileWrite if file.is_none() => file = Some(observation),
                ObservationKind::NetworkConnect if network.is_none() => network = Some(observation),
                ObservationKind::DnsQuery if dns.is_none() => dns = Some(observation),
                _ => {}
            }
        }
        let (file, network, dns) = (file?, network?, dns?);
        let mut chain = vec![file, dns, network];
        chain.sort_by_key(|observation| observation.at);
        let start = chain.first()?.at;
        let mut hit = self.build_hit(
            "beh.multi_vector_burst.v1",
            "1.0.0",
            anchor,
            &chain,
            BehaviorRisk::Medium,
            55,
            format!(
                "进程实例在 {} 秒内同时出现文件写入、DNS 查询与网络连接",
                (anchor.at - start).num_seconds()
            ),
            vec![
                "instance_id_match",
                "multi_dimension",
                "within_window",
            ],
        );
        // 会话型规则：同一主体在同一个 burst 时间桶内只算一次，
        // 否则每个新文件/查询事件都会凑出新的“证据组合”，形成告警风暴。
        let bucket = anchor.at.timestamp().div_euclid(self.config.burst_secs.max(1));
        hit.identity = format!("beh.multi_vector_burst.v1/{}/bucket{bucket}", anchor.subject);
        Some(hit)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_hit(
        &self,
        rule_id: &'static str,
        rule_version: &'static str,
        anchor: &Observation,
        chain: &[&Observation],
        risk: BehaviorRisk,
        confidence: u8,
        reason: String,
        basis: Vec<&'static str>,
    ) -> BehaviorHit {
        let mut sequence: Vec<&'static str> = Vec::new();
        for observation in chain {
            let dimension = dimension_of(observation.kind);
            if sequence.last().copied() != Some(dimension) && !sequence.contains(&dimension) {
                sequence.push(dimension);
            }
        }
        let start = chain.first().map(|observation| observation.at).unwrap_or(anchor.at);
        let end = chain.last().map(|observation| observation.at).unwrap_or(anchor.at);
        let mut evidence_ids: Vec<String> = chain
            .iter()
            .map(|observation| observation.event_id.to_string())
            .collect();
        evidence_ids.sort();
        let identity = format!("{rule_id}/{}/{end}", anchor.subject, end = evidence_ids.join(","));
        BehaviorHit {
            rule_id,
            rule_version,
            subject: anchor.subject,
            correlation: anchor.correlation.or_else(|| {
                chain
                    .iter()
                    .find_map(|observation| observation.correlation)
            }),
            anchor: anchor.at,
            window_start: start,
            window_end: end,
            event_types: sequence.clone(),
            source_event_ids: chain.iter().map(|observation| observation.event_id).collect(),
            risk,
            confidence: confidence.min(100),
            reason,
            evidence: BehaviorEvidence {
                basis,
                sequence,
                file_path: chain
                    .iter()
                    .find_map(|observation| observation.file_path.clone()),
                remote_addr: anchor.remote_addr.clone(),
                remote_port: anchor.remote_port,
                query_name: chain
                    .iter()
                    .find_map(|observation| observation.query_name.clone()),
                answer_ips: chain
                    .iter()
                    .find(|observation| !observation.answer_ips.is_empty())
                    .map(|observation| observation.answer_ips.clone())
                    .unwrap_or_default(),
                window_secs: (end - start).num_seconds(),
                algorithm_version: BEHAVIOR_ALGORITHM_VERSION,
            },
            identity,
        }
    }
}

/// 按字节上限裁剪字符串；若长度或已分配容量超限则重建小容量 String，
/// 避免上游超大缓冲借容量残留继续占用内存。
fn clip_text_to_bytes(text: String, max_bytes: usize) -> String {
    if text.len() <= max_bytes && text.capacity() <= max_bytes {
        return text;
    }
    let mut end = text.len().min(max_bytes);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

/// 入库前对观测中的可变长字段做字节/条数硬裁剪（幂等）。
fn sanitize_observation(observation: &mut Observation) {
    observation.file_path = observation
        .file_path
        .take()
        .map(|text| clip_text_to_bytes(text, MAX_STORED_PATH_BYTES));
    observation.remote_addr = observation
        .remote_addr
        .take()
        .map(|text| clip_text_to_bytes(text, MAX_STORED_ADDR_BYTES));
    observation.query_name = observation
        .query_name
        .take()
        .map(|text| clip_text_to_bytes(text, MAX_STORED_QUERY_BYTES));
    if !observation.answer_ips.is_empty() {
        let answers = std::mem::take(&mut observation.answer_ips);
        let mut bounded = Vec::with_capacity(answers.len().min(MAX_STORED_ANSWER_IPS));
        for ip in answers.into_iter().take(MAX_STORED_ANSWER_IPS) {
            bounded.push(clip_text_to_bytes(ip, MAX_STORED_ANSWER_IP_BYTES));
        }
        observation.answer_ips = bounded;
    }
}

/// 本机/私网地址判定：这类"外联"不构成安全行为证据。
///
/// 只依据采集到的地址字面值判断，不做 DNS 反查或路由推断。
fn is_local_address(addr: &str) -> bool {
    let addr = addr.trim().trim_matches(['[', ']']);
    if addr.is_empty() {
        return true;
    }
    let lowered = addr.to_ascii_lowercase();
    if lowered == "::1" || lowered == "::" || lowered == "0.0.0.0" || lowered.starts_with("fe80:") {
        return true;
    }
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in addr.split('.') {
        if count == 4 {
            return false;
        }
        match part.parse::<u8>() {
            Ok(value) => {
                octets[count] = value;
                count += 1;
            }
            // 非 IPv4 字面值（IPv6 / 主机名）：不臆断为本地。
            Err(_) => return false,
        }
    }
    if count != 4 {
        return false;
    }
    let [a, b, _, _] = octets;
    a == 0
        || a == 127
        || a == 10
        || (a == 192 && b == 168)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 169 && b == 254)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(seconds: i64) -> DateTime<Utc> {
        chrono::DateTime::from_timestamp(1_800_000_000 + seconds, 0).unwrap()
    }

    fn obs(subject: Uuid, kind: ObservationKind, at: DateTime<Utc>) -> Observation {
        let mut observation = Observation::new(subject, at, kind);
        observation.event_id = Uuid::new_v4();
        observation.correlation = Some(Uuid::new_v4());
        observation
    }

    fn file_at(subject: Uuid, at: DateTime<Utc>, path: &str) -> Observation {
        let mut o = obs(subject, ObservationKind::FileWrite, at);
        o.file_path = Some(path.to_string());
        o
    }

    fn connect_at(subject: Uuid, at: DateTime<Utc>, remote: &str) -> Observation {
        let mut o = obs(subject, ObservationKind::NetworkConnect, at);
        o.remote_addr = Some(remote.to_string());
        o.remote_port = Some(443);
        o
    }

    fn dns_at(subject: Uuid, at: DateTime<Utc>, name: &str, answers: &[&str]) -> Observation {
        let mut o = obs(subject, ObservationKind::DnsQuery, at);
        o.query_name = Some(name.to_string());
        o.answer_ips = answers.iter().map(|ip| ip.to_string()).collect();
        o
    }

    #[test]
    fn file_then_external_connect_forms_a_chain() {
        let subject = Uuid::new_v4();
        let mut engine = BehaviorCorrelator::new(BehaviorConfig::default());
        let file = file_at(subject, t(0), "C:\\Users\\a\\payload.exe");
        assert!(engine.observe(file.clone()).is_empty());
        let hit = engine.observe(connect_at(subject, t(30), "203.0.113.7"));
        assert_eq!(hit.len(), 1);
        let hit = &hit[0];
        assert_eq!(hit.rule_id, "beh.file_then_connect.v1");
        assert_eq!(hit.subject, subject);
        assert_eq!(hit.source_event_ids.len(), 2);
        assert_eq!(hit.source_event_ids[0], file.event_id);
        assert_eq!(hit.evidence.sequence, vec!["file", "network"]);
        assert_eq!(hit.evidence.window_secs, 30);
        assert!(hit.correlation.is_some(), "谱系标识必须透出");
    }

    #[test]
    fn connect_outside_window_does_not_chain() {
        let subject = Uuid::new_v4();
        let mut engine = BehaviorCorrelator::new(BehaviorConfig::default());
        engine.observe(file_at(subject, t(0), "C:\\a.exe"));
        let hit = engine.observe(connect_at(subject, t(301), "203.0.113.7"));
        assert!(hit.is_empty(), "超过 file_to_network_secs 不得成链");
    }

    #[test]
    fn loopback_and_private_targets_are_not_external() {
        let subject = Uuid::new_v4();
        for remote in ["127.0.0.1", "10.1.2.3", "192.168.1.5", "172.16.0.1", "::1"] {
            let mut engine = BehaviorCorrelator::new(BehaviorConfig::default());
            engine.observe(file_at(subject, t(0), "C:\\a.exe"));
            assert!(
                engine.observe(connect_at(subject, t(5), remote)).is_empty(),
                "{remote} 不应算外联"
            );
        }
    }

    #[test]
    fn dns_answer_match_outranks_bare_timing() {
        let subject = Uuid::new_v4();
        let mut engine = BehaviorCorrelator::new(BehaviorConfig::default());
        engine.observe(dns_at(subject, t(0), "c2.example.com", &["203.0.113.9"]));
        let hit = engine.observe(connect_at(subject, t(2), "203.0.113.9"));
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].rule_id, "beh.dns_then_connect.v1");
        assert_eq!(hit[0].confidence, 85);
        assert!(hit[0]
            .evidence
            .basis
            .contains(&"dns_answer_contains_remote_addr"));

        // 应答地址不匹配：仅时间相邻 → 不生成告警（证据不足）。
        let subject = Uuid::new_v4();
        let mut engine = BehaviorCorrelator::new(BehaviorConfig::default());
        engine.observe(dns_at(subject, t(0), "other.example.com", &["198.51.100.1"]));
        assert!(engine
            .observe(connect_at(subject, t(2), "203.0.113.9"))
            .is_empty());
    }

    #[test]
    fn exec_chain_needs_three_stages_in_order() {
        let subject = Uuid::new_v4();
        let mut engine = BehaviorCorrelator::new(BehaviorConfig::default());
        engine.observe(obs(subject, ObservationKind::ProcessStart, t(0)));
        engine.observe(file_at(subject, t(10), "C:\\temp\\dll.tmp"));
        let hit = engine.observe(connect_at(subject, t(20), "203.0.113.11"));
        assert!(hit.iter().any(|h| h.rule_id == "beh.exec_file_connect.v1"));
        let chain = hit
            .iter()
            .find(|h| h.rule_id == "beh.exec_file_connect.v1")
            .unwrap();
        assert_eq!(chain.source_event_ids.len(), 3);
        assert_eq!(chain.evidence.sequence, vec!["process", "file", "network"]);
        assert_eq!(chain.risk, BehaviorRisk::High);

        // 缺失启动观测时不得凭两段猜三段链。
        let subject = Uuid::new_v4();
        let mut engine = BehaviorCorrelator::new(BehaviorConfig::default());
        engine.observe(file_at(subject, t(0), "C:\\temp\\dll.tmp"));
        let hit = engine.observe(connect_at(subject, t(5), "203.0.113.11"));
        assert!(!hit.iter().any(|h| h.rule_id == "beh.exec_file_connect.v1"));
    }

    #[test]
    fn different_instances_never_cross_correlate() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let mut engine = BehaviorCorrelator::new(BehaviorConfig::default());
        engine.observe(file_at(a, t(0), "C:\\a.exe"));
        assert!(
            engine.observe(connect_at(b, t(1), "203.0.113.5")).is_empty(),
            "实例隔离：不同 process_instance_id 不得成链"
        );
    }

    #[test]
    fn duplicate_delivery_is_idempotent() {
        let subject = Uuid::new_v4();
        let mut engine = BehaviorCorrelator::new(BehaviorConfig::default());
        let file = file_at(subject, t(0), "C:\\a.exe");
        let connect = connect_at(subject, t(5), "203.0.113.8");
        engine.observe(file.clone());
        let first = engine.observe(connect.clone());
        assert_eq!(first.len(), 1);
        // 同一证据重复投递（批次重放/重复采集）不得重复产出。
        let again = engine.observe(file);
        assert!(again.is_empty());
        let again = engine.observe(connect);
        assert!(again.is_empty(), "重复投递必须被去重");
        assert!(engine.stats().hits_suppressed >= 1);
    }

    #[test]
    fn late_observations_are_not_retro_chained() {
        let subject = Uuid::new_v4();
        let mut engine = BehaviorCorrelator::new(BehaviorConfig::default());
        engine.observe(connect_at(subject, t(600), "203.0.113.3"));
        // 迟到 10 分钟的“文件写入”不追溯成链。
        let hit = engine.observe(file_at(subject, t(0), "C:\\late.exe"));
        assert!(hit.is_empty());
        assert!(engine.stats().late_skipped >= 1);
    }

    #[test]
    fn burst_rule_requires_three_dimensions() {
        let subject = Uuid::new_v4();
        let mut engine = BehaviorCorrelator::new(BehaviorConfig::default());
        engine.observe(file_at(subject, t(0), "C:\\a.exe"));
        engine.observe(net_placeholder(subject, t(1)));
        let hit = engine.observe(dns_at(subject, t(2), "x.example.com", &["203.0.113.2"]));
        assert!(hit.iter().any(|h| h.rule_id == "beh.multi_vector_burst.v1"));
        assert!(hit
            .iter()
            .find(|h| h.rule_id == "beh.multi_vector_burst.v1")
            .unwrap()
            .evidence
            .sequence
            .len()
            >= 3);
    }

    fn net_placeholder(subject: Uuid, at: DateTime<Utc>) -> Observation {
        // 内网连接：不触发文件→外联规则，但仍计入多维度。
        connect_at(subject, at, "10.0.0.9")
    }

    /// 会话型突发规则：同一主体同一时间桶只产出一次，避免告警风暴。
    #[test]
    fn burst_is_deduplicated_per_time_bucket() {
        let subject = Uuid::new_v4();
        let mut engine = BehaviorCorrelator::new(BehaviorConfig::default());
        engine.observe(file_at(subject, t(0), "C:////a.exe"));
        engine.observe(net_placeholder(subject, t(1)));
        let first = engine.observe(dns_at(subject, t(2), "x.example.com", &["203.0.113.2"]));
        assert_eq!(
            first.iter().filter(|h| h.rule_id == "beh.multi_vector_burst.v1").count(),
            1
        );
        // 同一 bucket 内继续出现新维度事件：不得再生成第二条。
        let second = engine.observe(file_at(subject, t(3), "C:////b.exe"));
        assert!(
            !second.iter().any(|h| h.rule_id == "beh.multi_vector_burst.v1"),
            "同一时间桶内重复触发"
        );
    }

    /// 执行链身份 = 起点 + 目标端点：同目标去重，不同目标各自成条。
    #[test]
    fn exec_chain_identity_uses_origin_and_target() {
        let subject = Uuid::new_v4();
        let mut engine = BehaviorCorrelator::new(BehaviorConfig::default());
        engine.observe(obs(subject, ObservationKind::ProcessStart, t(0)));
        engine.observe(file_at(subject, t(5), "C:////tmp////a.tmp"));
        let first = engine.observe(connect_at(subject, t(10), "203.0.113.21"));
        assert_eq!(
            first.iter().filter(|h| h.rule_id == "beh.exec_file_connect.v1").count(),
            1
        );
        // 同一执行链再次写文件并连**同一目标**：不重复告警。
        engine.observe(file_at(subject, t(20), "C:////tmp////b.tmp"));
        let again = engine.observe(connect_at(subject, t(25), "203.0.113.21"));
        assert!(!again.iter().any(|h| h.rule_id == "beh.exec_file_connect.v1"));
        // 连**不同目标**：各自成条，不吞掉事实。
        engine.observe(file_at(subject, t(30), "C:////tmp////c.tmp"));
        let other = engine.observe(connect_at(subject, t(35), "203.0.113.22"));
        assert_eq!(
            other.iter().filter(|h| h.rule_id == "beh.exec_file_connect.v1").count(),
            1
        );
    }

    #[test]
    fn state_is_bounded_and_old_subjects_are_evicted() {
        let mut config = BehaviorConfig::default();
        config.max_subjects = 2;
        let mut engine = BehaviorCorrelator::new(config);
        let first = Uuid::new_v4();
        engine.observe(file_at(first, t(0), "C:\\a.exe"));
        engine.observe(file_at(Uuid::new_v4(), t(1), "C:\\b.exe"));
        engine.observe(file_at(Uuid::new_v4(), t(2), "C:\\c.exe"));
        assert!(engine.stats().subjects <= 2);
        assert!(engine.stats().subjects_evicted >= 1);
    }

    #[test]
    fn observation_store_is_capped() {
        let mut config = BehaviorConfig::default();
        config.max_observations_per_subject = 4;
        let subject = Uuid::new_v4();
        let mut engine = BehaviorCorrelator::new(config);
        for index in 0..20 {
            engine.observe(file_at(subject, t(index), "C:\\a.exe"));
        }
        assert!(engine.stats().observations_dropped >= 16);
        assert!(engine.subjects.get(&subject).unwrap().observations.len() <= 4);
    }

    #[test]
    fn config_validation_rejects_unbounded_values() {
        let mut config = BehaviorConfig::default();
        assert!(config.validate());
        config.max_subjects = 0;
        assert!(!config.validate());
        let mut config = BehaviorConfig::default();
        config.max_window_secs = 86_401;
        assert!(!config.validate());
        let mut config = BehaviorConfig::default();
        config.late_tolerance_secs = config.max_window_secs;
        assert!(!config.validate());
        let mut config = BehaviorConfig::default();
        config.max_scan_per_observation = 1;
        assert!(!config.validate());
        let mut config = BehaviorConfig::default();
        config.max_dedup_entries = HARD_MAX_DEDUP_ENTRIES + 1;
        assert!(!config.validate(), "去重集合也必须受硬上限约束");
    }

    /// F5：超大字段（路径/域名/应答列表）入库前被按字节裁剪，
    /// 全部主体、观测与去重集合合计的 retained_bytes 始终受全局硬上界约束。
    #[test]
    fn f5_oversized_observation_is_clipped_and_global_state_bounded() {
        let mut config = BehaviorConfig::default();
        config.max_subjects = 4;
        config.max_observations_per_subject = 4;
        config.max_scan_per_observation = 4;
        config.max_dedup_entries = 64;
        let mut engine = BehaviorCorrelator::new(config);

        let long_path = "路".repeat(4_096); // 12288 字节
        let long_remote = format!("{}203.0.113.7", "远".repeat(2_000));
        let long_answers: Vec<String> = (0..128)
            .map(|index| format!("{}-{index}", "9".repeat(120)))
            .collect();

        for subject_index in 0..64usize {
            let subject = Uuid::new_v4();
            for step in 0..8i64 {
                let at = t(step);
                if step % 2 == 0 {
                    let mut dns = dns_at(subject, at, "placeholder", &[]);
                    dns.query_name = Some(format!("{long_path}-{subject_index}-{step}"));
                    dns.answer_ips = long_answers.clone();
                    engine.observe(dns);
                } else {
                    let mut file = file_at(subject, at, "placeholder");
                    file.file_path = Some(format!("{long_path}-{subject_index}-{step}"));
                    engine.observe(file);
                }
                engine.observe(connect_at(subject, t(step), &long_remote));
            }
        }

        let stats = engine.stats();
        assert!(stats.subjects <= 4);
        assert!(stats.subjects_evicted >= 60, "old subjects must be evicted");
        for state in engine.subjects.values() {
            assert!(state.observations.len() <= 4);
            for observation in &state.observations {
                if let Some(path) = &observation.file_path {
                    assert!(path.len() <= MAX_STORED_PATH_BYTES);
                    assert!(path.capacity() <= MAX_STORED_PATH_BYTES);
                }
                if let Some(addr) = &observation.remote_addr {
                    assert!(addr.len() <= MAX_STORED_ADDR_BYTES);
                    assert!(addr.capacity() <= MAX_STORED_ADDR_BYTES);
                }
                if let Some(query) = &observation.query_name {
                    assert!(query.len() <= MAX_STORED_QUERY_BYTES);
                    assert!(query.capacity() <= MAX_STORED_QUERY_BYTES);
                }
                assert!(observation.answer_ips.len() <= MAX_STORED_ANSWER_IPS);
                assert!(observation.answer_ips.capacity() <= MAX_STORED_ANSWER_IPS);
                for ip in &observation.answer_ips {
                    assert!(ip.len() <= MAX_STORED_ANSWER_IP_BYTES);
                    assert!(ip.capacity() <= MAX_STORED_ANSWER_IP_BYTES);
                }
            }
        }
        assert!(engine.seen.len() <= 64);
        assert_eq!(engine.seen.len(), engine.seen_order.len());

        let per_observation_bound = std::mem::size_of::<Observation>()
            + MAX_STORED_PATH_BYTES
            + MAX_STORED_ADDR_BYTES
            + MAX_STORED_QUERY_BYTES
            + MAX_STORED_ANSWER_IPS
                * (std::mem::size_of::<String>() + MAX_STORED_ANSWER_IP_BYTES);
        let global_bound = 4 * 4 * per_observation_bound + 64 * 2 * 512 + 16 * 1024;
        let first = engine.retained_bytes();
        assert!(
            first <= global_bound,
            "global retained bytes {first} exceeds hard bound {global_bound}"
        );

        // 固定规模继续施加淘汰压力：全局占用不得线性增长。
        for _ in 0..32usize {
            let subject = Uuid::new_v4();
            for step in 0..8i64 {
                let at = t(step);
                let mut file = file_at(subject, at, "placeholder");
                file.file_path = Some(format!("{long_path}-again"));
                engine.observe(file);
                engine.observe(connect_at(subject, t(step), &long_remote));
            }
        }
        assert!(engine.stats().subjects <= 4);
        let after = engine.retained_bytes();
        assert!(
            after <= global_bound,
            "global retained bytes {after} exceeds hard bound {global_bound} after eviction"
        );
        assert!(
            after <= first + 16 * 1024,
            "state grew unbounded after steady-state: {first} -> {after}"
        );
    }

    /// F5：被淘汰主体的旧观测不得再与新事件成链（避免 PID/身份复用串扰）。
    #[test]
    fn f5_evicted_subject_state_cannot_chain_later() {
        let mut config = BehaviorConfig::default();
        config.max_subjects = 2;
        let mut engine = BehaviorCorrelator::new(config);
        let victim = Uuid::new_v4();
        engine.observe(file_at(victim, t(0), "C:\\victim.exe"));
        assert!(engine
            .observe(connect_at(victim, t(1), "203.0.113.7"))
            .len()
            >= 1);
        // 再次写入后，用两个新主体把 victim 挤出主体表。
        let mut config = BehaviorConfig::default();
        config.max_subjects = 2;
        let mut engine = BehaviorCorrelator::new(config);
        engine.observe(file_at(victim, t(10), "C:\\victim.exe"));
        engine.observe(file_at(Uuid::new_v4(), t(11), "C:\\other1.exe"));
        engine.observe(file_at(Uuid::new_v4(), t(12), "C:\\other2.exe"));
        assert!(engine.observe(connect_at(victim, t(13), "203.0.113.7")).is_empty());
        assert!(engine.stats().subjects_evicted >= 1);
    }

    /// F5：非法/无界配置在构造时被钳制到硬上限，运行时状态不可能被配置放大。
    #[test]
    fn f5_invalid_config_is_sanitized_to_hard_bounds() {
        let huge = BehaviorConfig {
            max_subjects: usize::MAX,
            max_observations_per_subject: usize::MAX,
            max_dedup_entries: usize::MAX,
            max_scan_per_observation: usize::MAX,
            ..BehaviorConfig::default()
        };
        assert!(!huge.validate());
        let engine = BehaviorCorrelator::new(huge);
        assert_eq!(engine.config().max_subjects, HARD_MAX_SUBJECTS);
        assert_eq!(engine.config().max_observations_per_subject, 4_096);
        assert_eq!(engine.config().max_dedup_entries, HARD_MAX_DEDUP_ENTRIES);
        assert!(engine.config().validate());

        let zero = BehaviorConfig {
            max_subjects: 0,
            max_observations_per_subject: 0,
            max_dedup_entries: 0,
            max_scan_per_observation: 0,
            ..BehaviorConfig::default()
        };
        assert!(!zero.validate());
        let engine = BehaviorCorrelator::new(zero);
        assert_eq!(engine.config().max_subjects, 1);
        assert!(engine.config().validate());
    }
}
