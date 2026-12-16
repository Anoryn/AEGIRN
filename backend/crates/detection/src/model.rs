//! 公共 API 类型：规则元数据、命中结果、配置与转换（module-contract 第 3 节）。

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use aegirn_app_common::{CorrelationId, DeviceId};
use aegirn_event_model::{EventType, RiskEventPayload, Severity, UnifiedEvent};
use std::net::IpAddr;
use uuid::Uuid;

use crate::thresholds::Thresholds;

/// 风险等级。文本口径与 `RiskEventPayload.risk_level` 一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// 映射到既有 `Severity`，供上层构造 `UnifiedEvent::Alert`。
    pub fn to_severity(&self) -> Severity {
        match self {
            Self::Low => Severity::Low,
            Self::Medium => Severity::Medium,
            Self::High => Severity::High,
            Self::Critical => Severity::Critical,
        }
    }
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn empty_event_types() -> &'static [EventType] {
    &[]
}

/// 规则元数据。只读暴露给 API，供规则清单与版本追踪使用。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMeta {
    pub id: String,
    pub name: String,
    /// 规则版本（如 `1.0.0`）。版本变化会进入 dedup_key，避免跨版本命中被误判为重复。
    pub version: String,
    pub risk_level: RiskLevel,
    pub enabled: bool,
    #[serde(skip, default = "empty_event_types")]
    pub event_types: &'static [EventType],
}

impl PartialEq for RuleMeta {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.name == other.name
            && self.version == other.version
            && self.risk_level == other.risk_level
            && self.enabled == other.enabled
            && self.event_types == other.event_types
    }
}

/// 单条证据字段。证据以 `serde_json::Value` 落到 `RuleHit.evidence` 的对象中。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub key: String,
    pub value: serde_json::Value,
}

/// 规则命中结果。不含 dedup_key（由 `dedup_key()` 确定性计算后写入外层事件）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleHit {
    pub rule_id: String,
    pub rule_version: String,
    pub risk_level: RiskLevel,
    pub reason: String,
    pub confidence: f64,
    pub evidence: serde_json::Value,
    pub source_event_ids: Vec<Uuid>,
    /// 规则执行时刻（非确定性字段，不参与 dedup_key）。
    pub detected_at: DateTime<Utc>,
    /// 窗口内最早（或代表）事件时间，参与 dedup_key。
    pub source_event_time: DateTime<Utc>,
}

impl RuleHit {
    /// 幂等键：`(rule_id, rule_version, 排序后的 source_event_ids, window_bucket)`。
    /// 与 `module-contract.md` 第 3 节一致；不含 `detected_at`，因此重复处理同一批事件结果一致。
    pub fn dedup_key(&self, window_secs: u64) -> String {
        let mut ids: Vec<String> = self
            .source_event_ids
            .iter()
            .map(|id| id.to_string())
            .collect();
        ids.sort_unstable();
        let bucket = self
            .source_event_time
            .timestamp()
            .div_euclid(window_secs.max(1) as i64);
        let mut hasher = Sha256::new();
        hasher.update(self.rule_id.as_bytes());
        hasher.update([0u8]);
        hasher.update(self.rule_version.as_bytes());
        hasher.update([0u8]);
        for id in ids {
            hasher.update(id.as_bytes());
            hasher.update([0u8]);
        }
        hasher.update(bucket.to_string().as_bytes());
        format!("{:x}", hasher.finalize())
    }

    /// 转换为风险载荷（别名，便于调用方表达意图）。
    pub fn risk_payload(&self) -> RiskEventPayload {
        self.clone().into()
    }

    /// 上层据此构造 `UnifiedEvent::Alert`：payload 为风险载荷，dedup_key 写入外层事件。
    pub fn into_alert_event(
        &self,
        device_id: DeviceId,
        correlation_id: Option<CorrelationId>,
        window_secs: u64,
    ) -> UnifiedEvent {
        let payload = self.risk_payload();
        let mut alert = UnifiedEvent::alert(
            device_id,
            self.detected_at,
            serde_json::to_value(payload).expect("RiskEventPayload is serializable"),
            self.risk_level.to_severity(),
            correlation_id,
        );
        alert.dedup_key = Some(self.dedup_key(window_secs));
        alert
    }
}

impl From<RuleHit> for RiskEventPayload {
    fn from(hit: RuleHit) -> Self {
        Self {
            rule_id: hit.rule_id,
            rule_version: hit.rule_version,
            risk_level: hit.risk_level.as_str().to_string(),
            reason: hit.reason,
            confidence: hit.confidence,
            evidence: hit.evidence,
            source_event_ids: hit
                .source_event_ids
                .iter()
                .map(|id| id.to_string())
                .collect(),
            detected_at: hit.detected_at,
            source_event_time: hit.source_event_time,
        }
    }
}

/// 便于从引用构造风险载荷的扩展 trait。
pub trait RiskEventPayloadExt {
    fn to_risk_payload(&self) -> RiskEventPayload;
}

impl RiskEventPayloadExt for RuleHit {
    fn to_risk_payload(&self) -> RiskEventPayload {
        self.risk_payload()
    }
}

/// 规则 trait：有界、只读、无副作用；panic 由引擎隔离，不传播到调用方。
pub trait DetectionRule: Send + Sync {
    fn meta(&self) -> &RuleMeta;

    /// 接收当前事件与有界窗口状态，返回 0..N 个命中。
    fn evaluate(&self, event: &UnifiedEvent, ctx: &crate::DetectionContext) -> Vec<RuleHit>;
}

// --- 资源硬上限：即使调用方传入超大配置，也不能突破内存上界 ---
pub const HARD_MAX_SUBJECTS: usize = 4_096;
pub const HARD_MAX_WINDOW_EVENTS: usize = 1_024;
pub const HARD_MAX_RULES_PER_EVENT: usize = 64;

/// 检测引擎配置。默认值与 `module-contract.md` 第 3 节一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectorConfig {
    /// 最大跟踪主体数（默认 4096）。
    pub max_subjects: usize,
    /// 每主体窗口事件上限（默认 512）。
    pub window_events: usize,
    /// 时间窗口秒（默认 60）。
    pub window_secs: u64,
    /// 单事件最多执行规则数，防规则风暴（默认 32）。
    pub max_rules_per_event: usize,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            max_subjects: 4_096,
            window_events: 512,
            window_secs: 60,
            max_rules_per_event: 32,
        }
    }
}

impl DetectorConfig {
    /// 归一化到硬上限，保证任何配置下内存有界。
    pub fn sanitized(&self) -> Self {
        Self {
            max_subjects: self.max_subjects.clamp(1, HARD_MAX_SUBJECTS),
            window_events: self.window_events.clamp(1, HARD_MAX_WINDOW_EVENTS),
            window_secs: self.window_secs.clamp(1, 86_400),
            max_rules_per_event: self.max_rules_per_event.clamp(1, HARD_MAX_RULES_PER_EVENT),
        }
    }
}

// ---------------------------------------------------------------------------
// R5-6 网络告警排除策略（流量范围收敛：方向 / 端点 / 连接实例）
//
// 设计要点：
// - 全部条目**显式配置**；默认策略为空（无任何排除），因此默认不会把
//   RFC1918 私有地址段整体放行，只允许按具体 IP/前缀逐条配置。
// - 排除语义是"收敛检测流量范围"，不是"白名单定罪豁免"：
//   抑制模式下事件仍进入主体窗口保留关联上下文；影子模式只标记不抑制。
// ---------------------------------------------------------------------------

/// 方向归类。`datagram_send`/`datagram_recv` 分别归并为出/入站；
/// 其余（含缺失/未知取值）一律 `Unknown`，绝不推断。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DirectionClass {
    Inbound,
    Outbound,
    Unknown,
}

impl DirectionClass {
    /// 与 collector-core `NetworkDirection::as_str` 的取值对齐。
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "outbound" | "datagram_send" => Self::Outbound,
            "inbound" | "datagram_recv" => Self::Inbound,
            _ => Self::Unknown,
        }
    }
}

impl fmt::Display for DirectionClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl DirectionClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Outbound => "outbound",
            Self::Unknown => "unknown",
        }
    }
}

/// 端口匹配：精确端口或闭区间范围。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortMatch {
    Exact(u16),
    /// 闭区间 [lo, hi]。
    Range(u16, u16),
}

impl PortMatch {
    /// `"443"` 精确；`"8000-9000"` 闭区间范围。
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if let Some((lo, hi)) = text.split_once('-') {
            let lo: u16 = lo
                .trim()
                .parse()
                .map_err(|_| format!("invalid port: {lo:?}"))?;
            let hi: u16 = hi
                .trim()
                .parse()
                .map_err(|_| format!("invalid port: {hi:?}"))?;
            if lo > hi {
                return Err(format!("invalid port range: {text}"));
            }
            return Ok(Self::Range(lo, hi));
        }
        let port: u16 = text.parse().map_err(|_| format!("invalid port: {text}"))?;
        Ok(Self::Exact(port))
    }

    pub fn contains(&self, port: u16) -> bool {
        match self {
            Self::Exact(expected) => *expected == port,
            Self::Range(lo, hi) => port >= *lo && port <= *hi,
        }
    }
}

impl fmt::Display for PortMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(port) => write!(f, "{port}"),
            Self::Range(lo, hi) => write!(f, "{lo}-{hi}"),
        }
    }
}

impl Serialize for PortMatch {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for PortMatch {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// IP / CIDR 匹配。`"203.0.113.5"` 视为 /32 精确地址；`"203.0.113.0/24"` 为前缀匹配。
/// 仅当 IP 版本一致且前缀内一致才算命中；解析失败不匹配（绝不放宽）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let (addr_part, prefix_part) = match text.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (text, None),
        };
        let addr: IpAddr = addr_part
            .trim()
            .parse()
            .map_err(|_| format!("invalid ip address: {addr_part:?}"))?;
        let max = Self::max_prefix(&addr);
        let prefix = match prefix_part {
            None => max,
            Some(raw) => {
                let prefix: u8 = raw
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid prefix length: {raw:?}"))?;
                if prefix > max {
                    return Err(format!("prefix length {prefix} exceeds {max} for {addr}"));
                }
                prefix
            }
        };
        Ok(Self { addr, prefix })
    }

    fn max_prefix(addr: &IpAddr) -> u8 {
        match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        }
    }

    /// 匹配文本形式的 IP；无法解析（如缺失为空串）一律不匹配。
    pub fn contains(&self, ip: &str) -> bool {
        let Ok(parsed) = ip.trim().parse::<IpAddr>() else {
            return false;
        };
        match (self.addr, parsed) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = v4_prefix_mask(self.prefix);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = v6_prefix_mask(self.prefix);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

fn v4_prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    }
}

fn v6_prefix_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix as u32)
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.prefix == Self::max_prefix(&self.addr) {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

impl Serialize for IpNet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for IpNet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// 排除条目匹配的端点侧。`Any` 表示本地或远程任一端点命中即算。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EndpointSide {
    Local,
    Remote,
    Any,
}

/// 按方向排除：命中该归一化方向的全部网络事件（可配置影子/抑制）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DirectionExclusion {
    pub direction: DirectionClass,
    /// 供告警与指标归因的条目标识。
    #[serde(default)]
    pub id: Option<String>,
}

/// 按端点排除：本地 / 远程端点分别匹配；地址支持精确 IP 与 CIDR，
/// 端口支持精确与范围；可选按方向进一步收敛。
/// 注意：条目必须逐条显式配置具体 IP/前缀，禁止在默认配置中放行整个私有段。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EndpointExclusion {
    pub side: EndpointSide,
    #[serde(default)]
    pub addr: Option<IpNet>,
    #[serde(default)]
    pub port: Option<PortMatch>,
    #[serde(default)]
    pub direction: Option<DirectionClass>,
    #[serde(default)]
    pub id: Option<String>,
}

/// 按连接实例排除：五元组（各字段可选，`Some` 即必须精确一致）+ 连接标识/PID，
/// 仅在 `[valid_from, valid_from + window_secs]` 时间窗内生效；
/// 五元组在关闭事件之后被复用的新连接不被旧排除命中（由引擎跟踪关闭事件实现）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectionExclusion {
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub local_addr: Option<IpNet>,
    #[serde(default)]
    pub local_port: Option<u16>,
    #[serde(default)]
    pub remote_addr: Option<IpNet>,
    #[serde(default)]
    pub remote_port: Option<u16>,
    /// 采集器提供的连接标识（`collector.conn_id`）；`Some` 时必须精确一致。
    #[serde(default)]
    pub conn_id: Option<String>,
    /// 采集器直接给出的进程 PID；`Some` 时必须精确一致（PID 复用后不一致即不命中）。
    #[serde(default)]
    pub pid: Option<u32>,
    /// 排除窗口起点（含）。
    pub valid_from: chrono::DateTime<chrono::Utc>,
    /// 排除窗口长度（秒）；必须有限，超限被 `sanitized` 收敛。
    pub window_secs: u64,
    #[serde(default)]
    pub id: Option<String>,
}

/// 网络告警排除策略。默认全部为空：不做任何排除（含 RFC1918 私有段）。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NetworkExclusionPolicy {
    /// 影子模式：只标记（在命中证据中追加 `exclusion_shadow`）并计数，不抑制。
    #[serde(default)]
    pub shadow_only: bool,
    #[serde(default)]
    pub directions: Vec<DirectionExclusion>,
    #[serde(default)]
    pub endpoints: Vec<EndpointExclusion>,
    #[serde(default)]
    pub connections: Vec<ConnectionExclusion>,
}

impl NetworkExclusionPolicy {
    /// 收敛到有界配置：条目数与窗口长度超限一律截断，防止配置膨胀。
    pub fn sanitized(mut self) -> Self {
        self.directions.truncate(Thresholds::NET_EXCLUSION_MAX_ENTRIES);
        self.endpoints.truncate(Thresholds::NET_EXCLUSION_MAX_ENTRIES);
        self.connections
            .truncate(Thresholds::NET_EXCLUSION_MAX_ENTRIES);
        for entry in &mut self.connections {
            entry.window_secs = entry
                .window_secs
                .clamp(1, Thresholds::NET_EXCLUSION_MAX_WINDOW_SECS);
        }
        self
    }

    pub fn is_empty(&self) -> bool {
        self.directions.is_empty() && self.endpoints.is_empty() && self.connections.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_level_strings() {
        assert_eq!(RiskLevel::Low.as_str(), "low");
        assert_eq!(RiskLevel::Critical.as_str(), "critical");
        assert_eq!(RiskLevel::High.to_severity(), Severity::High);
    }

    #[test]
    fn config_is_clamped() {
        let cfg = DetectorConfig {
            max_subjects: usize::MAX,
            window_events: usize::MAX,
            window_secs: 0,
            max_rules_per_event: usize::MAX,
        }
        .sanitized();
        assert_eq!(cfg.max_subjects, HARD_MAX_SUBJECTS);
        assert_eq!(cfg.window_events, HARD_MAX_WINDOW_EVENTS);
        assert_eq!(cfg.window_secs, 1);
        assert_eq!(cfg.max_rules_per_event, HARD_MAX_RULES_PER_EVENT);
    }

    #[test]
    fn direction_class_parse_matches_collector_values() {
        assert_eq!(DirectionClass::parse("outbound"), DirectionClass::Outbound);
        assert_eq!(
            DirectionClass::parse("datagram_send"),
            DirectionClass::Outbound
        );
        assert_eq!(DirectionClass::parse("inbound"), DirectionClass::Inbound);
        assert_eq!(
            DirectionClass::parse("datagram_recv"),
            DirectionClass::Inbound
        );
        assert_eq!(DirectionClass::parse(""), DirectionClass::Unknown);
        assert_eq!(DirectionClass::parse("whatever"), DirectionClass::Unknown);
    }

    #[test]
    fn ip_net_exact_and_cidr_match() {
        let exact = IpNet::parse("198.51.100.5").unwrap();
        assert!(exact.contains("198.51.100.5"));
        assert!(!exact.contains("198.51.100.6"));
        let cidr = IpNet::parse("203.0.113.0/25").unwrap();
        assert!(cidr.contains("203.0.113.1"));
        assert!(cidr.contains("203.0.113.127"));
        assert!(!cidr.contains("203.0.113.128"));
        assert!(!cidr.contains("203.0.114.1"));
        let v6 = IpNet::parse("2001:db8::/32").unwrap();
        assert!(v6.contains("2001:db8::1"));
        assert!(!v6.contains("2001:db9::1"));
        // 版本不一致不匹配；解析失败（空串）不匹配。
        assert!(!cidr.contains("2001:db8::1"));
        assert!(!cidr.contains(""));
        // 边界前缀。
        let zero = IpNet::parse("0.0.0.0/0").unwrap();
        assert!(zero.contains("1.2.3.4"));
        assert!(IpNet::parse("203.0.113.0/33").is_err());
        assert!(IpNet::parse("not-an-ip").is_err());
        // 精确地址序列化往返不携带 /32。
        assert_eq!(IpNet::parse("198.51.100.5").unwrap().to_string(), "198.51.100.5");
        assert_eq!(
            serde_json::to_value(IpNet::parse("203.0.113.0/25").unwrap()).unwrap(),
            serde_json::json!("203.0.113.0/25")
        );
    }

    #[test]
    fn port_match_exact_and_range() {
        let exact = PortMatch::parse("443").unwrap();
        assert!(exact.contains(443));
        assert!(!exact.contains(444));
        let range = PortMatch::parse("8000-9000").unwrap();
        assert!(range.contains(8000) && range.contains(9000));
        assert!(range.contains(8500));
        assert!(!range.contains(7999));
        assert!(!range.contains(9001));
        assert!(PortMatch::parse("9000-8000").is_err());
        assert!(PortMatch::parse("x").is_err());
        assert_eq!(
            serde_json::to_value(PortMatch::parse("8000-9000").unwrap()).unwrap(),
            serde_json::json!("8000-9000")
        );
    }

    #[test]
    fn default_exclusion_policy_is_empty() {
        let policy = NetworkExclusionPolicy::default();
        assert!(policy.is_empty());
        assert!(!policy.shadow_only);
        // 默认策略经 JSON 往返仍为空：不内置任何方向 / 端点 / 私有段放行。
        let round_trip: NetworkExclusionPolicy =
            serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(round_trip, policy);
    }

    #[test]
    fn exclusion_policy_sanitized_clamps_entries_and_window() {
        let entries: Vec<DirectionExclusion> = (0..Thresholds::NET_EXCLUSION_MAX_ENTRIES + 10)
            .map(|_| DirectionExclusion {
                direction: DirectionClass::Inbound,
                id: None,
            })
            .collect();
        let connection = ConnectionExclusion {
            protocol: Some("tcp".into()),
            local_addr: None,
            local_port: Some(50000),
            remote_addr: None,
            remote_port: None,
            conn_id: None,
            pid: None,
            valid_from: chrono::Utc::now(),
            window_secs: u64::MAX,
            id: None,
        };
        let policy = NetworkExclusionPolicy {
            shadow_only: true,
            directions: entries,
            endpoints: Vec::new(),
            connections: vec![connection],
        }
        .sanitized();
        assert_eq!(policy.directions.len(), Thresholds::NET_EXCLUSION_MAX_ENTRIES);
        assert_eq!(
            policy.connections[0].window_secs,
            Thresholds::NET_EXCLUSION_MAX_WINDOW_SECS
        );
    }
}
