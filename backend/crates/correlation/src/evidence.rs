//! 关联证据模型：证据等级、关联类型、关联依据与算法版本。
//!
//! 证据等级是本 crate 的核心契约。等级不可由调用方自行提升：只有
//! [`CorrelationReason`] 的构造方式决定了等级，调用方只能读取与展示。

use serde::{Deserialize, Serialize};

/// 关联算法语义版本。
///
/// 当判定规则（时间窗、优先级、匹配条件）发生**语义变化**时递增，
/// 使历史关联结果可被审计追溯。新增可选依据不提升版本。
pub const ALGORITHM_VERSION: &str = "m6.1";

/// 关联证据等级。数值越小证据越强，便于排序与比较。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Hash)]
#[serde(rename_all = "lowercase")]
pub enum EvidenceLevel {
    /// 唯一标识直接匹配（如 `process_instance_id` 相等）。
    Exact = 0,
    /// 多个可靠字段共同匹配，但缺唯一标识（如 device + pid + 时间窗 + 创建时间）。
    Strong = 1,
    /// 时间与上下文支持，缺少关键字段（如仅 device + pid + 时间窗）。
    Probable = 2,
    /// 仅有限的时间或地址相似性（如仅 IP 相同）。
    Weak = 3,
    /// 证据不足，**不建立正式关联**。
    Unconfirmed = 4,
}

impl EvidenceLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Strong => "strong",
            Self::Probable => "probable",
            Self::Weak => "weak",
            Self::Unconfirmed => "unconfirmed",
        }
    }

    /// 是否可作为"确定事实"展示。弱关联与未确认关系一律不得表述为事实。
    pub fn is_conclusive(self) -> bool {
        matches!(self, Self::Exact | Self::Strong)
    }

    /// 是否为推测性关系。前端必须对推测性关系显式标注。
    pub fn is_speculative(self) -> bool {
        matches!(self, Self::Probable | Self::Weak | Self::Unconfirmed)
    }

    /// 是否应被建立为正式关联。未确认关系不入结果集。
    pub fn is_established(self) -> bool {
        self != Self::Unconfirmed
    }
}

/// 关联关系类型。与前端关系图边类型、API `relation` 字段一一对应。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationKind {
    /// 进程实例 → 父进程实例。
    ProcessParent,
    /// 进程实例 → 子进程实例。
    ProcessChild,
    /// 进程实例 → 网络事件（进程产生的连接）。
    ProcessNetwork,
    /// 进程实例 → DNS 查询。
    ProcessDns,
    /// 网络事件 → 远程 IP。
    NetworkRemoteIp,
    /// DNS 查询 → 域名。
    DnsDomain,
    /// DNS 响应 IP → 网络事件目标 IP。
    DnsAnswerToConnection,
    /// 风险告警 → 相关事件（进程/网络/DNS）。
    AlertToEvent,
    /// 域名 → DNS 历史查询。
    DomainDnsHistory,
    /// IP → 网络事件。
    IpNetworkEvent,
}

impl CorrelationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProcessParent => "process_parent",
            Self::ProcessChild => "process_child",
            Self::ProcessNetwork => "process_network",
            Self::ProcessDns => "process_dns",
            Self::NetworkRemoteIp => "network_remote_ip",
            Self::DnsDomain => "dns_domain",
            Self::DnsAnswerToConnection => "dns_answer_to_connection",
            Self::AlertToEvent => "alert_to_event",
            Self::DomainDnsHistory => "domain_dns_history",
            Self::IpNetworkEvent => "ip_network_event",
        }
    }
}

/// 关联依据的枚举化标识。
///
/// 每个依据都对应**一个具体可验证的匹配事实**，避免自由文本依据导致
/// 前端无法稳定分支、审计无法复现。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationBasis {
    /// 进程实例标识完全相等（唯一标识）。
    InstanceIdMatch,
    /// `device_id` 相同。
    SameDevice,
    /// PID 相同（**仅辅助**，不可单独成立）。
    SamePid,
    /// 时间落在进程存活窗口内（创建时间 ≤ 事件时间 ≤ 退出时间/观测上界）。
    WithinProcessLifetime,
    /// 事件的进程归因状态由采集器标注为 `live_instance`。
    CollectorLiveInstance,
    /// 事件的进程归因状态由采集器标注为 `recent_exit`（进程刚退出）。
    CollectorRecentExit,
    /// 网络事件携带的内核连接标识相同（同一连接实例）。
    SameConnectionId,
    /// 网络事件五元组相同（**不足以**证明同一连接实例）。
    SameTuple,
    /// DNS 查询响应地址与连接目标地址相同。
    DnsAnswerContainsRemote,
    /// DNS 查询时间早于连接事件，且落在允许的时间窗内。
    DnsPrecedesConnection,
    /// 域名规范化后相同（小写、去尾点）。
    SameNormalizedDomain,
    /// 同一进程实例（作为上下文依据，不单独证明具体行为）。
    ///
    /// 与 [`Self::InstanceIdMatch`] 的区别：实例相同能证明"同一实体"，
    /// 但不能证明"该实体执行了这条具体连接/查询"，因此不作为唯一标识级证据。
    SameProcessInstance,
    /// 风险事件显式携带该事件的 `event_id` 作为证据。
    AlertReferencesEvent,
    /// 风险事件与事件共享 `correlation_id`。
    SameCorrelationId,
    /// 父进程 PID 相同。
    SameParentPid,
    /// 父进程实例在时间上覆盖子进程创建时刻。
    ParentLifetimeCoversChild,
    /// 事件的关键字段与调查实体完全一致（该关系由实体定义本身给出，例如
    /// "以 IP X 为中心的事件列表"中每条事件的 `remote_addr` 就是 X）。
    EntityFieldMatch,
}

impl CorrelationBasis {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InstanceIdMatch => "instance_id_match",
            Self::SameDevice => "same_device",
            Self::SamePid => "same_pid",
            Self::WithinProcessLifetime => "within_process_lifetime",
            Self::CollectorLiveInstance => "collector_live_instance",
            Self::CollectorRecentExit => "collector_recent_exit",
            Self::SameConnectionId => "same_connection_id",
            Self::SameTuple => "same_tuple",
            Self::DnsAnswerContainsRemote => "dns_answer_contains_remote",
            Self::DnsPrecedesConnection => "dns_precedes_connection",
            Self::SameNormalizedDomain => "same_normalized_domain",
            Self::SameProcessInstance => "same_process_instance",
            Self::AlertReferencesEvent => "alert_references_event",
            Self::SameCorrelationId => "same_correlation_id",
            Self::SameParentPid => "same_parent_pid",
            Self::ParentLifetimeCoversChild => "parent_lifetime_covers_child",
            Self::EntityFieldMatch => "entity_field_match",
        }
    }

    /// 面向使用者的中文说明。**必须**描述实际匹配到的事实，不得夸大。
    pub fn describe(self) -> &'static str {
        match self {
            Self::InstanceIdMatch => "进程实例标识完全一致",
            Self::SameDevice => "同一设备",
            Self::SamePid => "PID 相同（PID 可被复用，不能单独作为依据）",
            Self::WithinProcessLifetime => "事件时间落在进程存活窗口内",
            Self::CollectorLiveInstance => "采集器在事件发生时归因到存活进程实例",
            Self::CollectorRecentExit => "采集器归因到刚退出的进程实例",
            Self::SameConnectionId => "同一内核连接标识",
            Self::SameTuple => "五元组相同（不证明同一连接实例）",
            Self::DnsAnswerContainsRemote => "DNS 响应地址包含该连接目标地址",
            Self::DnsPrecedesConnection => "DNS 查询时间早于连接事件且处于允许窗口内",
            Self::SameNormalizedDomain => "域名规范化后一致",
            Self::SameProcessInstance => "同一进程实例",
            Self::AlertReferencesEvent => "风险事件显式引用了该事件 ID",
            Self::SameCorrelationId => "与风险事件共享关联标识",
            Self::SameParentPid => "父进程 PID 相同",
            Self::ParentLifetimeCoversChild => "父进程存活时间覆盖子进程创建时刻",
            Self::EntityFieldMatch => "事件字段与调查实体完全一致",
        }
    }

    /// 该依据单独成立时能提供的最高证据等级。
    ///
    /// 关键约束：[`Self::SamePid`] 与 [`Self::SameTuple`] 单独成立时最高只到
    /// [`EvidenceLevel::Weak`] —— PID 可复用、五元组可被不同连接实例复用。
    pub fn max_level_alone(self) -> EvidenceLevel {
        match self {
            Self::InstanceIdMatch => EvidenceLevel::Exact,
            Self::SameDevice
            | Self::SamePid
            | Self::SameTuple
            | Self::SameNormalizedDomain
            | Self::SameParentPid => EvidenceLevel::Weak,
            // 采集器已做存活实例归因，但只有归因字符串、没有实例标识时不构成精确证据。
            Self::CollectorLiveInstance | Self::CollectorRecentExit => EvidenceLevel::Probable,
            Self::WithinProcessLifetime
            | Self::SameConnectionId
            | Self::DnsAnswerContainsRemote
            | Self::DnsPrecedesConnection
            | Self::ParentLifetimeCoversChild
            | Self::SameProcessInstance => EvidenceLevel::Strong,
            Self::AlertReferencesEvent | Self::SameCorrelationId | Self::EntityFieldMatch => {
                EvidenceLevel::Exact
            }
        }
    }
}

/// 一条关联的完整依据记录。
///
/// 不实现 `Default`：证据不能被"默认初始化"，必须显式构造。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct CorrelationReason {
    kind: CorrelationKind,
    level: EvidenceLevel,
    basis: Vec<CorrelationBasis>,
    algorithm: String,
    /// 人类可读的一句话结论，由依据自动派生，禁止调用方随意覆盖。
    summary: String,
}

impl CorrelationReason {
    /// 由显式依据构造关联理由，并按依据组合推导证据等级。
    ///
    /// 等级推导规则（可审计、确定）：
    /// - 含任一"本身即唯一标识"的依据 → [`EvidenceLevel::Exact`]
    /// - 否则若含任一 [`EvidenceLevel::Strong`] 级依据 **且** 至少两个依据 → `Strong`
    /// - 否则若含 Strong 级依据或采集器归因 → `Probable`
    /// - 否则若存在依据 → `Weak`
    /// - 空依据 → `Unconfirmed`（不得建立关联）
    pub fn new(kind: CorrelationKind, basis: Vec<CorrelationBasis>) -> Self {
        let level = derive_level(&basis);
        Self::finish(kind, level, basis)
    }

    /// 在上限约束下构造关联理由。
    ///
    /// `cap` **只能降低**等级，永远不能提升：最终等级取推导值与上限中较弱的一个。
    /// 用于领域规则比通用推导更保守的场景（例如 DNS 响应含目标 IP 也不足以证明
    /// "该进程使用了该域名"，必须把上限压到 `Probable`）。
    pub fn new_capped(
        kind: CorrelationKind,
        basis: Vec<CorrelationBasis>,
        cap: EvidenceLevel,
    ) -> Self {
        // 枚举值越大越弱，故取 max 即为"较弱者"。
        let level = derive_level(&basis).max(cap);
        Self::finish(kind, level, basis)
    }

    fn finish(
        kind: CorrelationKind,
        level: EvidenceLevel,
        basis: Vec<CorrelationBasis>,
    ) -> Self {
        let summary = build_summary(level, &basis);
        Self {
            kind,
            level,
            basis,
            algorithm: ALGORITHM_VERSION.to_string(),
            summary,
        }
    }

    /// 证据不足的占位理由。`level` 恒为 `Unconfirmed`，调用方必须丢弃该关联。
    pub fn unconfirmed(kind: CorrelationKind, summary: impl Into<String>) -> Self {
        Self {
            kind,
            level: EvidenceLevel::Unconfirmed,
            basis: Vec::new(),
            algorithm: ALGORITHM_VERSION.to_string(),
            summary: summary.into(),
        }
    }

    pub fn kind(&self) -> CorrelationKind {
        self.kind
    }

    pub fn level(&self) -> EvidenceLevel {
        self.level
    }

    pub fn basis(&self) -> &[CorrelationBasis] {
        &self.basis
    }

    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    pub fn summary(&self) -> &str {
        &self.summary
    }

    /// 依据的稳定字符串列表，供 API 直接序列化。
    pub fn basis_ids(&self) -> Vec<&'static str> {
        self.basis.iter().map(|b| b.as_str()).collect()
    }

    /// 依据的中文说明列表。
    pub fn basis_descriptions(&self) -> Vec<&'static str> {
        self.basis.iter().map(|b| b.describe()).collect()
    }
}

fn derive_level(basis: &[CorrelationBasis]) -> EvidenceLevel {
    if basis.is_empty() {
        return EvidenceLevel::Unconfirmed;
    }
    // 只要存在任一条"本身即唯一标识"的依据，整体即为 Exact。
    if basis
        .iter()
        .any(|b| b.max_level_alone() == EvidenceLevel::Exact)
    {
        return EvidenceLevel::Exact;
    }
    let has_strong = basis
        .iter()
        .any(|b| b.max_level_alone() == EvidenceLevel::Strong);
    let has_collector = basis.iter().any(|b| {
        matches!(
            b,
            CorrelationBasis::CollectorLiveInstance | CorrelationBasis::CollectorRecentExit
        )
    });
    // 单一字段（即使时间窗成立）不足以称 Strong：必须至少两个独立依据。
    if has_strong && basis.len() >= 2 {
        EvidenceLevel::Strong
    } else if has_strong || has_collector {
        EvidenceLevel::Probable
    } else {
        EvidenceLevel::Weak
    }
}

fn build_summary(level: EvidenceLevel, basis: &[CorrelationBasis]) -> String {
    if basis.is_empty() {
        return "证据不足，未建立关联".to_string();
    }
    let joined = basis
        .iter()
        .map(|b| b.describe())
        .collect::<Vec<_>>()
        .join("；");
    let prefix = match level {
        EvidenceLevel::Exact => "确定",
        EvidenceLevel::Strong => "强证据",
        EvidenceLevel::Probable => "较可能（推测）",
        EvidenceLevel::Weak => "弱证据（推测）",
        EvidenceLevel::Unconfirmed => "证据不足",
    };
    format!("{prefix}：{joined}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_id_match_yields_exact() {
        let reason = CorrelationReason::new(
            CorrelationKind::ProcessNetwork,
            vec![CorrelationBasis::InstanceIdMatch],
        );
        assert_eq!(reason.level(), EvidenceLevel::Exact);
        assert!(reason.level().is_conclusive());
        assert!(!reason.level().is_speculative());
    }

    #[test]
    fn pid_alone_never_exceeds_weak() {
        for basis in [
            vec![CorrelationBasis::SamePid],
            vec![CorrelationBasis::SamePid, CorrelationBasis::SameDevice],
            vec![CorrelationBasis::SameTuple],
        ] {
            let reason = CorrelationReason::new(CorrelationKind::ProcessNetwork, basis);
            assert_eq!(
                reason.level(),
                EvidenceLevel::Weak,
                "PID/五元组单独匹配不得高于 weak"
            );
            assert!(reason.level().is_speculative());
        }
    }

    #[test]
    fn strong_requires_two_independent_bases() {
        let single = CorrelationReason::new(
            CorrelationKind::ProcessNetwork,
            vec![CorrelationBasis::WithinProcessLifetime],
        );
        assert_eq!(single.level(), EvidenceLevel::Probable);

        let combined = CorrelationReason::new(
            CorrelationKind::ProcessNetwork,
            vec![
                CorrelationBasis::SameDevice,
                CorrelationBasis::SamePid,
                CorrelationBasis::WithinProcessLifetime,
            ],
        );
        assert_eq!(combined.level(), EvidenceLevel::Strong);
        assert!(combined.level().is_conclusive());
    }

    #[test]
    fn empty_basis_is_unconfirmed_and_not_established() {
        let reason =
            CorrelationReason::new(CorrelationKind::DnsAnswerToConnection, Vec::new());
        assert_eq!(reason.level(), EvidenceLevel::Unconfirmed);
        assert!(!reason.level().is_established());
        assert!(reason.level().is_speculative());
    }

    #[test]
    fn unconfirmed_constructor_is_not_established() {
        let reason = CorrelationReason::unconfirmed(
            CorrelationKind::ProcessParent,
            "父进程信息缺失",
        );
        assert_eq!(reason.level(), EvidenceLevel::Unconfirmed);
        assert!(!reason.level().is_established());
        assert!(reason.basis_ids().is_empty());
    }

    #[test]
    fn level_ordering_puts_exact_first() {
        assert!(EvidenceLevel::Exact < EvidenceLevel::Strong);
        assert!(EvidenceLevel::Strong < EvidenceLevel::Probable);
        assert!(EvidenceLevel::Probable < EvidenceLevel::Weak);
        assert!(EvidenceLevel::Weak < EvidenceLevel::Unconfirmed);
    }

    #[test]
    fn basis_and_kind_strings_are_stable() {
        assert_eq!(CorrelationBasis::InstanceIdMatch.as_str(), "instance_id_match");
        assert_eq!(CorrelationKind::ProcessNetwork.as_str(), "process_network");
        assert_eq!(CorrelationKind::DnsAnswerToConnection.as_str(), "dns_answer_to_connection");
        assert_eq!(EvidenceLevel::Exact.as_str(), "exact");
    }

    #[test]
    fn summary_never_claims_certainty_for_weak_evidence() {
        let weak = CorrelationReason::new(
            CorrelationKind::NetworkRemoteIp,
            vec![CorrelationBasis::SameTuple],
        );
        assert!(weak.summary().contains("推测"));
        let exact = CorrelationReason::new(
            CorrelationKind::ProcessNetwork,
            vec![CorrelationBasis::InstanceIdMatch],
        );
        assert!(exact.summary().starts_with("确定"));
        assert!(exact.summary().contains("进程实例标识完全一致"));
    }

    #[test]
    fn reason_roundtrips_through_json() {
        let reason = CorrelationReason::new(
            CorrelationKind::DnsAnswerToConnection,
            vec![
                CorrelationBasis::DnsAnswerContainsRemote,
                CorrelationBasis::DnsPrecedesConnection,
            ],
        );
        let json = serde_json::to_string(&reason).unwrap();
        let decoded: CorrelationReason = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, reason);
        assert_eq!(decoded.algorithm(), ALGORITHM_VERSION);
    }

    #[test]
    fn alert_reference_is_exact_evidence() {
        let reason = CorrelationReason::new(
            CorrelationKind::AlertToEvent,
            vec![CorrelationBasis::AlertReferencesEvent],
        );
        assert_eq!(reason.level(), EvidenceLevel::Exact);
    }

    #[test]
    fn cap_can_only_lower_evidence_never_raise_it() {
        let basis = vec![
            CorrelationBasis::DnsAnswerContainsRemote,
            CorrelationBasis::DnsPrecedesConnection,
            CorrelationBasis::SameProcessInstance,
        ];
        let derived = CorrelationReason::new(CorrelationKind::DnsAnswerToConnection, basis.clone());
        assert_eq!(derived.level(), EvidenceLevel::Strong);

        let capped = CorrelationReason::new_capped(
            CorrelationKind::DnsAnswerToConnection,
            basis.clone(),
            EvidenceLevel::Probable,
        );
        assert_eq!(capped.level(), EvidenceLevel::Probable);
        assert!(capped.level().is_speculative());

        // 上限比推导值更强时不得提升等级
        let not_raised = CorrelationReason::new_capped(
            CorrelationKind::DnsAnswerToConnection,
            vec![CorrelationBasis::SamePid],
            EvidenceLevel::Exact,
        );
        assert_eq!(not_raised.level(), EvidenceLevel::Weak);
    }

    #[test]
    fn same_process_instance_alone_is_not_exact() {
        let reason =
            CorrelationReason::new(CorrelationKind::ProcessDns, vec![CorrelationBasis::SameProcessInstance]);
        assert_eq!(reason.level(), EvidenceLevel::Probable);
        assert!(reason.level().is_speculative());
    }
}
