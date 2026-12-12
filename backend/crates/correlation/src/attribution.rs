//! 事件→进程实例归因，以及 DNS 查询→网络连接的关联判定（M6-C / M6-D）。
//!
//! 审计结论（`docs/phase4/m6/data-model-audit.md` §3.3）：网络事件中只有 0.07%
//! 携带 `process_instance_id`，且 99.98% 的归因状态为 `unmatched`。因此本模块
//! 必须能诚实地表达"这个网络事件**无法**可靠归因到某个进程实例"，而不是
//! 退而求其次强行挂一个 PID 相同的实例。

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::evidence::{CorrelationBasis, CorrelationKind, CorrelationReason, EvidenceLevel};
use crate::instance::InstanceFacts;
use crate::temporal::WindowPolicy;

/// 事件归因结果。
#[derive(Debug, Clone, PartialEq)]
pub enum Attribution {
    /// 已由唯一标识精确命中（`process_instance_id` 相等），调用方直接采用。
    Exact { reason: CorrelationReason },
    /// 无唯一标识，但多个独立依据共同支持归属。
    Attributed { reason: CorrelationReason },
    /// 同设备同 PID 存在时间重叠的其他实例，无法判定归属。
    Ambiguous { reason: CorrelationReason },
    /// 证据不足：不建立关联。
    Unattributable { reason: CorrelationReason },
}

impl Attribution {
    pub fn level(&self) -> EvidenceLevel {
        match self {
            Self::Exact { reason }
            | Self::Attributed { reason }
            | Self::Ambiguous { reason }
            | Self::Unattributable { reason } => reason.level(),
        }
    }

    pub fn reason(&self) -> &CorrelationReason {
        match self {
            Self::Exact { reason }
            | Self::Attributed { reason }
            | Self::Ambiguous { reason }
            | Self::Unattributable { reason } => reason,
        }
    }
}

/// 唯一标识精确归因。
pub fn attribute_by_instance_id(kind: CorrelationKind) -> Attribution {
    Attribution::Exact {
        reason: CorrelationReason::new(kind, vec![CorrelationBasis::InstanceIdMatch]),
    }
}

/// 通过 `device_id` + `pid` + 存活时间窗把事件归因到目标实例。
///
/// `same_pid_instances` 必须是**同一设备同一 PID** 的全部实例（含目标实例），
/// 由仓储层用 SQL 提供；本函数据此判定 PID 复用歧义。
///
/// 等级规则：
/// - 目标实例不覆盖事件时间 → `Unattributable`
/// - 事件缺少 PID / 目标实例缺少创建时间 → `Unattributable`
/// - 存在时间重叠的同 PID 其他实例 → `Ambiguous`（只给 Weak，不选定）
/// - 否则 → `Attributed`（3 个独立依据，Strong）
#[allow(clippy::too_many_arguments)]
pub fn attribute_by_pid(
    kind: CorrelationKind,
    event_device: Uuid,
    event_pid: Option<u32>,
    event_time: DateTime<Utc>,
    target: &InstanceFacts,
    same_pid_instances: &[InstanceFacts],
    policy: &WindowPolicy,
) -> Attribution {
    let Some(pid) = event_pid else {
        return Attribution::Unattributable {
            reason: CorrelationReason::unconfirmed(kind, "事件未记录进程 PID，无法归因"),
        };
    };
    if event_device != target.device_id {
        return Attribution::Unattributable {
            reason: CorrelationReason::unconfirmed(kind, "事件与目标实例不属于同一设备"),
        };
    }
    if pid != target.pid {
        return Attribution::Unattributable {
            reason: CorrelationReason::unconfirmed(kind, "事件 PID 与目标实例 PID 不一致"),
        };
    }
    if target.create_time.is_none() {
        return Attribution::Unattributable {
            reason: CorrelationReason::unconfirmed(
                kind,
                "目标实例缺少创建事件时间，无法用时间窗证明归属",
            ),
        };
    }
    if !target.covers(event_time, policy) {
        return Attribution::Unattributable {
            reason: CorrelationReason::unconfirmed(kind, "事件时间不在目标实例存活窗口内"),
        };
    }

    let overlapping: Vec<&InstanceFacts> = same_pid_instances
        .iter()
        .filter(|other| other.instance_id != target.instance_id)
        .filter(|other| other.same_pid(target))
        .filter(|other| other.window_overlaps(target, policy))
        .filter(|other| other.covers(event_time, policy))
        .collect();

    if !overlapping.is_empty() {
        return Attribution::Ambiguous {
            reason: CorrelationReason::new(
                kind,
                vec![CorrelationBasis::SameDevice, CorrelationBasis::SamePid],
            ),
        };
    }

    Attribution::Attributed {
        reason: CorrelationReason::new(
            kind,
            vec![
                CorrelationBasis::SameDevice,
                CorrelationBasis::SamePid,
                CorrelationBasis::WithinProcessLifetime,
            ],
        ),
    }
}

/// 采集器自述的归因状态。仅作补充依据，**不能**提升到 Strong 以上。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectorAttribution {
    LiveInstance,
    RecentExit,
    Unmatched,
    Missing,
}

impl CollectorAttribution {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw {
            Some("live_instance") => Self::LiveInstance,
            Some("recent_exit") => Self::RecentExit,
            Some("unmatched") => Self::Unmatched,
            _ => Self::Missing,
        }
    }

    /// 采集器是否自述成功归因。`unmatched` 是**负证据**，必须显式记录。
    pub fn is_attributed(self) -> bool {
        matches!(self, Self::LiveInstance | Self::RecentExit)
    }

    pub fn basis(self) -> Option<CorrelationBasis> {
        match self {
            Self::LiveInstance => Some(CorrelationBasis::CollectorLiveInstance),
            Self::RecentExit => Some(CorrelationBasis::CollectorRecentExit),
            _ => None,
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Self::LiveInstance => "采集器归因到存活实例",
            Self::RecentExit => "采集器归因到刚退出的实例",
            Self::Unmatched => "采集器未匹配到进程实例",
            Self::Missing => "采集器未提供归因状态",
        }
    }
}

/// DNS 查询与网络连接之间的关联判定输入。
#[derive(Debug, Clone)]
pub struct DnsConnectionInput<'a> {
    pub dns_time: DateTime<Utc>,
    pub dns_answer_ips: &'a [String],
    pub dns_instance: Option<Uuid>,
    pub dns_pid: Option<u32>,
    pub dns_device: Uuid,
    pub connection_time: DateTime<Utc>,
    pub connection_remote: &'a str,
    pub connection_device: Uuid,
    pub connection_instance: Option<Uuid>,
    pub connection_pid: Option<u32>,
}

/// 判定一条 DNS 查询能否解释一条网络连接。
///
/// 返回 `None` 表示**不建立关联**：DNS 响应中不含该目标地址，或连接早于查询。
///
/// 等级规则（保守，禁止"IP 相同 ⇒ 该进程用了该域名"）：
/// - 响应含目标 IP + 查询在前 + 同一进程实例 → `Strong`
/// - 响应含目标 IP + 查询在前 + 同设备同 PID → `Strong`
/// - 响应含目标 IP + 查询在前 + 无进程关联 → `Probable`
/// - 响应含目标 IP 但查询晚于连接 → `Weak`（更像缓存/无关查询，不得当依据）
/// - 跨设备 → 不建立关联
pub fn link_dns_to_connection(
    input: &DnsConnectionInput<'_>,
    policy: &WindowPolicy,
) -> Option<CorrelationReason> {
    if input.dns_device != input.connection_device {
        return None;
    }
    let target = input.connection_remote.trim();
    let contains = !target.is_empty()
        && input
            .dns_answer_ips
            .iter()
            .any(|ip| crate::temporal::normalize_ip(ip) == crate::temporal::normalize_ip(target));
    if !contains {
        return None;
    }

    let mut basis = vec![CorrelationBasis::DnsAnswerContainsRemote];
    let same_instance = matches!((input.dns_instance, input.connection_instance), (Some(a), Some(b)) if a == b);
    let same_pid = matches!((input.dns_pid, input.connection_pid), (Some(a), Some(b)) if a == b);

    if same_instance {
        basis.push(CorrelationBasis::SameProcessInstance);
    } else if same_pid {
        basis.push(CorrelationBasis::SamePid);
    }
    let process_linked = same_instance || same_pid;

    if policy.dns_explains_connection(input.dns_time, input.connection_time) {
        basis.push(CorrelationBasis::DnsPrecedesConnection);
        // 上限：即便同一实例，也不能断定"该连接使用了该域名"（DNS 缓存 / CDN / 共享 IP）。
        let cap = if process_linked {
            EvidenceLevel::Strong
        } else {
            EvidenceLevel::Probable
        };
        return Some(CorrelationReason::new_capped(
            CorrelationKind::DnsAnswerToConnection,
            basis,
            cap,
        ));
    }

    // 查询发生在连接之后：无法作为该连接的解释来源。
    // 只有在同一实例时才保留一条 Weak 关联，供调查参考。
    if same_instance {
        return Some(CorrelationReason::new_capped(
            CorrelationKind::DnsAnswerToConnection,
            basis,
            EvidenceLevel::Weak,
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(rfc3339: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(rfc3339).unwrap().with_timezone(&Utc)
    }

    fn instance(pid: u32, create: &str, exit: Option<&str>, last: &str) -> InstanceFacts {
        InstanceFacts {
            instance_id: Uuid::new_v4(),
            device_id: Uuid::nil(),
            pid,
            parent_pid: None,
            create_time: Some(at(create)),
            exit_time: exit.map(at),
            last_observed: at(last),
        }
    }

    #[test]
    fn instance_id_match_is_exact_and_conclusive() {
        let attribution = attribute_by_instance_id(CorrelationKind::ProcessNetwork);
        assert_eq!(attribution.level(), EvidenceLevel::Exact);
        assert!(attribution.level().is_conclusive());
    }

    #[test]
    fn pid_time_window_attribution_is_strong() {
        let policy = WindowPolicy::DEFAULT;
        let target = instance(4242, "2026-12-12T10:00:00Z", None, "2026-12-12T10:30:00Z");
        let attribution = attribute_by_pid(
            CorrelationKind::ProcessNetwork,
            Uuid::nil(),
            Some(4242),
            at("2026-12-12T10:10:00Z"),
            &target,
            std::slice::from_ref(&target),
            &policy,
        );
        assert_eq!(attribution.level(), EvidenceLevel::Strong);
        assert!(attribution.level().is_conclusive());
    }

    #[test]
    fn overlapping_same_pid_instances_force_ambiguity() {
        let policy = WindowPolicy::DEFAULT;
        let target = instance(4242, "2026-12-12T10:00:00Z", None, "2026-12-12T10:30:00Z");
        let mut other = instance(4242, "2026-12-12T10:05:00Z", None, "2026-12-12T10:20:00Z");
        other.instance_id = Uuid::new_v4();
        let attribution = attribute_by_pid(
            CorrelationKind::ProcessNetwork,
            Uuid::nil(),
            Some(4242),
            at("2026-12-12T10:10:00Z"),
            &target,
            &[target.clone(), other],
            &policy,
        );
        assert_eq!(attribution.level(), EvidenceLevel::Weak);
        assert!(matches!(attribution, Attribution::Ambiguous { .. }));
    }

    #[test]
    fn event_outside_lifetime_is_unattributable() {
        let policy = WindowPolicy::DEFAULT;
        let target = instance(
            4242,
            "2026-12-12T10:00:00Z",
            Some("2026-12-12T10:05:00Z"),
            "2026-12-12T10:05:00Z",
        );
        let attribution = attribute_by_pid(
            CorrelationKind::ProcessNetwork,
            Uuid::nil(),
            Some(4242),
            at("2026-12-12T11:00:00Z"),
            &target,
            std::slice::from_ref(&target),
            &policy,
        );
        assert_eq!(attribution.level(), EvidenceLevel::Unconfirmed);
        assert!(!attribution.level().is_established());
    }

    #[test]
    fn missing_pid_or_device_mismatch_is_unattributable() {
        let policy = WindowPolicy::DEFAULT;
        let target = instance(4242, "2026-12-12T10:00:00Z", None, "2026-12-12T10:30:00Z");

        let no_pid = attribute_by_pid(
            CorrelationKind::ProcessNetwork,
            Uuid::nil(),
            None,
            at("2026-12-12T10:10:00Z"),
            &target,
            std::slice::from_ref(&target),
            &policy,
        );
        assert_eq!(no_pid.level(), EvidenceLevel::Unconfirmed);

        let other_device = attribute_by_pid(
            CorrelationKind::ProcessNetwork,
            Uuid::new_v4(),
            Some(4242),
            at("2026-12-12T10:10:00Z"),
            &target,
            std::slice::from_ref(&target),
            &policy,
        );
        assert_eq!(other_device.level(), EvidenceLevel::Unconfirmed);

        let other_pid = attribute_by_pid(
            CorrelationKind::ProcessNetwork,
            Uuid::nil(),
            Some(99),
            at("2026-12-12T10:10:00Z"),
            &target,
            std::slice::from_ref(&target),
            &policy,
        );
        assert_eq!(other_pid.level(), EvidenceLevel::Unconfirmed);
    }

    #[test]
    fn instance_without_create_time_cannot_be_time_attributed() {
        let policy = WindowPolicy::DEFAULT;
        let mut target = instance(4242, "2026-12-12T10:00:00Z", None, "2026-12-12T10:30:00Z");
        target.create_time = None;
        let attribution = attribute_by_pid(
            CorrelationKind::ProcessNetwork,
            Uuid::nil(),
            Some(4242),
            at("2026-12-12T10:10:00Z"),
            &target,
            std::slice::from_ref(&target),
            &policy,
        );
        assert_eq!(attribution.level(), EvidenceLevel::Unconfirmed);
    }

    #[test]
    fn collector_attribution_parses_and_never_upgrades() {
        assert!(CollectorAttribution::parse(Some("live_instance")).is_attributed());
        assert!(CollectorAttribution::parse(Some("recent_exit")).is_attributed());
        assert!(!CollectorAttribution::parse(Some("unmatched")).is_attributed());
        assert!(!CollectorAttribution::parse(None).is_attributed());
        assert!(CollectorAttribution::parse(None).basis().is_none());
        assert_eq!(
            CollectorAttribution::parse(Some("unmatched")).describe(),
            "采集器未匹配到进程实例"
        );
    }

    #[test]
    fn dns_with_matching_ip_and_process_is_strong_not_exact() {
        let policy = WindowPolicy::DEFAULT;
        let instance_id = Uuid::new_v4();
        let answers = vec!["93.184.216.34".to_string()];
        let reason = link_dns_to_connection(
            &DnsConnectionInput {
                dns_time: at("2026-12-12T10:00:00Z"),
                dns_answer_ips: &answers,
                dns_instance: Some(instance_id),
                dns_pid: Some(4242),
                dns_device: Uuid::nil(),
                connection_time: at("2026-12-12T10:00:30Z"),
                connection_remote: "93.184.216.34",
                connection_device: Uuid::nil(),
                connection_instance: Some(instance_id),
                connection_pid: Some(4242),
            },
            &policy,
        )
        .expect("linked");
        // 同实例也不得升到 Exact：DNS 缓存/CDN 使"该连接用了该域名"不可证
        assert_eq!(reason.level(), EvidenceLevel::Strong);
        assert!(reason.basis().contains(&CorrelationBasis::SameProcessInstance));
        assert!(reason.basis().contains(&CorrelationBasis::DnsPrecedesConnection));
    }

    #[test]
    fn dns_without_process_link_stays_probable() {
        let policy = WindowPolicy::DEFAULT;
        let answers = vec!["93.184.216.34".to_string()];
        let reason = link_dns_to_connection(
            &DnsConnectionInput {
                dns_time: at("2026-12-12T10:00:00Z"),
                dns_answer_ips: &answers,
                dns_instance: None,
                dns_pid: None,
                dns_device: Uuid::nil(),
                connection_time: at("2026-12-12T10:00:30Z"),
                connection_remote: "93.184.216.34",
                connection_device: Uuid::nil(),
                connection_instance: None,
                connection_pid: None,
            },
            &policy,
        )
        .expect("linked");
        assert_eq!(reason.level(), EvidenceLevel::Probable);
        assert!(reason.level().is_speculative());
    }

    #[test]
    fn dns_without_matching_ip_is_not_linked() {
        let policy = WindowPolicy::DEFAULT;
        let answers = vec!["1.1.1.1".to_string()];
        assert!(link_dns_to_connection(
            &DnsConnectionInput {
                dns_time: at("2026-12-12T10:00:00Z"),
                dns_answer_ips: &answers,
                dns_instance: None,
                dns_pid: None,
                dns_device: Uuid::nil(),
                connection_time: at("2026-12-12T10:00:30Z"),
                connection_remote: "93.184.216.34",
                connection_device: Uuid::nil(),
                connection_instance: None,
                connection_pid: None,
            },
            &policy,
        )
        .is_none());
    }

    #[test]
    fn empty_answer_ips_never_link() {
        let policy = WindowPolicy::DEFAULT;
        assert!(link_dns_to_connection(
            &DnsConnectionInput {
                dns_time: at("2026-12-12T10:00:00Z"),
                dns_answer_ips: &[],
                dns_instance: None,
                dns_pid: None,
                dns_device: Uuid::nil(),
                connection_time: at("2026-12-12T10:00:30Z"),
                connection_remote: "",
                connection_device: Uuid::nil(),
                connection_instance: None,
                connection_pid: None,
            },
            &policy,
        )
        .is_none());
    }

    #[test]
    fn dns_after_connection_is_not_an_explanation() {
        let policy = WindowPolicy::DEFAULT;
        let answers = vec!["93.184.216.34".to_string()];
        // 无同实例 → 不建立关联
        assert!(link_dns_to_connection(
            &DnsConnectionInput {
                dns_time: at("2026-12-12T10:05:00Z"),
                dns_answer_ips: &answers,
                dns_instance: None,
                dns_pid: None,
                dns_device: Uuid::nil(),
                connection_time: at("2026-12-12T10:00:00Z"),
                connection_remote: "93.184.216.34",
                connection_device: Uuid::nil(),
                connection_instance: None,
                connection_pid: None,
            },
            &policy,
        )
        .is_none());

        // 同实例 → 保留 Weak，供调查参考
        let instance_id = Uuid::new_v4();
        let reason = link_dns_to_connection(
            &DnsConnectionInput {
                dns_time: at("2026-12-12T10:05:00Z"),
                dns_answer_ips: &answers,
                dns_instance: Some(instance_id),
                dns_pid: None,
                dns_device: Uuid::nil(),
                connection_time: at("2026-12-12T10:00:00Z"),
                connection_remote: "93.184.216.34",
                connection_device: Uuid::nil(),
                connection_instance: Some(instance_id),
                connection_pid: None,
            },
            &policy,
        )
        .expect("weak link kept");
        assert_eq!(reason.level(), EvidenceLevel::Weak);
    }

    #[test]
    fn cross_device_dns_never_links() {        let policy = WindowPolicy::DEFAULT;
        let answers = vec!["93.184.216.34".to_string()];
        assert!(link_dns_to_connection(
            &DnsConnectionInput {
                dns_time: at("2026-12-12T10:00:00Z"),
                dns_answer_ips: &answers,
                dns_instance: None,
                dns_pid: None,
                dns_device: Uuid::new_v4(),
                connection_time: at("2026-12-12T10:00:30Z"),
                connection_remote: "93.184.216.34",
                connection_device: Uuid::nil(),
                connection_instance: None,
                connection_pid: None,
            },
            &policy,
        )
        .is_none());
    }
}
