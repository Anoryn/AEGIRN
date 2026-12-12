//! 进程谱系推导（M6-B）。
//!
//! `parent_instance_id` 未持久化，因此父子关系只能由
//! `payload.parent_pid` + 同设备 + 实例存活时间窗推导。推导必须满足：
//!
//! 1. **不强行关联**：无候选时返回 `Missing`，多候选时返回 `Ambiguous`，
//!    绝不"取第一个"或"取最近一个"来伪造唯一父进程。
//! 2. **PID 复用必须显式处理**：多候选不是错误，是真实数据形态
//!    （实测同一 PID 48 小时内对应 26 个实例，见审计报告 §5.2）。
//! 3. **缺失创建事件即无法判定**：没有 `create_time` 就没有时间窗，返回 `Unresolved`。

use crate::evidence::{CorrelationBasis, CorrelationKind, CorrelationReason, EvidenceLevel};
use crate::instance::InstanceFacts;
use crate::temporal::WindowPolicy;

/// 单次推导允许返回的候选上限，防止一次查询产生无界响应。
pub const MAX_PARENT_CANDIDATES: usize = 8;

/// 父进程推导结果。**没有**"猜测"变体：不确定即显式不确定。
#[derive(Debug, Clone, PartialEq)]
pub enum ParentResolution {
    /// 唯一候选且其存活窗口覆盖子进程创建时刻。
    Resolved {
        parent: InstanceFacts,
        reason: CorrelationReason,
    },
    /// 多个候选同时覆盖子进程创建时刻（PID 复用 / 时间重叠）。不选定任何一个。
    Ambiguous {
        candidates: Vec<InstanceFacts>,
        reason: CorrelationReason,
    },
    /// 记录到 `parent_pid`，但同设备上找不到匹配的父实例。
    Missing { parent_pid: u32, reason: CorrelationReason },
    /// 缺少 `parent_pid`，或子进程缺少创建时间，无法做任何时间判定。
    Unresolved { reason: CorrelationReason },
}

impl ParentResolution {
    pub fn level(&self) -> EvidenceLevel {
        match self {
            Self::Resolved { reason, .. }
            | Self::Ambiguous { reason, .. }
            | Self::Missing { reason, .. }
            | Self::Unresolved { reason } => reason.level(),
        }
    }

    /// 是否建立了正式父子关联（`Ambiguous`/`Missing`/`Unresolved` 均不计入）。
    pub fn established_parent(&self) -> Option<&InstanceFacts> {
        match self {
            Self::Resolved { parent, reason } if reason.level().is_established() => Some(parent),
            _ => None,
        }
    }

    pub fn reason(&self) -> &CorrelationReason {
        match self {
            Self::Resolved { reason, .. }
            | Self::Ambiguous { reason, .. }
            | Self::Missing { reason, .. }
            | Self::Unresolved { reason } => reason,
        }
    }
}

/// 子进程推导结果。
#[derive(Debug, Clone, PartialEq)]
pub enum ChildrenResolution {
    /// 确定属于该父实例的子进程集合（可能为空，空表示确实没有观测到子进程）。
    Resolved {
        children: Vec<InstanceFacts>,
        reason: CorrelationReason,
    },
    /// 父实例本身身份不唯一（同 PID 存在时间重叠的其他实例），子进程同样不可确定。
    Ambiguous { reason: CorrelationReason },
    /// 父实例缺少创建时间，无法界定子进程出现的时间范围。
    Unresolved { reason: CorrelationReason },
}

impl ChildrenResolution {
    pub fn level(&self) -> EvidenceLevel {
        match self {
            Self::Resolved { reason, .. } | Self::Ambiguous { reason } | Self::Unresolved { reason } => {
                reason.level()
            }
        }
    }
}

/// 推导某个子进程实例的父进程。
///
/// `candidates` 必须是**同一设备**上 `pid == child.parent_pid` 的实例集合
/// （由仓储层用 SQL 过滤，含时间窗），本函数只做时间与歧义判定。
pub fn resolve_parent(
    child: &InstanceFacts,
    candidates: &[InstanceFacts],
    policy: &WindowPolicy,
) -> ParentResolution {
    let Some(parent_pid) = child.parent_pid else {
        return ParentResolution::Unresolved {
            reason: CorrelationReason::unconfirmed(
                CorrelationKind::ProcessParent,
                "创建事件未记录父进程 PID",
            ),
        };
    };
    let Some(child_create) = child.create_time else {
        return ParentResolution::Unresolved {
            reason: CorrelationReason::unconfirmed(
                CorrelationKind::ProcessParent,
                "缺少创建事件时间，无法判定父进程存活窗口",
            ),
        };
    };

    // 自身不能是自己的父进程（防御异常数据）。
    let covering: Vec<&InstanceFacts> = candidates
        .iter()
        .filter(|candidate| candidate.instance_id != child.instance_id)
        .filter(|candidate| candidate.pid == parent_pid)
        .filter(|candidate| candidate.device_id == child.device_id)
        .filter(|candidate| candidate.covers(child_create, policy))
        .collect();

    match covering.len() {
        0 => ParentResolution::Missing {
            parent_pid,
            reason: CorrelationReason::unconfirmed(
                CorrelationKind::ProcessParent,
                format!(
                    "父进程 PID {parent_pid} 在该时刻没有匹配的进程实例（可能早于采集开始）"
                ),
            ),
        },
        1 => {
            let parent = covering[0];
            ParentResolution::Resolved {
                parent: parent.clone(),
                reason: CorrelationReason::new(
                    CorrelationKind::ProcessParent,
                    vec![
                        CorrelationBasis::SameParentPid,
                        CorrelationBasis::SameDevice,
                        CorrelationBasis::ParentLifetimeCoversChild,
                    ],
                ),
            }
        }
        _ => {
            let mut candidates: Vec<InstanceFacts> =
                covering.into_iter().cloned().collect();
            candidates.sort_by_key(|c| (c.create_time, c.instance_id));
            candidates.truncate(MAX_PARENT_CANDIDATES);
            ParentResolution::Ambiguous {
                reason: CorrelationReason::new(
                    CorrelationKind::ProcessParent,
                    vec![
                        CorrelationBasis::SameParentPid,
                        CorrelationBasis::SameDevice,
                    ],
                ),
                candidates,
            }
        }
    }
}

/// 推导某个父进程实例的子进程集合。
///
/// `candidates` 必须是**同一设备**上 `parent_pid == parent.pid` 的实例集合。
/// 若父实例自身身份不唯一（同设备同 PID 且时间重叠的其他实例），返回 `Ambiguous`：
/// 此时把候选子进程归给"这个"父实例是不成立的。
pub fn resolve_children(
    parent: &InstanceFacts,
    candidates: &[InstanceFacts],
    same_pid_instances: &[InstanceFacts],
    policy: &WindowPolicy,
) -> ChildrenResolution {
    let Some((parent_lo, parent_hi)) = parent.lifetime(policy) else {
        return ChildrenResolution::Unresolved {
            reason: CorrelationReason::unconfirmed(
                CorrelationKind::ProcessChild,
                "父实例缺少创建事件时间，无法界定子进程时间范围",
            ),
        };
    };

    // 父实例身份歧义：同设备同 PID 的其他实例与本实例时间重叠。
    let ambiguous_parent = same_pid_instances.iter().any(|other| {
        other.instance_id != parent.instance_id
            && other.same_pid(parent)
            && other.window_overlaps(parent, policy)
    });
    if ambiguous_parent {
        return ChildrenResolution::Ambiguous {
            reason: CorrelationReason::new(
                CorrelationKind::ProcessChild,
                vec![
                    CorrelationBasis::SameParentPid,
                    CorrelationBasis::SameDevice,
                ],
            ),
        };
    }

    let children: Vec<InstanceFacts> = candidates
        .iter()
        .filter(|candidate| candidate.instance_id != parent.instance_id)
        .filter(|candidate| candidate.device_id == parent.device_id)
        .filter(|candidate| candidate.parent_pid == Some(parent.pid))
        .filter(|candidate| {
            candidate
                .create_time
                .is_some_and(|created| created >= parent_lo && created <= parent_hi)
        })
        .cloned()
        .collect();

    ChildrenResolution::Resolved {
        children,
        reason: CorrelationReason::new(
            CorrelationKind::ProcessChild,
            vec![
                CorrelationBasis::SameParentPid,
                CorrelationBasis::SameDevice,
                CorrelationBasis::ParentLifetimeCoversChild,
            ],
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Utc};
    use uuid::Uuid;

    fn at(rfc3339: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(rfc3339).unwrap().with_timezone(&Utc)
    }

    fn instance(
        pid: u32,
        parent_pid: Option<u32>,
        create: Option<&str>,
        exit: Option<&str>,
        last: &str,
    ) -> InstanceFacts {
        InstanceFacts {
            instance_id: Uuid::new_v4(),
            device_id: Uuid::nil(),
            pid,
            parent_pid,
            create_time: create.map(at),
            exit_time: exit.map(at),
            last_observed: at(last),
        }
    }

    #[test]
    fn unique_covering_parent_resolves_with_strong_evidence() {
        let policy = WindowPolicy::DEFAULT;
        let parent = instance(4, None, Some("2026-12-12T09:00:00Z"), None, "2026-12-12T11:00:00Z");
        let child = instance(4242, Some(4), Some("2026-12-12T10:00:00Z"), None, "2026-12-12T10:05:00Z");
        let resolution = resolve_parent(&child, std::slice::from_ref(&parent), &policy);
        assert_eq!(resolution.level(), EvidenceLevel::Strong);
        let resolved = resolution.established_parent().expect("parent resolved");
        assert_eq!(resolved.instance_id, parent.instance_id);
        assert!(resolution.reason().summary().contains("父进程存活时间覆盖子进程创建时刻"));
    }

    #[test]
    fn parent_started_after_child_is_not_matched() {
        let policy = WindowPolicy::DEFAULT;
        let parent = instance(4, None, Some("2026-12-12T10:30:00Z"), None, "2026-12-12T11:00:00Z");
        let child = instance(4242, Some(4), Some("2026-12-12T10:00:00Z"), None, "2026-12-12T10:05:00Z");
        let resolution = resolve_parent(&child, std::slice::from_ref(&parent), &policy);
        assert!(matches!(resolution, ParentResolution::Missing { .. }));
        assert!(resolution.established_parent().is_none());
    }

    #[test]
    fn parent_exited_before_child_is_not_matched() {
        let policy = WindowPolicy::DEFAULT;
        let parent = instance(
            4,
            None,
            Some("2026-12-12T08:00:00Z"),
            Some("2026-12-12T09:00:00Z"),
            "2026-12-12T09:00:00Z",
        );
        let child = instance(4242, Some(4), Some("2026-12-12T10:00:00Z"), None, "2026-12-12T10:05:00Z");
        let resolution = resolve_parent(&child, std::slice::from_ref(&parent), &policy);
        assert!(matches!(resolution, ParentResolution::Missing { .. }));
    }

    #[test]
    fn overlapping_parents_are_ambiguous_not_arbitrary() {
        let policy = WindowPolicy::DEFAULT;
        let first = instance(4, None, Some("2026-12-12T09:00:00Z"), Some("2026-12-12T10:30:00Z"), "2026-12-12T10:30:00Z");
        let second = instance(4, None, Some("2026-12-12T10:00:00Z"), None, "2026-12-12T11:00:00Z");
        let child = instance(4242, Some(4), Some("2026-12-12T10:10:00Z"), None, "2026-12-12T10:15:00Z");
        let resolution = resolve_parent(&child, &[first, second], &policy);
        match &resolution {
            ParentResolution::Ambiguous { candidates, reason } => {
                assert_eq!(candidates.len(), 2);
                assert_eq!(reason.level(), EvidenceLevel::Weak);
                assert!(reason.level().is_speculative());
            }
            other => panic!("expected ambiguous, got {other:?}"),
        }
        assert!(resolution.established_parent().is_none());
    }

    #[test]
    fn missing_parent_pid_is_unresolved_not_guessed() {
        let policy = WindowPolicy::DEFAULT;
        let child = instance(4242, None, Some("2026-12-12T10:00:00Z"), None, "2026-12-12T10:05:00Z");
        let resolution = resolve_parent(&child, &[], &policy);
        assert!(matches!(resolution, ParentResolution::Unresolved { .. }));
        assert_eq!(resolution.level(), EvidenceLevel::Unconfirmed);
    }

    #[test]
    fn child_without_create_time_cannot_be_resolved() {
        let policy = WindowPolicy::DEFAULT;
        let parent = instance(4, None, Some("2026-12-12T09:00:00Z"), None, "2026-12-12T11:00:00Z");
        let child = instance(4242, Some(4), None, None, "2026-12-12T10:05:00Z");
        let resolution = resolve_parent(&child, std::slice::from_ref(&parent), &policy);
        assert!(matches!(resolution, ParentResolution::Unresolved { .. }));
    }

    #[test]
    fn parent_pid_of_zero_or_self_is_safe() {
        let policy = WindowPolicy::DEFAULT;
        let child = instance(4242, Some(4242), Some("2026-12-12T10:00:00Z"), None, "2026-12-12T10:05:00Z");
        // 只有自身匹配 → 不得把自己当父进程
        let resolution = resolve_parent(&child, std::slice::from_ref(&child), &policy);
        assert!(matches!(resolution, ParentResolution::Missing { .. }));
    }

    #[test]
    fn candidates_are_capped() {
        let policy = WindowPolicy::DEFAULT;
        let child = instance(4242, Some(4), Some("2026-12-12T10:00:00Z"), None, "2026-12-12T10:05:00Z");
        let candidates: Vec<InstanceFacts> = (0..(MAX_PARENT_CANDIDATES + 5))
            .map(|i| {
                instance(
                    4,
                    None,
                    Some("2026-12-12T09:00:00Z"),
                    None,
                    &format!("2026-12-12T11:00:{:02}Z", i % 60),
                )
            })
            .collect();
        match resolve_parent(&child, &candidates, &policy) {
            ParentResolution::Ambiguous { candidates, .. } => {
                assert_eq!(candidates.len(), MAX_PARENT_CANDIDATES);
            }
            other => panic!("expected ambiguous, got {other:?}"),
        }
    }

    #[test]
    fn children_are_bounded_by_parent_lifetime() {
        let policy = WindowPolicy::DEFAULT;
        let parent = instance(
            4,
            None,
            Some("2026-12-12T09:00:00Z"),
            Some("2026-12-12T10:00:00Z"),
            "2026-12-12T10:00:00Z",
        );
        let inside = instance(100, Some(4), Some("2026-12-12T09:30:00Z"), None, "2026-12-12T09:31:00Z");
        let after = instance(101, Some(4), Some("2026-12-12T12:00:00Z"), None, "2026-12-12T12:01:00Z");
        let other_parent = instance(102, Some(8), Some("2026-12-12T09:30:00Z"), None, "2026-12-12T09:31:00Z");
        match resolve_children(&parent, &[inside, after, other_parent], std::slice::from_ref(&parent), &policy) {
            ChildrenResolution::Resolved { children, reason } => {
                assert_eq!(children.len(), 1);
                assert_eq!(children[0].pid, 100);
                assert_eq!(reason.level(), EvidenceLevel::Strong);
            }
            other => panic!("expected resolved, got {other:?}"),
        }
    }

    #[test]
    fn ambiguous_parent_makes_children_ambiguous() {
        let policy = WindowPolicy::DEFAULT;
        let parent = instance(4, None, Some("2026-12-12T09:00:00Z"), None, "2026-12-12T10:00:00Z");
        let mut duplicate = parent.clone();
        duplicate.instance_id = Uuid::new_v4();
        duplicate.create_time = Some(at("2026-12-12T09:30:00Z"));
        let child = instance(100, Some(4), Some("2026-12-12T09:40:00Z"), None, "2026-12-12T09:41:00Z");
        match resolve_children(&parent, &[child], &[parent.clone(), duplicate], &policy) {
            ChildrenResolution::Ambiguous { reason } => {
                assert!(reason.level().is_speculative());
            }
            other => panic!("expected ambiguous, got {other:?}"),
        }
    }

    #[test]
    fn parent_without_create_time_has_unresolved_children() {
        let policy = WindowPolicy::DEFAULT;
        let parent = instance(4, None, None, None, "2026-12-12T10:00:00Z");
        match resolve_children(&parent, &[], std::slice::from_ref(&parent), &policy) {
            ChildrenResolution::Unresolved { .. } => {}
            other => panic!("expected unresolved, got {other:?}"),
        }
    }
}
