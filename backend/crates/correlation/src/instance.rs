//! 进程实例事实模型。
//!
//! 因为 `parent_instance_id` 未持久化、`process_instance` 表从未被写入
//! （见 `docs/phase4/m6/data-model-audit.md` §1），进程实例必须由 `security_event`
//! 中的 `process` 事件聚合得出。本模块定义该聚合的**纯数据形态**与存活窗口判定，
//! 使谱系与归因逻辑可在无数据库环境下确定性测试。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::temporal::WindowPolicy;

/// 进程实例的聚合事实。
///
/// 所有字段都来自真实事件，`None` 表示**数据缺失**，禁止用 `now()` 或猜测填充。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct InstanceFacts {
    pub instance_id: Uuid,
    pub device_id: Uuid,
    /// 进程 PID。PID 可复用，仅作辅助属性（ADR D3）。
    pub pid: u32,
    /// 创建事件中的父 PID（`payload.parent_pid`）。缺失表示创建事件未记录该字段。
    pub parent_pid: Option<u32>,
    /// 最早 `action=start` 事件时间。`None` 表示**创建事件缺失**。
    pub create_time: Option<DateTime<Utc>>,
    /// 最晚 `action=exit` 事件时间。`None` 表示**未观测到退出**，不代表进程仍在运行。
    pub exit_time: Option<DateTime<Utc>>,
    /// 该实例最后一次被任何事件观测到的时间。用于缺失退出事件时的存活上界。
    pub last_observed: DateTime<Utc>,
}

/// 实例数据的完整性分类。用于前端标注"数据不完整"，而非猜测状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceCompleteness {
    /// 既有创建事件又有退出事件。
    Complete,
    /// 缺少创建事件（进程在采集开始前已启动）。
    MissingCreate,
    /// 缺少退出事件（进程仍在运行，或退出事件被丢弃）。
    MissingExit,
    /// 两者都缺。
    MissingBoth,
}

impl InstanceFacts {
    /// 判定完整性。**不得**把 `MissingExit` 解释为"仍在运行"。
    pub fn completeness(&self) -> InstanceCompleteness {
        match (self.create_time, self.exit_time) {
            (Some(_), Some(_)) => InstanceCompleteness::Complete,
            (None, Some(_)) => InstanceCompleteness::MissingCreate,
            (Some(_), None) => InstanceCompleteness::MissingExit,
            (None, None) => InstanceCompleteness::MissingBoth,
        }
    }

    /// 存活窗口 `[create_time, upper]`。`create_time` 缺失时返回 `None`：
    /// 没有起点就无法做任何时间窗判定，此时只能依赖 `instance_id` 精确匹配。
    ///
    /// `upper` 取 `exit_time + exit_slack`，缺失退出事件时取 `last_observed`。
    pub fn lifetime(&self, policy: &WindowPolicy) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
        let create = self.create_time?;
        let upper = match self.exit_time {
            Some(exit) => exit + policy.exit_slack,
            None => self.last_observed,
        };
        // 防御：聚合异常导致上界早于下界时视为无有效窗口，不做反直觉判定。
        (upper >= create).then_some((create, upper))
    }

    /// 事件时间是否落在本实例存活窗口内。
    pub fn covers(&self, event_time: DateTime<Utc>, policy: &WindowPolicy) -> bool {
        self.lifetime(policy)
            .is_some_and(|(lower, upper)| event_time >= lower && event_time <= upper)
    }

    /// 两个实例的存活窗口是否重叠（用于 PID 复用歧义判定）。
    ///
    /// 任一实例缺少创建时间时无法证明不重叠，保守返回 `true`。
    pub fn window_overlaps(&self, other: &InstanceFacts, policy: &WindowPolicy) -> bool {
        match (self.lifetime(policy), other.lifetime(policy)) {
            (Some((a_lo, a_hi)), Some((b_lo, b_hi))) => a_lo <= b_hi && b_lo <= a_hi,
            _ => true,
        }
    }

    /// 是否为同一设备上的同一 PID（PID 复用候选）。
    pub fn same_pid(&self, other: &InstanceFacts) -> bool {
        self.device_id == other.device_id && self.pid == other.pid
    }

    /// 存活时长（秒）。缺少创建时间时返回 `None`，不用 0 冒充。
    pub fn duration_secs(&self, policy: &WindowPolicy) -> Option<i64> {
        let (lower, upper) = self.lifetime(policy)?;
        Some((upper - lower).num_seconds().max(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::temporal::WindowPolicy;

    fn at(rfc3339: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(rfc3339).unwrap().with_timezone(&Utc)
    }

    fn facts(create: Option<&str>, exit: Option<&str>, last: &str) -> InstanceFacts {
        InstanceFacts {
            instance_id: Uuid::new_v4(),
            device_id: Uuid::nil(),
            pid: 4242,
            parent_pid: Some(4),
            create_time: create.map(at),
            exit_time: exit.map(at),
            last_observed: at(last),
        }
    }

    #[test]
    fn completeness_classifies_all_four_cases() {
        let policy = WindowPolicy::DEFAULT;
        let _ = policy;
        assert_eq!(
            facts(Some("2026-12-12T10:00:00Z"), Some("2026-12-12T10:05:00Z"), "2026-12-12T10:05:00Z")
                .completeness(),
            InstanceCompleteness::Complete
        );
        assert_eq!(
            facts(None, Some("2026-12-12T10:05:00Z"), "2026-12-12T10:05:00Z").completeness(),
            InstanceCompleteness::MissingCreate
        );
        assert_eq!(
            facts(Some("2026-12-12T10:00:00Z"), None, "2026-12-12T10:20:00Z").completeness(),
            InstanceCompleteness::MissingExit
        );
        assert_eq!(
            facts(None, None, "2026-12-12T10:20:00Z").completeness(),
            InstanceCompleteness::MissingBoth
        );
    }

    #[test]
    fn missing_create_time_yields_no_lifetime() {
        let policy = WindowPolicy::DEFAULT;
        let orphan = facts(None, None, "2026-12-12T10:20:00Z");
        assert!(orphan.lifetime(&policy).is_none());
        // 没有创建时间 → 不能靠时间窗关联任何事件
        assert!(!orphan.covers(at("2026-12-12T10:15:00Z"), &policy));
        assert_eq!(orphan.duration_secs(&policy), None);
    }

    #[test]
    fn missing_exit_uses_last_observed_not_now() {
        let policy = WindowPolicy::DEFAULT;
        let running = facts(Some("2026-12-12T10:00:00Z"), None, "2026-12-12T10:20:00Z");
        let (_, upper) = running.lifetime(&policy).unwrap();
        assert_eq!(upper, at("2026-12-12T10:20:00Z"));
        assert!(running.covers(at("2026-12-12T10:19:00Z"), &policy));
        // 超过最后观测时间 → 不得假定仍在运行
        assert!(!running.covers(at("2026-12-12T11:00:00Z"), &policy));
    }

    #[test]
    fn lifetime_never_inverts_on_corrupt_aggregate() {
        let policy = WindowPolicy::DEFAULT;
        // exit 早于 create（聚合异常）→ 视为无窗口，而不是产生反向判定
        let corrupt = facts(
            Some("2026-12-12T10:00:00Z"),
            Some("2026-12-12T09:00:00Z"),
            "2026-12-12T09:10:00Z",
        );
        assert!(corrupt.lifetime(&policy).is_none());
    }

    #[test]
    fn pid_reuse_detected_by_overlapping_windows() {
        let policy = WindowPolicy::DEFAULT;
        let first = facts(Some("2026-12-12T10:00:00Z"), Some("2026-12-12T10:05:00Z"), "2026-12-12T10:05:00Z");
        let second = facts(Some("2026-12-12T10:02:00Z"), None, "2026-12-12T10:10:00Z");
        let third = facts(Some("2026-12-12T11:00:00Z"), None, "2026-12-12T11:05:00Z");
        assert!(first.same_pid(&second));
        assert!(first.window_overlaps(&second, &policy), "时间重叠必须被识别为歧义");
        assert!(!first.window_overlaps(&third, &policy), "不重叠可区分先后");
    }

    #[test]
    fn overlap_is_conservative_when_create_time_missing() {
        let policy = WindowPolicy::DEFAULT;
        let a = facts(None, None, "2026-12-12T10:00:00Z");
        let b = facts(Some("2026-12-12T11:00:00Z"), None, "2026-12-12T11:05:00Z");
        assert!(
            a.window_overlaps(&b, &policy),
            "缺创建时间时无法证明不重叠，必须保守判定为重叠"
        );
    }

    #[test]
    fn same_pid_requires_same_device() {
        let mut a = facts(Some("2026-12-12T10:00:00Z"), None, "2026-12-12T10:00:00Z");
        let mut b = a.clone();
        assert!(a.same_pid(&b));

        b.device_id = Uuid::new_v4();
        assert!(!a.same_pid(&b), "同一 PID 在不同设备上不是复用");

        let c = facts(Some("2026-12-12T10:00:00Z"), None, "2026-12-12T10:00:00Z");
        let mut d = c.clone();
        d.pid = a.pid + 1;
        assert!(!c.same_pid(&d), "不同 PID 不是复用");

        a.pid = u32::MAX;
        let mut e = a.clone();
        e.pid = u32::MAX;
        assert!(a.same_pid(&e));
    }
}
