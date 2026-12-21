//! 防护策略的共享运行时模型。
//!
//! 同一份策略由 API 持久化并原子更新，再以 `Arc<RuntimePolicy>` 注入检测调度器与
//! Windows 采集器，保证“界面开关”与真实防护行为使用同一份状态。

use std::sync::RwLock;

use serde::{Deserialize, Serialize};

/// 可持久化的防护策略开关。旧配置缺少该节时使用默认值；
/// 节内五个字段必须完整给出（避免“漏写字段被静默当作开启/暂停”）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectionFlags {
    /// 全局暂停保护性检测输出；原始事件采集与持久化仍按原管道运行。
    pub paused: bool,
    /// 行为关联与跨维度聚合检测。
    pub behavior_correlation: bool,
    /// 恶意文件落地检测（可疑文件与 SHA-256 黑名单核验）。
    pub malicious_file_drop: bool,
    /// 注册表、启动目录与计划任务持久化监测。
    pub persistence_monitoring: bool,
    /// 大文件写入与外发阈值监测。
    pub large_file_monitoring: bool,
}

impl Default for ProtectionFlags {
    fn default() -> Self {
        Self {
            paused: false,
            behavior_correlation: true,
            malicious_file_drop: true,
            persistence_monitoring: true,
            large_file_monitoring: true,
        }
    }
}

impl ProtectionFlags {
    /// 仅暂停状态发生切换时返回 true。
    pub fn pause_changed_from(&self, previous: &Self) -> bool {
        self.paused != previous.paused
    }

    /// 是否存在降低防护强度的变更：进入暂停或关闭任一防护能力。
    pub fn is_dangerous_change_from(&self, previous: &Self) -> bool {
        (!previous.paused && self.paused)
            || (previous.behavior_correlation && !self.behavior_correlation)
            || (previous.malicious_file_drop && !self.malicious_file_drop)
            || (previous.persistence_monitoring && !self.persistence_monitoring)
            || (previous.large_file_monitoring && !self.large_file_monitoring)
    }

    /// JSON 快照便于审计目标或响应使用，不会产生共享锁。
    pub fn snapshot(self) -> Self {
        self
    }
}

/// 线程安全的运行时策略快照持有者。
///
/// 读路径无阻塞地取得一致快照；写路径串行替换，并返回变更前快照供审计/日志使用。
#[derive(Debug, Default)]
pub struct RuntimePolicy {
    inner: RwLock<ProtectionFlags>,
}

impl RuntimePolicy {
    pub fn new(flags: ProtectionFlags) -> Self {
        Self {
            inner: RwLock::new(flags),
        }
    }

    pub fn snapshot(&self) -> ProtectionFlags {
        *self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn replace(&self, flags: ProtectionFlags) -> ProtectionFlags {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let previous = *guard;
        *guard = flags;
        previous
    }

    pub fn paused(&self) -> bool {
        self.snapshot().paused
    }

    pub fn behavior_correlation_enabled(&self) -> bool {
        let flags = self.snapshot();
        !flags.paused && flags.behavior_correlation
    }

    pub fn malicious_file_drop_enabled(&self) -> bool {
        let flags = self.snapshot();
        !flags.paused && flags.malicious_file_drop
    }

    pub fn persistence_monitoring_enabled(&self) -> bool {
        let flags = self.snapshot();
        !flags.paused && flags.persistence_monitoring
    }

    pub fn large_file_monitoring_enabled(&self) -> bool {
        let flags = self.snapshot();
        !flags.paused && flags.large_file_monitoring
    }
}

impl From<ProtectionFlags> for RuntimePolicy {
    fn from(value: ProtectionFlags) -> Self {
        Self::new(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_enable_all_capabilities() {
        let flags = ProtectionFlags::default();
        assert!(!flags.paused);
        assert!(flags.behavior_correlation);
        assert!(flags.malicious_file_drop);
        assert!(flags.persistence_monitoring);
        assert!(flags.large_file_monitoring);
    }

    #[test]
    fn flags_roundtrip_and_reject_unknown_fields() {
        let flags = ProtectionFlags {
            paused: true,
            behavior_correlation: false,
            malicious_file_drop: true,
            persistence_monitoring: false,
            large_file_monitoring: true,
        };
        let encoded = serde_json::to_string(&flags).unwrap();
        let decoded: ProtectionFlags = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, flags);
        assert!(serde_json::from_str::<ProtectionFlags>(r#"{"paused":false,"extra":true}"#).is_err());
        // 缺字段不得被静默补默认值：PUT 必须完整提交五个开关。
        assert!(
            serde_json::from_str::<ProtectionFlags>(r#"{"paused":false}"#).is_err(),
            "partial policy payload must be rejected"
        );
        assert!(serde_json::from_str::<ProtectionFlags>("{}").is_err());
    }

    #[test]
    fn runtime_policy_replaces_atomically_and_gates_paused() {
        let policy = RuntimePolicy::default();
        assert!(policy.malicious_file_drop_enabled());
        let previous = policy.replace(ProtectionFlags {
            paused: true,
            ..ProtectionFlags::default()
        });
        assert!(!previous.paused);
        assert!(policy.paused());
        assert!(!policy.malicious_file_drop_enabled());
        assert!(!policy.persistence_monitoring_enabled());
        assert!(!policy.large_file_monitoring_enabled());
        assert!(!policy.behavior_correlation_enabled());
    }

    #[test]
    fn dangerous_change_covers_pause_and_disabling_capabilities() {
        let enabled = ProtectionFlags::default();
        assert!(ProtectionFlags {
            paused: true,
            ..enabled
        }
        .is_dangerous_change_from(&enabled));
        assert!(ProtectionFlags {
            malicious_file_drop: false,
            ..enabled
        }
        .is_dangerous_change_from(&enabled));
        assert!(!enabled.is_dangerous_change_from(&ProtectionFlags {
            paused: true,
            ..enabled
        }));
    }
}
