//! 进程采集器配置。作为 `AppConfig.collector` 嵌入应用配置。

use serde::{Deserialize, Serialize};
use usp_app_common::{USPError, USPResult};

pub const DEFAULT_SESSION_NAME: &str = "USP-ProcessCollector";

/// 进程采集器配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProcessCollectorConfig {
    /// 是否启用进程采集。关闭时服务其余功能照常运行。
    pub enabled: bool,
    /// 启动失败是否阻断整个服务。默认 `false`：采集失败降级，不影响查询与持久化。
    pub required: bool,
    /// ETW 实时会话名称。变更会让旧会话成为孤儿，必须同时清理。
    pub session_name: String,
    /// 回调与分发任务之间的有界队列容量（事件数）。
    pub bridge_capacity: usize,
    /// 进程实例追踪表容量上限。
    pub max_tracked_instances: usize,
    /// 是否通过 `QueryFullProcessImageNameW` 解析可执行文件绝对路径。
    pub resolve_image_path: bool,
    /// 载荷缺少用户 SID 时，是否通过进程令牌（只读）补全用户主体。
    pub resolve_identity: bool,
    /// 停止时等待分发任务排空队列的最长时间（毫秒）。
    pub shutdown_timeout_ms: u64,
}

impl Default for ProcessCollectorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            required: false,
            session_name: DEFAULT_SESSION_NAME.to_string(),
            bridge_capacity: 8_192,
            max_tracked_instances: 100_000,
            resolve_image_path: true,
            resolve_identity: true,
            shutdown_timeout_ms: 5_000,
        }
    }
}

impl ProcessCollectorConfig {
    pub fn validate(&self) -> USPResult<()> {
        if self.session_name.trim().is_empty() {
            return Err(USPError::Config(
                "collector.session_name must not be empty".to_string(),
            ));
        }
        if self.session_name.len() > 200 {
            return Err(USPError::Config(
                "collector.session_name must be shorter than 200 bytes".to_string(),
            ));
        }
        if !(64..=8_388_608).contains(&self.bridge_capacity) {
            return Err(USPError::Config(
                "collector.bridge_capacity must be in 64..=8388608".to_string(),
            ));
        }
        if !(1_000..=10_000_000).contains(&self.max_tracked_instances) {
            return Err(USPError::Config(
                "collector.max_tracked_instances must be in 1000..=10000000".to_string(),
            ));
        }
        if !(100..=120_000).contains(&self.shutdown_timeout_ms) {
            return Err(USPError::Config(
                "collector.shutdown_timeout_ms must be in 100..=120000".to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_and_enabled() {
        let config = ProcessCollectorConfig::default();
        config.validate().unwrap();
        assert!(config.enabled);
        assert!(!config.required);
        assert_eq!(config.session_name, DEFAULT_SESSION_NAME);
    }

    #[test]
    fn rejects_invalid_values() {
        let mut config = ProcessCollectorConfig::default();
        config.session_name = " ".into();
        assert!(config.validate().is_err());

        let mut config = ProcessCollectorConfig::default();
        config.bridge_capacity = 8;
        assert!(config.validate().is_err());

        let mut config = ProcessCollectorConfig::default();
        config.max_tracked_instances = 0;
        assert!(config.validate().is_err());

        let mut config = ProcessCollectorConfig::default();
        config.shutdown_timeout_ms = 1;
        assert!(config.validate().is_err());
    }
}
