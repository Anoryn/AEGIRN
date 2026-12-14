use serde::{Deserialize, Serialize};
use aegirn_app_common::{AEGIRNError, AEGIRNResult};

use crate::backpressure::BackpressureConfig;

/// 流水线配置。所有容量与水位参数可配置，禁止无界队列。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PipelineConfig {
    /// 有界队列容量（事件数）。
    pub queue_capacity: usize,
    /// 消费者任务数量。
    pub consumer_count: usize,
    /// 背压与丢弃策略配置（M6：四级水位 + 优先级丢弃 + 高危保护）。
    pub backpressure: BackpressureConfig,
    /// 优雅关闭等待超时（毫秒）。
    pub shutdown_timeout_ms: u64,
    /// 消费者异常后重启的基础退避（毫秒）。
    pub consumer_restart_backoff_ms: u64,
    /// 消费者最大连续失败次数，超过后暂停该消费者并告警。
    pub max_consecutive_failures: u32,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            queue_capacity: 100_000,
            consumer_count: 4,
            backpressure: BackpressureConfig::default(),
            shutdown_timeout_ms: 5_000,
            consumer_restart_backoff_ms: 500,
            max_consecutive_failures: 10,
        }
    }
}

impl PipelineConfig {
    pub fn validate(&self) -> AEGIRNResult<()> {
        if self.queue_capacity == 0 || self.queue_capacity > 10_000_000 {
            return Err(AEGIRNError::Config(
                "pipeline.queue_capacity must be in 1..=10000000".to_string(),
            ));
        }
        if self.consumer_count == 0 || self.consumer_count > 64 {
            return Err(AEGIRNError::Config(
                "pipeline.consumer_count must be in 1..=64".to_string(),
            ));
        }
        self.backpressure
            .validate()
            .map_err(|e| AEGIRNError::Config(e.to_string()))?;
        if self.shutdown_timeout_ms < 100 {
            return Err(AEGIRNError::Config(
                "pipeline.shutdown_timeout_ms must be >= 100".to_string(),
            ));
        }
        if self.consumer_restart_backoff_ms < 10 {
            return Err(AEGIRNError::Config(
                "pipeline.consumer_restart_backoff_ms must be >= 10".to_string(),
            ));
        }
        if self.max_consecutive_failures == 0 {
            return Err(AEGIRNError::Config(
                "pipeline.max_consecutive_failures must be > 0".to_string(),
            ));
        }
        Ok(())
    }

    pub fn warning_threshold(&self) -> usize {
        self.queue_capacity * self.backpressure.warning_pct as usize / 100
    }

    pub fn critical_threshold(&self) -> usize {
        self.queue_capacity * self.backpressure.critical_pct as usize / 100
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        let cfg = PipelineConfig::default();
        cfg.validate().unwrap();
        assert_eq!(cfg.queue_capacity, 100_000);
    }

    #[test]
    fn rejects_invalid_watermarks() {
        let mut cfg = PipelineConfig::default();
        cfg.backpressure.warning_pct = 95;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_zero_capacity() {
        let mut cfg = PipelineConfig::default();
        cfg.queue_capacity = 0;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn thresholds_are_computed() {
        let cfg = PipelineConfig {
            queue_capacity: 100,
            ..Default::default()
        };
        assert_eq!(cfg.warning_threshold(), 70);
        assert_eq!(cfg.critical_threshold(), 95);
    }
}
