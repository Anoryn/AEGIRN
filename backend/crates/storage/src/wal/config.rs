//! WAL 配置：目录、段大小、刷盘策略、配额与保留。

use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use aegirn_app_common::{AEGIRNError, AEGIRNResult};

/// 刷盘策略。每种模式的持久化保证与代价不同。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum FlushPolicy {
    /// 每条记录刷盘：最强保证（每次 append 即 Synced），吞吐最低。
    EveryRecord,
    /// 批量刷盘：达到条数或时间间隔之一即刷盘（默认）。
    Batch {
        max_records: usize,
        max_interval_ms: u64,
    },
    /// 手动刷盘：由上层显式调用 flush()；保证边界取决于调用时机。
    Manual,
}

impl Default for FlushPolicy {
    fn default() -> Self {
        Self::Batch {
            max_records: 200,
            max_interval_ms: 100,
        }
    }
}

/// WAL 状态。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WalStatus {
    Healthy,
    Degraded,
    Recovering,
    Stopping,
    Failed,
}

/// WAL 配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WalConfig {
    /// WAL 目录。
    pub dir: PathBuf,
    /// 单个 Segment 最大字节数。
    pub max_segment_size: u64,
    /// WAL 目录总容量上限（字节）。
    pub total_quota_bytes: u64,
    /// 最低磁盘剩余空间（字节），低于则拒绝写入。
    pub min_free_disk_bytes: u64,
    /// 空间预警比例（0-100，占总配额）。
    pub space_warning_pct: u8,
    /// 刷盘策略。
    pub flush: FlushPolicy,
    /// 单条记录 payload 上限（字节），防内存分配攻击。
    pub max_record_payload: u32,
    /// Segment 文件名前缀。
    pub segment_prefix: String,
}

impl Default for WalConfig {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("var/wal"),
            max_segment_size: 64 * 1024 * 1024,
            total_quota_bytes: 1024 * 1024 * 1024,
            min_free_disk_bytes: 512 * 1024 * 1024,
            space_warning_pct: 80,
            flush: FlushPolicy::default(),
            max_record_payload: 16 * 1024 * 1024,
            segment_prefix: "wal".to_string(),
        }
    }
}

impl WalConfig {
    pub fn validate(&self) -> AEGIRNResult<()> {
        if self.max_segment_size < 1024 {
            return Err(AEGIRNError::Config(
                "wal.max_segment_size must be >= 1024".to_string(),
            ));
        }
        if self.total_quota_bytes < self.max_segment_size {
            return Err(AEGIRNError::Config(
                "wal.total_quota_bytes must be >= max_segment_size".to_string(),
            ));
        }
        if self.space_warning_pct == 0 || self.space_warning_pct > 100 {
            return Err(AEGIRNError::Config(
                "wal.space_warning_pct must be in 1..=100".to_string(),
            ));
        }
        if self.max_record_payload < 1024 {
            return Err(AEGIRNError::Config(
                "wal.max_record_payload must be >= 1024".to_string(),
            ));
        }
        if let FlushPolicy::Batch {
            max_records,
            max_interval_ms,
        } = &self.flush
        {
            if *max_records == 0 || *max_interval_ms == 0 {
                return Err(AEGIRNError::Config(
                    "wal flush batch params must be > 0".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Segment 文件名。
    pub fn segment_file_name(&self, segment_id: u64) -> String {
        format!("{}-{:020}.seg", self.segment_prefix, segment_id)
    }

    pub fn flush_interval(&self) -> Option<Duration> {
        match &self.flush {
            FlushPolicy::Batch {
                max_interval_ms, ..
            } => Some(Duration::from_millis(*max_interval_ms)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        WalConfig::default().validate().unwrap();
    }

    #[test]
    fn quota_must_cover_segment() {
        let mut cfg = WalConfig::default();
        cfg.total_quota_bytes = 1024;
        cfg.max_segment_size = 64 * 1024 * 1024;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn segment_file_name_is_ordered() {
        let cfg = WalConfig::default();
        assert!(cfg
            .segment_file_name(1)
            .ends_with("00000000000000000001.seg"));
        assert!(cfg.segment_file_name(2) > cfg.segment_file_name(1));
    }
}
