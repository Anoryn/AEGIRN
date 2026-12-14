//! WAL 错误类型。手工实现 Display/Error，保持依赖精简；可转换到统一 `AEGIRNError`。

use std::path::PathBuf;

/// WAL 专属错误，携带必要上下文；`is_data_corrupt` 标识不可自动恢复的数据损坏。
#[derive(Debug)]
pub enum WalError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    HeaderCorrupt {
        path: PathBuf,
        reason: String,
    },
    RecordCrcMismatch {
        path: PathBuf,
        sequence: u64,
    },
    TruncatedTail {
        path: PathBuf,
        expected: usize,
        found: usize,
    },
    UnsupportedVersion {
        path: PathBuf,
        found: u16,
    },
    UnknownRecordType {
        path: PathBuf,
        found: u8,
    },
    PayloadTooLarge {
        found: u32,
        limit: u32,
    },
    SegmentMissing {
        segment_id: u64,
    },
    QuotaExceeded {
        used: u64,
        limit: u64,
    },
    DiskSpaceLow {
        available: u64,
        minimum: u64,
    },
    Closed,
    Failed(String),
}

impl WalError {
    /// 非尾部数据损坏 / 版本不兼容属于不可自动恢复状态（保留现场，人工介入）。
    pub fn is_data_corrupt(&self) -> bool {
        matches!(
            self,
            WalError::RecordCrcMismatch { .. }
                | WalError::HeaderCorrupt { .. }
                | WalError::UnsupportedVersion { .. }
                | WalError::UnknownRecordType { .. }
        )
    }

    /// 空间类错误：配额/磁盘不足。上层应停止接受新事件并如实报告。
    pub fn is_space(&self) -> bool {
        matches!(
            self,
            WalError::QuotaExceeded { .. } | WalError::DiskSpaceLow { .. }
        )
    }
}

impl std::fmt::Display for WalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "wal io error at {}: {}", path.display(), source)
            }
            Self::HeaderCorrupt { path, reason } => {
                write!(
                    f,
                    "wal segment header corrupt at {}: {}",
                    path.display(),
                    reason
                )
            }
            Self::RecordCrcMismatch { path, sequence } => write!(
                f,
                "wal record crc mismatch at {} sequence {}",
                path.display(),
                sequence
            ),
            Self::TruncatedTail {
                path,
                expected,
                found,
            } => write!(
                f,
                "wal truncated tail at {}: expected {} bytes, found {}",
                path.display(),
                expected,
                found
            ),
            Self::UnsupportedVersion { path, found } => {
                write!(
                    f,
                    "wal unsupported format version {} at {}",
                    found,
                    path.display()
                )
            }
            Self::UnknownRecordType { path, found } => {
                write!(f, "wal unknown record type {} at {}", found, path.display())
            }
            Self::PayloadTooLarge { found, limit } => {
                write!(f, "wal record payload too large: {} > {}", found, limit)
            }
            Self::SegmentMissing { segment_id } => write!(f, "wal segment missing: {}", segment_id),
            Self::QuotaExceeded { used, limit } => {
                write!(
                    f,
                    "wal quota exceeded: used {} bytes, limit {} bytes",
                    used, limit
                )
            }
            Self::DiskSpaceLow { available, minimum } => write!(
                f,
                "wal disk space low: {} bytes available, minimum {}",
                available, minimum
            ),
            Self::Closed => write!(f, "wal is closed"),
            Self::Failed(msg) => write!(f, "wal failed state: {}", msg),
        }
    }
}

impl std::error::Error for WalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<WalError> for aegirn_app_common::AEGIRNError {
    fn from(e: WalError) -> Self {
        aegirn_app_common::AEGIRNError::Database(format!("wal: {e}"))
    }
}
