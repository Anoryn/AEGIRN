//! WAL（Write-Ahead Log）模块（阶段 2 / M7）。
//!
//! 职责：事件持久化日志的写入、刷盘、轮转、确认、回收与崩溃恢复。
//! 边界：不访问 MySQL；通过上层 EventSink 链与 BatchWriter 协作；
//! 不引入无界内存队列。

pub mod config;
pub mod error;
pub mod format;
pub mod manager;
pub mod recovery;
pub mod segment;
pub mod wal_sink;

pub use config::{FlushPolicy, WalConfig, WalStatus};
pub use error::WalError;
pub use format::{
    decode_event, encode_event, RecordType, SegmentHeader, FORMAT_VERSION, RECORD_HEADER_LEN,
    SEGMENT_HEADER_LEN,
};
pub use manager::{WalManager, WalMetrics, WalSpaceUsage};
pub use recovery::RecoveryReport;
pub use segment::{encoded_event_record_len, Durability};
pub use wal_sink::{build_pipeline_sink, BatchSink, PersistenceMetrics, WalSink};
pub use wal_sink::{BatchSinkMetrics, WalBatchSink, WalOnlyBatchSink};
