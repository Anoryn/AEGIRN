//! 存储层：整个工作区唯一持有 SQLx 连接池的 crate（ADR D2）。
//!
//! 其他模块只能通过 [`repositories`] 中定义的仓储接口访问数据。
//! 本模块不解释业务语义，不主动采集，不做检测判断。

pub mod batch_writer;
pub mod database;
pub mod migrate;
pub mod repositories;
pub mod wal;

pub use batch_writer::{BatchMetrics, BatchWriteResult, BatchWriter, BatchWriterConfig};
pub use database::{Database, DatabaseMetrics};
pub use migrate::run_migrations;
pub use repositories::{EventRepository, IngestStatRepository, ProcessRepository};
pub use wal::{FlushPolicy, WalConfig, WalError, WalStatus};
