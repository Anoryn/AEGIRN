//! 仓储接口集合。所有数据访问必须经过本模块。

mod event_repo;
mod ingest_stat_repo;
mod process_repo;

pub use event_repo::{EventDetailRow, EventOrder, EventQuery, EventRepository, EventRow, EventSummary, EventWindow};
pub use ingest_stat_repo::{IngestStat, IngestStatRepository};
pub use process_repo::{ProcessRecord, ProcessRepository};
