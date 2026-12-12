//! 仓储接口集合。所有数据访问必须经过本模块。

mod event_repo;
mod ingest_stat_repo;
mod monitor_repo;
mod process_repo;
mod risk_repo;

pub use event_repo::{
    EventDetailRow, EventOrder, EventRepository, EventSummary, EventWindow, FileEventFilter,
    NetworkEventFilter, NetworkFilterKind,
};
pub use ingest_stat_repo::{IngestStat, IngestStatRepository};
#[allow(clippy::module_inception)]
pub use monitor_repo::{
    alert_breakdown, alert_count, dns_by_status, dns_by_type, dns_count, dns_events_page,
    dns_top_domains, dns_trend, network_by_protocol, network_count, network_events_page,
    network_top_ips, network_top_ports, network_trend, process_instance, process_timeline,
    processes_page, AlertSeverityCount, DnsEventRow, DnsRowFilter, NamedCountRow,
    NetworkEventRow, NetworkRowFilter, ProcessFilter, ProcessInstanceRow, ProcessStatus,
    ProcessTimelineRow, TrendRow,
};
pub use process_repo::{ProcessRecord, ProcessRepository};
pub use risk_repo::{RiskEventFilter, RiskEventRepository, RiskEventRow};
