//! 仓储接口集合。所有数据访问必须经过本模块。

mod correlation_repo;
mod event_repo;
mod ingest_stat_repo;
mod monitor_repo;
mod process_repo;
mod risk_repo;
mod trust_repo;

pub use correlation_repo::{
    alert_brief, alert_timeline, alerts_referencing, correlation_timeline,
    dns_events_for_correlation, domain_timeline, event_facts, instance_event_ids,
    instance_ids_by_parent_pid, instance_ids_by_pid, instance_timeline, instances_for_device,
    instances_with_parent_pid, instances_with_pid, ip_timeline, latest_device_id,
    network_events_for_correlation, normalize_timeline_types, process_facts, process_facts_many,
    referenced_event_ids, AlertBriefRow, CorrDnsFilter, CorrNetworkFilter, CorrPage, EventFactsRow,
    ProcessFactsRow, TimelineRow, CORRELATION_TIMELINE_TYPES, FACTS_LOOKBACK, MAX_FACTS_BATCH,
    MAX_REFERENCED_IDS,
};
pub use event_repo::{
    EventCounts, EventDetailRow, EventOrder, EventRepository, EventSummary, EventWindow,
    FileEventFilter, NetworkEventFilter, NetworkFilterKind,
};
pub use ingest_stat_repo::{IngestStat, IngestStatRepository};
#[allow(clippy::module_inception)]
pub use monitor_repo::{
    alert_breakdown, alert_count, dns_by_status, dns_by_type, dns_count, dns_events_page,
    dns_top_domains, dns_trend, network_by_protocol, network_count, network_events_page,
    network_top_ips, network_top_ports, network_trend, process_instance, process_timeline,
    processes_page, AlertSeverityCount, DnsEventRow, DnsRowFilter, NamedCountRow, NetworkEventRow,
    NetworkRowFilter, ProcessFilter, ProcessInstanceRow, ProcessStatus, ProcessTimelineRow,
    TrendRow,
};
pub use process_repo::{ProcessRecord, ProcessRepository, ProcessTreeNode, MAX_TREE_DEPTH, MAX_TREE_NODES};
pub use risk_repo::{RiskEventFilter, RiskEventRepository, RiskEventRow};
pub use trust_repo::{TrustRepository, TrustRow};
