//! 采集器平台无关核心（阶段 3 / M1-B、M2-B）。
//!
//! 本 crate 只描述"采集到什么"与"如何把采集结果交给下游"，不包含任何 Win32 调用，
//! 因此全部逻辑都可以在普通单元测试中验证。平台实现见 `aegirn-collector-windows`。
//!
//! 分层：
//! - [`event`]：原始进程事件模型与缺失标记；
//! - [`instance`]：进程实例追踪（PID 复用安全，含近期退出归因）；
//! - [`bridge`]：回调线程与异步分发之间的有界队列；
//! - [`normalize`]：进程事件标准化为 `UnifiedEvent`（复用 `ProcessPayload`）；
//! - [`file_event`]：原始文件事件模型与缺失标记；
//! - [`file_resolver`]：文件对象/文件键 → 路径的有界关联缓存；
//! - [`file_normalize`]：文件事件标准化为 `UnifiedEvent`（复用 `FilePayload`）；
//! - [`pipeline_sink`] / [`file_pipeline_sink`]：投递到既有事件流水线；
//! - [`sink`] / [`file_sink`]：下游边界；
//! - [`metrics`] / [`file_metrics`]：可观测计数；
//! - [`config`]：可配置参数与校验。

pub mod bridge;
pub mod config;
pub mod dns_event;
pub mod dns_metrics;
pub mod dns_normalize;
pub mod dns_sink;
pub mod event;
pub mod excluded_paths;
pub mod file_event;
pub mod file_metrics;
pub mod file_normalize;
pub mod file_pipeline_sink;
pub mod file_resolver;
pub mod file_sink;
pub mod instance;
pub mod metrics;
pub mod network_event;
pub mod network_metrics;
pub mod network_normalize;
pub mod network_sink;
pub mod normalize;
pub mod persistence_event;
pub mod persistence_metrics;
pub mod persistence_sink;
pub mod pipeline_sink;
pub mod sink;
pub mod size_format;

pub use bridge::{channel, Bridge, BridgeOffer, EventBridge, FileEventBridge};
pub use config::{
    DnsCollectorConfig, FileCollectorConfig, NetworkCollectorConfig, ProcessCollectorConfig,
    RegistryCollectorConfig, DEFAULT_DNS_SESSION_NAME, DEFAULT_FILE_SESSION_NAME,
    DEFAULT_NETWORK_SESSION_NAME, DEFAULT_REGISTRY_SESSION_NAME, DEFAULT_SESSION_NAME,
};
pub use dns_event::{
    dns_fields, is_nxdomain, normalize_query_name, query_type_name, redact_query_name, QueryPhase,
    QueryState, RawDnsEvent, ETW_DNS_PROVIDER, ETW_DNS_SOURCE, EVENT_DNS_NETWORK_QUERY_COMPLETE,
    EVENT_DNS_NETWORK_QUERY_START, EVENT_DNS_QUERY_COMPLETE, EVENT_DNS_QUERY_START,
};
pub use dns_metrics::{DnsCollectorMetrics, DnsMetricsSnapshot};
pub use dns_normalize::{
    DnsEventNormalizer, DnsEventSink, DnsQueryPairer, PairedQuery, ResolvedDnsEvent,
};
pub use dns_sink::DnsPipelineEventSink;
pub use event::{
    fields, file_name_of, ProcessEventKind, RawProcessEvent, ETW_PROCESS_PROVIDER,
    ETW_PROCESS_SOURCE,
};
pub use excluded_paths::{ExcludedPathMatcher, FILE_ATTRIBUTE_REPARSE_POINT};
pub use file_event::{
    file_fields, hex_id, FileEventKind, FileSignal, RawFileEvent, ETW_FILE_PROVIDER,
    ETW_FILE_SOURCE,
};
pub use file_metrics::{FileCollectorMetrics, FileMetricsSnapshot};
pub use file_normalize::{FileEventNormalizer, ProcessAttribution, ResolvedFileEvent};
pub use aegirn_event_model::payloads::FileOpenSummary;
pub use file_pipeline_sink::FilePipelineEventSink;
pub use file_resolver::{FilePathCache, PathCacheStats, PathSource, ResolvedPath};
pub use file_sink::{FileAlert, FileAlertKind, ResolvedFileEventSink};
pub use instance::{
    ExitOutcome, InstanceTracker, LiveInstance, PidResolution, RecentExit, StartOutcome,
    TrackerStatsSnapshot,
};
pub use metrics::{CollectorMetrics, CollectorMetricsSnapshot};
pub use network_event::{
    network_fields, NetworkDirection, NetworkProtocol, RawNetworkEvent, ETW_NETWORK_PROVIDER,
    ETW_NETWORK_SOURCE,
};
pub use network_metrics::{NetworkCollectorMetrics, NetworkMetricsSnapshot};
pub use persistence_event::{
    classify_registry_path, decode_registry_value, display_registry_path,
    normalize_registry_path, registry_hive_label, scheduled_task_name, PersistenceAlert,
    PersistenceAlertKind, RawRegistryEvent, RegistryOperation, RegistryPersistenceTarget,
    DETECTOR as PERSISTENCE_DETECTOR, RULE_PERSISTENCE_REGISTRY_RUN,
    RULE_PERSISTENCE_SCHEDULED_TASK, RULE_PERSISTENCE_STARTUP_FOLDER, RULE_VERSION,
};
pub use persistence_metrics::{PersistenceCollectorMetrics, PersistenceMetricsSnapshot};
pub use persistence_sink::{
    build_alert_event, build_payload, PersistenceEventSink, PersistencePipelineEventSink,
};
pub use network_normalize::{
    NetworkEventNormalizer, NetworkProcessAttribution, ResolvedNetworkEvent,
};
pub use network_sink::{NetworkEventSink, NetworkPipelineEventSink};
pub use normalize::ProcessEventNormalizer;
pub use pipeline_sink::{map_outcome, PipelineEventSink};
pub use sink::{ResolvedEvent, ResolvedEventSink, SubmitOutcome};
