//! 采集器平台无关核心（阶段 3 / M1-B、M2-B）。
//!
//! 本 crate 只描述"采集到什么"与"如何把采集结果交给下游"，不包含任何 Win32 调用，
//! 因此全部逻辑都可以在普通单元测试中验证。平台实现见 `usp-collector-windows`。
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
pub mod event;
pub mod file_event;
pub mod file_metrics;
pub mod file_normalize;
pub mod file_pipeline_sink;
pub mod file_resolver;
pub mod file_sink;
pub mod instance;
pub mod metrics;
pub mod normalize;
pub mod pipeline_sink;
pub mod sink;

pub use bridge::{channel, Bridge, BridgeOffer, EventBridge, FileEventBridge};
pub use config::{
    FileCollectorConfig, ProcessCollectorConfig, DEFAULT_FILE_SESSION_NAME, DEFAULT_SESSION_NAME,
};
pub use event::{
    fields, file_name_of, ProcessEventKind, RawProcessEvent, ETW_PROCESS_PROVIDER,
    ETW_PROCESS_SOURCE,
};
pub use file_event::{
    file_fields, hex_id, FileEventKind, FileSignal, RawFileEvent, ETW_FILE_PROVIDER,
    ETW_FILE_SOURCE,
};
pub use file_metrics::{FileCollectorMetrics, FileMetricsSnapshot};
pub use file_normalize::{FileEventNormalizer, ProcessAttribution, ResolvedFileEvent};
pub use file_pipeline_sink::FilePipelineEventSink;
pub use file_resolver::{FilePathCache, PathCacheStats, PathSource, ResolvedPath};
pub use file_sink::ResolvedFileEventSink;
pub use instance::{
    ExitOutcome, InstanceTracker, LiveInstance, PidResolution, RecentExit, StartOutcome,
    TrackerStatsSnapshot,
};
pub use metrics::{CollectorMetrics, CollectorMetricsSnapshot};
pub use normalize::ProcessEventNormalizer;
pub use pipeline_sink::{map_outcome, PipelineEventSink};
pub use sink::{ResolvedEvent, ResolvedEventSink, SubmitOutcome};
