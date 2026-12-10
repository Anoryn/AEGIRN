//! 采集器平台无关核心（阶段 3 / M1-B）。
//!
//! 本 crate 只描述"采集到什么"与"如何把采集结果交给下游"，不包含任何 Win32 调用，
//! 因此全部逻辑都可以在普通单元测试中验证。平台实现见 `usp-collector-windows`。
//!
//! 分层：
//! - [`event`]：原始事件模型与缺失标记；
//! - [`instance`]：进程实例追踪（PID 复用安全）；
//! - [`bridge`]：回调线程与异步分发之间的有界队列；
//! - [`normalize`]：标准化为 `UnifiedEvent`（复用 `ProcessPayload`）；
//! - [`pipeline_sink`]：投递到既有事件流水线；
//! - [`sink`]：下游边界；
//! - [`metrics`]：可观测计数；
//! - [`config`]：可配置参数与校验。

pub mod bridge;
pub mod config;
pub mod event;
pub mod instance;
pub mod metrics;
pub mod normalize;
pub mod pipeline_sink;
pub mod sink;

pub use bridge::{channel, BridgeOffer, EventBridge};
pub use config::{ProcessCollectorConfig, DEFAULT_SESSION_NAME};
pub use event::{
    fields, file_name_of, ProcessEventKind, RawProcessEvent, ETW_PROCESS_PROVIDER,
    ETW_PROCESS_SOURCE,
};
pub use instance::{
    ExitOutcome, InstanceTracker, LiveInstance, StartOutcome, TrackerStatsSnapshot,
};
pub use metrics::{CollectorMetrics, CollectorMetricsSnapshot};
pub use normalize::ProcessEventNormalizer;
pub use pipeline_sink::{map_outcome, PipelineEventSink};
pub use sink::{ResolvedEvent, ResolvedEventSink, SubmitOutcome};
