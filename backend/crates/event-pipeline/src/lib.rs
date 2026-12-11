//! 统一事件流水线核心（阶段 2 / M1）。
//!
//! 提供有界队列、多生产者/多消费者、生命周期管理与健康快照。
//! 关键原则：进入内存队列 ≠ 已持久化，队列只是削峰手段。

pub mod backpressure;
pub mod config;
pub mod dedup;
pub mod filter;
pub mod health;
pub mod intake;
pub mod isolation;
pub mod manager;
pub mod normalize;
pub mod persistence;
pub mod processing;
pub mod queue;

pub use config::PipelineConfig;
pub use intake::Intake;
pub use isolation::{
    CollectorLane, IsolationConfig, IsolationHealth, LaneConfig, LaneHealth, LaneProducer, LaneSet,
    SchedulerConfig,
};
pub use dedup::{
    DedupConfig, DedupEngine, DedupOutcome, DedupPolicy, DedupStatsSnapshot,
};
pub use filter::{
    FilterAction, FilterConfig, FilterEngine, FilterOutcome, FilterRule, FilterStatsSnapshot,
};
pub use health::{PipelineHealth, PipelineState};
pub use manager::{PipelineManager, PipelineResult};
pub use normalize::{NormalizeConfig, Normalized, Normalizer, SeverityMapping};
pub use persistence::{
    BatchEventSink, BatchPersistOutcome, EventPreprocessor, IsolatedPipeline, PipelineView,
    SchedulerMetrics, StagedBatch,
};
pub use queue::{ConsumeOutcome, EventConsumer, EventProducer, EventSink, QueueFullPolicy};
