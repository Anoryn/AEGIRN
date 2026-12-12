//! 统一事件模型。所有采集器、检测引擎、告警都必须产出 [`UnifiedEvent`]。
//!
//! 关键约束（对应 ADR D2/D3）：
//! - 告警是标准事件，不绕过流水线；
//! - 进程关联使用 `process_instance_id`，PID 仅存在于 payload 中作辅助属性；
//! - `schema_version` 用于未来版本兼容。

pub mod batch;
pub mod model;
pub mod payloads;
pub mod sink;

pub use model::{EventBatch, EventType, Severity, UnifiedEvent, SCHEMA_VERSION};
pub use payloads::{
    AlertPayload, ApiPayload, AuditPayload, DnsCollectorMetadata, DnsPayload,
    FileCollectorMetadata, FileOperation, FilePayload, NetworkCollectorMetadata, NetworkPayload,
    ProcessAction, ProcessCollectorMetadata, ProcessPayload, RiskEventPayload, SecurityPayload,
    SystemPayload,
};
pub use batch::{BatchEventSink, BatchPersistOutcome, StagedBatch};
pub use sink::{ConsumeOutcome, EventSink};
