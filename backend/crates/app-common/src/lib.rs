//! 共享错误类型与基础类型模块。
//!
//! 所有 AEGIRN crate 统一使用 [`AEGIRNResult`] 与 [`AEGIRNError`]，避免各模块自定义错误类型导致
//! 错误语义不一致。标识符类型（[`DeviceId`]、[`InstanceId`]、[`CorrelationId`]）在此定义，
//! 以保证跨模块、跨数据库、跨事件的标识语义一致。

pub mod error;
pub mod ids;
pub mod metrics;
pub mod protection;

pub use error::{redact_error_text, AEGIRNError, AEGIRNResult, REDACTED};
pub use ids::{CorrelationId, DeviceId, InstanceId};
pub use protection::{ProtectionFlags, RuntimePolicy};
