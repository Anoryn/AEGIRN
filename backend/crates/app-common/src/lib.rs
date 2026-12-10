//! 共享错误类型与基础类型模块。
//!
//! 所有 USP crate 统一使用 [`USPResult`] 与 [`USPError`]，避免各模块自定义错误类型导致
//! 错误语义不一致。标识符类型（[`DeviceId`]、[`InstanceId`]、[`CorrelationId`]）在此定义，
//! 以保证跨模块、跨数据库、跨事件的标识语义一致。

pub mod error;
pub mod ids;
pub mod metrics;

pub use error::{USPError, USPResult};
pub use ids::{CorrelationId, DeviceId, InstanceId};
