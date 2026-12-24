//! 本地应用 API（ADR D1）。
//!
//! 仅监听 127.0.0.1，所有请求必须经过令牌校验、权限校验、超时控制与审计记录。
//! 本模块不实现业务逻辑，只负责协议转换与请求调度。

pub mod audit;
pub mod defense;
pub mod firewall;
pub mod security_audit;
pub mod security_files;
pub mod security_response;
pub mod security_threats;
pub mod security_tools;
pub mod llm;
pub mod maintenance;
pub mod middleware;
pub mod process_kill;
pub mod protection;
pub mod routes;
pub mod state;
pub mod trust;
pub mod quarantine;

pub use state::{serve, AppState, ServerHandle};
pub use routes::build_router;
pub mod monitoring;
pub(crate) mod error;
mod correlation;
mod events;
mod event_detail;
mod monitoring_queries;
pub mod risk_events;
