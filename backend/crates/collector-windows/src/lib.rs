//! Windows 进程事件采集器（阶段 3 / M1-B）。
//!
//! 采集方式：**ETW 实时会话** + `Microsoft-Windows-Kernel-Process` 提供程序，
//! 只订阅进程关键字（`0x10`），事件 ID 1（ProcessStart）与 2（ProcessStop）。
//! 不使用轮询、不引入内核驱动、不做进程注入。
//!
//! 数据流：
//! `ETW 回调（ProcessTrace 线程）→ TDH 解码 → 有界桥接队列 → 分发任务 →
//! 实例追踪 → ResolvedEventSink（M1-C 的流水线接入层）`。
//!
//! 平台无关部分在 `usp-collector-core`；本 crate 只包含 Win32 交互与编排。

use chrono::{DateTime, Utc};
use serde::Serialize;

pub mod constants;

#[cfg(windows)]
mod identity;
#[cfg(windows)]
mod paths;
#[cfg(windows)]
mod session;
#[cfg(windows)]
mod tdh;
#[cfg(windows)]
mod time;
#[cfg(windows)]
mod collector;

#[cfg(not(windows))]
mod unsupported;

#[cfg(windows)]
pub use collector::WindowsProcessCollector;
#[cfg(windows)]
pub use session::session_exists_named;
#[cfg(not(windows))]
pub use unsupported::WindowsProcessCollector;

use usp_collector_core::CollectorMetricsSnapshot;

/// 按名字检查 ETW 会话是否存在。非 Windows 平台恒为 `false`。
#[cfg(not(windows))]
pub fn session_exists_named(_session_name: &str) -> bool {
    false
}

/// 采集器状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorState {
    Stopped,
    Starting,
    Running,
    Degraded,
    Stopping,
    Failed,
}

impl CollectorState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Degraded => "degraded",
            Self::Stopping => "stopping",
            Self::Failed => "failed",
        }
    }
}

/// 采集器对外状态快照（健康检查与诊断使用）。
#[derive(Debug, Clone, Serialize)]
pub struct CollectorStatus {
    pub state: CollectorState,
    pub session_name: String,
    /// ETW 会话启动时间（UTC），未运行时为 `None`。
    pub session_started_at: Option<DateTime<Utc>>,
    /// ETW 会话是否处于打开状态。
    pub session_active: bool,
    /// 提供程序是否已成功使能。
    pub provider_enabled: bool,
    /// 最近一次失败的稳定错误码与描述（不含敏感内容）。
    pub last_error: Option<String>,
    pub metrics: CollectorMetricsSnapshot,
}

impl CollectorStatus {
    pub fn new(session_name: impl Into<String>) -> Self {
        Self {
            state: CollectorState::Stopped,
            session_name: session_name.into(),
            session_started_at: None,
            session_active: false,
            provider_enabled: false,
            last_error: None,
            metrics: CollectorMetricsSnapshot::default(),
        }
    }
}
