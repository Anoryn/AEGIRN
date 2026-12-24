//! Windows 事件采集器（阶段 3 / M1-B 进程、M2-B 文件系统）。
//!
//! 采集方式：**ETW 实时会话** + 内置内核提供程序，不使用轮询、不引入内核驱动、不做进程注入。
//!
//! - 进程：`Microsoft-Windows-Kernel-Process`，关键字 `0x10`，事件 ID 1/2；
//! - 文件：`Microsoft-Windows-Kernel-File`，关键字按官方清单组合，事件 ID 见 `constants`。
//!
//! 数据流（两类事件结构一致，队列相互独立）：
//! `ETW 回调（ProcessTrace 线程）→ TDH 解码 → 有界桥接队列 → 分发任务 →
//! 实例/路径关联 → ResolvedEventSink（流水线接入层）`。
//!
//! 平台无关部分在 `aegirn-collector-core`；本 crate 只包含 Win32 交互与编排。

use chrono::{DateTime, Utc};
use serde::Serialize;

pub mod constants;

#[cfg(windows)]
mod collector;
#[cfg(windows)]
mod dns_collector;
#[cfg(windows)]
mod dns_decode;
#[cfg(windows)]
mod etw;
#[cfg(windows)]
mod file_collector;
#[cfg(windows)]
mod file_decode;
#[cfg(windows)]
mod identity;
#[cfg(windows)]
mod network_collector;
#[cfg(windows)]
mod network_decode;
#[cfg(windows)]
mod paths;
#[cfg(windows)]
mod persistence_scan;
#[cfg(windows)]
mod persistence_scan_registry;
#[cfg(windows)]
mod registry_collector;
#[cfg(windows)]
mod registry_decode;
#[cfg(windows)]
mod session;
#[cfg(windows)]
mod tdh;
#[cfg(windows)]
mod time;

#[cfg(not(windows))]
mod unsupported;

#[cfg(windows)]
pub use collector::WindowsProcessCollector;
#[cfg(windows)]
pub use dns_collector::{DnsCollectorStatus, WindowsDnsCollector};
#[cfg(windows)]
pub use etw::session_exists_named;
#[cfg(windows)]
pub use file_collector::{HashBlacklist, WindowsFileCollector};
#[cfg(windows)]
pub use network_collector::WindowsNetworkCollector;
/// 按 PID 解析进程映像 Win32 路径（供 V2 反勒索桥接补全进程身份）。
#[cfg(windows)]
pub use paths::resolve_image_path;
#[cfg(windows)]
pub use registry_collector::{RegistryCollectorStatus, WindowsRegistryCollector};
#[cfg(not(windows))]
pub use unsupported::{
    RegistryCollectorStatus, WindowsFileCollector, WindowsNetworkCollector, WindowsProcessCollector,
    WindowsRegistryCollector,
};

use aegirn_collector_core::{CollectorMetricsSnapshot, FileMetricsSnapshot, NetworkMetricsSnapshot};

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

/// 进程采集器对外状态快照（健康检查与诊断使用）。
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

/// 文件采集器对外状态快照（健康检查与诊断使用）。
#[derive(Debug, Clone, Serialize)]
pub struct FileCollectorStatus {
    pub state: CollectorState,
    pub session_name: String,
    pub session_started_at: Option<DateTime<Utc>>,
    pub session_active: bool,
    pub provider_enabled: bool,
    /// 是否订阅了高频读/写事件。
    pub include_read_write: bool,
    /// 是否与进程采集器共用实例追踪表（决定进程归因能力）。
    pub process_tracking: bool,
    pub last_error: Option<String>,
    pub metrics: FileMetricsSnapshot,
}

/// 网络采集器对外状态快照。
#[derive(Debug, Clone, Serialize)]
pub struct NetworkCollectorStatus {
    pub state: CollectorState,
    pub session_name: String,
    pub session_started_at: Option<DateTime<Utc>>,
    pub session_active: bool,
    pub provider_enabled: bool,
    pub include_send_recv: bool,
    pub process_tracking: bool,
    pub last_error: Option<String>,
    pub metrics: NetworkMetricsSnapshot,
}

impl NetworkCollectorStatus {
    pub fn new(session_name: impl Into<String>) -> Self {
        Self {
            state: CollectorState::Stopped,
            session_name: session_name.into(),
            session_started_at: None,
            session_active: false,
            provider_enabled: false,
            include_send_recv: false,
            process_tracking: false,
            last_error: None,
            metrics: NetworkMetricsSnapshot::default(),
        }
    }
}

impl FileCollectorStatus {
    pub fn new(session_name: impl Into<String>) -> Self {
        Self {
            state: CollectorState::Stopped,
            session_name: session_name.into(),
            session_started_at: None,
            session_active: false,
            provider_enabled: false,
            include_read_write: false,
            process_tracking: false,
            last_error: None,
            metrics: FileMetricsSnapshot::default(),
        }
    }
}
