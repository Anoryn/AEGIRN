//! 与 ETW 相关的固定常量。集中定义便于审计与文档引用。

/// `Microsoft-Windows-Kernel-Process` 提供程序 GUID。
pub const KERNEL_PROCESS_PROVIDER: u128 = 0x22fb_2cd6_0e7b_422b_a0c7_2fad_1fd0_e716;

/// 进程关键字（`WINEVENT_KEYWORD_PROCESS`）。
pub const PROCESS_KEYWORD: u64 = 0x10;

/// ProcessStart 事件 ID。
pub const EVENT_PROCESS_START: u16 = 1;
/// ProcessStop 事件 ID。
pub const EVENT_PROCESS_STOP: u16 = 2;

/// TRACE_LEVEL_INFORMATION。进程事件在信息级别发布。
pub const TRACE_LEVEL_INFORMATION: u8 = 4;

/// `ERROR_WMI_INSTANCE_NOT_FOUND`：查询/停止不存在的会话。
pub const ERROR_WMI_INSTANCE_NOT_FOUND: u32 = 4201;

/// `ERROR_CTX_CLOSE_PENDING`：`CloseTrace` 后 `ProcessTrace` 的正常返回码。
pub const ERROR_CTX_CLOSE_PENDING: u32 = 0x2A07;

/// 实时会话的缓冲区参数（KB）。
pub const SESSION_BUFFER_KB: u32 = 64;
pub const SESSION_MIN_BUFFERS: u32 = 16;
pub const SESSION_MAX_BUFFERS: u32 = 64;
/// 刷盘周期（秒）。实时会话下用于降低事件可见延迟。
pub const SESSION_FLUSH_TIMER_SEC: u32 = 1;
