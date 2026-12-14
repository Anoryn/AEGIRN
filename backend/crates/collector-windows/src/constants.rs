//! 与 ETW 相关的固定常量。集中定义便于审计与文档引用。

/// `Microsoft-Windows-Kernel-Process` 提供程序 GUID。
pub const KERNEL_PROCESS_PROVIDER: u128 = 0x22fb_2cd6_0e7b_422b_a0c7_2fad_1fd0_e716;

/// `Microsoft-Windows-Kernel-File` 提供程序 GUID。
pub const KERNEL_FILE_PROVIDER: u128 = 0xEDD0_8927_9CC4_4E65_B970_C256_0FB5_C289;

/// `Microsoft-Windows-Kernel-Network` 提供程序 GUID。
pub const KERNEL_NETWORK_PROVIDER: u128 = 0x7dd4_2a49_5329_4832_8dfd_43d9_7915_3a88;

/// IPv4 + IPv6 关键字（本机实测 0x30 足够）。
pub const NETWORK_KEYWORDS: u64 = 0x30;

/// 进程关键字（`WINEVENT_KEYWORD_PROCESS`）。
pub const PROCESS_KEYWORD: u64 = 0x10;

// ---- 文件事件关键字（`wevtutil gp Microsoft-Windows-Kernel-File` 权威清单） ----

/// 名称表变化（`NameCreate`/`NameDelete`）。
pub const FILE_KEYWORD_FILENAME: u64 = 0x10;
/// 文件 I/O（Create/Cleanup/Close/Read/Write/Rename 等）。
pub const FILE_KEYWORD_FILEIO: u64 = 0x20;
/// 操作结束（每次 I/O 一条，量大且无路径，本模块不订阅）。
pub const FILE_KEYWORD_OP_END: u64 = 0x40;
/// 打开/创建对象。
pub const FILE_KEYWORD_CREATE: u64 = 0x80;
/// 读取。
pub const FILE_KEYWORD_READ: u64 = 0x100;
/// 写入。
pub const FILE_KEYWORD_WRITE: u64 = 0x200;
/// 删除路径。
pub const FILE_KEYWORD_DELETE_PATH: u64 = 0x400;
/// 重命名/设置链接路径。
pub const FILE_KEYWORD_RENAME_SETLINK_PATH: u64 = 0x800;
/// 创建新文件。
pub const FILE_KEYWORD_CREATE_NEW_FILE: u64 = 0x1000;

/// 默认订阅掩码：结构化文件操作 + 文件 I/O。
///
/// 重新包含 `FILE_KEYWORD_FILEIO`（0x20）：大文件外发与异常写入监控依赖 Write(16)
/// 携带的 `IOSize`。高频噪声在**解码层**拦截——`EVENT_FILE_CLOSE`(14) 与
/// `EVENT_FILE_CLEANUP`(13) 在 `file_decode::classify` 中返回 `None`，不会进入桥接队列。
///
/// 保留的关键词与事件 ID：
///   - `FILE_KEYWORD_FILENAME`(0x10) → NameCreate(10) / NameDelete(11)（仅关联）
///   - `FILE_KEYWORD_FILEIO`(0x20)   → Cleanup(13)/Close(14)（拦截）、Read(15)、Write(16)
///   - `FILE_KEYWORD_CREATE`(0x80)  → Create(12)（Open，携带路径）
///   - `FILE_KEYWORD_DELETE_PATH`(0x400) → DeletePath(26)
///   - `FILE_KEYWORD_RENAME_SETLINK_PATH`(0x800) → RenamePath(27)
///   - `FILE_KEYWORD_CREATE_NEW_FILE`(0x1000) → CreateNewFile(30)
///
/// `Read`/`Write` 的逐条落库仍由 `include_read_write` 控制；即使该项关闭，
/// Write 事件也会进入分发层的大文件聚合状态机，按阈值产出单条告警。
pub const FILE_KEYWORDS_DEFAULT: u64 = FILE_KEYWORD_FILENAME
    | FILE_KEYWORD_FILEIO
    | FILE_KEYWORD_CREATE
    | FILE_KEYWORD_CREATE_NEW_FILE
    | FILE_KEYWORD_DELETE_PATH
    | FILE_KEYWORD_RENAME_SETLINK_PATH;

/// 高频 I/O 掩码（默认关闭，实测整机约 1 万事件/秒）。
pub const FILE_KEYWORDS_IO: u64 = FILE_KEYWORD_READ | FILE_KEYWORD_WRITE;

// ---- 文件事件 ID（本机实测，见 docs/phase3/m2/architecture-audit.md §3.3） ----

/// `NameCreate`：仅用于关联。
pub const EVENT_FILE_NAME_CREATE: u16 = 10;
/// `NameDelete`：仅用于关联。
pub const EVENT_FILE_NAME_DELETE: u16 = 11;
/// `Create`：打开（或创建）对象，携带路径。
pub const EVENT_FILE_CREATE: u16 = 12;
/// `Cleanup`：句柄清理。
pub const EVENT_FILE_CLEANUP: u16 = 13;
/// `Close`：句柄关闭。
pub const EVENT_FILE_CLOSE: u16 = 14;
/// `Read`。
pub const EVENT_FILE_READ: u16 = 15;
/// `Write`。
pub const EVENT_FILE_WRITE: u16 = 16;
/// `DeletePath`：真实删除信号，携带路径。
pub const EVENT_FILE_DELETE_PATH: u16 = 26;
/// `RenamePath`：重命名，仅携带新路径。
pub const EVENT_FILE_RENAME_PATH: u16 = 27;
/// `CreateNewFile`：创建新文件，携带路径。
pub const EVENT_FILE_CREATE_NEW_FILE: u16 = 30;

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
