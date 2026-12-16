//! 与 ETW 相关的固定常量。集中定义便于审计与文档引用。

/// `Microsoft-Windows-Kernel-Process` 提供程序 GUID。
pub const KERNEL_PROCESS_PROVIDER: u128 = 0x22fb_2cd6_0e7b_422b_a0c7_2fad_1fd0_e716;

/// `Microsoft-Windows-Kernel-File` 提供程序 GUID。
pub const KERNEL_FILE_PROVIDER: u128 = 0xEDD0_8927_9CC4_4E65_B970_C256_0FB5_C289;

/// `Microsoft-Windows-Kernel-Network` 提供程序 GUID。
pub const KERNEL_NETWORK_PROVIDER: u128 = 0x7dd4_2a49_5329_4832_8dfd_43d9_7915_3a88;

/// `Microsoft-Windows-Kernel-Registry` 提供程序 GUID（阶段 5 / 持久化防护）。
///
/// 来源：Win10 10240 官方 manifest（`70eb4f03-c1de-4f73-a051-33d13d5413bd`）。
/// 该提供程序是内核侧注册表事件的用户态 ETW 出口，**不需要驱动**；管理员权限即可订阅。
pub const KERNEL_REGISTRY_PROVIDER: u128 = 0x70eb_4f03_c1de_4f73_a051_33d1_3d54_13bd;

// ---- 注册表事件关键字（官方 manifest，非 1<<n 顺序） ----

/// `SetValueKey`：写入注册表值（自启动命令行落点）。
pub const REGISTRY_KEYWORD_SET_VALUE: u64 = 0x100;
/// `CreateKey`：创建键（计划任务注册时在 TaskCache\Tree 下建键）。
pub const REGISTRY_KEYWORD_CREATE_KEY: u64 = 0x1000;
/// `OpenKey`：打开键。仅用于建立 `KeyObject → 键路径` 映射，不解码为告警。
pub const REGISTRY_KEYWORD_OPEN_KEY: u64 = 0x2000;

/// 订阅掩码：SetValueKey + CreateKey + OpenKey。
///
/// `OpenKey` 必须包含：`SetValueKey` 载荷里的 `KeyName` 在多数 Windows 版本为空，
/// 只有 `KeyObject`（内核对象地址），必须靠 OpenKey/CreateKey 事件建立映射。
pub const REGISTRY_KEYWORDS: u64 =
    REGISTRY_KEYWORD_SET_VALUE | REGISTRY_KEYWORD_CREATE_KEY | REGISTRY_KEYWORD_OPEN_KEY;

/// 最小订阅掩码：SetValueKey + CreateKey（不订阅高频 OpenKey）。
///
/// 适用于 `registry_collector.subscribe_open_key = false` 或高负载终端；
/// 代价是 `KeyName` 为空的事件无法归位（不会误报，只是缺失）。
pub const REGISTRY_KEYWORDS_MINIMAL: u64 =
    REGISTRY_KEYWORD_SET_VALUE | REGISTRY_KEYWORD_CREATE_KEY;

/// 注册表事件 ID（manifest 的 `event value`）。
pub const EVENT_REGISTRY_CREATE_KEY: u16 = 1;
pub const EVENT_REGISTRY_OPEN_KEY: u16 = 2;
pub const EVENT_REGISTRY_SET_VALUE: u16 = 5;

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

// ---- 会话停止与残留恢复（N7：服务异常终止不泄漏 ETW 实时会话） ----

/// 会话名统一前缀。启动恢复**只**接管精确同名且带此前缀的会话；
/// 不带此前缀的同名会话一律拒绝触碰（宁可不启动，不误停第三方/系统会话）。
pub const SESSION_NAME_PREFIX: &str = "AEGIRN-";

/// `ControlTraceW(STOP)` 的最大尝试次数（有界重试，含首次）。
pub const ETW_STOP_MAX_ATTEMPTS: u32 = 3;
/// 停止重试的基础退避（毫秒）：第 n 次重试前等待 `BASE * n`。
pub const ETW_STOP_RETRY_BACKOFF_MS: u64 = 200;
