//! 用户态 Minifilter 通信客户端：探测驱动端口、常驻接收驱动消息并回复执行审查决策。
//!
//! 与 `drivers/aegirn-minifilter` 共享通信协议（端口名 `\\AegirnFilterPort`）：
//! - 驱动 `AegirnPreCreate` 在可执行文件打开前调用 `FltSendMessage` 等待用户态回复
//!   （`AEGIRN_MSG_PRE_CREATE`），超时 500ms 未回复则 fail-open 放行；
//! - 驱动 `AegirnPreWrite` / `AegirnPreSetInformation` 发送通知（`AEGIRN_MSG_PRE_WRITE` /
//!   `AEGIRN_MSG_PRE_SET_INFO`），0 超时、不需要回复；
//! - 用户态必须通过 `FilterGetMessage` 阻塞等待消息、通过 `FilterReplyMessage` 回复
//!   （回显 `MessageId` 以建立请求/响应对应关系），仅调用 `FilterSendMessage` 无法收到消息。
//!
//! 安全与降级：
//! - 只有驱动已加载且通信端口可连接时才报告 `loaded = true`，绝不伪造驱动状态；
//! - 默认策略为空拒绝列表：所有执行请求回复 ALLOW（fail-open，与驱动既有安全策略一致）；
//! - 仅在本地策略文件 `minifilter_policy.json` 明确配置拒绝路径前缀/完整路径时才回复 BLOCK；
//! - 消息格式/版本/长度异常时回复 ALLOW 并计数（fail-open），不阻塞驱动回调；
//! - 拒绝决策写入结构化审计日志（`action = "minifilter.exec_block"`）并计入统计。
//!
//! 性能：决策只做内存中的路径规范化与前缀匹配，结果按 TTL + 容量上限缓存；
//! 策略文件每 5 秒检查一次，变化时清空缓存；接收循环运行在独立线程，绝不阻塞文件系统回调。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// 端口名（与驱动 `AEGIRN_PORT_NAME` 一致）。
pub const PORT_NAME: &str = r"\AegirnFilterPort";
pub const PROTOCOL_MAGIC: u32 = 0x4145_4749;
pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_PATH_CHARS: usize = 520;

/// 消息类型（与 `drivers/aegirn-minifilter/protocol.h` 一致）。
pub const MSG_PRE_CREATE: u32 = 1;
pub const MSG_PRE_WRITE: u32 = 2;
pub const MSG_PRE_SET_INFO: u32 = 3;

/// 回复动作。
pub const ACTION_ALLOW: u32 = 0;
pub const ACTION_BLOCK: u32 = 1;

/// 回复原因码（用户态定义，供审计与诊断）。
pub const REASON_ALLOW_DEFAULT: u32 = 0;
pub const REASON_DENY_POLICY: u32 = 1;
pub const REASON_MALFORMED_FAIL_OPEN: u32 = 2;

/// `AEGIRN_MESSAGE` 固定头长度（Magic..Reserved，共 36 字节，`#pragma pack(1)`）。
pub const MESSAGE_HEADER_BYTES: usize = 36;
/// 消息体总长度（固定头 + 520 个 UTF-16 字符）。
pub const MESSAGE_BODY_BYTES: usize = MESSAGE_HEADER_BYTES + MAX_PATH_CHARS * 2;

/// 决策缓存容量上限与 TTL。
const DECISION_CACHE_CAPACITY: usize = 4096;
const DECISION_CACHE_TTL: Duration = Duration::from_secs(30);
/// 策略文件重载检查周期。
const POLICY_RELOAD_INTERVAL: Duration = Duration::from_secs(5);
/// 未连接时的重连间隔。
const RECONNECT_INTERVAL: Duration = Duration::from_millis(500);
/// 阻塞等待消息时的轮询粒度（用于检查停止标志）。
const WAIT_SLICE: Duration = Duration::from_millis(200);
/// 默认策略文件名（位于 `<data_root>/defense/` 下）。
pub const POLICY_FILE_NAME: &str = "minifilter_policy.json";

/// 驱动/端口探测结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinifilterStatus {
    /// 是否已成功连接通信端口（等价于驱动已加载且端口注册成功）。
    pub loaded: bool,
    /// 是否成功完成一次心跳往返（FilterSendMessage）或常驻接收已连接。
    pub heartbeat_ok: bool,
    pub detail: Option<String>,
}

/// 常驻接收器运行统计（供状态接口与排障使用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MinifilterReceiverStats {
    pub connected: bool,
    pub messages: u64,
    pub pre_create_queries: u64,
    pub allowed: u64,
    pub denied: u64,
    pub malformed: u64,
    pub notifications: u64,
    pub reply_failures: u64,
    pub connects: u64,
    pub disconnects: u64,
    pub cache_hits: u64,
}

/// 用户态执行审查策略（默认空列表 = 全部放行，保持驱动既有 fail-open 安全策略）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MinifilterPolicy {
    /// 是否启用拒绝列表（false 时恒放行）。
    pub enforce: bool,
    /// 拒绝执行的文件路径前缀（不区分大小写；按路径分隔符边界匹配）。
    pub deny_path_prefixes: Vec<String>,
    /// 拒绝执行的完整路径（不区分大小写）。
    pub deny_paths: Vec<String>,
}

impl Default for MinifilterPolicy {
    fn default() -> Self {
        Self {
            enforce: true,
            deny_path_prefixes: Vec::new(),
            deny_paths: Vec::new(),
        }
    }
}

impl MinifilterPolicy {
    fn normalize(&mut self) {
        for prefix in &mut self.deny_path_prefixes {
            *prefix = normalize_path(prefix);
        }
        self.deny_path_prefixes.retain(|p| !p.is_empty());
        for path in &mut self.deny_paths {
            *path = normalize_path(path);
        }
        self.deny_paths.retain(|p| !p.is_empty());
    }
}

fn normalize_path(path: &str) -> String {
    // 使用 Unicode 小写折叠（而非仅 ASCII），降低非 ASCII 路径的大小写绕过风险。
    path.trim().replace('/', "\\").to_lowercase()
}

fn prefix_matches(normalized_path: &str, prefix: &str) -> bool {
    if prefix.is_empty() || !normalized_path.starts_with(prefix) {
        return false;
    }
    normalized_path.len() == prefix.len()
        || prefix.ends_with('\\')
        || normalized_path.as_bytes().get(prefix.len()) == Some(&b'\\')
}

/// 尝试读取并解析策略文件；任何错误（缺失/非法 JSON）返回 `Err`。
/// 启动时调用方回退默认策略（全部放行）；热加载失败时调用方必须保留旧策略。
pub fn try_load_policy(path: &Path) -> Result<MinifilterPolicy, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read policy failed: {e}"))?;
    let mut policy = serde_json::from_str::<MinifilterPolicy>(&text)
        .map_err(|e| format!("parse policy failed: {e}"))?;
    policy.normalize();
    Ok(policy)
}

/// 从策略文件加载策略；文件缺失或格式错误时回退到默认（全部放行，fail-open）。
pub fn load_policy(path: &Path) -> MinifilterPolicy {
    match try_load_policy(path) {
        Ok(policy) => policy,
        Err(error) => {
            tracing::warn!(
                action = "minifilter.policy_invalid",
                path = %path.display(),
                %error,
                "minifilter policy unavailable/invalid; using allow-all default"
            );
            MinifilterPolicy::default()
        }
    }
}

/// 对已规范化路径做决策（接收线程使用设备路径转换后的规范化路径）。
pub fn decide_normalized(policy: &MinifilterPolicy, normalized: &str) -> (u32, u32) {
    if !policy.enforce || normalized.is_empty() {
        return (ACTION_ALLOW, REASON_ALLOW_DEFAULT);
    }
    for prefix in &policy.deny_path_prefixes {
        if prefix_matches(normalized, prefix) {
            return (ACTION_BLOCK, REASON_DENY_POLICY);
        }
    }
    if policy.deny_paths.iter().any(|path| path == normalized) {
        return (ACTION_BLOCK, REASON_DENY_POLICY);
    }
    (ACTION_ALLOW, REASON_ALLOW_DEFAULT)
}

/// 对一条执行审查请求做决策，返回 `(action, reason_code)`。纯内存计算，不做任何 I/O。
/// 输入为 DOS 路径（策略文件/测试口径）；接收线程用 [`normalize_message_path`] 处理驱动路径。
pub fn decide(policy: &MinifilterPolicy, raw_path: &str) -> (u32, u32) {
    decide_normalized(policy, &normalize_path(raw_path))
}

/// 将驱动 `FLT_FILE_NAME_NORMALIZED` 路径规范化为策略比较形式：
/// 去掉 `\??\` / `\\.\` 前缀、把 `\Device\HarddiskVolumeN` 映射为 DOS 盘符、
/// 折叠重复分隔符并统一小写（解决 NT 设备路径与 DOS 路径不一致导致的策略绕过）。
pub fn normalize_message_path(raw: &str, devices: &[(String, String)]) -> String {
    let mut path = raw.trim().replace('/', "\\");
    if let Some(rest) = path.strip_prefix(r"\??\") {
        path = rest.to_string();
    } else if let Some(rest) = path.strip_prefix(r"\\.\") {
        path = rest.to_string();
    }
    let lower = path.to_lowercase();
    for (device, drive) in devices {
        if lower == *device {
            path = drive.clone();
            break;
        }
        if lower.starts_with(device.as_str()) {
            let rest = &path[device.len()..];
            if rest.starts_with('\\') {
                path = format!("{drive}{rest}");
                break;
            }
        }
    }
    // 折叠重复分隔符（保留 UNC 前导 `\\`）。
    let is_unc = path.starts_with("\\\\");
    let mut collapsed = String::with_capacity(path.len());
    let mut prev_backslash = false;
    for (index, ch) in path.chars().enumerate() {
        if ch == '\\' {
            if prev_backslash && !(is_unc && index <= 1) {
                continue;
            }
            prev_backslash = true;
        } else {
            prev_backslash = false;
        }
        collapsed.push(ch);
    }
    collapsed.to_lowercase()
}

/// 构建 DOS 盘符 → 设备路径映射（如 `\Device\HarddiskVolume3` → `c:`）。
#[cfg(windows)]
fn build_device_map() -> Vec<(String, String)> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
    let mut map = Vec::new();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let wide: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
        let mut buffer = [0u16; 1024];
        let len = unsafe { QueryDosDeviceW(PCWSTR(wide.as_ptr()), Some(&mut buffer[..])) };
        if len == 0 {
            continue;
        }
        let end = buffer
            .iter()
            .position(|&unit| unit == 0)
            .unwrap_or(len as usize)
            .min(buffer.len());
        if end == 0 {
            continue;
        }
        let device = String::from_utf16_lossy(&buffer[..end])
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if !device.is_empty() {
            map.push((device, drive.to_ascii_lowercase()));
        }
    }
    // 长前缀优先，避免 \Device\HarddiskVolume1 误匹配 \Device\HarddiskVolume10。
    map.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    map
}

/// 解析后的驱动消息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMessage {
    pub message_type: u32,
    pub process_id: u32,
    pub path: String,
}

fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

/// 解析 `AEGIRN_MESSAGE` 消息体（不含 `FILTER_MESSAGE_HEADER`）。
///
/// 校验 Magic、Version、PathLength 与缓冲区长度；任何异常均返回 `Err`，由调用方
/// 按 fail-open 处理（回复 ALLOW 或忽略通知）。
pub fn parse_message_body(body: &[u8]) -> Result<ParsedMessage, String> {
    if body.len() < MESSAGE_HEADER_BYTES {
        return Err(format!(
            "message body too short: {} < {MESSAGE_HEADER_BYTES}",
            body.len()
        ));
    }
    let magic = read_u32_le(body, 0);
    if magic != PROTOCOL_MAGIC {
        return Err(format!("bad magic: 0x{magic:08x}"));
    }
    let version = read_u32_le(body, 4);
    if version != PROTOCOL_VERSION {
        return Err(format!("unsupported protocol version: {version}"));
    }
    let message_type = read_u32_le(body, 8);
    let process_id = read_u32_le(body, 12);
    let path_length = u16::from_le_bytes([body[32], body[33]]) as usize;
    if path_length >= MAX_PATH_CHARS {
        return Err(format!("path length out of range: {path_length}"));
    }
    let path_bytes = path_length * 2;
    if body.len() < MESSAGE_HEADER_BYTES + path_bytes {
        return Err(format!(
            "path truncated: need {} bytes, got {}",
            MESSAGE_HEADER_BYTES + path_bytes,
            body.len()
        ));
    }
    let mut units = Vec::with_capacity(path_length);
    for index in 0..path_length {
        let offset = MESSAGE_HEADER_BYTES + index * 2;
        let unit = u16::from_le_bytes([body[offset], body[offset + 1]]);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    let path = String::from_utf16_lossy(&units);
    if path.trim().is_empty() {
        return Err("empty path".to_string());
    }
    Ok(ParsedMessage {
        message_type,
        process_id,
        path,
    })
}

struct CacheEntry {
    action: u32,
    reason: u32,
    inserted: Instant,
}

/// 有界决策缓存（仅接收线程访问，无需内部锁）。
struct DecisionCache {
    entries: std::collections::HashMap<String, CacheEntry>,
    capacity: usize,
    ttl: Duration,
}

impl DecisionCache {
    fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            entries: std::collections::HashMap::new(),
            capacity: capacity.max(1),
            ttl,
        }
    }

    fn get(&mut self, key: &str) -> Option<(u32, u32)> {
        let entry = self.entries.get(key)?;
        if entry.inserted.elapsed() > self.ttl {
            self.entries.remove(key);
            return None;
        }
        Some((entry.action, entry.reason))
    }

    fn insert(&mut self, key: String, action: u32, reason: u32) {
        if self.entries.len() >= self.capacity {
            self.entries.retain(|_, e| e.inserted.elapsed() <= self.ttl);
            if self.entries.len() >= self.capacity {
                self.entries.clear();
            }
        }
        self.entries.insert(
            key,
            CacheEntry {
                action,
                reason,
                inserted: Instant::now(),
            },
        );
    }

    fn clear(&mut self) {
        self.entries.clear();
    }
}

struct ReceiverShared {
    connected: AtomicBool,
    detail: Mutex<Option<String>>,
    messages: AtomicU64,
    pre_create_queries: AtomicU64,
    allowed: AtomicU64,
    denied: AtomicU64,
    malformed: AtomicU64,
    notifications: AtomicU64,
    reply_failures: AtomicU64,
    connects: AtomicU64,
    disconnects: AtomicU64,
    cache_hits: AtomicU64,
}

impl ReceiverShared {
    fn new() -> Self {
        Self {
            connected: AtomicBool::new(false),
            detail: Mutex::new(None),
            messages: AtomicU64::new(0),
            pre_create_queries: AtomicU64::new(0),
            allowed: AtomicU64::new(0),
            denied: AtomicU64::new(0),
            malformed: AtomicU64::new(0),
            notifications: AtomicU64::new(0),
            reply_failures: AtomicU64::new(0),
            connects: AtomicU64::new(0),
            disconnects: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
        }
    }

    fn set_detail(&self, detail: Option<String>) {
        if let Ok(mut guard) = self.detail.lock() {
            *guard = detail;
        }
    }

    fn detail(&self) -> Option<String> {
        self.detail.lock().ok().and_then(|guard| guard.clone())
    }

    fn stats(&self) -> MinifilterReceiverStats {
        MinifilterReceiverStats {
            connected: self.connected.load(Ordering::SeqCst),
            messages: self.messages.load(Ordering::Relaxed),
            pre_create_queries: self.pre_create_queries.load(Ordering::Relaxed),
            allowed: self.allowed.load(Ordering::Relaxed),
            denied: self.denied.load(Ordering::Relaxed),
            malformed: self.malformed.load(Ordering::Relaxed),
            notifications: self.notifications.load(Ordering::Relaxed),
            reply_failures: self.reply_failures.load(Ordering::Relaxed),
            connects: self.connects.load(Ordering::Relaxed),
            disconnects: self.disconnects.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
        }
    }
}

/// 常驻接收器句柄：持有后台线程，`Drop` 时停止并回收线程。
pub struct MinifilterHandle {
    stop: Arc<AtomicBool>,
    shared: Arc<ReceiverShared>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl MinifilterHandle {
    /// 启动常驻消息接收线程（幂等：重复调用各自启动独立实例，调用方应只启动一次）。
    pub fn start(policy_path: Option<PathBuf>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(ReceiverShared::new());
        #[cfg(windows)]
        let thread = {
            let stop = stop.clone();
            let shared = shared.clone();
            std::thread::Builder::new()
                .name("aegirn-minifilter".to_string())
                .spawn(move || receiver_loop(policy_path, stop, shared))
                .ok()
        };
        #[cfg(not(windows))]
        let thread = {
            let _ = policy_path;
            shared.set_detail(Some(
                "minifilter driver is only supported on Windows".to_string(),
            ));
            None
        };
        Self {
            stop,
            shared,
            thread,
        }
    }

    /// 请求停止并回收接收线程（最多等待一个轮询切片 + 取消 I/O）。
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }

    pub fn status(&self) -> MinifilterStatus {
        let connected = self.shared.connected.load(Ordering::SeqCst);
        MinifilterStatus {
            loaded: connected,
            heartbeat_ok: connected,
            detail: self.shared.detail().or_else(|| {
                if connected {
                    Some(format!("protocol version {PROTOCOL_VERSION}"))
                } else {
                    Some("minifilter receiver is not connected to the driver port".to_string())
                }
            }),
        }
    }

    pub fn stats(&self) -> MinifilterReceiverStats {
        self.shared.stats()
    }
}

impl Drop for MinifilterHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(windows)]
fn receiver_loop(
    policy_path: Option<PathBuf>,
    stop: Arc<AtomicBool>,
    shared: Arc<ReceiverShared>,
) {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, NTSTATUS, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows::Win32::Storage::InstallableFileSystems::{
        FilterConnectCommunicationPort, FilterGetMessage, FilterReplyMessage,
        FILTER_MESSAGE_HEADER, FILTER_REPLY_HEADER,
    };
    use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};

    /// `FILTER_MESSAGE_HEADER`（16 字节，x64）+ `AEGIRN_MESSAGE`（1076 字节）。
    #[repr(C, align(8))]
    struct MessageBuffer {
        header: FILTER_MESSAGE_HEADER,
        body: [u8; MESSAGE_BODY_BYTES],
    }

    /// 回复缓冲区：`FILTER_REPLY_HEADER` + `AEGIRN_REPLY`（4 个 u32，共 16 字节）。
    #[repr(C)]
    struct ReplyPayload {
        magic: u32,
        version: u32,
        action: u32,
        reason_code: u32,
    }

    #[repr(C)]
    struct ReplyBuffer {
        header: FILTER_REPLY_HEADER,
        reply: ReplyPayload,
    }

    const FILTER_HEADER_BYTES: usize = std::mem::size_of::<FILTER_MESSAGE_HEADER>();
    const ERROR_IO_PENDING_HRESULT: u32 = 0x8007_03E5; // HRESULT_FROM_WIN32(997)

    let wide: Vec<u16> = PORT_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    // 手动复位事件用于 OVERLAPPED 等待与停止检查。
    let event = match unsafe { CreateEventW(None, true, false, PCWSTR(std::ptr::null())) } {
        Ok(handle) => handle,
        Err(error) => {
            shared.set_detail(Some(format!("CreateEventW failed: {error}")));
            return;
        }
    };

    let mut policy = policy_path
        .as_deref()
        .map(load_policy)
        .unwrap_or_default();
    let mut last_policy_check = Instant::now();
    let mut cache = DecisionCache::new(DECISION_CACHE_CAPACITY, DECISION_CACHE_TTL);
    // 盘符映射在每次连接成功时构建（见下方 `devices = build_device_map()`）。
    let mut devices: Vec<(String, String)>;
    // 取消超时后内核仍可能持有 OVERLAPPED/缓冲区/事件句柄：此时置位并放弃释放，
    // 保证这些资源在进程生命周期内持续有效（绝不释放仍被内核使用的内存）。
    let mut event_abandoned = false;

    'reconnect: while !stop.load(Ordering::SeqCst) {
        let handle = match unsafe {
            FilterConnectCommunicationPort(PCWSTR(wide.as_ptr()), 0, None, 0, None)
        } {
            Ok(handle) => handle,
            Err(error) => {
                shared.connected.store(false, Ordering::SeqCst);
                shared.set_detail(Some(format!("communication port unavailable: {error}")));
                sleep_interruptible(&stop, RECONNECT_INTERVAL);
                continue;
            }
        };
        let handle_valid = handle != HANDLE(std::ptr::null_mut());
        if !handle_valid {
            shared.set_detail(Some("FilterConnectCommunicationPort returned null handle".into()));
            sleep_interruptible(&stop, RECONNECT_INTERVAL);
            continue;
        }

        shared.connected.store(true, Ordering::SeqCst);
        shared.connects.fetch_add(1, Ordering::Relaxed);
        // 每次连接重建盘符映射，避免卷挂载变化后策略匹配使用过期映射。
        devices = build_device_map();
        cache.clear();
        shared.set_detail(Some(format!(
            "connected (protocol version {PROTOCOL_VERSION}, deny prefixes {}, deny paths {})",
            policy.deny_path_prefixes.len(),
            policy.deny_paths.len()
        )));
        tracing::info!(
            action = "minifilter.connected",
            deny_prefixes = policy.deny_path_prefixes.len(),
            deny_paths = policy.deny_paths.len(),
            "minifilter receiver connected to driver port"
        );

        'session: loop {
            if stop.load(Ordering::SeqCst) {
                break 'reconnect;
            }
            // 周期性重载策略文件；变化时清空决策缓存。解析/读取失败时保留旧策略，
            // 绝不因策略文件暂时损坏或缺失而静默降级为 allow-all。
            if let Some(path) = policy_path.as_deref() {
                if last_policy_check.elapsed() >= POLICY_RELOAD_INTERVAL {
                    last_policy_check = Instant::now();
                    match try_load_policy(path) {
                        Ok(updated) => {
                            if updated != policy {
                                tracing::info!(
                                    action = "minifilter.policy_reloaded",
                                    deny_prefixes = updated.deny_path_prefixes.len(),
                                    deny_paths = updated.deny_paths.len(),
                                    "minifilter policy reloaded"
                                );
                                policy = updated;
                                cache.clear();
                            }
                        }
                        Err(error) => {
                            tracing::warn!(
                                action = "minifilter.policy_reload_failed",
                                path = %path.display(),
                                %error,
                                "minifilter policy reload failed; keeping previous policy"
                            );
                        }
                    }
                }
            }

            // 缓冲区与 OVERLAPPED 必须为长期存活对象：放在堆上，取消超时后显式放弃释放
            // （mem::forget），避免内核异步完成仍写入已释放内存。
            let mut buffer = Box::new(MessageBuffer {
                header: FILTER_MESSAGE_HEADER::default(),
                body: [0u8; MESSAGE_BODY_BYTES],
            });
            let mut overlapped = Box::new(OVERLAPPED::default());
            overlapped.hEvent = event;
            let _ = unsafe { ResetEvent(event) };
            let buffer_size = std::mem::size_of::<MessageBuffer>() as u32;

            let initial = unsafe {
                FilterGetMessage(
                    handle,
                    &mut *buffer as *mut MessageBuffer as *mut FILTER_MESSAGE_HEADER,
                    buffer_size,
                    Some(&mut *overlapped as *mut OVERLAPPED),
                )
            };

            let transferred: u32 = match initial {
                Ok(()) => {
                    let mut bytes = 0u32;
                    match unsafe {
                        GetOverlappedResult(handle, &*overlapped, &mut bytes, false)
                    } {
                        Ok(()) => bytes,
                        Err(error) => {
                            shared.set_detail(Some(format!(
                                "GetOverlappedResult after sync completion failed: {error}"
                            )));
                            break 'session;
                        }
                    }
                }
                Err(error) if error.code().0 as u32 == ERROR_IO_PENDING_HRESULT => {
                    // 挂起等待：分片等待以便响应停止请求，停止时取消挂起 I/O。
                    loop {
                        if stop.load(Ordering::SeqCst) {
                            // 取消挂起 I/O，并在释放 OVERLAPPED/buffer 之前等待内核完成：
                            // 1) CancelIoEx 是异步取消，立即 CloseHandle/释放缓冲区会让内核
                            //    在完成取消时写已释放的 OVERLAPPED/缓冲区（use-after-free）。
                            // 2) 有界等待（2s）内完成：GetOverlappedResult 回收完成状态后才
                            //    CloseHandle 并正常释放堆对象。
                            // 3) 超时：内核仍拥有 OVERLAPPED/缓冲区/事件句柄，必须
                            //    mem::forget 缓冲区与 OVERLAPPED、保留事件句柄且不 CloseHandle，
                            //    把这些资源交给进程生命周期管理（绝不释放仍被内核使用的内存）。
                            unsafe {
                                let _ = CancelIoEx(handle, Some(&*overlapped as *const OVERLAPPED));
                            }
                            let wait = unsafe { WaitForSingleObject(event, 2000) };
                            if wait == WAIT_OBJECT_0 {
                                let mut ignored = 0u32;
                                unsafe {
                                    let _ = GetOverlappedResult(
                                        handle,
                                        &*overlapped,
                                        &mut ignored,
                                        false,
                                    );
                                    let _ = CloseHandle(handle);
                                }
                            } else {
                                // 放弃释放：堆上的 buffer/overlapped 泄漏到进程退出，
                                // 句柄与事件句柄同样不关闭。
                                std::mem::forget(buffer);
                                std::mem::forget(overlapped);
                                event_abandoned = true;
                                shared.set_detail(Some(format!(
                                    "minifilter cancel timed out (wait={}); overlapped context and handle abandoned to avoid use-after-free",
                                    wait.0
                                )));
                                tracing::warn!(
                                    action = "minifilter.cancel_timeout",
                                    wait = wait.0,
                                    "CancelIoEx completion wait timed out; abandoning overlapped context/handle (leaked until process exit)"
                                );
                            }
                            shared.connected.store(false, Ordering::SeqCst);
                            shared.disconnects.fetch_add(1, Ordering::Relaxed);
                            break 'reconnect;
                        }
                        let wait = unsafe { WaitForSingleObject(event, WAIT_SLICE.as_millis() as u32) };
                        if wait == WAIT_OBJECT_0 {
                            let mut bytes = 0u32;
                            match unsafe {
                                GetOverlappedResult(handle, &*overlapped, &mut bytes, false)
                            } {
                                Ok(()) => break bytes,
                                Err(error) => {
                                    shared.set_detail(Some(format!(
                                        "GetOverlappedResult failed: {error}"
                                    )));
                                    break 'session;
                                }
                            }
                        } else if wait == WAIT_TIMEOUT {
                            continue;
                        } else {
                            shared.set_detail(Some(format!(
                                "WaitForSingleObject failed: {}",
                                wait.0
                            )));
                            break 'session;
                        }
                    }
                }
                Err(error) => {
                    shared.set_detail(Some(format!("FilterGetMessage failed: {error}")));
                    break 'session;
                }
            };

            let transferred = transferred as usize;
            if transferred < FILTER_HEADER_BYTES + MESSAGE_HEADER_BYTES {
                shared.malformed.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    action = "minifilter.malformed_message",
                    transferred,
                    "message shorter than header; ignored (fail-open)"
                );
                continue;
            }
            let message_id = buffer.header.MessageId;
            let body_len = (transferred - FILTER_HEADER_BYTES).min(MESSAGE_BODY_BYTES);
            let body = &buffer.body[..body_len];

            match parse_message_body(body) {
                Ok(message) => {
                    shared.messages.fetch_add(1, Ordering::Relaxed);
                    match message.message_type {
                        MSG_PRE_CREATE => {
                            shared.pre_create_queries.fetch_add(1, Ordering::Relaxed);
                            // 驱动 FLT_FILE_NAME_NORMALIZED 返回 `\Device\HarddiskVolumeN\...`，
                            // 必须先映射为 DOS 盘符再与策略/缓存比较，避免 NT 路径与 DOS 路径不一致。
                            let cache_key = normalize_message_path(&message.path, &devices);
                            let (action, reason) = match cache.get(&cache_key) {
                                Some(cached) => {
                                    shared.cache_hits.fetch_add(1, Ordering::Relaxed);
                                    cached
                                }
                                None => {
                                    let decision = decide_normalized(&policy, &cache_key);
                                    cache.insert(cache_key, decision.0, decision.1);
                                    decision
                                }
                            };
                            if action == ACTION_BLOCK {
                                shared.denied.fetch_add(1, Ordering::Relaxed);
                                // 拒绝执行决策审计：结构化日志记录路径、PID 与原因。
                                tracing::warn!(
                                    action = "minifilter.exec_block",
                                    pid = message.process_id,
                                    path = %message.path,
                                    reason_code = reason,
                                    "minifilter blocked executable open by policy"
                                );
                            } else {
                                shared.allowed.fetch_add(1, Ordering::Relaxed);
                                tracing::debug!(
                                    action = "minifilter.exec_allow",
                                    pid = message.process_id,
                                    path = %message.path,
                                    "minifilter allowed executable open"
                                );
                            }
                            let reply = ReplyBuffer {
                                header: FILTER_REPLY_HEADER {
                                    Status: NTSTATUS(0),
                                    MessageId: message_id,
                                },
                                reply: ReplyPayload {
                                    magic: PROTOCOL_MAGIC,
                                    version: PROTOCOL_VERSION,
                                    action,
                                    reason_code: reason,
                                },
                            };
                            let status = unsafe {
                                FilterReplyMessage(
                                    handle,
                                    &reply as *const ReplyBuffer as *const FILTER_REPLY_HEADER,
                                    std::mem::size_of::<ReplyBuffer>() as u32,
                                )
                            };
                            if let Err(error) = status {
                                shared.reply_failures.fetch_add(1, Ordering::Relaxed);
                                tracing::warn!(
                                    action = "minifilter.reply_failed",
                                    %error,
                                    message_id,
                                    "FilterReplyMessage failed; driver will fail-open on timeout"
                                );
                            }
                        }
                        MSG_PRE_WRITE | MSG_PRE_SET_INFO => {
                            shared.notifications.fetch_add(1, Ordering::Relaxed);
                            tracing::trace!(
                                action = "minifilter.notify",
                                message_type = message.message_type,
                                pid = message.process_id,
                                path = %message.path,
                                "minifilter notification received"
                            );
                        }
                        other => {
                            tracing::debug!(
                                action = "minifilter.unknown_message",
                                message_type = other,
                                "unknown minifilter message type ignored"
                            );
                        }
                    }
                }
                Err(reason) => {
                    shared.malformed.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        action = "minifilter.malformed_message",
                        %reason,
                        "malformed minifilter message ignored (fail-open)"
                    );
                    // 若可辨认是 PRE_CREATE 查询，显式回复 ALLOW，避免驱动等待 500ms 超时。
                    if body.len() >= 12 && read_u32_le(body, 8) == MSG_PRE_CREATE {
                        shared.allowed.fetch_add(1, Ordering::Relaxed);
                        let reply = ReplyBuffer {
                            header: FILTER_REPLY_HEADER {
                                Status: NTSTATUS(0),
                                MessageId: message_id,
                            },
                            reply: ReplyPayload {
                                magic: PROTOCOL_MAGIC,
                                version: PROTOCOL_VERSION,
                                action: ACTION_ALLOW,
                                reason_code: REASON_MALFORMED_FAIL_OPEN,
                            },
                        };
                        let status = unsafe {
                            FilterReplyMessage(
                                handle,
                                &reply as *const ReplyBuffer as *const FILTER_REPLY_HEADER,
                                std::mem::size_of::<ReplyBuffer>() as u32,
                            )
                        };
                        if let Err(error) = status {
                            shared.reply_failures.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(
                                action = "minifilter.reply_failed",
                                %error,
                                message_id,
                                "fail-open ALLOW reply failed"
                            );
                        }
                    }
                }
            }
        }

        // 会话结束：关闭端口句柄并等待重连。
        shared.connected.store(false, Ordering::SeqCst);
        shared.disconnects.fetch_add(1, Ordering::Relaxed);
        unsafe {
            let _ = CloseHandle(handle);
        }
        shared.set_detail(Some("disconnected from minifilter port; retrying".to_string()));
        tracing::warn!(action = "minifilter.disconnected", "minifilter port disconnected; retrying");
        if !stop.load(Ordering::SeqCst) {
            sleep_interruptible(&stop, RECONNECT_INTERVAL);
        }
    }

    shared.connected.store(false, Ordering::SeqCst);
    if !event_abandoned {
        unsafe {
            let _ = CloseHandle(event);
        }
    }
}

#[cfg(windows)]
fn sleep_interruptible(stop: &AtomicBool, duration: Duration) {
    let deadline = Instant::now() + duration;
    while !stop.load(Ordering::SeqCst) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// 探测 Minifilter 驱动：连接通信端口并执行一次心跳往返。
///
/// 注意：驱动只允许单一用户态连接；服务运行时应优先使用常驻接收器的
/// [`MinifilterHandle::status`]，仅在未启动接收器时用本函数做一次性探测。
pub fn probe_minifilter() -> MinifilterStatus {
    #[cfg(windows)]
    {
        windows_impl::probe()
    }
    #[cfg(not(windows))]
    {
        MinifilterStatus {
            loaded: false,
            heartbeat_ok: false,
            detail: Some("minifilter driver is only supported on Windows".to_string()),
        }
    }
}

/// 共享消息结构（`#[repr(C, packed)]` 对应 C 侧 `#pragma pack(1)`）。
#[repr(C, packed)]
struct AegirnMessage {
    magic: u32,
    version: u32,
    message_type: u32,
    process_id: u32,
    desired_access: u32,
    create_disposition: u32,
    file_size: u64,
    path_length: u16,
    reserved: u16,
    path: [u16; MAX_PATH_CHARS],
}

impl AegirnMessage {
    fn heartbeat() -> Self {
        Self {
            magic: PROTOCOL_MAGIC,
            version: PROTOCOL_VERSION,
            message_type: 0, // 心跳/能力探测
            process_id: 0,
            desired_access: 0,
            create_disposition: 0,
            file_size: 0,
            path_length: 0,
            reserved: 0,
            path: [0u16; MAX_PATH_CHARS],
        }
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::{AegirnMessage, MinifilterStatus, PORT_NAME, PROTOCOL_MAGIC, PROTOCOL_VERSION};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Storage::InstallableFileSystems::{
        FilterConnectCommunicationPort, FilterSendMessage,
    };

    pub fn probe() -> MinifilterStatus {
        let wide: Vec<u16> = PORT_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let handle = match unsafe {
            FilterConnectCommunicationPort(PCWSTR(wide.as_ptr()), 0, None, 0, None)
        } {
            Ok(handle) => handle,
            Err(error) => {
                return MinifilterStatus {
                    loaded: false,
                    heartbeat_ok: false,
                    detail: Some(format!("communication port unavailable: {error}")),
                };
            }
        };
        let loaded = handle != HANDLE(std::ptr::null_mut());
        let message = AegirnMessage::heartbeat();
        let mut reply = [0u8; 32];
        let mut returned: u32 = 0;
        let send_result = unsafe {
            FilterSendMessage(
                handle,
                &message as *const AegirnMessage as *const std::ffi::c_void,
                std::mem::size_of::<AegirnMessage>() as u32,
                Some(reply.as_mut_ptr() as *mut std::ffi::c_void),
                reply.len() as u32,
                &mut returned,
            )
        };
        unsafe {
            let _ = CloseHandle(handle);
        }
        match send_result {
            Ok(()) => {
                // 回复缓冲区含 FILTER_REPLY_HEADER（NTSTATUS + 8 字节对齐）后接 AEGIRN_REPLY。
                let header_len = std::mem::size_of::<usize>() * 2;
                let ok = returned as usize >= header_len + 12
                    && reply[header_len..header_len + 12]
                        .windows(4)
                        .step_by(4)
                        .any(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]) == PROTOCOL_MAGIC)
                    && returned >= 16;
                MinifilterStatus {
                    loaded: true,
                    heartbeat_ok: ok,
                    detail: if ok {
                        Some(format!("protocol version {}", PROTOCOL_VERSION))
                    } else {
                        Some("heartbeat reply format mismatch".to_string())
                    },
                }
            }
            Err(error) => MinifilterStatus {
                loaded: true,
                heartbeat_ok: false,
                detail: Some(format!("heartbeat failed: {error}")),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message_bytes(message_type: u32, process_id: u32, path: &str) -> Vec<u8> {
        let mut body = vec![0u8; MESSAGE_HEADER_BYTES + MAX_PATH_CHARS * 2];
        body[0..4].copy_from_slice(&PROTOCOL_MAGIC.to_le_bytes());
        body[4..8].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        body[8..12].copy_from_slice(&message_type.to_le_bytes());
        body[12..16].copy_from_slice(&process_id.to_le_bytes());
        let units: Vec<u16> = path.encode_utf16().collect();
        body[32..34].copy_from_slice(&(units.len() as u16).to_le_bytes());
        for (index, unit) in units.iter().enumerate() {
            let offset = MESSAGE_HEADER_BYTES + index * 2;
            body[offset..offset + 2].copy_from_slice(&unit.to_le_bytes());
        }
        body
    }

    #[test]
    fn parse_message_body_roundtrip_and_validation() {
        let body = message_bytes(MSG_PRE_CREATE, 4242, r"C:\Users\Public\evil.exe");
        let parsed = parse_message_body(&body).unwrap();
        assert_eq!(parsed.message_type, MSG_PRE_CREATE);
        assert_eq!(parsed.process_id, 4242);
        assert_eq!(parsed.path, r"C:\Users\Public\evil.exe");

        // 短消息、坏 Magic、坏版本、长度越界都必须返回错误而不是 panic。
        assert!(parse_message_body(&body[..10]).is_err());
        let mut bad_magic = body.clone();
        bad_magic[0] = 0;
        assert!(parse_message_body(&bad_magic).is_err());
        let mut bad_version = body.clone();
        bad_version[4..8].copy_from_slice(&99u32.to_le_bytes());
        assert!(parse_message_body(&bad_version).is_err());
        let mut bad_len = body.clone();
        bad_len[32..34].copy_from_slice(&(MAX_PATH_CHARS as u16).to_le_bytes());
        assert!(parse_message_body(&bad_len).is_err());
        let mut truncated = body[..MESSAGE_HEADER_BYTES + 4].to_vec();
        truncated[32..34].copy_from_slice(&20u16.to_le_bytes());
        assert!(parse_message_body(&truncated).is_err());
        let empty_path = message_bytes(MSG_PRE_CREATE, 1, "   ");
        assert!(parse_message_body(&empty_path).is_err());
    }

    #[test]
    fn default_policy_allows_everything_and_prefix_deny_is_boundary_aware() {
        let default_policy = MinifilterPolicy::default();
        assert_eq!(
            decide(&default_policy, r"C:\Users\Public\evil.exe"),
            (ACTION_ALLOW, REASON_ALLOW_DEFAULT)
        );

        let mut policy = MinifilterPolicy {
            enforce: true,
            deny_path_prefixes: vec![r"C:\Blocked".into(), r"D:\Deny\".into()],
            deny_paths: vec![r"C:\Windows\Temp\bad.exe".into()],
        };
        // 与 load_policy 一致：策略条目先规范化（小写 + 分隔符）。
        policy.normalize();
        assert_eq!(
            decide(&policy, r"C:\Blocked\payload.exe"),
            (ACTION_BLOCK, REASON_DENY_POLICY)
        );
        // 前缀边界：C:\Blocked2 不应被 C:\Blocked 命中。
        assert_eq!(
            decide(&policy, r"C:\Blocked2\ok.exe"),
            (ACTION_ALLOW, REASON_ALLOW_DEFAULT)
        );
        assert_eq!(
            decide(&policy, r"D:\Deny\anything\a.exe"),
            (ACTION_BLOCK, REASON_DENY_POLICY)
        );
        assert_eq!(
            decide(&policy, r"c:/windows/temp/BAD.EXE"),
            (ACTION_BLOCK, REASON_DENY_POLICY)
        );
        let disabled = MinifilterPolicy {
            enforce: false,
            ..policy.clone()
        };
        assert_eq!(
            decide(&disabled, r"C:\Blocked\payload.exe"),
            (ACTION_ALLOW, REASON_ALLOW_DEFAULT)
        );
    }

    #[test]
    fn decision_cache_is_bounded_and_expires() {
        let mut cache = DecisionCache::new(2, Duration::from_millis(20));
        cache.insert("a".into(), ACTION_ALLOW, REASON_ALLOW_DEFAULT);
        assert_eq!(cache.get("a"), Some((ACTION_ALLOW, REASON_ALLOW_DEFAULT)));
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(cache.get("a"), None, "expired entry must be evicted");
        cache.insert("a".into(), ACTION_ALLOW, REASON_ALLOW_DEFAULT);
        cache.insert("b".into(), ACTION_BLOCK, REASON_DENY_POLICY);
        cache.insert("c".into(), ACTION_ALLOW, REASON_ALLOW_DEFAULT);
        assert!(cache.entries.len() <= 2, "cache must stay bounded");
    }

    #[test]
    fn normalize_message_path_maps_device_and_prefixes() {
        let devices = vec![
            (r"\device\harddiskvolume3".to_string(), "c:".to_string()),
            (r"\device\harddiskvolume10".to_string(), "d:".to_string()),
        ];
        assert_eq!(
            normalize_message_path(r"\Device\HarddiskVolume3\Windows\Temp\BAD.exe", &devices),
            r"c:\windows\temp\bad.exe"
        );
        assert_eq!(
            normalize_message_path(r"\Device\HarddiskVolume10\x\a.exe", &devices),
            r"d:\x\a.exe"
        );
        assert_eq!(
            normalize_message_path(r"\??\C:\Blocked\a.exe", &devices),
            r"c:\blocked\a.exe"
        );
        assert_eq!(
            normalize_message_path(r"c:/Blocked//a.exe", &devices),
            r"c:\blocked\a.exe"
        );
        let policy = MinifilterPolicy {
            enforce: true,
            deny_path_prefixes: vec![r"c:\blocked".into()],
            deny_paths: vec![],
        };
        let normalized =
            normalize_message_path(r"\Device\HarddiskVolume3\Blocked\payload.exe", &devices);
        assert_eq!(
            decide_normalized(&policy, &normalized),
            (ACTION_BLOCK, REASON_DENY_POLICY)
        );
    }

    #[test]
    fn try_load_policy_errors_so_reload_keeps_previous_policy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(POLICY_FILE_NAME);
        std::fs::write(&path, r#"{"deny_path_prefixes":["C:\\Blocked"]}"#).unwrap();
        let loaded = try_load_policy(&path).unwrap();
        assert_eq!(loaded.deny_path_prefixes, vec![r"c:\blocked".to_string()]);
        std::fs::write(&path, "{broken").unwrap();
        assert!(
            try_load_policy(&path).is_err(),
            "invalid reload must be an error so caller keeps previous policy"
        );
    }

    #[test]
    fn policy_file_loading_defaults_to_allow_all() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(POLICY_FILE_NAME);
        assert_eq!(load_policy(&path), MinifilterPolicy::default());
        std::fs::write(
            &path,
            r#"{"enforce":true,"deny_path_prefixes":["C:/Blocked"],"deny_paths":[]}"#,
        )
        .unwrap();
        let loaded = load_policy(&path);
        assert_eq!(loaded.deny_path_prefixes, vec![r"c:\blocked".to_string()]);
        std::fs::write(&path, "{not json").unwrap();
        assert_eq!(load_policy(&path), MinifilterPolicy::default());
    }
}
