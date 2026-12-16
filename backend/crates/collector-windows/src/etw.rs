//! 通用 ETW 实时会话（阶段 3 / M2-A：从 M1 会话实现中抽取）。
//!
//! 生命周期：`StartTraceW（私有实时会话）→ EnableTraceEx2（逐提供程序）→
//! OpenTraceW + ProcessTrace（消费线程）`；
//! 停止：`CloseTrace（唤醒 ProcessTrace）→ ControlTraceW(STOP)（关闭会话）→ join 消费线程`。
//!
//! 安全与稳健性要点（沿用 M1 已实测通过的实现）：
//! - 回调线程只做解码与 `try_send`，绝不阻塞；单个事件解码 panic 也不得越过 FFI 边界；
//! - 启动时按**精确同名**恢复遗留会话（N7）：凭 PID+创建时间归属标记区分“本服务遗留”
//!   与“其他活动进程的会话”，前者接管重建，后者拒绝触碰并报错，绝不误停；
//! - 启动失败（provider enable / OpenTrace / 消费线程创建）一律回滚 StopTrace；
//! - `ControlTraceW(STOP)` 有界重试（3 次短退避），最终失败记 ERROR 不 panic；
//!   `stopped` 标志仅在会话确认消失后置位，停止失败时 `Drop` 兜底继续重试；
//! - 会话可以被多个提供程序共享（同一个 `ProcessTrace` 线程按时间顺序交付）。

use std::ffi::c_void;
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::ptr;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use chrono::Utc;
use tracing::{debug, error, info, warn};
use aegirn_app_common::{AEGIRNError, AEGIRNResult};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_SUCCESS};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_QUERY,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, PROCESSTRACE_HANDLE,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, WNODE_FLAG_TRACED_GUID,
};

use crate::constants::{
    ERROR_WMI_INSTANCE_NOT_FOUND, ETW_STOP_MAX_ATTEMPTS, ETW_STOP_RETRY_BACKOFF_MS,
    SESSION_BUFFER_KB, SESSION_FLUSH_TIMER_SEC, SESSION_MAX_BUFFERS, SESSION_MIN_BUFFERS,
    SESSION_NAME_PREFIX, TRACE_LEVEL_INFORMATION,
};

/// 单个事件的解码回调。实现者运行在 ETW 消费线程上，**不得阻塞**。
pub trait RecordSink: Send + Sync {
    /// 处理一条事件记录。实现内部必须自行处理异常，不得 panic（外层仍有兜底）。
    fn on_event(&self, record: &EVENT_RECORD);
    /// ETW 报告的缓冲丢失计数（累计值）。
    fn on_events_lost(&self, lost: u32);
}

/// 要在一个会话内使能的提供程序。
#[derive(Debug, Clone, Copy)]
pub struct ProviderSpec {
    pub guid: u128,
    /// 诊断用名称（不进入事件字段）。
    pub label: &'static str,
    pub level: u8,
    pub keywords: u64,
}

impl ProviderSpec {
    pub fn new(guid: u128, label: &'static str, keywords: u64) -> Self {
        Self {
            guid,
            label,
            level: TRACE_LEVEL_INFORMATION,
            keywords,
        }
    }
}

/// 事件回调上下文。必须是 `'static` 且在整个会话期间有效。
struct CallbackContext {
    sink: Arc<dyn RecordSink>,
}

/// ETW 控制原语的最小封装（N7）：把 `StartTraceW`/`EnableTraceEx2`/
/// `ControlTraceW(QUERY|STOP)` 抽成可注入的 trait，
/// 使停止重试、部分初始化回滚、防误停决策可在单元测试中用模拟结果验证。
pub(crate) trait TraceControl: Send + Sync {
    fn start(
        &self,
        name: &[u16],
        properties: *mut EVENT_TRACE_PROPERTIES,
        session_handle: &mut CONTROLTRACE_HANDLE,
    ) -> u32;
    fn enable(&self, session_handle: CONTROLTRACE_HANDLE, provider: &GUID, level: u8, keywords: u64) -> u32;
    fn query(&self, name: &[u16]) -> u32;
    fn stop(&self, name: &[u16]) -> u32;
}

/// 真实 Win32 实现。
struct SystemTraceControl;

impl TraceControl for SystemTraceControl {
    fn start(
        &self,
        name: &[u16],
        properties: *mut EVENT_TRACE_PROPERTIES,
        session_handle: &mut CONTROLTRACE_HANDLE,
    ) -> u32 {
        unsafe { StartTraceW(session_handle, name.as_ptr(), properties) }
    }

    fn enable(&self, session_handle: CONTROLTRACE_HANDLE, provider: &GUID, level: u8, keywords: u64) -> u32 {
        unsafe {
            EnableTraceEx2(
                session_handle,
                provider,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                level,
                keywords,
                0,
                0,
                ptr::null(),
            )
        }
    }

    fn query(&self, name: &[u16]) -> u32 {
        let mut properties = TraceProperties::new(name);
        unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE { Value: 0 },
                name.as_ptr(),
                properties.as_mut(),
                EVENT_TRACE_CONTROL_QUERY,
            )
        }
    }

    fn stop(&self, name: &[u16]) -> u32 {
        let mut properties = TraceProperties::new(name);
        unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE { Value: 0 },
                name.as_ptr(),
                properties.as_mut(),
                EVENT_TRACE_CONTROL_STOP,
            )
        }
    }
}

/// 判定停止码是否意味着“会话已不存在”（成功停止，或本来就没了）。
fn is_stop_success(code: u32) -> bool {
    code == ERROR_SUCCESS || code == ERROR_WMI_INSTANCE_NOT_FOUND
}

/// 有界重试停止同名会话（N7：ControlTraceW(STOP) 偶发失败不得一次放弃）。
/// 返回最后一次 ControlTraceW(STOP) 的返回码。
fn stop_session_bounded(control: &dyn TraceControl, name: &[u16]) -> u32 {
    let mut code = ERROR_WMI_INSTANCE_NOT_FOUND;
    for attempt in 1..=ETW_STOP_MAX_ATTEMPTS {
        code = control.stop(name);
        if is_stop_success(code) {
            return code;
        }
        if attempt < ETW_STOP_MAX_ATTEMPTS {
            std::thread::sleep(Duration::from_millis(
                ETW_STOP_RETRY_BACKOFF_MS * attempt as u64,
            ));
        }
    }
    code
}

/// 启动失败回滚（N7）：StartTrace 已成功后的任何失败路径都必须停掉会话。
/// 回滚失败只记 ERROR 日志并返回，不 panic、不吞掉原始错误。
fn rollback_session(control: &dyn TraceControl, session_name: &str, name: &[u16], phase: &str) {
    let code = stop_session_bounded(control, name);
    if is_stop_success(code) {
        delete_owner_marker(session_name);
    } else {
        error!(
            session = %session_name,
            phase,
            code,
            attempts = ETW_STOP_MAX_ATTEMPTS,
            "ETW session rollback failed after bounded retries; session may be leaked"
        );
    }
}

// ---- 会话归属标记（N7 防误停） ----
//
// ETW API 不提供“会话属于哪个进程”的查询。在 StartTrace 前把 PID + 进程创建时间
// 写入临时目录标记文件、成功停止后删除；启动恢复时据此区分：
//   - 标记存在且归属进程仍存活（PID + 创建时间双校验）→ 很可能是另一服务实例，
//     **拒绝接管并报错**，绝不停止；
//   - 标记存在但归属进程已退出 / 创建时间不符（PID 复用）/ 标记是本进程的 →
//     按本服务遗留会话接管（停止重建）；
//   - 无标记（旧版本遗留或外部同名会话）：会话名为精确匹配且限 `AEGIRN-` 前缀，
//     无存活归属证据时按遗留会话接管——否则一次异常退出就永久阻断服务启动。
// 标记在临时目录即可：系统重启后所有 ETW 会话自然消失，标记无需跨重启存活。

#[derive(Debug, Clone, PartialEq)]
struct OwnerMarker {
    pid: u32,
    /// 持有进程的创建时间；取不到时为 `None`（该标记视为不可靠归属 → 可接管）。
    created_at: Option<chrono::DateTime<Utc>>,
}

const OWNER_MARKER_DIR: &str = "aegirn-etw-owner";
/// 创建时间允许偏差（秒），与 `paths::CREATE_TIME_TOLERANCE_SEC` 同口径。
const OWNER_ALIVE_TOLERANCE_SEC: i64 = 2;

fn owner_marker_path(session_name: &str) -> PathBuf {
    // 会话名进入文件系统路径：只保留字母数字与 `-`，其余替换为 `_`。
    let safe: String = session_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' })
        .collect();
    std::env::temp_dir()
        .join(OWNER_MARKER_DIR)
        .join(format!("{safe}.owner"))
}

fn write_owner_marker(session_name: &str) {
    let pid = std::process::id();
    let created_at = crate::paths::process_identity(pid).map(|(created, _)| created);
    let mut text = format!("pid={pid}\n");
    if let Some(created) = created_at {
        text.push_str(&format!("created={}\n", created.to_rfc3339()));
    }
    let path = owner_marker_path(session_name);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    match std::fs::write(&path, text) {
        Ok(()) => debug!(
            session = %session_name,
            marker = %path.display(),
            "ETW session owner marker written"
        ),
        // 标记写不进去只影响下次恢复的确认精度，不得阻断采集启动。
        Err(write_error) => warn!(
            session = %session_name,
            %write_error,
            "cannot write ETW session owner marker; same-named stale sessions will be treated as reclaimable"
        ),
    }
}

fn read_owner_marker(session_name: &str) -> Option<OwnerMarker> {
    let text = std::fs::read_to_string(owner_marker_path(session_name)).ok()?;
    let mut pid = None;
    let mut created_at = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("pid=") {
            pid = value.trim().parse::<u32>().ok();
        } else if let Some(value) = line.strip_prefix("created=") {
            created_at = chrono::DateTime::parse_from_rfc3339(value.trim())
                .ok()
                .map(|time| time.with_timezone(&Utc));
        }
    }
    Some(OwnerMarker {
        pid: pid?,
        created_at,
    })
}

fn delete_owner_marker(session_name: &str) {
    let path = owner_marker_path(session_name);
    if path.exists() {
        if let Err(remove_error) = std::fs::remove_file(&path) {
            warn!(session = %session_name, %remove_error, "cannot remove ETW session owner marker");
        }
    }
}

/// 同名会话的归属进程是否仍然存活（PID + 创建时间双重校验，防 PID 复用）。
/// 本进程自己的标记不算“其他活动进程”（进程内重启采集器属可接管场景）。
fn owner_process_alive(marker: &OwnerMarker) -> bool {
    if marker.pid == 0 || marker.pid == std::process::id() {
        return false;
    }
    match crate::paths::process_identity(marker.pid) {
        Some((created, _)) => match marker.created_at {
            Some(recorded) => {
                (created - recorded).num_seconds().abs() <= OWNER_ALIVE_TOLERANCE_SEC
            }
            // 标记残缺（无创建时间）：按无归属处理，宁可接管不拒启。
            None => false,
        },
        None => false,
    }
}

/// 同名残留会话的处置决策（N7 防误停）。
enum StaleRecovery {
    /// 无活动归属：停止并重建。
    Reclaim(&'static str),
    /// 归属进程仍存活：绝不触碰，报错（很可能是另一个服务实例）。
    Refuse { owner_pid: u32 },
}

fn stale_recovery_decision(session_name: &str) -> StaleRecovery {
    match read_owner_marker(session_name) {
        Some(marker) if owner_process_alive(&marker) => StaleRecovery::Refuse {
            owner_pid: marker.pid,
        },
        Some(_) => StaleRecovery::Reclaim("owner process of stale session is gone"),
        None => StaleRecovery::Reclaim(
            "no ownership marker; exact-named AEGIRN session treated as our leftover",
        ),
    }
}

/// 实时 ETW 会话。句柄只在本结构内部使用，`Send` 是为了允许在异步任务中持有。
pub struct EtwSession {
    trace_handle: PROCESSTRACE_HANDLE,
    name: Vec<u16>,
    /// 必须在 `ProcessTrace` 返回前保持有效。
    _logfile: Box<EVENT_TRACE_LOGFILEW>,
    context: Option<Arc<CallbackContext>>,
    thread: Option<JoinHandle<u32>>,
    provider_enabled: bool,
    /// 仅在会话确认关闭后置位；停止失败时保持 `false`，让后续 stop()/Drop 继续兜底重试。
    stopped: bool,
    /// `CloseTrace` 只需一次；停止重试路径不得重复唤醒消费者。
    consumer_closed: bool,
    started_at: chrono::DateTime<Utc>,
    session_name: String,
    control: Arc<dyn TraceControl>,
}

// 安全说明：ETW 会话句柄是进程级资源，本结构只在采集器自己的任务中独占使用；
// 回调线程通过 `Arc<CallbackContext>` 共享的只有原子计数与有界队列（均线程安全）。
// `Sync` 仅是满足 `Module: Send + Sync` 的约束：所有可变操作都要求 `&mut self`，
// 共享引用只会读取状态位，不会触碰这些裸指针。
unsafe impl Send for EtwSession {}
unsafe impl Sync for EtwSession {}

impl EtwSession {
    /// 创建并启动会话。任何失败都会回滚，不遗留会话。
    pub fn start(
        session_name: &str,
        providers: &[ProviderSpec],
        sink: Arc<dyn RecordSink>,
    ) -> AEGIRNResult<Self> {
        Self::start_with(Arc::new(SystemTraceControl), session_name, providers, sink)
    }

    /// 注入控制层的启动入口（测试用模拟控制验证回滚/恢复控制流）。
    fn start_with(
        control: Arc<dyn TraceControl>,
        session_name: &str,
        providers: &[ProviderSpec],
        sink: Arc<dyn RecordSink>,
    ) -> AEGIRNResult<Self> {
        if providers.is_empty() {
            return Err(AEGIRNError::Internal(
                "ETW session requires at least one provider".to_string(),
            ));
        }
        let name = wide(session_name);

        // ---- 启动时恢复自身遗留会话（N7：进程被杀/异常退出后的唯一补救时机） ----
        // 按会话名精确匹配，绝不做前缀/通配扫描；防误停决策见 `stale_recovery_decision`。
        if control.query(&name) == ERROR_SUCCESS {
            if !session_name.starts_with(SESSION_NAME_PREFIX) {
                return Err(AEGIRNError::Windows(format!(
                    "session '{session_name}' already exists but is not an '{SESSION_NAME_PREFIX}' session; refusing to start without touching it"
                )));
            }
            match stale_recovery_decision(session_name) {
                StaleRecovery::Refuse { owner_pid } => {
                    return Err(AEGIRNError::Windows(format!(
                        "session '{session_name}' exists and is owned by live process {owner_pid}; refusing to take over (another instance may be running)"
                    )));
                }
                StaleRecovery::Reclaim(reason) => {
                    warn!(
                        session = %session_name,
                        reason,
                        "stale AEGIRN ETW session detected; stopping it before start"
                    );
                    let code = stop_session_bounded(control.as_ref(), &name);
                    if !is_stop_success(code) || control.query(&name) == ERROR_SUCCESS {
                        error!(
                            session = %session_name,
                            code,
                            "cannot reclaim stale ETW session; startup aborted to avoid session conflict"
                        );
                        return Err(AEGIRNError::Windows(format!(
                            "cannot reclaim stale ETW session '{session_name}' (ControlTraceW(STOP) code {code})"
                        )));
                    }
                    delete_owner_marker(session_name);
                }
            }
        }

        // 归属标记先于 StartTrace 写入：即便进程在 StartTrace 后立即被杀，
        // 下次启动也能凭标记确认归属（标记缺失时退化为按遗留会话接管）。
        write_owner_marker(session_name);

        let mut properties = TraceProperties::new(&name);
        let mut session_handle = CONTROLTRACE_HANDLE { Value: 0 };
        let mut code = control.start(&name, properties.as_mut(), &mut session_handle);
        if code == ERROR_ALREADY_EXISTS {
            // 恢复检查与 StartTrace 之间被插入同名会话：再给一次有界清理机会。
            let stop_code = stop_session_bounded(control.as_ref(), &name);
            if !is_stop_success(stop_code) {
                delete_owner_marker(session_name);
                return Err(map_start_error(code, session_name));
            }
            let mut retry = TraceProperties::new(&name);
            code = control.start(&name, retry.as_mut(), &mut session_handle);
        }
        if code != ERROR_SUCCESS {
            delete_owner_marker(session_name);
            return Err(map_start_error(code, session_name));
        }

        for provider in providers {
            let guid = GUID::from_u128(provider.guid);
            let code = control.enable(session_handle, &guid, provider.level, provider.keywords);
            if code != ERROR_SUCCESS {
                // 部分初始化失败回滚（N7）：会话已创建，必须停掉，不留孤儿。
                rollback_session(control.as_ref(), session_name, &name, "enable-provider");
                return Err(map_enable_error(code, session_name, provider.label));
            }
            info!(
                session = %session_name,
                provider = provider.label,
                keywords = format_args!("0x{:x}", provider.keywords),
                "ETW provider enabled"
            );
        }

        let context = Arc::new(CallbackContext { sink });
        let mut logfile = Box::new(unsafe { std::mem::zeroed::<EVENT_TRACE_LOGFILEW>() });
        logfile.LoggerName = name.as_ptr() as *mut u16;
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.BufferCallback = Some(on_buffer);
        logfile.Context = Arc::as_ptr(&context) as *mut c_void;
        logfile.Anonymous2.EventRecordCallback = Some(on_event);

        let trace_handle = unsafe { OpenTraceW(&mut *logfile) };
        if trace_handle.Value == u64::MAX {
            rollback_session(control.as_ref(), session_name, &name, "open-trace");
            return Err(AEGIRNError::Windows(format!(
                "OpenTraceW failed for ETW session '{session_name}'; session stopped"
            )));
        }

        let handle_for_thread = trace_handle;
        let thread_name = format!("aegirn-etw-{}", sanitize_thread_name(session_name));
        let thread = match std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || unsafe {
                let handles = [handle_for_thread];
                ProcessTrace(handles.as_ptr(), 1, ptr::null(), ptr::null())
            }) {
            Ok(thread) => thread,
            Err(error) => {
                unsafe { CloseTrace(trace_handle) };
                rollback_session(control.as_ref(), session_name, &name, "spawn-consumer");
                return Err(AEGIRNError::Internal(format!(
                    "cannot spawn ETW consumer thread: {error}"
                )));
            }
        };

        info!(
            session = %session_name,
            providers = providers.len(),
            "ETW real-time session started"
        );

        Ok(Self {
            trace_handle,
            name,
            _logfile: logfile,
            context: Some(context),
            thread: Some(thread),
            provider_enabled: true,
            stopped: false,
            consumer_closed: false,
            started_at: Utc::now(),
            session_name: session_name.to_string(),
            control,
        })
    }

    pub fn started_at(&self) -> chrono::DateTime<Utc> {
        self.started_at
    }

    pub fn provider_enabled(&self) -> bool {
        self.provider_enabled
    }

    pub fn is_running(&self) -> bool {
        !self.stopped
    }

    /// 停止会话：先唤醒消费者，再有界重试关闭会话，最后回收线程。
    ///
    /// N7 语义：
    /// - `stopped` 只在会话确认消失后置位——停止失败时本方法返回 `Err` 且保持可重试，
    ///   后续再次 `stop()`（含 `Drop` 兜底）会继续有界重试，不会因标志位提前短路；
    /// - 重试有界（`ETW_STOP_MAX_ATTEMPTS` 次，短退避），最终失败记 ERROR 日志、不 panic；
    /// - 幂等：已成功停止后重复调用直接成功，无副作用。
    pub fn stop(&mut self) -> AEGIRNResult<()> {
        if self.stopped {
            return Ok(());
        }
        self.provider_enabled = false;

        // 唤醒消费者（只做一次；重试路径不得重复 CloseTrace）。
        if !self.consumer_closed {
            unsafe {
                CloseTrace(self.trace_handle);
            }
            self.consumer_closed = true;
        }

        // 有界重试关闭会话；任一次成功（或确认会话已不存在）即完成。
        let code = stop_session_bounded(self.control.as_ref(), &self.name);

        // 无论会话关闭结果如何都回收消费者线程，避免悬挂线程。
        if let Some(thread) = self.thread.take() {
            match thread.join() {
                Ok(process_trace_code) => debug!(
                    code = process_trace_code,
                    "ETW ProcessTrace consumer returned"
                ),
                Err(_) => error!("ETW consumer thread panicked during shutdown"),
            }
        }
        // 释放回调上下文，关闭桥接队列生产端，通知分发任务排空退出。
        self.context = None;

        if !is_stop_success(code) {
            error!(
                session = %self.session_name,
                code,
                attempts = ETW_STOP_MAX_ATTEMPTS,
                "ETW ControlTraceW(STOP) failed after bounded retries; session may remain and will be reclaimed on next startup"
            );
            return Err(AEGIRNError::Windows(format!(
                "ControlTraceW(STOP) failed for '{}' after {ETW_STOP_MAX_ATTEMPTS} attempts: code {code}",
                self.session_name
            )));
        }
        if self.control.query(&self.name) == ERROR_SUCCESS {
            error!(
                session = %self.session_name,
                "ETW session still exists after stop"
            );
            return Err(AEGIRNError::Windows(
                "ETW session still exists after stop".to_string(),
            ));
        }
        delete_owner_marker(&self.session_name);
        self.stopped = true;
        info!(session = %self.session_name, "ETW session stopped and removed");
        Ok(())
    }
}

impl Drop for EtwSession {
    fn drop(&mut self) {
        // 兜底：无论经由哪条路径离开（含 collector 停止失败后丢弃会话对象），
        // 都再给一次有界重试；最终失败只记 ERROR 日志，绝不 panic。
        if let Err(error) = self.stop() {
            error!(code = error.code(), "ETW session cleanup failed on drop");
        }
    }
}

/// 会话属性缓冲。`EVENT_TRACE_PROPERTIES` 后紧跟会话名（UTF-16）。
struct TraceProperties {
    buffer: Vec<u64>,
}

impl TraceProperties {
    fn new(name: &[u16]) -> Self {
        let properties_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
        let total = properties_size + name.len() * std::mem::size_of::<u16>();
        let words = total.div_ceil(8).max(1);
        let mut buffer = vec![0u64; words];
        unsafe {
            let properties = buffer.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
            (*properties).Wnode.BufferSize = total as u32;
            (*properties).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            // ClientContext = 2：事件时间戳为系统时间（FILETIME，UTC）。
            (*properties).Wnode.ClientContext = 2;
            (*properties).BufferSize = SESSION_BUFFER_KB;
            (*properties).MinimumBuffers = SESSION_MIN_BUFFERS;
            (*properties).MaximumBuffers = SESSION_MAX_BUFFERS;
            (*properties).FlushTimer = SESSION_FLUSH_TIMER_SEC;
            (*properties).LogFileMode =
                windows_sys::Win32::System::Diagnostics::Etw::EVENT_TRACE_REAL_TIME_MODE;
            (*properties).LoggerNameOffset = properties_size as u32;
            let destination = (buffer.as_mut_ptr() as *mut u8).add(properties_size) as *mut u16;
            for (index, unit) in name.iter().enumerate() {
                *destination.add(index) = *unit;
            }
        }
        Self { buffer }
    }

    fn as_mut(&mut self) -> *mut EVENT_TRACE_PROPERTIES {
        self.buffer.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 线程名必须是有效 UTF-8 且不宜过长：把非字母数字字符替换为 `-`。
fn sanitize_thread_name(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(32)
        .collect();
    if out.is_empty() {
        out.push_str("session");
    }
    out
}

/// 按名字查询 ETW 会话是否存在（诊断与验收用，无副作用）。
pub fn session_exists_named(session_name: &str) -> bool {
    session_exists(&wide(session_name))
}

/// 查询同名会话是否存在。
fn session_exists(name: &[u16]) -> bool {
    SystemTraceControl.query(name) == ERROR_SUCCESS
}

fn map_start_error(code: u32, session: &str) -> AEGIRNError {
    if code == ERROR_ACCESS_DENIED {
        AEGIRNError::PermissionDenied(format!(
            "ETW session '{session}' requires administrator or LocalSystem privileges (StartTraceW=ERROR_ACCESS_DENIED)"
        ))
    } else {
        AEGIRNError::Windows(format!("StartTraceW failed for '{session}': code {code}"))
    }
}

fn map_enable_error(code: u32, session: &str, provider: &str) -> AEGIRNError {
    if code == ERROR_ACCESS_DENIED {
        AEGIRNError::PermissionDenied(format!(
            "enabling {provider} on '{session}' was denied; administrator or SYSTEM privileges are required (EnableTraceEx2=ERROR_ACCESS_DENIED)"
        ))
    } else {
        AEGIRNError::Windows(format!(
            "EnableTraceEx2({provider}) failed on '{session}': code {code}"
        ))
    }
}

// ---- 固定回调 ----

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let context = (*record).UserContext as *const CallbackContext;
    if context.is_null() {
        return;
    }
    let sink = &(*context).sink;
    let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| sink.on_event(&*record)));
    if outcome.is_err() {
        // 回调不得让 panic 越过 FFI 边界；单个异常事件只丢弃自己。
        error!("ETW record callback panicked; event dropped");
    }
}

unsafe extern "system" fn on_buffer(logfile: *mut EVENT_TRACE_LOGFILEW) -> u32 {
    if !logfile.is_null() {
        let context = (*logfile).Context as *const CallbackContext;
        if !context.is_null() {
            // 提供程序侧丢弃的缓冲区计数：真实丢事件的可观测来源。
            (*context).sink.on_events_lost((*logfile).EventsLost);
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    // ---- 模拟控制层（N7：停止/回滚/恢复控制流不需要真实 ETW 会话） ----

    /// 各调用按脚本出队返回码；脚本为空时默认 start/enable/stop=SUCCESS、query=不存在。
    struct MockControl {
        start_codes: Mutex<VecDeque<u32>>,
        enable_codes: Mutex<VecDeque<u32>>,
        stop_codes: Mutex<VecDeque<u32>>,
        query_codes: Mutex<VecDeque<u32>>,
        start_calls: AtomicUsize,
        enable_calls: AtomicUsize,
        stop_calls: AtomicUsize,
        query_calls: AtomicUsize,
    }

    impl MockControl {
        fn scripted(start: Vec<u32>, enable: Vec<u32>, stop: Vec<u32>, query: Vec<u32>) -> Self {
            Self {
                start_codes: Mutex::new(start.into()),
                enable_codes: Mutex::new(enable.into()),
                stop_codes: Mutex::new(stop.into()),
                query_codes: Mutex::new(query.into()),
                start_calls: AtomicUsize::new(0),
                enable_calls: AtomicUsize::new(0),
                stop_calls: AtomicUsize::new(0),
                query_calls: AtomicUsize::new(0),
            }
        }
    }

    impl TraceControl for MockControl {
        fn start(
            &self,
            _name: &[u16],
            _properties: *mut EVENT_TRACE_PROPERTIES,
            session_handle: &mut CONTROLTRACE_HANDLE,
        ) -> u32 {
            self.start_calls.fetch_add(1, Ordering::SeqCst);
            let code = self
                .start_codes
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(ERROR_SUCCESS);
            if code == ERROR_SUCCESS {
                *session_handle = CONTROLTRACE_HANDLE { Value: 0x1000 };
            }
            code
        }

        fn enable(&self, _session_handle: CONTROLTRACE_HANDLE, _provider: &GUID, _level: u8, _keywords: u64) -> u32 {
            self.enable_calls.fetch_add(1, Ordering::SeqCst);
            self.enable_codes
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(ERROR_SUCCESS)
        }

        fn query(&self, _name: &[u16]) -> u32 {
            self.query_calls.fetch_add(1, Ordering::SeqCst);
            self.query_codes
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(ERROR_WMI_INSTANCE_NOT_FOUND)
        }

        fn stop(&self, _name: &[u16]) -> u32 {
            self.stop_calls.fetch_add(1, Ordering::SeqCst);
            self.stop_codes
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(ERROR_SUCCESS)
        }
    }

    struct Noop;
    impl RecordSink for Noop {
        fn on_event(&self, _record: &EVENT_RECORD) {}
        fn on_events_lost(&self, _lost: u32) {}
    }

    /// 构造一个不经过真实 ETW 的会话对象（假句柄、无消费线程），
    /// 用于直接验证 stop() 的重试/幂等控制流。
    fn test_session(control: Arc<dyn TraceControl>, name: &str) -> EtwSession {
        EtwSession {
            trace_handle: PROCESSTRACE_HANDLE { Value: 0xDEAD_BEEF },
            name: wide(name),
            _logfile: Box::new(unsafe { std::mem::zeroed::<EVENT_TRACE_LOGFILEW>() }),
            context: None,
            thread: None,
            provider_enabled: true,
            stopped: false,
            consumer_closed: false,
            started_at: Utc::now(),
            session_name: name.to_string(),
            control,
        }
    }

    fn unique_session_name(tag: &str) -> String {
        format!("AEGIRN-Test-{tag}-{}", std::process::id())
    }

    // ---- 停止路径（N7：保证 StopTrace、有界重试、幂等） ----

    #[test]
    fn stop_retries_control_failure_until_success_and_is_idempotent() {
        let control = Arc::new(MockControl::scripted(
            vec![],
            vec![],
            vec![87, 87, ERROR_SUCCESS], // 两次偶发失败后成功
            vec![],
        ));
        let name = unique_session_name("StopRetry");
        let mut session = test_session(control.clone(), &name);

        session.stop().expect("bounded retry must succeed");
        assert_eq!(control.stop_calls.load(Ordering::SeqCst), 3);
        assert!(!session.is_running());

        // 幂等：已停止后重复 stop 不再触碰控制层。
        session.stop().expect("repeat stop is silent success");
        assert_eq!(control.stop_calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn stop_treats_instance_not_found_as_success() {
        // 会话已不存在（如被外部清理）：二次 stop 静默成功，无副作用。
        let control = Arc::new(MockControl::scripted(
            vec![],
            vec![],
            vec![ERROR_WMI_INSTANCE_NOT_FOUND],
            vec![],
        ));
        let name = unique_session_name("StopGone");
        let mut session = test_session(control.clone(), &name);
        session.stop().expect("missing session stops silently");
        assert_eq!(control.stop_calls.load(Ordering::SeqCst), 1);
        assert!(session.is_running() == false);
    }

    #[test]
    fn stop_failure_is_bounded_and_remains_retryable() {
        let control = Arc::new(MockControl::scripted(
            vec![],
            vec![],
            vec![87, 87, 87, 87, 87, 87], // 两次完整尝试全部失败
            vec![],
        ));
        let name = unique_session_name("StopFail");
        let mut session = test_session(control.clone(), &name);

        let error = session.stop().expect_err("persistent failure must error");
        assert_eq!(
            control.stop_calls.load(Ordering::SeqCst),
            ETW_STOP_MAX_ATTEMPTS as usize,
            "retry must be bounded"
        );
        assert!(format!("{error}").contains("after 3 attempts"));
        assert!(session.is_running(), "未确认停止不得置 stopped 标志");

        // 失败后 Drop 兜底仍会继续有界重试（不因标志位短路）。
        drop(session);
        assert_eq!(
            control.stop_calls.load(Ordering::SeqCst),
            2 * ETW_STOP_MAX_ATTEMPTS as usize
        );
    }

    // ---- 部分初始化失败回滚（N7：StartTrace 成功后的失败不留会话） ----

    #[test]
    fn enable_failure_rolls_back_and_leaves_no_session_or_marker() {
        let name = unique_session_name("EnableFail");
        delete_owner_marker(&name);
        let control = Arc::new(MockControl::scripted(
            vec![],
            vec![87], // provider enable 失败
            vec![],
            vec![ERROR_SUCCESS], // 启动前存在同名会话 → 触发接管
        ));

        let providers = [ProviderSpec::new(1, "mock-provider", 0x1)];
        let error = match EtwSession::start_with(control.clone(), &name, &providers, Arc::new(Noop)) {
            Ok(_) => panic!("enable failure must fail startup"),
            Err(error) => error,
        };

        assert!(format!("{error}").contains("EnableTraceEx2"));
        // 第一次 stop = 接管遗留会话；第二次 stop = enable 失败回滚。
        assert_eq!(control.stop_calls.load(Ordering::SeqCst), 2);
        assert_eq!(control.start_calls.load(Ordering::SeqCst), 1);
        assert!(
            !owner_marker_path(&name).exists(),
            "回滚成功后归属标记必须删除"
        );
    }

    #[test]
    fn open_trace_phase_rollback_frees_session_and_marker() {
        // OpenTraceW 失败路径与 enable 失败共用 `rollback_session`；本机对不存在会话
        // OpenTraceW 不一定返回 INVALID_HANDLE_VALUE（实测可为 pending 成功），
        // 因此直接对回滚原语做确定性单测，接线由 enable-failure 测试覆盖。
        let name = unique_session_name("RollbackOk");
        delete_owner_marker(&name);
        write_owner_marker(&name);

        let control = Arc::new(MockControl::scripted(vec![], vec![], vec![ERROR_SUCCESS], vec![]));
        rollback_session(control.as_ref(), &name, &wide(&name), "open-trace");

        assert_eq!(control.stop_calls.load(Ordering::SeqCst), 1);
        assert!(
            !owner_marker_path(&name).exists(),
            "回滚成功后归属标记必须删除"
        );
    }

    #[test]
    fn rollback_failure_is_bounded_and_does_not_panic() {
        let name = unique_session_name("RollbackFail");
        delete_owner_marker(&name);
        write_owner_marker(&name);

        let control = Arc::new(MockControl::scripted(vec![], vec![], vec![87, 87, 87], vec![]));
        // 回滚失败不得 panic；有界重试；保留归属标记（会话可能仍在，归属仍是本进程）。
        rollback_session(control.as_ref(), &name, &wide(&name), "open-trace");

        assert_eq!(
            control.stop_calls.load(Ordering::SeqCst),
            ETW_STOP_MAX_ATTEMPTS as usize
        );
        assert!(owner_marker_path(&name).exists());
        delete_owner_marker(&name);
    }

    // ---- 防误停（N7：非本服务会话绝不触碰） ----

    #[test]
    fn live_foreign_owner_session_is_never_touched() {
        let name = unique_session_name("ForeignOwner");
        delete_owner_marker(&name);
        // 归属进程选 PID 4（System，任何 Windows 上都存活且不是本测试进程）。
        let Some((created, _)) = crate::paths::process_identity(4) else {
            return; // 受限环境取不到 System 进程信息时跳过（现场验证兜底）
        };
        let marker_text = format!("pid=4\ncreated={}\n", created.to_rfc3339());
        std::fs::create_dir_all(owner_marker_path(&name).parent().unwrap()).unwrap();
        std::fs::write(owner_marker_path(&name), marker_text).unwrap();

        let control = Arc::new(MockControl::scripted(
            vec![],
            vec![],
            vec![],
            vec![ERROR_SUCCESS], // 同名会话存在
        ));
        let providers = [ProviderSpec::new(1, "mock-provider", 0x1)];
        let error = match EtwSession::start_with(control.clone(), &name, &providers, Arc::new(Noop)) {
            Ok(_) => panic!("live foreign owner must be refused"),
            Err(error) => error,
        };

        assert!(format!("{error}").contains("refusing to take over"));
        assert_eq!(
            control.stop_calls.load(Ordering::SeqCst), 0,
            "归属进程存活的同名会话绝不能被停止"
        );
        assert!(owner_marker_path(&name).exists(), "他人的标记不得删除");
        delete_owner_marker(&name);
    }

    #[test]
    fn dead_owner_session_is_reclaimed() {
        let name = unique_session_name("DeadOwner");
        delete_owner_marker(&name);
        // PID 4 仍存活，但标记里的创建时间是 1970（PID 复用/陈旧标记）→ 无归属证据。
        // enable 置为失败，使流程在 OpenTraceW 之前确定性地走回滚路径。
        let marker_text = "pid=4\ncreated=1970-01-01T00:00:00Z\n".to_string();
        std::fs::create_dir_all(owner_marker_path(&name).parent().unwrap()).unwrap();
        std::fs::write(owner_marker_path(&name), marker_text).unwrap();

        let control = Arc::new(MockControl::scripted(
            vec![],
            vec![87], // enable 失败 → 回滚
            vec![],
            vec![ERROR_SUCCESS], // 同名会话存在 → 接管
        ));
        let providers = [ProviderSpec::new(1, "mock-provider", 0x1)];
        let message = match EtwSession::start_with(control.clone(), &name, &providers, Arc::new(Noop)) {
            Ok(_) => panic!("enable 失败必须使启动失败"),
            Err(error) => format!("{error}"),
        };

        assert!(message.contains("EnableTraceEx2"), "unexpected: {message}");
        assert_eq!(control.stop_calls.load(Ordering::SeqCst), 2); // 接管 + 回滚
        delete_owner_marker(&name);
    }

    #[test]
    fn non_aegirn_named_session_is_never_touched() {
        let name = "ThirdParty-Collector";
        let control = Arc::new(MockControl::scripted(
            vec![],
            vec![],
            vec![],
            vec![ERROR_SUCCESS],
        ));
        let providers = [ProviderSpec::new(1, "mock-provider", 0x1)];
        let error = match EtwSession::start_with(control.clone(), name, &providers, Arc::new(Noop)) {
            Ok(_) => panic!("non-AEGIRN named existing session must be refused"),
            Err(error) => error,
        };

        assert!(format!("{error}").contains("refusing to start"));
        assert_eq!(control.stop_calls.load(Ordering::SeqCst), 0);
    }

    // ---- 归属标记与存活判定（纯函数单测） ----

    #[test]
    fn owner_marker_round_trips() {
        let name = unique_session_name("MarkerRoundTrip");
        delete_owner_marker(&name);
        assert!(read_owner_marker(&name).is_none());

        write_owner_marker(&name);
        let marker = read_owner_marker(&name).expect("marker must be readable");
        assert_eq!(marker.pid, std::process::id());
        // 本进程自己的标记不算“其他活动进程”。
        assert!(!owner_process_alive(&marker));
        delete_owner_marker(&name);
        assert!(read_owner_marker(&name).is_none());
    }

    #[test]
    fn marker_path_is_sanitized() {
        let path = owner_marker_path(r"AEGIRN-Weird/Name:*?.x");
        let file = path.file_name().unwrap().to_string_lossy().to_string();
        assert!(file.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'));
        assert!(path.starts_with(std::env::temp_dir()));
    }

    // ---- 原有测试 ----

    #[test]
    fn wide_string_is_null_terminated() {
        let units = wide("AEGIRN");
        assert_eq!(
            units,
            "AEGIRN".encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>()
        );
    }

    #[test]
    fn trace_properties_layout_is_consistent() {
        let name = wide("AEGIRN-FileCollector");
        let properties = TraceProperties::new(&name);
        let expected = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + name.len() * 2;
        unsafe {
            let raw = properties.buffer.as_ptr() as *const EVENT_TRACE_PROPERTIES;
            assert_eq!((*raw).Wnode.BufferSize as usize, expected);
            assert_eq!(
                (*raw).LoggerNameOffset as usize,
                std::mem::size_of::<EVENT_TRACE_PROPERTIES>()
            );
            assert_eq!((*raw).Wnode.Flags, WNODE_FLAG_TRACED_GUID);
            assert_eq!((*raw).Wnode.ClientContext, 2);
            assert_ne!((*raw).LogFileMode, 0);
        }
    }

    #[test]
    fn thread_names_are_sanitized() {
        assert_eq!(sanitize_thread_name("AEGIRN-FileCollector"), "AEGIRN-FileCollector");
        assert_eq!(sanitize_thread_name("中文 会话"), "-----");
        assert_eq!(sanitize_thread_name(""), "session");
    }

    #[test]
    fn empty_provider_list_is_rejected_before_touching_etw() {
        match EtwSession::start("AEGIRN-NoProvider", &[], Arc::new(Noop)) {
            Ok(_) => panic!("empty provider list must be rejected"),
            Err(error) => assert!(format!("{error}").contains("at least one provider")),
        }
        assert!(!session_exists_named("AEGIRN-NoProvider"));
    }

    #[test]
    fn probe_lookup_does_not_create_a_session() {
        let name = format!("AEGIRN-Probe-{}", std::process::id());
        assert!(!session_exists_named(&name));
    }
}
