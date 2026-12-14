//! 通用 ETW 实时会话（阶段 3 / M2-A：从 M1 会话实现中抽取）。
//!
//! 生命周期：`StartTraceW（私有实时会话）→ EnableTraceEx2（逐提供程序）→
//! OpenTraceW + ProcessTrace（消费线程）`；
//! 停止：`CloseTrace（唤醒 ProcessTrace）→ ControlTraceW(STOP)（关闭会话）→ join 消费线程`。
//!
//! 安全与稳健性要点（沿用 M1 已实测通过的实现）：
//! - 回调线程只做解码与 `try_send`，绝不阻塞；单个事件解码 panic 也不得越过 FFI 边界；
//! - 启动时清理同名残留会话，避免上次异常退出留下孤儿会话；
//! - `Drop` 兜底关闭会话，任何路径都不遗留 ETW 会话；
//! - 会话可以被多个提供程序共享（同一个 `ProcessTrace` 线程按时间顺序交付）。

use std::ffi::c_void;
use std::panic::AssertUnwindSafe;
use std::ptr;
use std::sync::Arc;
use std::thread::JoinHandle;

use chrono::Utc;
use tracing::{debug, error, info};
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
    ERROR_WMI_INSTANCE_NOT_FOUND, SESSION_BUFFER_KB, SESSION_FLUSH_TIMER_SEC, SESSION_MAX_BUFFERS,
    SESSION_MIN_BUFFERS, TRACE_LEVEL_INFORMATION,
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

/// 实时 ETW 会话。句柄只在本结构内部使用，`Send` 是为了允许在异步任务中持有。
pub struct EtwSession {
    session_handle: CONTROLTRACE_HANDLE,
    trace_handle: PROCESSTRACE_HANDLE,
    name: Vec<u16>,
    /// 必须在 `ProcessTrace` 返回前保持有效。
    _logfile: Box<EVENT_TRACE_LOGFILEW>,
    context: Option<Arc<CallbackContext>>,
    thread: Option<JoinHandle<u32>>,
    provider_enabled: bool,
    stopped: bool,
    started_at: chrono::DateTime<Utc>,
    session_name: String,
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
        if providers.is_empty() {
            return Err(AEGIRNError::Internal(
                "ETW session requires at least one provider".to_string(),
            ));
        }
        let name = wide(session_name);

        // 同名残留会话：上次异常退出时未清理。先停掉，避免 StartTraceW 返回 183。
        // 这是每次启动至多一次的预期恢复行为，info 即可，不作为告警刷屏。
        if session_exists(&name) {
            info!(
                session = %session_name,
                "stale ETW session detected; stopping it before start"
            );
            stop_named_session(&name);
        }

        let mut properties = TraceProperties::new(&name);
        let mut session_handle = CONTROLTRACE_HANDLE { Value: 0 };
        let mut code = unsafe { StartTraceW(&mut session_handle, name.as_ptr(), properties.as_mut()) };
        if code == ERROR_ALREADY_EXISTS {
            stop_named_session(&name);
            let mut retry = TraceProperties::new(&name);
            code = unsafe { StartTraceW(&mut session_handle, name.as_ptr(), retry.as_mut()) };
        }
        if code != ERROR_SUCCESS {
            return Err(map_start_error(code, session_name));
        }

        for provider in providers {
            let guid = GUID::from_u128(provider.guid);
            let code = unsafe {
                EnableTraceEx2(
                    session_handle,
                    &guid,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    provider.level,
                    provider.keywords,
                    0,
                    0,
                    ptr::null(),
                )
            };
            if code != ERROR_SUCCESS {
                stop_named_session(&name);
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
            stop_named_session(&name);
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
                stop_named_session(&name);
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
            session_handle,
            trace_handle,
            name,
            _logfile: logfile,
            context: Some(context),
            thread: Some(thread),
            provider_enabled: true,
            stopped: false,
            started_at: Utc::now(),
            session_name: session_name.to_string(),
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

    /// 停止会话：先唤醒消费者，再关闭会话，最后回收线程。
    pub fn stop(&mut self) -> AEGIRNResult<()> {
        if self.stopped {
            return Ok(());
        }
        self.stopped = true;
        self.provider_enabled = false;

        unsafe {
            CloseTrace(self.trace_handle);
        }
        let mut properties = TraceProperties::new(&self.name);
        let code = unsafe {
            ControlTraceW(
                self.session_handle,
                self.name.as_ptr(),
                properties.as_mut(),
                EVENT_TRACE_CONTROL_STOP,
            )
        };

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

        if code != ERROR_SUCCESS && code != ERROR_WMI_INSTANCE_NOT_FOUND {
            return Err(AEGIRNError::Windows(format!(
                "ControlTraceW(STOP) failed with code {code}"
            )));
        }
        if session_exists(&self.name) {
            return Err(AEGIRNError::Windows(
                "ETW session still exists after stop".to_string(),
            ));
        }
        info!(session = %self.session_name, "ETW session stopped and removed");
        Ok(())
    }
}

impl Drop for EtwSession {
    fn drop(&mut self) {
        if let Err(error) = self.stop() {
            error!(code = error.code(), "ETW session cleanup failed");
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
    let mut properties = TraceProperties::new(name);
    let code = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            name.as_ptr(),
            properties.as_mut(),
            EVENT_TRACE_CONTROL_QUERY,
        )
    };
    code == ERROR_SUCCESS
}

/// 停止同名会话。返回原始返回码，由调用方决定是否视为错误。
fn stop_named_session(name: &[u16]) -> u32 {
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
        struct Noop;
        impl RecordSink for Noop {
            fn on_event(&self, _record: &EVENT_RECORD) {}
            fn on_events_lost(&self, _lost: u32) {}
        }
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
