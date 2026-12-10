//! ETW 实时会话管理（`Microsoft-Windows-Kernel-Process`）。
//!
//! 生命周期：
//! `StartTraceW（私有实时会话）→ EnableTraceEx2（仅进程关键字）→ OpenTraceW + ProcessTrace（消费线程）`。
//! 停止：`CloseTrace`（唤醒 `ProcessTrace`）→ `ControlTraceW(STOP)`（关闭会话）→ join 消费线程。
//!
//! 安全与稳健性要点：
//! - 回调线程只做 TDH 解码与 `try_send`，绝不阻塞、绝不 panic 越过 FFI 边界；
//! - 启动时清理同名残留会话，避免上次异常退出留下孤儿会话；
//! - `Drop` 兜底关闭会话，任何路径都不遗留 ETW 会话。

use std::ffi::c_void;
use std::panic::AssertUnwindSafe;
use std::ptr;
use std::sync::Arc;
use std::thread::JoinHandle;

use chrono::Utc;
use serde::Serialize;
use tracing::{debug, error, info, warn};
use usp_app_common::{USPError, USPResult};
use usp_collector_core::{
    fields, file_name_of, BridgeOffer, CollectorMetrics, EventBridge, ProcessEventKind,
    RawProcessEvent,
};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_SUCCESS};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_QUERY,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, PROCESSTRACE_HANDLE,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, WNODE_FLAG_TRACED_GUID,
};

use crate::constants::{
    ERROR_WMI_INSTANCE_NOT_FOUND, EVENT_PROCESS_START, EVENT_PROCESS_STOP,
    KERNEL_PROCESS_PROVIDER, PROCESS_KEYWORD, SESSION_BUFFER_KB, SESSION_FLUSH_TIMER_SEC,
    SESSION_MAX_BUFFERS, SESSION_MIN_BUFFERS, TRACE_LEVEL_INFORMATION,
};
use crate::{identity, paths, tdh, time};

/// ETW 回调上下文。由会话持有 `Arc`，回调通过 `EVENT_RECORD.UserContext` 取回。
pub struct CallbackContext {
    pub metrics: Arc<CollectorMetrics>,
    pub bridge: EventBridge,
    /// 是否通过 `QueryFullProcessImageNameW` 解析绝对路径。
    pub resolve_image_path: bool,
    /// 载荷缺少用户 SID 时，是否用进程令牌做只读补全。
    pub resolve_identity: bool,
    /// 已记录过属性表的事件 ID 位掩码（诊断每个事件 ID 一次，避免刷日志）。
    schema_seen: std::sync::atomic::AtomicU64,
}

impl CallbackContext {
    pub fn new(
        metrics: Arc<CollectorMetrics>,
        bridge: EventBridge,
        resolve_image_path: bool,
        resolve_identity: bool,
    ) -> Self {
        Self {
            metrics,
            bridge,
            resolve_image_path,
            resolve_identity,
            schema_seen: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

/// 采集能力探测结果。
#[derive(Debug, Clone, Serialize)]
pub struct ProbeReport {
    /// 当前令牌是否已提升（管理员 / `LocalSystem`）。
    pub elevated: bool,
    /// 是否存在同名残留会话。
    pub stale_session: bool,
    pub session_name: String,
    pub message: String,
}

/// 会话参数。
#[derive(Debug, Clone)]
pub struct SessionParams {
    pub session_name: String,
}

/// 探测采集权限与会话状态（不创建会话，无副作用）。
pub fn probe(session_name: &str) -> ProbeReport {
    let elevated = identity::is_elevated();
    let name = wide(session_name);
    let stale = session_exists(&name);
    let message = if elevated {
        if stale {
            format!("elevated=true stale_session=true session={session_name}")
        } else {
            format!("elevated=true stale_session=false session={session_name}")
        }
    } else {
        format!("elevated=false; ETW kernel provider requires administrator or SYSTEM (session={session_name})")
    };
    ProbeReport {
        elevated,
        stale_session: stale,
        session_name: session_name.to_string(),
        message,
    }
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
}

// 安全说明：ETW 会话句柄是进程级资源，本结构只在采集器自己的任务中独占使用；
// 回调线程通过 `Arc<CallbackContext>` 共享的仅有原子计数与有界队列（均线程安全）。
// `Sync` 仅是满足 `Module: Send + Sync` 的约束：所有可变操作都要求 `&mut self`，
// 共享引用只会读取状态位，不会触碰这些裸指针。
unsafe impl Send for EtwSession {}
unsafe impl Sync for EtwSession {}

impl EtwSession {
    /// 创建并启动会话。任何失败都会回滚，不遗留会话。
    pub fn start(params: &SessionParams, context: Arc<CallbackContext>) -> USPResult<Self> {
        let name = wide(&params.session_name);

        // 同名残留会话：上次异常退出时未清理。先停掉，避免 StartTraceW 返回 183。
        if session_exists(&name) {
            warn!(
                session = %params.session_name,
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
            return Err(map_start_error(code, &params.session_name));
        }

        let provider = GUID::from_u128(KERNEL_PROCESS_PROVIDER);
        let code = unsafe {
            EnableTraceEx2(
                session_handle,
                &provider,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION,
                PROCESS_KEYWORD,
                0,
                0,
                ptr::null(),
            )
        };
        if code != ERROR_SUCCESS {
            stop_named_session(&name);
            return Err(map_enable_error(code, &params.session_name));
        }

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
            return Err(USPError::Windows(format!(
                "OpenTraceW failed for ETW session '{}'; session stopped",
                params.session_name
            )));
        }

        let handle_for_thread = trace_handle;
        let thread = match std::thread::Builder::new()
            .name("usp-etw-process".to_string())
            .spawn(move || unsafe {
                let handles = [handle_for_thread];
                ProcessTrace(handles.as_ptr(), 1, ptr::null(), ptr::null())
            }) {
            Ok(thread) => thread,
            Err(error) => {
                unsafe { CloseTrace(trace_handle) };
                stop_named_session(&name);
                return Err(USPError::Internal(format!(
                    "cannot spawn ETW consumer thread: {error}"
                )));
            }
        };

        info!(
            session = %params.session_name,
            provider = "Microsoft-Windows-Kernel-Process",
            keyword = PROCESS_KEYWORD,
            "ETW process session started"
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
    pub fn stop(&mut self) -> USPResult<()> {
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
            return Err(USPError::Windows(format!(
                "ControlTraceW(STOP) failed with code {code}"
            )));
        }
        if session_exists(&self.name) {
            return Err(USPError::Windows(
                "ETW session still exists after stop".to_string(),
            ));
        }
        info!("ETW process session stopped and removed");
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
            (*properties).LogFileMode = windows_sys::Win32::System::Diagnostics::Etw::EVENT_TRACE_REAL_TIME_MODE;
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

fn map_start_error(code: u32, session: &str) -> USPError {
    if code == ERROR_ACCESS_DENIED {
        USPError::PermissionDenied(format!(
            "ETW session '{session}' requires administrator or LocalSystem privileges (StartTraceW=ERROR_ACCESS_DENIED)"
        ))
    } else {
        USPError::Windows(format!("StartTraceW failed for '{session}': code {code}"))
    }
}

fn map_enable_error(code: u32, session: &str) -> USPError {
    if code == ERROR_ACCESS_DENIED {
        USPError::PermissionDenied(format!(
            "enabling Microsoft-Windows-Kernel-Process on '{session}' was denied; administrator or SYSTEM privileges are required (EnableTraceEx2=ERROR_ACCESS_DENIED)"
        ))
    } else {
        USPError::Windows(format!(
            "EnableTraceEx2(Microsoft-Windows-Kernel-Process) failed on '{session}': code {code}"
        ))
    }
}

fn guid_matches(left: &GUID, right: &GUID) -> bool {
    left.data1 == right.data1
        && left.data2 == right.data2
        && left.data3 == right.data3
        && left.data4 == right.data4
}

// ---- ETW 回调 ----

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let context = (*record).UserContext as *const CallbackContext;
    if context.is_null() {
        return;
    }
    let context = &*context;
    let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| unsafe {
        decode_record(&*record, context);
    }));
    if outcome.is_err() {
        // 回调不得让 panic 越过 FFI 边界；单个异常事件只丢弃自己。
        error!("ETW decode callback panicked; event dropped");
        CollectorMetrics::inc(&context.metrics.decode_failures);
    }
}

unsafe extern "system" fn on_buffer(logfile: *mut EVENT_TRACE_LOGFILEW) -> u32 {
    if !logfile.is_null() {
        let context = (*logfile).Context as *const CallbackContext;
        if !context.is_null() {
            // 提供程序侧丢弃的缓冲区计数：真实丢事件的可观测来源。
            (*context).metrics.observe_events_lost((*logfile).EventsLost);
        }
    }
    1
}

/// 解码单条事件并投递到桥接队列。失败只计数，不中断采集。
unsafe fn decode_record(record: &EVENT_RECORD, context: &CallbackContext) {
    let provider = GUID::from_u128(KERNEL_PROCESS_PROVIDER);
    if !guid_matches(&record.EventHeader.ProviderId, &provider) {
        return;
    }
    let kind = match record.EventHeader.EventDescriptor.Id {
        EVENT_PROCESS_START => ProcessEventKind::Start,
        EVENT_PROCESS_STOP => ProcessEventKind::Exit,
        _ => return,
    };

    let Some(recorded_at) = time::filetime_to_utc(record.EventHeader.TimeStamp as u64)
        .map(RawProcessEvent::truncate_to_micros)
    else {
        CollectorMetrics::inc(&context.metrics.decode_failures);
        return;
    };

    let Some(schema) = tdh::EventSchema::resolve(record) else {
        CollectorMetrics::inc(&context.metrics.decode_failures);
        return;
    };

    let event_id = record.EventHeader.EventDescriptor.Id;
    let bit = 1u64 << event_id.min(63);
    if context
        .schema_seen
        .fetch_or(bit, std::sync::atomic::Ordering::Relaxed)
        & bit
        == 0
    {
        info!(
            event_id,
            version = record.EventHeader.EventDescriptor.Version,
            properties = ?schema.property_descriptors(),
            "ETW process event schema"
        );
    }

    let Some(pid) = schema
        .first_u32(record, &["ProcessID", "PID", "ProcessId"])
        .filter(|pid| *pid != 0)
    else {
        CollectorMetrics::inc(&context.metrics.decode_failures);
        return;
    };

    let mut missing: Vec<&'static str> = Vec::new();

    let parent_pid = schema
        .first_u32(
            record,
            &["ParentProcessID", "ParentPID", "ParentProcessId", "PProcessId"],
        )
        .filter(|pid| *pid != 0);
    if parent_pid.is_none() {
        missing.push(fields::PARENT_PID);
    }

    let process_create_time = schema
        .first_u64(record, &["CreateTime", "ProcessCreateTime"])
        .and_then(time::filetime_to_utc)
        .filter(|created| time::is_plausible_creation(*created, recorded_at))
        .map(RawProcessEvent::truncate_to_micros);
    if process_create_time.is_none() {
        missing.push(fields::CREATE_TIME);
    }

    let session_id = schema.first_u32(record, &["SessionID", "SessionId"]);
    if session_id.is_none() {
        missing.push(fields::SESSION_ID);
    }

    let image_name = schema.first_string(record, &["ImageName", "ImageFileName"]);
    let command_line = schema.first_string(record, &["CommandLine", "Commandline"]);
    if command_line.is_none() {
        missing.push(fields::COMMAND_LINE);
    }

    // 用户主体：优先使用载荷中的 SID；载荷不提供时（本机实测 Kernel-Process v4
    // 不包含 SID）回落到进程令牌只读查询。两者都没有则显式标记缺失。
    let mut user_sid = None;
    let mut user_name = None;
    if let Some((sid, bytes)) = schema.first_sid(record, &["UserSid", "UserSID", "Sid"]) {
        user_sid = Some(sid);
        user_name = identity::sid_to_account_name(&bytes);
    } else if kind.is_start() && context.resolve_identity {
        if let Some((sid, account)) = identity::resolve_process_user(pid, process_create_time) {
            user_sid = Some(sid);
            user_name = account;
        }
    }
    if user_sid.is_none() {
        missing.push(fields::USER_SID);
    }
    if user_name.is_none() {
        missing.push(fields::USER_NAME);
    }

    let exit_status = if kind.is_exit() {
        let status = schema.first_i32(
            record,
            &["ExitCode", "ExitStatus", "Status", "ProcessExitStatus"],
        );
        if status.is_none() {
            missing.push(fields::EXIT_STATUS);
        }
        status
    } else {
        None
    };

    let process_exit_time = if kind.is_exit() {
        let exit_time = schema
            .first_u64(record, &["ExitTime", "ProcessExitTime"])
            .and_then(time::filetime_to_utc)
            .filter(|exit| (*exit - recorded_at).num_seconds().abs() <= 120)
            .map(RawProcessEvent::truncate_to_micros);
        if exit_time.is_none() {
            missing.push(fields::EXIT_TIME);
        }
        exit_time
    } else {
        None
    };

    // 路径解析：优先真实 Win32 路径（按创建时间校验 PID 复用），退化为设备路径映射。
    // `image_name` 保持提供程序原值，`image_path` 只保存可信的绝对路径。
    let mut image_path = image_name.as_deref().and_then(paths::normalize_nt_path);
    if kind.is_start() && context.resolve_image_path {
        if let Some(resolved) = paths::resolve_image_path(pid, process_create_time) {
            image_path = Some(resolved);
        }
    }
    if image_path.is_none() {
        missing.push(fields::IMAGE_PATH);
    }

    let process_name = image_path
        .as_deref()
        .and_then(file_name_of)
        .or_else(|| image_name.as_deref().and_then(file_name_of));
    if process_name.is_none() {
        missing.push(fields::PROCESS_NAME);
    }

    let raw = RawProcessEvent {
        kind,
        recorded_at,
        pid,
        parent_pid,
        image_name,
        image_path,
        command_line,
        user_sid,
        user_name,
        session_id,
        exit_status,
        process_exit_time,
        process_create_time,
        provider_event_id: record.EventHeader.EventDescriptor.Id,
        provider_event_version: record.EventHeader.EventDescriptor.Version,
        missing,
    };

    match context.bridge.try_offer(raw) {
        BridgeOffer::Accepted => CollectorMetrics::inc(&context.metrics.decoded),
        BridgeOffer::DroppedFull => CollectorMetrics::inc(&context.metrics.bridge_dropped),
        // 停止过程中关闭：不计入丢失，属于预期行为。
        BridgeOffer::Closed => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_string_is_null_terminated() {
        let units = wide("USP");
        assert_eq!(units, vec![b'U' as u16, b'S' as u16, b'P' as u16, 0]);
    }

    #[test]
    fn trace_properties_layout_is_consistent() {
        let name = wide("USP-ProcessCollector");
        let properties = TraceProperties::new(&name);
        let expected = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + name.len() * 2;
        unsafe {
            let raw = properties.buffer.as_ptr() as *const EVENT_TRACE_PROPERTIES;
            assert_eq!((*raw).Wnode.BufferSize as usize, expected);
            assert_eq!((*raw).LoggerNameOffset as usize, std::mem::size_of::<EVENT_TRACE_PROPERTIES>());
            assert_eq!((*raw).Wnode.Flags, WNODE_FLAG_TRACED_GUID);
            assert_eq!((*raw).Wnode.ClientContext, 2);
            assert_ne!((*raw).LogFileMode, 0);
        }
    }

    #[test]
    fn probe_runs_without_creating_a_session() {
        // 会话名带随机后缀，确保探测本身不产生任何会话。
        let name = format!("USP-Probe-{}", std::process::id());
        let report = probe(&name);
        assert_eq!(report.session_name, name);
        assert!(!session_exists(&wide(&name)));
    }
}
