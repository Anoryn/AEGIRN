//! 进程事件 ETW 会话与解码（`Microsoft-Windows-Kernel-Process`）。
//!
//! 会话生命周期由 [`crate::etw`] 承担（进程/文件采集器共用）；本模块只负责：
//! - 采集能力探测（不创建会话）；
//! - 进程事件关键字与事件 ID 的解码；
//! - 把解码结果投递到进程桥接队列。

use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use serde::Serialize;
use tracing::{error, info};
use aegirn_app_common::AEGIRNResult;
use aegirn_collector_core::{
    fields, file_name_of, BridgeOffer, CollectorMetrics, EventBridge, ProcessEventKind,
    RawProcessEvent,
};

use windows_sys::core::GUID;
use windows_sys::Win32::System::Diagnostics::Etw::EVENT_RECORD;

use crate::constants::{
    EVENT_PROCESS_START, EVENT_PROCESS_STOP, KERNEL_PROCESS_PROVIDER, PROCESS_KEYWORD,
};
use crate::etw::{session_exists_named, EtwSession, ProviderSpec, RecordSink};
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

impl RecordSink for CallbackContext {
    fn on_event(&self, record: &EVENT_RECORD) {
        let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| unsafe {
            decode_record(record, self);
        }));
        if outcome.is_err() {
            // 单个异常事件只丢弃自己，绝不让 panic 越过 FFI 边界。
            error!("ETW process decode panicked; event dropped");
            CollectorMetrics::inc(&self.metrics.decode_failures);
        }
    }

    fn on_events_lost(&self, lost: u32) {
        self.metrics.observe_events_lost(lost);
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
    let stale = session_exists_named(session_name);
    let message = if elevated {
        format!("elevated=true stale_session={stale} session={session_name}")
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

/// 启动进程事件采集会话（仅订阅进程关键字，事件 ID 1/2）。
pub fn start_process_session(
    params: &SessionParams,
    context: Arc<CallbackContext>,
) -> AEGIRNResult<EtwSession> {
    let providers = [ProviderSpec::new(
        KERNEL_PROCESS_PROVIDER,
        "Microsoft-Windows-Kernel-Process",
        PROCESS_KEYWORD,
    )];
    EtwSession::start(&params.session_name, &providers, context)
}

fn guid_matches(left: &GUID, right: &GUID) -> bool {
    left.data1 == right.data1
        && left.data2 == right.data2
        && left.data3 == right.data3
        && left.data4 == right.data4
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
    fn probe_runs_without_creating_a_session() {
        // 会话名带随机后缀，确保探测本身不产生任何会话。
        let name = format!("AEGIRN-Probe-{}", std::process::id());
        let report = probe(&name);
        assert_eq!(report.session_name, name);
        assert!(!session_exists_named(&name));
    }

    #[test]
    fn probe_reports_the_same_session_name_as_requested() {
        let report = probe("AEGIRN-Probe-Name-Check");
        assert_eq!(report.session_name, "AEGIRN-Probe-Name-Check");
        assert!(report.message.contains("session=AEGIRN-Probe-Name-Check"));
    }
}
