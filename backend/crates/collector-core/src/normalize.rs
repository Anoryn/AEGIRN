//! 进程事件标准化：`ResolvedEvent` → `UnifiedEvent`（阶段 3 / M1-C）。
//!
//! 设计要点：
//! - **复用** 既有 `aegirn_event_model::ProcessPayload`，只填充扩展的可选字段；
//! - 事件 ID 由「设备 + 来源 + 实例 + 动作 + 事件时间」确定性派生，
//!   因此重复投递、WAL 重放得到同一个 `event_id`，由 `INSERT IGNORE` 幂等吸收；
//! - 时间统一截断到微秒，与 `DATETIME(6)` 及查询接口的时间校验一致；
//! - 无法从提供程序取得的字段一律 `None` 并进入 `completeness`，不伪造数据；
//! - 事件外层使用 `process_instance_id` / `parent_instance_id` 表达关联，
//!   `correlation_id` 使用进程谱系标识（父链共享），不发明跨谱系语义。

use chrono::{DateTime, Utc};
use aegirn_app_common::{DeviceId, InstanceId, AEGIRNError, AEGIRNResult};
use aegirn_event_model::{
    EventType, ProcessAction, ProcessCollectorMetadata, ProcessPayload, Severity, UnifiedEvent,
};
use uuid::Uuid;

use crate::event::{fields, ProcessEventKind, RawProcessEvent, ETW_PROCESS_PROVIDER, ETW_PROCESS_SOURCE};
use crate::instance::LiveInstance;
use crate::sink::ResolvedEvent;

/// 事件 ID 的固定命名空间。
const EVENT_NAMESPACE: Uuid = Uuid::from_u128(0x8b3e_2d14_6f50_4c71_9a28_3d5e_0c46_b17f);

/// 进程事件标准化器。无内部可变状态，可在线程间共享。
#[derive(Debug, Clone)]
pub struct ProcessEventNormalizer {
    device_id: DeviceId,
    source: &'static str,
}

impl ProcessEventNormalizer {
    pub fn new(device_id: DeviceId) -> Self {
        Self {
            device_id,
            source: ETW_PROCESS_SOURCE,
        }
    }

    /// 稳定事件 ID。输入相同必然得到相同 UUID。
    pub fn event_id(
        device_id: DeviceId,
        source: &str,
        instance_id: InstanceId,
        action: &str,
        event_time: DateTime<Utc>,
    ) -> Uuid {
        let name = format!(
            "aegirn/process-event/{}/{}/{}/{}/{}",
            device_id,
            source,
            instance_id,
            action,
            event_time.timestamp_micros()
        );
        Uuid::new_v5(&EVENT_NAMESPACE, name.as_bytes())
    }

    /// 构造统一事件。
    pub fn build(&self, resolved: &ResolvedEvent) -> AEGIRNResult<UnifiedEvent> {
        let raw = &resolved.raw;
        let live = resolved.live.as_ref();
        let event_time = RawProcessEvent::truncate_to_micros(raw.event_time());
        let action = match resolved.kind {
            ProcessEventKind::Start => ProcessAction::Start,
            ProcessEventKind::Exit => ProcessAction::Exit,
        };

        let payload = self.payload(resolved, live)?;
        let event_id = Self::event_id(
            self.device_id,
            self.source,
            resolved.instance_id,
            action_name(&action),
            event_time,
        );

        let mut event = UnifiedEvent::new(
            self.device_id,
            EventType::Process,
            event_time,
            self.source,
            Severity::Info,
            serde_json::to_value(&payload).map_err(|error| {
                AEGIRNError::Internal(format!("process payload serialization failed: {error}"))
            })?,
        );
        event.event_id = event_id;
        event.process_instance_id = Some(resolved.instance_id);
        event.parent_instance_id = live.and_then(|live| live.parent_instance_id);
        event.correlation_id = live.map(|live| live.correlation);
        Ok(event)
    }

    fn payload(&self, resolved: &ResolvedEvent, live: Option<&LiveInstance>) -> AEGIRNResult<ProcessPayload> {
        if resolved.raw.kind != resolved.kind {
            return Err(AEGIRNError::InvalidInput(
                "resolved event kind does not match its raw event".to_string(),
            ));
        }
        let raw = &resolved.raw;

        // 缺失标记以"最终事件是否可用"为准：能从实例缓存补齐的字段不算缺失。
        let mut missing: Vec<&'static str> = raw.missing.clone();

        let image_path = raw
            .image_path
            .clone()
            .or_else(|| live.and_then(|live| live.image_path.clone()))
            .or_else(|| {
                // 原始映像名本身已是绝对路径时才作为路径使用。
                raw.image_name.as_deref().filter(|name| is_absolute_path(name)).map(|name| name.to_string())
            });
        let process_name = live
            .and_then(|live| live.process_name.clone())
            .or_else(|| crate::event::file_name_of(raw.image_name.as_deref().unwrap_or_default()))
            .or_else(|| image_path.as_deref().and_then(crate::event::file_name_of));
        let parent_pid = raw.parent_pid.or_else(|| live.and_then(|live| live.parent_pid));
        let parent_instance_id = live.and_then(|live| live.parent_instance_id);
        let user_sid = raw.user_sid.clone().or_else(|| live.and_then(|live| live.user_sid.clone()));
        let user_name = raw.user_name.clone().or_else(|| live.and_then(|live| live.user_name.clone()));
        let session_id = raw.session_id.or_else(|| live.and_then(|live| live.session_id));

        // 补齐后重新判定缺失。
        missing.retain(|field| match *field {
            fields::IMAGE_PATH => image_path.is_none(),
            fields::PROCESS_NAME => process_name.is_none(),
            fields::PARENT_PID => parent_pid.is_none(),
            fields::PARENT_INSTANCE_ID => parent_instance_id.is_none(),
            fields::USER_SID => user_sid.is_none(),
            fields::USER_NAME => user_name.is_none(),
            fields::SESSION_ID => session_id.is_none(),
            fields::COMMAND_LINE => raw.command_line.is_none(),
            fields::EXIT_STATUS => raw.exit_status.is_none() && resolved.kind.is_exit(),
            fields::EXIT_TIME => resolved.kind.is_exit() && raw.process_exit_time.is_none(),
            fields::CREATE_TIME => raw.process_create_time.is_none(),
            fields::INSTANCE_MATCH => !resolved.instance_matched,
            _ => true,
        });

        // 退出事件：父实例无法确定时显式标记（父进程可能早于采集器启动）。
        if resolved.kind.is_exit() && parent_instance_id.is_none() && !missing.contains(&fields::PARENT_INSTANCE_ID)
        {
            // 仅当父 PID 已知而父实例未知时才标记；父 PID 本身缺失已单独标记。
            if parent_pid.is_some() {
                missing.push(fields::PARENT_INSTANCE_ID);
            }
        }
        if !resolved.instance_matched && !missing.contains(&fields::INSTANCE_MATCH) {
            missing.push(fields::INSTANCE_MATCH);
        }

        let mut completeness: Vec<String> = missing.iter().map(|field| field.to_string()).collect();
        completeness.sort();
        completeness.dedup();

        Ok(ProcessPayload {
            action: match resolved.kind {
                ProcessEventKind::Start => ProcessAction::Start,
                ProcessEventKind::Exit => ProcessAction::Exit,
            },
            pid: raw.pid,
            parent_pid,
            image_path: image_path.unwrap_or_default(),
            command_line: raw.command_line.clone(),
            user_name,
            // 本模块不校验签名：0 表示"未校验"，不表示"未签名"。
            signature_status: 0,
            signer: None,
            sha256: None,
            process_name,
            user_sid,
            session_id,
            exit_status: raw.exit_status.map(i64::from),
            completeness,
            collector: Some(ProcessCollectorMetadata {
                provider: ETW_PROCESS_PROVIDER.to_string(),
                provider_event_id: raw.provider_event_id,
                provider_event_version: raw.provider_event_version,
                recorded_at: RawProcessEvent::truncate_to_micros(raw.recorded_at),
                image_name_raw: raw.image_name.clone(),
            }),
        })
    }
}

fn action_name(action: &ProcessAction) -> &'static str {
    match action {
        ProcessAction::Start => "start",
        ProcessAction::Exit => "exit",
    }
}

/// 判断是否为绝对路径（盘符或 UNC）。纯文件名不算路径。
fn is_absolute_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    (bytes.len() >= 3 && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/'))
        || path.starts_with(r"\\")
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use aegirn_app_common::CorrelationId;
    use aegirn_event_model::ProcessPayload;

    fn instance(pid: u32, created: DateTime<Utc>) -> LiveInstance {
        LiveInstance {
            instance_id: InstanceId::from_uuid(Uuid::new_v5(&Uuid::NAMESPACE_OID, format!("inst-{pid}").as_bytes())),
            pid,
            created_at: created,
            process_name: Some("cmd.exe".to_string()),
            image_path: Some(r"C:\Windows\System32\cmd.exe".to_string()),
            parent_pid: Some(4),
            parent_instance_id: None,
            correlation: CorrelationId::new(),
            user_sid: None,
            user_name: None,
            session_id: Some(1),
        }
    }

    fn raw(kind: ProcessEventKind, pid: u32, at: DateTime<Utc>) -> RawProcessEvent {
        RawProcessEvent {
            kind,
            recorded_at: RawProcessEvent::truncate_to_micros(at),
            pid,
            parent_pid: Some(4),
            image_name: Some(r"C:\Windows\System32\cmd.exe".into()),
            image_path: Some(r"C:\Windows\System32\cmd.exe".into()),
            command_line: None,
            user_sid: None,
            user_name: None,
            session_id: Some(1),
            exit_status: if kind.is_exit() { Some(0) } else { None },
            process_exit_time: if kind.is_exit() { Some(at) } else { None },
            process_create_time: Some(at),
            provider_event_id: if kind.is_start() { 1 } else { 2 },
            provider_event_version: 3,
            missing: vec![fields::COMMAND_LINE],
        }
    }

    fn resolved(kind: ProcessEventKind, pid: u32, at: DateTime<Utc>, matched: bool) -> ResolvedEvent {
        let live = instance(pid, at);
        ResolvedEvent {
            kind,
            instance_id: live.instance_id,
            live: Some(live),
            instance_matched: matched,
            raw: raw(kind, pid, at),
        }
    }

    #[test]
    fn start_event_maps_to_process_payload() {
        let device = DeviceId::new();
        let normalizer = ProcessEventNormalizer::new(device);
        let at = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
        let event = normalizer.build(&resolved(ProcessEventKind::Start, 1234, at, true)).unwrap();

        assert_eq!(event.event_type, EventType::Process);
        assert_eq!(event.source, ETW_PROCESS_SOURCE);
        assert_eq!(event.device_id, device);
        assert_eq!(event.process_instance_id, Some(instance(1234, at).instance_id));
        assert_eq!(event.event_time, RawProcessEvent::truncate_to_micros(at));
        assert!(event.correlation_id.is_some());

        let payload: ProcessPayload = serde_json::from_value(event.payload.clone()).unwrap();
        assert_eq!(payload.action, ProcessAction::Start);
        assert_eq!(payload.pid, 1234);
        assert_eq!(payload.image_path, r"C:\Windows\System32\cmd.exe");
        assert_eq!(payload.process_name.as_deref(), Some("cmd.exe"));
        assert_eq!(payload.session_id, Some(1));
        assert_eq!(payload.signature_status, 0);
        assert_eq!(payload.completeness, vec!["command_line".to_string()]);
        let collector = payload.collector.unwrap();
        assert_eq!(collector.provider, ETW_PROCESS_PROVIDER);
        assert_eq!(collector.provider_event_id, 1);
    }

    #[test]
    fn exit_event_carries_exit_status_and_instance_match_flag() {
        let normalizer = ProcessEventNormalizer::new(DeviceId::new());
        let at = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 5).unwrap();
        let event = normalizer
            .build(&resolved(ProcessEventKind::Exit, 1234, at, false))
            .unwrap();
        let payload: ProcessPayload = serde_json::from_value(event.payload.clone()).unwrap();
        assert_eq!(payload.action, ProcessAction::Exit);
        assert_eq!(payload.exit_status, Some(0));
        assert!(payload.completeness.contains(&fields::INSTANCE_MATCH.to_string()));
        assert!(
            !payload.completeness.contains(&fields::EXIT_TIME.to_string()),
            "退出时间存在时不得标记缺失: {:?}",
            payload.completeness
        );
    }

    #[test]
    fn event_id_is_stable_for_repeated_delivery() {
        let normalizer = ProcessEventNormalizer::new(DeviceId::new());
        let at = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
        let first = normalizer.build(&resolved(ProcessEventKind::Start, 1, at, true)).unwrap();
        let second = normalizer.build(&resolved(ProcessEventKind::Start, 1, at, true)).unwrap();
        assert_eq!(first.event_id, second.event_id, "重复投递必须得到同一事件 ID");

        let other_time = at + chrono::Duration::microseconds(1);
        let third = normalizer.build(&resolved(ProcessEventKind::Start, 1, other_time, true)).unwrap();
        assert_ne!(first.event_id, third.event_id);
    }

    #[test]
    fn missing_markers_are_cleared_when_tracker_cache_fills_the_field() {
        let normalizer = ProcessEventNormalizer::new(DeviceId::new());
        let at = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 5).unwrap();
        let mut event = resolved(ProcessEventKind::Exit, 4321, at, true);
        // 退出事件的原始载荷通常缺路径与用户信息。
        event.raw.image_path = None;
        event.raw.image_name = Some("cmd.exe".into());
        event.raw.user_sid = None;
        event.raw.user_name = None;
        event.raw.session_id = None;
        event.raw.missing = vec![
            fields::IMAGE_PATH,
            fields::PARENT_PID,
            fields::SESSION_ID,
            fields::USER_SID,
            fields::USER_NAME,
        ];
        let mut live = instance(4321, at);
        live.user_sid = Some("S-1-5-18".into());
        live.user_name = Some("NT AUTHORITY\\SYSTEM".into());
        event.live = Some(live);

        let built = normalizer.build(&event).unwrap();
        let payload: ProcessPayload = serde_json::from_value(built.payload).unwrap();
        assert_eq!(payload.image_path, r"C:\Windows\System32\cmd.exe");
        assert_eq!(payload.user_sid.as_deref(), Some("S-1-5-18"));
        assert_eq!(payload.user_name.as_deref(), Some("NT AUTHORITY\\SYSTEM"));
        assert!(!payload.completeness.contains(&fields::IMAGE_PATH.to_string()));
        assert!(!payload.completeness.contains(&fields::USER_SID.to_string()));
        assert!(!payload.completeness.contains(&fields::PARENT_PID.to_string()));
        // 会话 ID 由缓存补齐后不再标记缺失。
        assert!(!payload.completeness.contains(&fields::SESSION_ID.to_string()));
    }

    #[test]
    fn unknown_path_is_empty_string_with_explicit_marker() {
        let normalizer = ProcessEventNormalizer::new(DeviceId::new());
        let at = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
        let mut event = resolved(ProcessEventKind::Start, 777, at, true);
        event.raw.image_path = None;
        event.raw.image_name = Some("mystery.exe".into());
        event.raw.missing = vec![fields::IMAGE_PATH];
        event.live = None;

        let built = normalizer.build(&event).unwrap();
        let payload: ProcessPayload = serde_json::from_value(built.payload).unwrap();
        assert_eq!(payload.image_path, "");
        assert_eq!(payload.process_name.as_deref(), Some("mystery.exe"));
        assert!(payload.completeness.contains(&fields::IMAGE_PATH.to_string()));
        assert!(built.parent_instance_id.is_none());
        assert!(built.correlation_id.is_none());
    }

    #[test]
    fn mismatched_kind_is_rejected() {
        let normalizer = ProcessEventNormalizer::new(DeviceId::new());
        let at = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
        let mut event = resolved(ProcessEventKind::Start, 1, at, true);
        event.kind = ProcessEventKind::Exit;
        assert!(normalizer.build(&event).is_err());
    }
}
