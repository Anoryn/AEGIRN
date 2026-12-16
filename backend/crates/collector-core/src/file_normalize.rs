//! 文件事件标准化：`ResolvedFileEvent` → `UnifiedEvent`（阶段 3 / M2-C）。
//!
//! 设计要点（与 M1 保持一致，避免两套语义）：
//! - **复用** 既有 `aegirn_event_model::FilePayload`，只填充 M2 追加的可选字段；
//! - 事件 ID 由「设备 + 来源 + 操作 + PID + 事件时间 + 文件对象/路径」确定性派生，
//!   重复投递与 WAL 重放得到同一 `event_id`，由数据库 `INSERT IGNORE` 幂等吸收；
//! - 时间截断到微秒，与 `DATETIME(6)` 和查询接口校验一致；
//! - 路径无法确定时写入空串并标记 `path`，**绝不写入推测路径**；
//! - 进程实例关联失败时保留事件并标记 `process_instance`，不丢弃、不伪造；
//! - `size` / `file_attributes` 是本数据源**结构性不可得**的字段，始终进入 `completeness`。

use chrono::{DateTime, Utc};
use aegirn_app_common::{CorrelationId, DeviceId, InstanceId, AEGIRNError, AEGIRNResult};
use aegirn_event_model::{
    EventType, FileCollectorMetadata, FilePayload, Severity, UnifiedEvent,
};
use uuid::Uuid;

use crate::file_event::{
    file_fields, FileEventKind, RawFileEvent, ETW_FILE_PROVIDER, ETW_FILE_SOURCE,
};
use crate::file_resolver::PathSource;

/// 事件 ID 的固定命名空间。与进程事件命名空间不同，避免两类事件碰撞。
const FILE_EVENT_NAMESPACE: Uuid = Uuid::from_u128(0x3d71_9c58_2a44_4f0b_b6e2_5a17_8c93_0d64);

/// 进程实例关联结果。写入 `FileCollectorMetadata.process_attribution`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessAttribution {
    /// 命中采集器当前追踪的存活实例（最可信）。
    Live {
        instance_id: InstanceId,
        correlation: CorrelationId,
    },
    /// 命中近期退出实例：事件时间与退出时间相近，归因可信但弱于存活实例。
    RecentExit {
        instance_id: InstanceId,
        correlation: CorrelationId,
    },
    /// 未找到对应实例：保留事件并标记缺失。
    Unmatched,
    /// 事件时间早于实例创建时间：PID 已被复用，拒绝关联。
    Mismatch,
}

impl ProcessAttribution {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Live { .. } => "live_instance",
            Self::RecentExit { .. } => "recent_exit",
            Self::Unmatched => "unmatched",
            Self::Mismatch => "mismatch",
        }
    }

    pub fn instance_id(&self) -> Option<InstanceId> {
        match self {
            Self::Live { instance_id, .. } | Self::RecentExit { instance_id, .. } => {
                Some(*instance_id)
            }
            _ => None,
        }
    }

    pub fn correlation(&self) -> Option<CorrelationId> {
        match self {
            Self::Live { correlation, .. } | Self::RecentExit { correlation, .. } => {
                Some(*correlation)
            }
            _ => None,
        }
    }

    pub fn is_matched(&self) -> bool {
        matches!(self, Self::Live { .. } | Self::RecentExit { .. })
    }
}

/// 已完成路径与进程关联、等待标准化的文件事件。
#[derive(Debug, Clone)]
pub struct ResolvedFileEvent {
    pub kind: FileEventKind,
    /// 标准化路径（已包含关联结果）。
    pub path: Option<String>,
    /// 重命名前标准化路径。
    pub old_path: Option<String>,
    /// 路径来源；事件自带路径时为 `Some(Event)`。
    pub path_source: Option<PathSource>,
    pub open_summary: Option<aegirn_event_model::payloads::FileOpenSummary>,
    pub process: ProcessAttribution,
    pub raw: RawFileEvent,
}

impl ResolvedFileEvent {
    /// 路径来源文本：有路径但无来源（事件自带）时返回 `event`。
    pub fn path_source_name(&self) -> Option<&'static str> {
        match (&self.path_source, &self.raw.raw_path) {
            (Some(source), _) => Some(source.as_str()),
            (None, Some(_)) => Some("event"),
            (None, None) => self.path.as_ref().map(|_| "event"),
        }
    }
}

/// 文件事件标准化器。无内部可变状态，可在线程间共享。
#[derive(Debug, Clone)]
pub struct FileEventNormalizer {
    device_id: DeviceId,
    source: &'static str,
}

impl FileEventNormalizer {
    pub fn new(device_id: DeviceId) -> Self {
        Self {
            device_id,
            source: ETW_FILE_SOURCE,
        }
    }

    /// 生成告警事件所用的设备标识（与文件事件保持一致）。
    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// 稳定事件 ID。输入相同必然得到相同 UUID。
    pub fn event_id(
        device_id: DeviceId,
        kind: FileEventKind,
        pid: u32,
        event_time: DateTime<Utc>,
        object_id: Option<&str>,
        path: Option<&str>,
    ) -> Uuid {
        let name = format!(
            "aegirn/file-event/{}/{}/{}/{}/{}/{}",
            device_id,
            kind.as_str(),
            pid,
            event_time.timestamp_micros(),
            object_id.unwrap_or("-"),
            path.unwrap_or("-")
        );
        Uuid::new_v5(&FILE_EVENT_NAMESPACE, name.as_bytes())
    }

    /// 构造统一事件。
    pub fn build(&self, resolved: &ResolvedFileEvent) -> AEGIRNResult<UnifiedEvent> {
        if resolved.raw.kind != resolved.kind {
            return Err(AEGIRNError::InvalidInput(
                "resolved file event kind does not match its raw event".to_string(),
            ));
        }
        let event_time = RawFileEvent::truncate_to_micros(resolved.raw.event_time());
        let object_id = resolved.raw.object_id();
        let payload = self.payload(resolved, object_id.as_deref());
        let event_id = Self::event_id(
            self.device_id,
            resolved.kind,
            resolved.raw.pid,
            event_time,
            object_id.as_deref(),
            resolved.path.as_deref(),
        );

        let mut event = UnifiedEvent::new(
            self.device_id,
            EventType::File,
            event_time,
            self.source,
            Severity::Info,
            serde_json::to_value(&payload).map_err(|error| {
                AEGIRNError::Internal(format!("file payload serialization failed: {error}"))
            })?,
        );
        event.event_id = event_id;
        event.process_instance_id = resolved.process.instance_id();
        event.correlation_id = resolved.process.correlation();
        Ok(event)
    }

    fn payload(&self, resolved: &ResolvedFileEvent, object_id: Option<&str>) -> FilePayload {
        let raw = &resolved.raw;
        // 解码期标记的缺失字段可能在分发期被文件对象关联补全（Read/Write/Close 自身
        // 不带路径）。已被补全的字段不得再声称缺失，否则完整性标记失真。
        let mut missing: Vec<&'static str> = raw
            .missing
            .iter()
            .copied()
            .filter(|field| match *field {
                file_fields::PATH => resolved.path.is_none(),
                file_fields::RAW_PATH => raw.raw_path.is_none(),
                file_fields::OBJECT_ID => raw.file_object.is_none(),
                _ => true,
            })
            .collect();
        if resolved.path.is_none() {
            push(&mut missing, file_fields::PATH);
        }
        if raw.raw_path.is_none() {
            push(&mut missing, file_fields::RAW_PATH);
        }
        if resolved.kind.is_rename() && resolved.old_path.is_none() {
            push(&mut missing, file_fields::OLD_PATH);
        }
        if raw.file_object.is_none() {
            push(&mut missing, file_fields::OBJECT_ID);
        }
        if !resolved.process.is_matched() {
            push(&mut missing, file_fields::PROCESS_INSTANCE);
        }
        // 结构性缺失：该数据源不提供文件大小与真实属性位，必须显式声明。
        push(&mut missing, file_fields::FILE_SIZE);
        push(&mut missing, file_fields::FILE_ATTRIBUTES);

        let mut completeness: Vec<String> = missing.iter().map(|field| field.to_string()).collect();
        completeness.sort();
        completeness.dedup();

        FilePayload {
            operation: resolved.kind.operation(),
            open_summary: resolved.open_summary,
            path: resolved.path.clone().unwrap_or_default(),
            raw_path: raw.raw_path.clone(),
            old_path: resolved.old_path.clone(),
            old_raw_path: raw.raw_old_path.clone(),
            object_id: object_id.map(|value| value.to_string()),
            sha256: None,
            // ETW 的 IOSize 是本次 I/O 传输长度，不是文件大小；不冒充 size。
            size: None,
            // 本模块不做签名校验：0 表示"未校验"。
            signature_status: 0,
            risk_tags: Vec::new(),
            completeness,
            collector: Some(FileCollectorMetadata {
                provider: ETW_FILE_PROVIDER.to_string(),
                provider_event_id: raw.provider_event_id,
                provider_event_version: raw.provider_event_version,
                recorded_at: RawFileEvent::truncate_to_micros(raw.recorded_at),
                file_object: raw.file_object.map(crate::file_event::hex_id),
                file_key: raw.file_key.map(crate::file_event::hex_id),
                path_source: resolved.path_source_name().map(|value| value.to_string()),
                process_attribution: resolved.process.as_str().to_string(),
                create_attributes: raw.create_attributes,
            }),
        }
    }
}

fn push(list: &mut Vec<&'static str>, field: &'static str) {
    if !list.contains(&field) {
        list.push(field);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use aegirn_event_model::{FileOperation, FilePayload};

    fn raw(kind: FileEventKind, with_path: bool) -> RawFileEvent {
        RawFileEvent {
            kind,
            recorded_at: RawFileEvent::truncate_to_micros(
                Utc.with_ymd_and_hms(2026, 12, 11, 10, 0, 0).unwrap(),
            ),
            pid: 4242,
            tid: Some(4243),
            file_object: Some(0xffff_ab84_62d9_ad90),
            file_key: Some(0xffff_8201_d4b5_88d0),
            raw_path: with_path.then(|| r"\Device\HarddiskVolume3\Temp\a.txt".to_string()),
            raw_old_path: None,
            path: with_path.then(|| r"C:\Temp\a.txt".to_string()),
            old_path: None,
            io_size: Some(9),
            create_attributes: None,
            provider_event_id: 12,
            provider_event_version: 1,
            missing: Vec::new(),
        }
    }

    fn instance() -> (InstanceId, CorrelationId) {
        (InstanceId::new(), CorrelationId::new())
    }

    fn resolved(kind: FileEventKind, with_path: bool) -> ResolvedFileEvent {
        let (instance_id, correlation) = instance();
        ResolvedFileEvent {
            kind,
            path: with_path.then(|| r"C:\Temp\a.txt".to_string()),
            old_path: None,
            path_source: None,
            open_summary: None,
            process: ProcessAttribution::Live {
                instance_id,
                correlation,
            },
            raw: raw(kind, with_path),
        }
    }

    #[test]
    fn write_event_maps_to_file_payload_and_associates_the_process() {
        let device = DeviceId::new();
        let normalizer = FileEventNormalizer::new(device);
        let event = resolved(FileEventKind::Write, true);
        let built = normalizer.build(&event).unwrap();

        assert_eq!(built.event_type, EventType::File);
        assert_eq!(built.source, ETW_FILE_SOURCE);
        assert_eq!(built.device_id, device);
        assert_eq!(built.process_instance_id, event.process.instance_id());
        assert_eq!(built.correlation_id, event.process.correlation());

        let payload: FilePayload = serde_json::from_value(built.payload.clone()).unwrap();
        assert_eq!(payload.operation, FileOperation::Write);
        assert_eq!(payload.path, r"C:\Temp\a.txt");
        assert_eq!(payload.object_id.as_deref(), Some("0xffffab8462d9ad90"));
        // 大小/属性为该数据源结构性缺失，必须显式声明，且 size 不得被 IOSize 填充。
        assert!(payload.size.is_none());
        assert!(payload.completeness.contains(&"size".to_string()));
        assert!(payload.completeness.contains(&"file_attributes".to_string()));
        assert!(!payload.completeness.contains(&"path".to_string()));

        let collector = payload.collector.unwrap();
        assert_eq!(collector.provider, ETW_FILE_PROVIDER);
        assert_eq!(collector.provider_event_id, 12);
        assert_eq!(collector.process_attribution, "live_instance");
        assert_eq!(collector.path_source.as_deref(), Some("event"));
    }

    #[test]
    fn missing_path_produces_empty_string_and_explicit_marker() {
        let normalizer = FileEventNormalizer::new(DeviceId::new());
        let built = normalizer.build(&resolved(FileEventKind::Read, false)).unwrap();
        let payload: FilePayload = serde_json::from_value(built.payload).unwrap();
        assert_eq!(payload.path, "");
        assert!(payload.completeness.contains(&"path".to_string()));
        assert!(payload.completeness.contains(&"raw_path".to_string()));
        // 文件对象标识仍在，可以据此追溯。
        assert!(payload.object_id.is_some());
    }

    #[test]
    fn associated_path_clears_the_decode_time_missing_marker() {
        // Read/Write 自身不带路径，解码期会标记 path 缺失；分发期由文件对象关联补全后，
        // 完整性标记不得再声称 path 缺失（raw_path 仍确实缺失，必须保留）。
        let normalizer = FileEventNormalizer::new(DeviceId::new());
        let mut event = resolved(FileEventKind::Read, false);
        event.path = Some(r"C:\Temp\a.txt".to_string());
        event.raw.missing = vec![file_fields::PATH, file_fields::RAW_PATH];
        event.raw.provider_event_id = 15;
        let built = normalizer.build(&event).unwrap();
        let payload: FilePayload = serde_json::from_value(built.payload).unwrap();
        assert_eq!(payload.path, r"C:\Temp\a.txt");
        assert!(
            !payload.completeness.contains(&"path".to_string()),
            "路径已由关联补全: {:?}",
            payload.completeness
        );
        assert!(payload.completeness.contains(&"raw_path".to_string()));
    }

    #[test]
    fn rename_without_old_path_is_marked_not_invented() {
        let normalizer = FileEventNormalizer::new(DeviceId::new());
        let mut event = resolved(FileEventKind::Rename, true);
        event.raw.provider_event_id = 27;
        let built = normalizer.build(&event).unwrap();
        let payload: FilePayload = serde_json::from_value(built.payload).unwrap();
        assert_eq!(payload.operation, FileOperation::Rename);
        assert!(payload.old_path.is_none());
        assert!(payload.completeness.contains(&"old_path".to_string()));
    }

    #[test]
    fn rename_with_old_path_exposes_both_paths() {
        let normalizer = FileEventNormalizer::new(DeviceId::new());
        let mut event = resolved(FileEventKind::Rename, true);
        event.old_path = Some(r"C:\Temp\old.txt".to_string());
        event.raw.raw_old_path = Some(r"\Device\HarddiskVolume3\Temp\old.txt".to_string());
        let built = normalizer.build(&event).unwrap();
        let payload: FilePayload = serde_json::from_value(built.payload).unwrap();
        assert_eq!(payload.old_path.as_deref(), Some(r"C:\Temp\old.txt"));
        assert_eq!(
            payload.old_raw_path.as_deref(),
            Some(r"\Device\HarddiskVolume3\Temp\old.txt")
        );
        assert!(!payload.completeness.contains(&"old_path".to_string()));
    }

    #[test]
    fn unmatched_process_keeps_the_event_and_marks_the_gap() {
        let normalizer = FileEventNormalizer::new(DeviceId::new());
        let mut event = resolved(FileEventKind::Create, true);
        event.process = ProcessAttribution::Mismatch;
        let built = normalizer.build(&event).unwrap();
        assert!(built.process_instance_id.is_none());
        assert!(built.correlation_id.is_none());
        let payload: FilePayload = serde_json::from_value(built.payload).unwrap();
        assert!(payload.completeness.contains(&"process_instance".to_string()));
        assert_eq!(
            payload.collector.unwrap().process_attribution,
            "mismatch".to_string()
        );
    }

    #[test]
    fn recent_exit_attribution_is_labelled_distinctly() {
        let normalizer = FileEventNormalizer::new(DeviceId::new());
        let (instance_id, correlation) = instance();
        let mut event = resolved(FileEventKind::Read, true);
        event.process = ProcessAttribution::RecentExit {
            instance_id,
            correlation,
        };
        let built = normalizer.build(&event).unwrap();
        assert_eq!(built.process_instance_id, Some(instance_id));
        let payload: FilePayload = serde_json::from_value(built.payload).unwrap();
        assert_eq!(
            payload.collector.unwrap().process_attribution,
            "recent_exit"
        );
    }

    #[test]
    fn event_id_is_stable_for_repeated_delivery() {
        let normalizer = FileEventNormalizer::new(DeviceId::new());
        let first = normalizer.build(&resolved(FileEventKind::Write, true)).unwrap();
        let second = normalizer.build(&resolved(FileEventKind::Write, true)).unwrap();
        assert_eq!(first.event_id, second.event_id, "重复投递必须得到同一事件 ID");

        let mut other_kind = resolved(FileEventKind::Read, true);
        other_kind.raw.kind = FileEventKind::Read;
        let third = normalizer.build(&other_kind).unwrap();
        assert_ne!(first.event_id, third.event_id, "不同操作必须是不同事件");

        let mut other_path = resolved(FileEventKind::Write, true);
        other_path.path = Some(r"C:\Temp\b.txt".to_string());
        let fourth = normalizer.build(&other_path).unwrap();
        assert_ne!(first.event_id, fourth.event_id, "不同路径必须是不同事件");
    }

    #[test]
    fn kind_mismatch_is_rejected() {
        let normalizer = FileEventNormalizer::new(DeviceId::new());
        let mut event = resolved(FileEventKind::Write, true);
        event.kind = FileEventKind::Read;
        assert!(normalizer.build(&event).is_err());
    }

    #[test]
    fn path_source_reports_association_channel() {
        let mut event = resolved(FileEventKind::Read, true);
        event.path_source = Some(PathSource::FileObject);
        assert_eq!(event.path_source_name(), Some("file_object"));
        let mut inherited = resolved(FileEventKind::Create, true);
        inherited.path_source = None;
        assert_eq!(inherited.path_source_name(), Some("event"));
        let mut unknown = resolved(FileEventKind::Read, false);
        unknown.raw.raw_path = None;
        assert_eq!(unknown.path_source_name(), None);
    }
}
