//! `Microsoft-Windows-Kernel-File` 事件解码（阶段 3 / M2-B）。
//!
//! 只做三件事：按事件 ID 判定操作类型、用 TDH 按属性名取值、把结果投递到文件桥接队列。
//! 任何字段取不到都只记缺失标记，不补全、不读取文件内容。
//!
//! 事件 ID ↔ 操作类型的映射来自本机实测（见 `docs/phase3/m2/architecture-audit.md` §3.3），
//! 未列出的 ID 一律忽略（例如 `OperationEnd`，每次 I/O 一条且不含路径）。

use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use tracing::{error, info};
use aegirn_collector_core::{
    file_fields, BridgeOffer, FileCollectorMetrics, FileEventBridge, FileEventKind, FileSignal,
    RawFileEvent,
};

use windows_sys::core::GUID;
use windows_sys::Win32::System::Diagnostics::Etw::EVENT_RECORD;

use crate::constants::{
    EVENT_FILE_CLEANUP, EVENT_FILE_CLOSE, EVENT_FILE_CREATE, EVENT_FILE_CREATE_NEW_FILE,
    EVENT_FILE_DELETE_PATH, EVENT_FILE_NAME_CREATE, EVENT_FILE_NAME_DELETE, EVENT_FILE_READ,
    EVENT_FILE_RENAME_PATH, EVENT_FILE_WRITE, KERNEL_FILE_PROVIDER,
};
use crate::etw::RecordSink;
use crate::{paths, tdh, time};

/// 事件分类结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Decoded {
    /// 仅用于路径关联，不生成事件。
    NameOnly,
    /// 可发布事件。
    Event(FileEventKind),
}

/// 事件 ID → 分类。未列出的 ID 返回 `None`（忽略）。
///
/// `EVENT_FILE_CLOSE`（14）刻意返回 `None`：Close 是高频句柄关闭信号，
/// 实测占 File 事件总量 90% 以上，且对安全分析无独立价值。
/// 即使 ETW 关键字掩码重新包含 `FILE_KEYWORD_FILEIO`(0x20)，此处仍会拦截。
pub(crate) fn classify(event_id: u16) -> Option<Decoded> {
    match event_id {
        EVENT_FILE_NAME_CREATE | EVENT_FILE_NAME_DELETE => Some(Decoded::NameOnly),
        EVENT_FILE_CREATE => Some(Decoded::Event(FileEventKind::Open)),
        EVENT_FILE_CREATE_NEW_FILE => Some(Decoded::Event(FileEventKind::Create)),
        EVENT_FILE_READ => Some(Decoded::Event(FileEventKind::Read)),
        EVENT_FILE_WRITE => Some(Decoded::Event(FileEventKind::Write)),
        EVENT_FILE_RENAME_PATH => Some(Decoded::Event(FileEventKind::Rename)),
        EVENT_FILE_DELETE_PATH => Some(Decoded::Event(FileEventKind::Delete)),
        // Close(14) / Cleanup(13)：高频句柄生命周期信号，不生成业务事件。
        EVENT_FILE_CLOSE | EVENT_FILE_CLEANUP => None,
        _ => None,
    }
}

/// 该事件是否自带路径（决定是否需要后续关联）。仅用于分类自检。
#[cfg(test)]
pub(crate) fn carries_path(event_id: u16) -> bool {
    matches!(
        event_id,
        EVENT_FILE_NAME_CREATE
            | EVENT_FILE_NAME_DELETE
            | EVENT_FILE_CREATE
            | EVENT_FILE_CREATE_NEW_FILE
            | EVENT_FILE_DELETE_PATH
            | EVENT_FILE_RENAME_PATH
    )
}

/// 文件事件回调上下文。由会话持有 `Arc`，回调通过 `EVENT_RECORD.UserContext` 取回。
pub struct FileCallbackContext {
    pub metrics: Arc<FileCollectorMetrics>,
    pub bridge: FileEventBridge,
    /// 是否采集高频 `Read`/`Write`。为 `false` 时在解码入口直接跳过（见 [`is_suppressed`]）。
    pub include_read_write: bool,
    /// 已记录过属性表的事件 ID 位掩码（诊断每个事件 ID 一次，避免刷日志）。
    schema_seen: AtomicU64,
}

impl FileCallbackContext {
    pub fn new(
        metrics: Arc<FileCollectorMetrics>,
        bridge: FileEventBridge,
        include_read_write: bool,
    ) -> Self {
        Self {
            metrics,
            bridge,
            include_read_write,
            schema_seen: AtomicU64::new(0),
        }
    }
}

/// 高频 I/O 是否应按配置逐条跳过。
///
/// 关键字掩码**不能**可靠排除这两类事件：它们同时受 `FILEIO`（0x20）门控，
/// 而 `FILEIO` 还覆盖 `Cleanup`/`Close` 等必需事件。因此开关落在解码层。
///
/// `Write` **永不在此处跳过**：它是大文件外发与异常写入监控的输入，分发层会把
/// 同一 `(pid, path)` 的写入量在内存中聚合，仅在超过阈值时上报一条告警。
/// 只有 `Read` 受 `include_read_write` 控制，跳过数计入 `read_write_skipped`
/// （有意过滤，不计为丢失）。
pub(crate) fn is_suppressed(kind: FileEventKind, include_read_write: bool) -> bool {
    kind == FileEventKind::Read && !include_read_write
}

impl RecordSink for FileCallbackContext {
    fn on_event(&self, record: &EVENT_RECORD) {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            decode_record(record, self);
        }));
        if outcome.is_err() {
            // 单个异常事件只丢弃自己，绝不让 panic 越过 FFI 边界，也不退出采集器。
            error!("ETW file decode panicked; event dropped");
            FileCollectorMetrics::inc(&self.metrics.decode_failures);
        }
    }

    fn on_events_lost(&self, lost: u32) {
        self.metrics.observe_events_lost(lost);
    }
}

fn guid_matches(left: &GUID, right: &GUID) -> bool {
    left.data1 == right.data1
        && left.data2 == right.data2
        && left.data3 == right.data3
        && left.data4 == right.data4
}

/// 解码单条事件并投递到桥接队列。失败只计数，不中断采集。
unsafe fn decode_record(record: &EVENT_RECORD, context: &FileCallbackContext) {
    let provider = GUID::from_u128(KERNEL_FILE_PROVIDER);
    if !guid_matches(&record.EventHeader.ProviderId, &provider) {
        return;
    }
    let event_id = record.EventHeader.EventDescriptor.Id;
    let Some(decoded) = classify(event_id) else {
        return;
    };
    if let Decoded::Event(kind) = decoded {
        if is_suppressed(kind, context.include_read_write) {
            // 高频 Read/Write 按配置跳过：不进入队列，只计数（有意过滤，不是丢失）。
            FileCollectorMetrics::inc(&context.metrics.read_write_skipped);
            return;
        }
    }

    let Some(recorded_at) = time::filetime_to_utc(record.EventHeader.TimeStamp as u64)
        .map(RawFileEvent::truncate_to_micros)
    else {
        FileCollectorMetrics::inc(&context.metrics.decode_failures);
        return;
    };
    let Some(schema) = tdh::EventSchema::resolve(record) else {
        FileCollectorMetrics::inc(&context.metrics.decode_failures);
        return;
    };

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
            "ETW file event schema"
        );
    }

    // 进程 ID 取自事件头：这是内核记录的 I/O 发起进程。缓存回写可能记到系统进程名下，
    // 本采集器如实记录，不"纠正"为原始调用者。
    let pid = record.EventHeader.ProcessId;
    if pid == 0 {
        FileCollectorMetrics::inc(&context.metrics.decode_failures);
        return;
    }
    let tid = Some(record.EventHeader.ThreadId);

    let file_object = schema.first_u64(record, &["FileObject"]);
    let file_key = schema.first_u64(record, &["FileKey"]);
    let raw_path = schema.first_string(record, &["FileName", "FilePath"]);
    // 路径规范化：NT 设备路径 → Win32 盘符路径。失败即为缺失，不用原始值冒充。
    let path = raw_path.as_deref().and_then(paths::normalize_nt_path);

    if decoded == Decoded::NameOnly {
        // 名称表变化：只更新关联缓存，不发布事件（否则与 RenamePath/DeletePath 重复记账）。
        if let Some(observed) = path {
            match context.bridge.try_offer(FileSignal::NameObserved {
                file_object,
                file_key,
                path: observed,
                at: recorded_at,
            }) {
                BridgeOffer::Accepted => {}
                BridgeOffer::DroppedFull => {
                    FileCollectorMetrics::inc(&context.metrics.bridge_dropped)
                }
                BridgeOffer::Closed => {}
            }
        }
        return;
    }

    let kind = match decoded {
        Decoded::Event(kind) => kind,
        Decoded::NameOnly => return,
    };

    let mut missing: Vec<&'static str> = Vec::new();
    if path.is_none() {
        missing.push(file_fields::PATH);
    }
    if raw_path.is_none() {
        missing.push(file_fields::RAW_PATH);
    }
    if file_object.is_none() {
        missing.push(file_fields::OBJECT_ID);
    }

    let io_size = if kind.is_io() {
        schema.first_u64(record, &["IOSize"])
    } else {
        None
    };
    let create_attributes = if matches!(kind, FileEventKind::Create | FileEventKind::Open) {
        schema.first_u32(record, &["CreateAttributes"])
    } else {
        None
    };

    let raw = RawFileEvent {
        kind,
        recorded_at,
        pid,
        tid,
        file_object,
        file_key,
        raw_path,
        raw_old_path: None,
        path,
        old_path: None,
        io_size,
        create_attributes,
        provider_event_id: event_id,
        provider_event_version: record.EventHeader.EventDescriptor.Version,
        missing,
    };

    match context.bridge.try_offer(FileSignal::Event(raw)) {
        BridgeOffer::Accepted => FileCollectorMetrics::inc(&context.metrics.decoded),
        BridgeOffer::DroppedFull => FileCollectorMetrics::inc(&context.metrics.bridge_dropped),
        // 停止过程中关闭：不计入丢失，属于预期行为。
        BridgeOffer::Closed => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_event_ids_map_to_the_documented_operations() {
        assert_eq!(classify(10), Some(Decoded::NameOnly));
        assert_eq!(classify(11), Some(Decoded::NameOnly));
        assert_eq!(classify(12), Some(Decoded::Event(FileEventKind::Open)));
        assert_eq!(classify(30), Some(Decoded::Event(FileEventKind::Create)));
        assert_eq!(classify(15), Some(Decoded::Event(FileEventKind::Read)));
        assert_eq!(classify(16), Some(Decoded::Event(FileEventKind::Write)));
        assert_eq!(classify(27), Some(Decoded::Event(FileEventKind::Rename)));
        assert_eq!(classify(26), Some(Decoded::Event(FileEventKind::Delete)));
        // Close(14) / Cleanup(13)：高频句柄生命周期信号，刻意不生成业务事件。
        assert_eq!(classify(14), None);
        assert_eq!(classify(13), None);
    }

    #[test]
    fn high_volume_or_pathless_events_are_ignored() {
        // OperationEnd（24）、QueryInformation（22）、SetInformation（17）等不生成事件。
        for id in [17, 18, 19, 20, 21, 22, 23, 24, 25, 31, 32, 34, 0, 99] {
            assert_eq!(classify(id), None, "event {id} must not be published");
        }
    }

    #[test]
    fn path_carrying_events_are_exactly_the_documented_set() {
        for id in [10, 11, 12, 30, 26, 27] {
            assert!(carries_path(id), "event {id} carries a path");
        }
        for id in [13, 14, 15, 16] {
            assert!(!carries_path(id), "event {id} has no path");
        }
    }

    #[test]
    fn name_events_never_publish_business_events() {
        // 名称表变化若被发布，一次重命名会产生 3 条事件（实测 27 + 11 + 10）。
        for id in [10, 11] {
            assert_eq!(classify(id), Some(Decoded::NameOnly));
        }
    }

    #[test]
    fn read_write_suppression_follows_the_config_switch() {
        // 默认关闭：Read 在解码层被跳过；Write 必须保留以驱动大文件聚合监控。
        assert!(is_suppressed(FileEventKind::Read, false));
        assert!(!is_suppressed(FileEventKind::Write, false));
        assert!(!is_suppressed(FileEventKind::Read, true));
        assert!(!is_suppressed(FileEventKind::Write, true));
        // 其余事件类型不受开关影响。
        for kind in [
            FileEventKind::Create,
            FileEventKind::Open,
            FileEventKind::Rename,
            FileEventKind::Delete,
            FileEventKind::Close,
        ] {
            assert!(!is_suppressed(kind, false), "{kind:?} must never be suppressed");
            assert!(!is_suppressed(kind, true), "{kind:?} must never be suppressed");
        }
    }
}
