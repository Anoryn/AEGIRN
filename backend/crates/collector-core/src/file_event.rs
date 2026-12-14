//! 原始文件事件模型（平台无关，阶段 3 / M2-B）。
//!
//! 这一层只描述"从 ETW 采集到的原始事实"：操作类型、时间、进程/线程、文件对象标识、
//! 提供程序原始路径。**不做任何补全或推断**：路径缺失即缺失，不以拼接、猜测或读取文件
//! 内容的方式"补齐"。
//!
//! 实测依据（Windows 11 26100，`Microsoft-Windows-Kernel-File`）：
//!
//! | 事件 ID | 任务 | 携带路径 | 携带 FileObject | 携带 FileKey |
//! | --- | --- | --- | --- | --- |
//! | 10 | NameCreate | `FileName` | 否 | 是 |
//! | 11 | NameDelete | `FileName` | 否 | 是 |
//! | 12 | Create | `FileName` | 是 | 否 |
//! | 30 | CreateNewFile | `FileName` | 是 | 否 |
//! | 13 | Cleanup | 否 | 是 | 是 |
//! | 14 | Close | 否 | 是 | 是 |
//! | 15 | Read | 否 | 是 | 是 |
//! | 16 | Write | 否 | 是 | 是 |
//! | 26 | DeletePath | `FilePath` | 是 | 是 |
//! | 27 | RenamePath | `FilePath`（新路径） | 是 | 是 |
//!
//! 结论：`Read`/`Write`/`Close` 不含路径，必须通过 `FileObject` / `FileKey` 关联到
//! 先前的 `Create`（或 `NameCreate`）事件才能得到路径；关联失败时保留文件对象标识并
//! 显式标记 `path` 缺失。

use crate::event::file_name_of;
use chrono::{DateTime, Datelike, Utc};
use aegirn_event_model::FileOperation;

/// 文件事件缺失字段的稳定标识。写入 `FilePayload.completeness`。
pub mod file_fields {
    /// 标准化路径缺失。
    pub const PATH: &str = "path";
    /// 提供程序原始路径缺失。
    pub const RAW_PATH: &str = "raw_path";
    /// 重命名前路径缺失。
    pub const OLD_PATH: &str = "old_path";
    /// 文件对象标识缺失。
    pub const OBJECT_ID: &str = "object_id";
    /// 文件大小：ETW 文件事件不提供（`IOSize` 是 I/O 传输长度，不是文件大小）。
    pub const FILE_SIZE: &str = "size";
    /// 文件属性：ETW 文件事件不提供真实属性位。
    pub const FILE_ATTRIBUTES: &str = "file_attributes";
    /// 进程实例关联缺失或不可信。
    pub const PROCESS_INSTANCE: &str = "process_instance";
}

/// 采集器为文件事件标注的固定来源。写入 `UnifiedEvent.source`（≤ 64 字节）。
pub const ETW_FILE_SOURCE: &str = "etw.kernel_file";
/// 提供程序名称，用于诊断与审计（不写入事件字段）。
pub const ETW_FILE_PROVIDER: &str = "Microsoft-Windows-Kernel-File";

/// 文件事件动作。与 `aegirn_event_model::FileOperation` 的映射在 [`FileEventKind::operation`]。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileEventKind {
    /// 创建新文件（ETW `CreateNewFile`，事件 ID 30）。
    Create,
    /// 打开已存在的对象（ETW `Create`，事件 ID 12）。
    ///
    /// 该事件不携带"处置方式"（`FILE_OPEN` / `FILE_OVERWRITE_IF` 等），
    /// 因此不得声称是创建还是打开；本采集器按"打开"记录，并在文档中说明。
    Open,
    Read,
    Write,
    Rename,
    Delete,
    Close,
}

impl FileEventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Open => "open",
            Self::Read => "read",
            Self::Write => "write",
            Self::Rename => "rename",
            Self::Delete => "delete",
            Self::Close => "close",
        }
    }

    /// 映射到统一载荷的操作枚举。映射是固定的，不做猜测。
    pub fn operation(&self) -> FileOperation {
        match self {
            Self::Create => FileOperation::Create,
            Self::Open => FileOperation::Open,
            Self::Read => FileOperation::Read,
            Self::Write => FileOperation::Write,
            Self::Rename => FileOperation::Rename,
            Self::Delete => FileOperation::Delete,
            Self::Close => FileOperation::Close,
        }
    }

    pub fn is_rename(&self) -> bool {
        matches!(self, Self::Rename)
    }

    /// 是否属于高频 I/O 事件（需要显式开启）。
    pub fn is_io(&self) -> bool {
        matches!(self, Self::Read | Self::Write)
    }
}

/// 从 ETW 解码得到的原始文件事件。
#[derive(Debug, Clone)]
pub struct RawFileEvent {
    pub kind: FileEventKind,
    /// 事件记录时间（UTC，微秒精度）。
    pub recorded_at: DateTime<Utc>,
    /// 发起 I/O 的进程 ID（ETW 事件头 `ProcessId`）。
    ///
    /// 注意：文件 I/O 可能被记到系统进程（PID 4）名下（缓存回写、延迟写），
    /// 此时进程归属反映的是"内核代为执行"，不是原始调用者。采集器如实记录该 PID。
    pub pid: u32,
    /// 发起 I/O 的线程 ID。
    pub tid: Option<u32>,
    /// 内核文件对象指针。同一句柄的读/写/关闭共享该值。
    pub file_object: Option<u64>,
    /// 内核文件键（FCB 指针）。跨句柄标识同一文件对象。
    pub file_key: Option<u64>,
    /// 提供程序给出的原始路径（通常是 `\Device\HarddiskVolumeN\...`）。
    pub raw_path: Option<String>,
    /// 重命名前的原始路径（仅重命名事件，来自关联结果）。
    pub raw_old_path: Option<String>,
    /// 标准化后的 Win32 路径。无法可靠确定时为 `None`。
    pub path: Option<String>,
    /// 重命名前的标准化路径（仅重命名事件）。无法确定时为 `None` 并标记 `old_path`。
    pub old_path: Option<String>,
    /// 本次 I/O 传输长度（Read/Write 事件有意义）。**不是文件大小**。
    pub io_size: Option<u64>,
    /// 创建事件请求的属性位（`CreateAttributes`），仅作取证原值。
    pub create_attributes: Option<u32>,
    /// 提供程序事件 ID 与版本，用于诊断与解码兼容性判定。
    pub provider_event_id: u16,
    pub provider_event_version: u8,
    /// 采集时即可判定的字段缺失标记。
    pub missing: Vec<&'static str>,
}

impl RawFileEvent {
    /// 截断到微秒，保证与 `DATETIME(6)` 和查询接口的时间校验一致。
    pub fn truncate_to_micros(time: DateTime<Utc>) -> DateTime<Utc> {
        let nanos = time.timestamp_subsec_nanos() / 1_000 * 1_000;
        DateTime::from_timestamp(time.timestamp(), nanos).unwrap_or(time)
    }

    /// 事件时间：ETW 记录时间（文件事件无独立的载荷时间戳）。
    pub fn event_time(&self) -> DateTime<Utc> {
        self.recorded_at
    }

    /// 文件对象标识的十六进制文本（64 位指针超出 JSON 安全整数范围，必须用字符串）。
    pub fn object_id(&self) -> Option<String> {
        self.file_object.map(hex_id)
    }

    /// 文件名（路径最后一段）。路径缺失时返回 `None`，不构造伪值。
    pub fn file_name(&self) -> Option<String> {
        self.path.as_deref().and_then(file_name_of)
    }

    /// 校验事件可用性。返回 `Err` 表示事件无法安全标准化，调用方必须记录并丢弃。
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.pid == 0 {
            return Err("pid must be non-zero");
        }
        if self.pid == u32::MAX {
            return Err("pid is the reserved idle pid");
        }
        if !(1000..=9999).contains(&self.recorded_at.year()) {
            return Err("recorded_at is out of the supported range");
        }
        Ok(())
    }

    /// 记录缺失字段（去重）。
    pub fn mark_missing(&mut self, field: &'static str) {
        if !self.missing.contains(&field) {
            self.missing.push(field);
        }
    }
}

/// 64 位内核指针 → 十六进制文本（补零到固定宽度，便于按值检索与比较）。
pub fn hex_id(value: u64) -> String {
    format!("0x{value:016x}")
}

/// 采集线程投递到分发任务的信号。
///
/// 之所以区分两类：`NameCreate`/`NameDelete`（事件 ID 10/11）只是名称表变化，
/// 若当作业务事件发布，会与 `RenamePath`/`DeletePath` 重复记账；但它们携带
/// `FileKey + 路径`，是文件键关联的唯一来源。因此只用于更新关联缓存，不生成事件。
#[derive(Debug, Clone)]
pub enum FileSignal {
    /// 可发布的文件事件。
    Event(RawFileEvent),
    /// 仅用于路径关联的观测（不生成事件）。
    NameObserved {
        file_object: Option<u64>,
        file_key: Option<u64>,
        /// 已标准化的路径（无法标准化时该信号不会被投递）。
        path: String,
        at: DateTime<Utc>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(kind: FileEventKind) -> RawFileEvent {
        RawFileEvent {
            kind,
            recorded_at: RawFileEvent::truncate_to_micros(Utc::now()),
            pid: 4242,
            tid: Some(4243),
            file_object: Some(0xffff_ab84_62d9_ad90),
            file_key: Some(0xffff_8201_d4b5_88d0),
            raw_path: Some(r"\Device\HarddiskVolume3\Temp\a.txt".into()),
            raw_old_path: None,
            path: Some(r"C:\Temp\a.txt".into()),
            old_path: None,
            io_size: Some(9),
            create_attributes: None,
            provider_event_id: 12,
            provider_event_version: 1,
            missing: Vec::new(),
        }
    }

    #[test]
    fn kinds_map_to_stable_operations() {
        assert_eq!(FileEventKind::Create.operation().as_str(), "create");
        assert_eq!(FileEventKind::Open.operation().as_str(), "open");
        assert_eq!(FileEventKind::Read.operation().as_str(), "read");
        assert_eq!(FileEventKind::Write.operation().as_str(), "write");
        assert_eq!(FileEventKind::Rename.operation().as_str(), "rename");
        assert_eq!(FileEventKind::Delete.operation().as_str(), "delete");
        assert_eq!(FileEventKind::Close.operation().as_str(), "close");
        for kind in [
            FileEventKind::Create,
            FileEventKind::Open,
            FileEventKind::Rename,
            FileEventKind::Delete,
            FileEventKind::Close,
        ] {
            assert!(!kind.is_io(), "只有 Read/Write 属于高频 I/O");
        }
        assert!(FileEventKind::Read.is_io() && FileEventKind::Write.is_io());
    }

    #[test]
    fn object_ids_are_fixed_width_hex_strings() {
        assert_eq!(hex_id(0), "0x0000000000000000");
        assert_eq!(hex_id(0xffff_ab84_62d9_ad90), "0xffffab8462d9ad90");
        let event = sample(FileEventKind::Read);
        assert_eq!(event.object_id().as_deref(), Some("0xffffab8462d9ad90"));
    }

    #[test]
    fn validation_rejects_unusable_pid_and_time() {
        let mut event = sample(FileEventKind::Read);
        event.pid = 0;
        assert!(event.validate().is_err());
        event.pid = u32::MAX;
        assert!(event.validate().is_err());
        event.pid = 4;
        // 公元 702 年：超出支持范围，必须拒绝。
        event.recorded_at = DateTime::from_timestamp(-40_000_000_000, 0).unwrap();
        assert!(event.validate().is_err());
    }

    #[test]
    fn missing_markers_are_deduplicated() {
        let mut event = sample(FileEventKind::Write);
        event.mark_missing(file_fields::PATH);
        event.mark_missing(file_fields::PATH);
        assert_eq!(event.missing, vec![file_fields::PATH]);
    }

    #[test]
    fn file_name_is_never_fabricated() {
        let mut event = sample(FileEventKind::Read);
        assert_eq!(event.file_name().as_deref(), Some("a.txt"));
        event.path = None;
        assert_eq!(event.file_name(), None);
    }

    #[test]
    fn micros_truncation_matches_database_precision() {
        let time = DateTime::from_timestamp(1_700_000_000, 123_456_789).unwrap();
        let truncated = RawFileEvent::truncate_to_micros(time);
        assert_eq!(truncated.timestamp_subsec_nanos(), 123_456_000);
        assert_eq!(truncated.timestamp(), time.timestamp());
    }
}
