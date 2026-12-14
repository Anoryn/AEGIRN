//! 原始进程事件模型（平台无关）。
//!
//! 这一层只描述"从操作系统采集到的原始事实"，不做任何补全或推断。
//! 每个字段都保留 `Option`/空值语义，缺失即缺失，禁止用占位值伪装成真实数据。

use chrono::{DateTime, Datelike, Utc};

/// 缺失字段的稳定标识。写入 `ProcessPayload.completeness`，供查询端与审计识别。
pub mod fields {
    pub const PARENT_PID: &str = "parent_pid";
    pub const IMAGE_PATH: &str = "image_path";
    pub const PROCESS_NAME: &str = "process_name";
    pub const COMMAND_LINE: &str = "command_line";
    pub const USER_SID: &str = "user_sid";
    pub const USER_NAME: &str = "user_name";
    pub const SESSION_ID: &str = "session_id";
    pub const EXIT_STATUS: &str = "exit_status";
    pub const EXIT_TIME: &str = "exit_time";
    pub const CREATE_TIME: &str = "create_time";
    pub const PARENT_INSTANCE_ID: &str = "parent_instance_id";
    pub const INSTANCE_MATCH: &str = "instance_match";
}

/// 进程事件动作。序列化口径与 `aegirn_event_model::ProcessAction` 完全一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcessEventKind {
    Start,
    Exit,
}

impl ProcessEventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Exit => "exit",
        }
    }

    pub fn is_start(&self) -> bool {
        matches!(self, Self::Start)
    }

    pub fn is_exit(&self) -> bool {
        matches!(self, Self::Exit)
    }
}

/// 采集器为进程事件标注的固定来源。写入 `UnifiedEvent.source`（≤ 64 字节）。
pub const ETW_PROCESS_SOURCE: &str = "etw.kernel_process";
/// 提供程序名称，用于诊断与审计（不写入事件字段）。
pub const ETW_PROCESS_PROVIDER: &str = "Microsoft-Windows-Kernel-Process";

/// 从 ETW 解码得到的原始进程事件。
///
/// 时间语义：`recorded_at` 为事件记录时间（UTC），`process_create_time` 为载荷给出的
/// 进程创建时间（UTC）。两者都由采集层截断到微秒，与数据库 `DATETIME(6)` 对齐。
#[derive(Debug, Clone)]
pub struct RawProcessEvent {
    pub kind: ProcessEventKind,
    /// 事件记录时间（UTC，微秒精度）。
    pub recorded_at: DateTime<Utc>,
    pub pid: u32,
    pub parent_pid: Option<u32>,
    /// 提供程序给出的原始映像名（可能只是文件名，也可能是 NT 设备路径）。
    pub image_name: Option<String>,
    /// 解析后的 Win32 绝对路径。无法可靠解析时为 `None`（不构造伪路径）。
    pub image_path: Option<String>,
    pub command_line: Option<String>,
    /// 字符串化的用户 SID（例如 `S-1-5-18`）。
    pub user_sid: Option<String>,
    /// 解析后的账户名（例如 `NT AUTHORITY\SYSTEM`）；解析失败即为 `None`。
    pub user_name: Option<String>,
    pub session_id: Option<u32>,
    /// 退出码/退出状态（仅退出事件有意义）。
    pub exit_status: Option<i32>,
    /// 载荷给出的进程退出时间（UTC，微秒精度）。缺失时以记录时间代替。
    pub process_exit_time: Option<DateTime<Utc>>,
    /// 载荷给出的进程创建时间（UTC，微秒精度）。
    pub process_create_time: Option<DateTime<Utc>>,
    /// 提供程序事件 ID 与版本，用于诊断与解码兼容性判定。
    pub provider_event_id: u16,
    pub provider_event_version: u8,
    /// 采集时即可判定的字段缺失标记。
    pub missing: Vec<&'static str>,
}

impl RawProcessEvent {
    /// 截断到微秒，保证与 `DATETIME(6)` 和查询接口的时间校验一致。
    pub fn truncate_to_micros(time: DateTime<Utc>) -> DateTime<Utc> {
        let nanos = time.timestamp_subsec_nanos() / 1_000 * 1_000;
        DateTime::from_timestamp(time.timestamp(), nanos).unwrap_or(time)
    }

    /// 事件发生时间：创建事件用进程创建时间，退出事件用进程退出时间；
    /// 载荷缺失时回落到 ETW 记录时间（并在 `missing` 中标记）。
    pub fn event_time(&self) -> DateTime<Utc> {
        match self.kind {
            ProcessEventKind::Start => self.process_create_time.unwrap_or(self.recorded_at),
            ProcessEventKind::Exit => self.process_exit_time.unwrap_or(self.recorded_at),
        }
    }

    /// 进程创建时间。缺失时回落到事件时间，并在调用方标记 `create_time` 缺失。
    pub fn effective_create_time(&self) -> DateTime<Utc> {
        self.process_create_time.unwrap_or(self.recorded_at)
    }

    /// 映像文件名的最后一段，作为进程名的兜底来源。
    pub fn image_file_name(&self) -> Option<String> {
        self.image_path
            .as_deref()
            .and_then(file_name_of)
            .or_else(|| self.image_name.as_deref().and_then(file_name_of))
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
        if self.kind.is_exit() && self.process_create_time.is_none() {
            // 允许：退出事件在提供程序不给出创建时间时依然可用，仅标记缺失。
            return Ok(());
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

/// 取路径最后一段（同时兼容 `\` 与 `/`）。
pub fn file_name_of(path: &str) -> Option<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let name = trimmed
        .rsplit(['\\', '/'])
        .find(|segment| !segment.is_empty())?;
    (!name.is_empty()).then(|| name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> RawProcessEvent {
        RawProcessEvent {
            kind: ProcessEventKind::Start,
            recorded_at: RawProcessEvent::truncate_to_micros(Utc::now()),
            pid: 4242,
            parent_pid: Some(4),
            image_name: Some(r"\Device\HarddiskVolume3\Windows\System32\notepad.exe".into()),
            image_path: Some("C:\\Windows\\System32\\notepad.exe".into()),
            command_line: Some("notepad.exe".into()),
            user_sid: Some("S-1-5-18".into()),
            user_name: Some("NT AUTHORITY\\SYSTEM".into()),
            session_id: Some(0),
            exit_status: None,
            process_exit_time: None,
            process_create_time: None,
            provider_event_id: 1,
            provider_event_version: 3,
            missing: Vec::new(),
        }
    }

    #[test]
    fn truncation_aligns_to_microseconds() {
        let time = DateTime::from_timestamp(1_700_000_000, 123_456_789).unwrap();
        let truncated = RawProcessEvent::truncate_to_micros(time);
        assert_eq!(truncated.timestamp_subsec_nanos(), 123_456_000);
        assert_eq!(truncated.timestamp(), time.timestamp());
    }

    #[test]
    fn start_prefers_process_create_time() {
        let mut event = sample();
        let created = RawProcessEvent::truncate_to_micros(Utc::now() - chrono::Duration::seconds(3));
        event.process_create_time = Some(created);
        assert_eq!(event.event_time(), created);
        event.kind = ProcessEventKind::Exit;
        assert_eq!(event.event_time(), event.recorded_at);
        let exited = RawProcessEvent::truncate_to_micros(Utc::now());
        event.process_exit_time = Some(exited);
        assert_eq!(event.event_time(), exited);
    }

    #[test]
    fn rejects_unusable_pid() {
        let mut event = sample();
        event.pid = 0;
        assert!(event.validate().is_err());
        event.pid = u32::MAX;
        assert!(event.validate().is_err());
    }

    #[test]
    fn missing_markers_are_deduplicated() {
        let mut event = sample();
        event.mark_missing(fields::COMMAND_LINE);
        event.mark_missing(fields::COMMAND_LINE);
        assert_eq!(event.missing, vec![fields::COMMAND_LINE]);
    }

    #[test]
    fn image_file_name_handles_both_separators() {
        assert_eq!(
            file_name_of(r"C:\Windows\System32\cmd.exe").as_deref(),
            Some("cmd.exe")
        );
        assert_eq!(file_name_of("/usr/bin/sh").as_deref(), Some("sh"));
        assert_eq!(file_name_of("   "), None);
    }
}
