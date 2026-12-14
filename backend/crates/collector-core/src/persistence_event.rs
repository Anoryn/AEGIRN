//! 持久化（自启动复活）事件模型与判定（阶段 5 / 持久化防护）。
//!
//! 本模块只包含**平台无关**的语义：自启动路径分类、注册表值解码、告警事实结构。
//! ETW 会话、注册表 API、文件枚举等 Win32 交互在 `aegirn-collector-windows`。
//!
//! 设计口径：
//! - 只把"写入自启动位置"当成**线索**，不凭单条事件断言恶意；
//! - 判定只看注册表键路径 / 文件路径，不看进程名（进程名可伪造）；
//! - 告警事实保留原始路径与值，不做猜测性补全；解码失败时显式缺失。

use chrono::{DateTime, Utc};
use aegirn_app_common::{CorrelationId, InstanceId};

/// 规则：Run / RunOnce 注册表写入。
pub const RULE_PERSISTENCE_REGISTRY_RUN: &str = "detect.persistence_registry_run";
/// 规则：启动文件夹新增项。
pub const RULE_PERSISTENCE_STARTUP_FOLDER: &str = "detect.persistence_startup_folder";
/// 规则：计划任务创建 / 修改。
pub const RULE_PERSISTENCE_SCHEDULED_TASK: &str = "detect.persistence_scheduled_task";
/// 归一化到 `RiskEventPayload.rule_version`。
pub const RULE_VERSION: &str = "1.0.0";
/// 证据中的检测器标识（与既有 `collector-file` 口径一致）。
pub const DETECTOR: &str = "collector-registry";

/// 自启动告警类别。类别决定规则 ID、严重级别与 evidence 结构。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistenceAlertKind {
    /// Run / RunOnce（HKLM / HKCU，含 WOW6432Node 视图）。
    RegistryRun,
    /// 用户 / 公共启动文件夹。
    StartupFolder,
    /// 计划任务（ETW TaskCache 键创建，或 Tasks 目录文件变化）。
    ScheduledTask,
}

impl PersistenceAlertKind {
    /// 稳定规则 ID，进入 `RiskEventPayload.rule_id` 与信任名单 `source_rule_id`。
    pub fn rule_id(self) -> &'static str {
        match self {
            Self::RegistryRun => RULE_PERSISTENCE_REGISTRY_RUN,
            Self::StartupFolder => RULE_PERSISTENCE_STARTUP_FOLDER,
            Self::ScheduledTask => RULE_PERSISTENCE_SCHEDULED_TASK,
        }
    }

    /// 自启动写入统一按高危处理：写入本身即具备持久化能力。
    pub fn risk_level(self) -> &'static str {
        "high"
    }

    /// 置信度。注册表写入由内核事实直接指向键值，置信度最高；目录/任务项为文件痕迹。
    pub fn confidence(self) -> f64 {
        match self {
            Self::RegistryRun => 0.9,
            Self::StartupFolder => 0.85,
            Self::ScheduledTask => 0.85,
        }
    }
}

/// 采集/扫描层产出的自启动告警事实。
///
/// 下游 sink 负责把它归一化为 `RiskEventPayload`。字段全部为"已知即写、未知即空"，
/// 不使用占位值伪装命中。
#[derive(Debug, Clone)]
pub struct PersistenceAlert {
    pub kind: PersistenceAlertKind,
    /// 事件发生时刻（ETW 事件时间或扫描发现时间）。
    pub event_time: DateTime<Utc>,
    /// 写入进程 PID。启动文件夹 / 计划任务文件扫描无进程归因时为 `None`。
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub image_path: Option<String>,
    pub process_instance_id: Option<InstanceId>,
    pub correlation_id: Option<CorrelationId>,
    /// 注册表键的完整 NT 路径（`\REGISTRY\...`）。
    pub registry_key_path: Option<String>,
    pub registry_value_name: Option<String>,
    /// 归一化后的值文本（REG_SZ 为字符串，DWORD 为十进制，二进制为十六进制摘要）。
    pub registry_value_data: Option<String>,
    /// 值文本来源：`etw_event` / `post_event_readback` / `polling_scan`。
    /// Windows 内核注册表 ETW 实测不回传值内容，回读是显式补充而非"猜值"。
    pub value_data_source: Option<&'static str>,
    /// 启动文件夹中的文件绝对路径。
    pub file_path: Option<String>,
    /// 计划任务名（来自 TaskCache 路径后缀或 Tasks 目录相对路径）。
    pub task_name: Option<String>,
    /// 触发操作：`set_value` / `create_key` / `create_file` / `modify_file`。
    pub operation: &'static str,
    /// 监控通道：`etw` / `polling`。
    pub monitor: &'static str,
}

/// 原始注册表事件（ETW 解码结果）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRegistryEvent {
    pub event_id: u16,
    pub operation: RegistryOperation,
    pub pid: u32,
    pub timestamp: DateTime<Utc>,
    /// 完整 NT 路径；解码不出时为空串（调用方必须跳过，不构造伪路径）。
    pub key_path: String,
    pub value_name: Option<String>,
    pub value_type: Option<u32>,
    pub value_data: Option<String>,
}

/// 关注的注册表操作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryOperation {
    SetValue,
    CreateKey,
    OpenKey,
}

impl RegistryOperation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SetValue => "set_value",
            Self::CreateKey => "create_key",
            Self::OpenKey => "open_key",
        }
    }
}

/// 自启动位置分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryPersistenceTarget {
    Run,
    RunOnce,
    ScheduledTask,
}

/// 规范化注册表路径：分隔符统一为 `\`、转小写、去掉尾部多余分隔符。
pub fn normalize_registry_path(path: &str) -> String {
    let replaced = path.trim().replace('/', "\\").to_ascii_lowercase();
    let trimmed = replaced.trim_end_matches('\\');
    if trimmed.is_empty() {
        "\\".to_string()
    } else {
        trimmed.to_string()
    }
}

/// 判定注册表路径是否属于高危自启动位置。
///
/// 只按路径后缀 / 结构判定，覆盖：
/// - `...\CurrentVersion\Run`、`...\CurrentVersion\RunOnce`、`...\CurrentVersion\RunOnceEx`
///   （含 `WOW6432Node` 视图，因为它们同样以 `CurrentVersion\Run` 结尾）；
/// - `...\CurrentVersion\Schedule\TaskCache\Tree\<任务名>`（任务注册时创建）。
pub fn classify_registry_path(path: &str) -> Option<RegistryPersistenceTarget> {
    let normalized = normalize_registry_path(path);
    if normalized.ends_with("\\currentversion\\runonce") {
        return Some(RegistryPersistenceTarget::RunOnce);
    }
    if normalized.ends_with("\\currentversion\\runonceex") {
        return Some(RegistryPersistenceTarget::RunOnce);
    }
    if normalized.ends_with("\\currentversion\\run") {
        return Some(RegistryPersistenceTarget::Run);
    }
    let marker = "\\currentversion\\schedule\\taskcache\\tree\\";
    if let Some(index) = normalized.find(marker) {
        let rest = &normalized[index + marker.len()..];
        if !rest.trim_matches('\\').is_empty() {
            return Some(RegistryPersistenceTarget::ScheduledTask);
        }
    }
    None
}

/// 注册表配置单元标签：`HKLM` / `HKU` / `HKCU` / `HKCR` / `UNKNOWN`。
///
/// `\REGISTRY\USER\S-1-5-...` 统一标记为 `HKU`（NT 路径不区分"当前用户"与同机其他用户；
/// 证据保留完整 SID，不在此处猜测账户）。轮询通道写入的是 `HKCU\...` 别名，
/// 因此会直接返回 `HKCU`。
pub fn registry_hive_label(path: &str) -> &'static str {
    let normalized = normalize_registry_path(path);
    for (prefix, label) in [
        ("hklm\\", "HKLM"),
        ("hkcu\\", "HKCU"),
        ("hku\\", "HKU"),
        ("hkcr\\", "HKCR"),
    ] {
        if normalized.starts_with(prefix) {
            return label;
        }
    }
    let body = normalized
        .strip_prefix("\\registry\\")
        .unwrap_or(normalized.as_str());
    if body.starts_with("machine\\") || body == "machine" {
        "HKLM"
    } else if body.starts_with("user\\") || body == "user" {
        "HKU"
    } else if body.starts_with("users\\") {
        "HKU"
    } else if body.starts_with("classes_root\\") || body.starts_with("machine\\software\\classes") {
        "HKCR"
    } else {
        "UNKNOWN"
    }
}

/// 供人类阅读的键路径：`\REGISTRY\MACHINE\...` → `HKLM\...`。
pub fn display_registry_path(path: &str) -> String {
    let trimmed = path.trim().trim_end_matches('\\');
    let lower = trimmed.to_ascii_lowercase();
    for (prefix, label) in [
        ("\\registry\\machine\\", "HKLM\\"),
        ("\\registry\\user\\", "HKU\\"),
        ("\\registry\\users\\", "HKU\\"),
    ] {
        if lower.starts_with(prefix) {
            return format!("{label}{}", &trimmed[prefix.len()..]);
        }
    }
    if lower == "\\registry\\machine" {
        return "HKLM".to_string();
    }
    if lower == "\\registry\\user" {
        return "HKCU".to_string();
    }
    trimmed.to_string()
}

/// 从 TaskCache 路径提取任务名（`Tree\` 之后的全部层级，用 `\` 连接）。
pub fn scheduled_task_name(path: &str) -> Option<String> {
    let normalized = normalize_registry_path(path);
    let marker = "\\currentversion\\schedule\\taskcache\\tree\\";
    let index = normalized.find(marker)?;
    let rest = &path.trim().replace('/', "\\")[index + marker.len()..];
    let rest = rest.trim_matches('\\');
    (!rest.is_empty()).then(|| rest.to_string())
}

/// 解码注册表值。
///
/// `value_type` 为 `REG_*` 常量（缺失时按字符串尽力解码）。二进制载荷可能带
/// TDH 长度前缀（2/4 字节），因此字符串类型会尝试 0/2/4 三种偏移，取首个
/// "可打印且无控制字符"的结果；全部失败时返回十六进制摘要，绝不伪造文本。
pub fn decode_registry_value(value_type: Option<u32>, bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    match value_type {
        Some(4) => {
            // REG_DWORD：容忍 2 字节长度前缀。
            let offset = if bytes.len() >= 6
                && u16::from_le_bytes([bytes[0], bytes[1]]) as usize == bytes.len() - 2
            {
                2
            } else {
                0
            };
            let slice = &bytes[offset..];
            (slice.len() >= 4).then(|| {
                u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]).to_string()
            })
        }
        Some(11) => {
            let offset = if bytes.len() >= 10
                && u16::from_le_bytes([bytes[0], bytes[1]]) as usize == bytes.len() - 2
            {
                2
            } else {
                0
            };
            let slice = &bytes[offset..];
            (slice.len() >= 8).then(|| {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(&slice[..8]);
                u64::from_le_bytes(raw).to_string()
            })
        }
        Some(1) | Some(2) | Some(7) | None => decode_string_value(bytes),
        Some(_) => Some(hex_preview(bytes)),
    }
}

/// 字符串类型（REG_SZ / REG_EXPAND_SZ / REG_MULTI_SZ）解码。
///
/// TDH 的 `win:Binary` 字段可能带 2 或 4 字节长度前缀（内核 manifest 的
/// `length="CapturedDataSize"`），因此先按"前缀值等于剩余长度"优先剥离，
/// 再回退到原始 / 2 / 4 偏移。只有全部解释都不可打印时才输出十六进制摘要。
fn decode_string_value(bytes: &[u8]) -> Option<String> {
    let mut offsets: Vec<usize> = Vec::with_capacity(5);
    if bytes.len() >= 2
        && u16::from_le_bytes([bytes[0], bytes[1]]) as usize + 2 == bytes.len()
    {
        offsets.push(2);
    }
    if bytes.len() >= 4
        && u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize + 4 == bytes.len()
    {
        offsets.push(4);
    }
    offsets.extend([0usize, 2, 4]);
    offsets.dedup();
    for offset in offsets {
        if bytes.len() <= offset {
            continue;
        }
        if let Some(text) = decode_utf16_lossy(&bytes[offset..]) {
            return Some(text);
        }
    }
    // 非 UTF-16 载荷：按单字节（系统代码页的 ASCII 子集）尽力读取，
    // 控制字符不是可读命令值，直接判失败。
    let ascii: String = bytes
        .iter()
        .take_while(|byte| **byte != 0)
        .map(|byte| *byte as char)
        .collect();
    let printable = !ascii.is_empty()
        && ascii
            .chars()
            .all(|ch| ch.is_ascii_graphic() || ch == ' ');
    if printable {
        return Some(ascii);
    }
    Some(hex_preview(bytes))
}

/// UTF-16LE → 字符串；出现不可打印控制字符或解码失败时返回 `None`。
fn decode_utf16_lossy(bytes: &[u8]) -> Option<String> {
    // UTF-16LE 字符串必然是偶数长度；奇数长度说明不是 UTF-16（或含单字节尾巴）。
    if bytes.len() < 2 || bytes.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    if units.is_empty() {
        return None;
    }
    let text = String::from_utf16(&units).ok()?;
    if text.is_empty()
        || text
            .chars()
            .any(|ch| ch.is_control() && ch != '\t' && ch != '\r' && ch != '\n')
    {
        return None;
    }
    Some(text)
}

/// 二进制值的十六进制摘要（最多 64 字节，避免告警载荷被超大值撑爆）。
fn hex_preview(bytes: &[u8]) -> String {
    const MAX_PREVIEW: usize = 64;
    let mut out = String::with_capacity(2 + MAX_PREVIEW * 2);
    out.push_str("0x");
    for byte in bytes.iter().take(MAX_PREVIEW) {
        out.push_str(&format!("{byte:02x}"));
    }
    if bytes.len() > MAX_PREVIEW {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_run_and_runonce_paths() {
        assert_eq!(
            classify_registry_path(
                r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
            ),
            Some(RegistryPersistenceTarget::Run)
        );
        assert_eq!(
            classify_registry_path(
                r"\REGISTRY\USER\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\RunOnce"
            ),
            Some(RegistryPersistenceTarget::RunOnce)
        );
        assert_eq!(
            classify_registry_path(
                r"\REGISTRY\MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
            ),
            Some(RegistryPersistenceTarget::Run)
        );
        assert_eq!(
            classify_registry_path(
                r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx"
            ),
            Some(RegistryPersistenceTarget::RunOnce)
        );
    }

    #[test]
    fn does_not_classify_lookalike_paths() {
        assert_eq!(
            classify_registry_path(r"\REGISTRY\MACHINE\SOFTWARE\Vendor\Run"),
            None
        );
        assert_eq!(
            classify_registry_path(
                r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\SubKey"
            ),
            None
        );
        assert_eq!(
            classify_registry_path(
                r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Schedule\TaskCache\Tree"
            ),
            None
        );
    }

    #[test]
    fn classifies_task_cache_tree() {
        let path = r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Evil\Update";
        assert_eq!(
            classify_registry_path(path),
            Some(RegistryPersistenceTarget::ScheduledTask)
        );
        assert_eq!(
            scheduled_task_name(path).as_deref(),
            Some(r"Evil\Update")
        );
    }

    #[test]
    fn hive_labels_and_display() {
        assert_eq!(
            registry_hive_label(r"\REGISTRY\MACHINE\SOFTWARE\Microsoft"),
            "HKLM"
        );
        assert_eq!(
            registry_hive_label(r"\REGISTRY\USER\S-1-5-21-1\Software"),
            "HKU"
        );
        assert_eq!(
            display_registry_path(
                r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
            ),
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
        );
    }

    #[test]
    fn decodes_string_and_dword_values() {
        let text = "C:\\Users\\Public\\evil.exe";
        let mut bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        bytes.extend_from_slice(&[0, 0]);
        assert_eq!(decode_registry_value(Some(1), &bytes).as_deref(), Some(text));

        // TDH 二进制字段可能带 2 字节长度前缀。
        let mut prefixed = (bytes.len() as u16).to_le_bytes().to_vec();
        prefixed.extend_from_slice(&bytes);
        assert_eq!(
            decode_registry_value(Some(1), &prefixed).as_deref(),
            Some(text)
        );

        assert_eq!(
            decode_registry_value(Some(4), &7u32.to_le_bytes()).as_deref(),
            Some("7")
        );
        assert_eq!(
            decode_registry_value(Some(3), &[0xde, 0xad]).as_deref(),
            Some("0xdead")
        );
    }

    #[test]
    fn invalid_string_payload_falls_back_to_hex() {
        let value = decode_registry_value(Some(1), &[0x01, 0x02, 0x03]).expect("value");
        assert!(value.starts_with("0x"));
    }
}
