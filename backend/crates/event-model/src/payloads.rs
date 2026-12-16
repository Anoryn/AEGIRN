//! 各类事件的 payload 结构定义。
//!
//! 这些结构用于采集器构造 payload 与查询端反序列化，实际存储为 JSON。
//! 所有可能包含敏感信息的字段（如命令行）在写入日志前必须脱敏。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// `process` 事件载荷。注意：PID 仅为辅助属性，关联必须使用事件外层的实例标识。
///
/// 阶段 3 / M1 追加的字段全部为可选：不改变既有 JSON 语义，旧数据反序列化保持兼容。
/// 无法采集的字段必须以 `None`/空值出现，并在 `completeness` 中列出，禁止用占位值伪装。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ProcessPayload {
    pub action: ProcessAction,
    pub pid: u32,
    pub parent_pid: Option<u32>,
    /// 可执行文件绝对路径。退出事件无法取得时为 `""`，并在 `completeness` 标记。
    pub image_path: String,
    pub command_line: Option<String>,
    pub user_name: Option<String>,
    pub signature_status: u8,
    pub signer: Option<String>,
    pub sha256: Option<String>,
    /// 进程名（映像文件名的最后一段）。
    #[serde(default)]
    pub process_name: Option<String>,
    /// 用户安全标识（字符串形式，如 `S-1-5-18`）。
    #[serde(default)]
    pub user_sid: Option<String>,
    /// 会话 ID。
    #[serde(default)]
    pub session_id: Option<u32>,
    /// 退出码/退出状态（仅退出事件）。
    #[serde(default)]
    pub exit_status: Option<i64>,
    /// 缺失字段的稳定标识集合。为空表示该事件所需字段全部取到。
    #[serde(default)]
    pub completeness: Vec<String>,
    /// 采集器元数据（提供程序、事件 ID/版本、记录时间、原始映像名）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collector: Option<ProcessCollectorMetadata>,
}

/// 采集器元数据。用于审计"事件从哪个提供程序、哪条记录标准化而来"。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ProcessCollectorMetadata {
    /// 提供程序名称。
    pub provider: String,
    /// 提供程序事件 ID。
    pub provider_event_id: u16,
    /// 提供程序事件版本。
    pub provider_event_version: u8,
    /// ETW 记录时间（与事件发生时间可能不同，例如会话启动时的 rundown）。
    pub recorded_at: DateTime<Utc>,
    /// 提供程序原始映像名（未解析）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_name_raw: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProcessAction {
    Start,
    Exit,
}

/// `file` 事件载荷。
///
/// 阶段 3 / M2 追加的字段全部为可选（`#[serde(default)]`），旧数据反序列化保持兼容。
/// `path` 为**标准化后的 Win32 路径**；无法确定时为空串并进入 `completeness`，
/// 绝不写入推测值。`raw_path` 保留提供程序原值（通常是 NT 设备路径）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct FilePayload {
    pub operation: FileOperation,
    /// Open 聚合摘要（仅 `operation = Open` 且该窗口重复打开过时存在）。
    ///
    /// 取证声明（F2）：由 Windows 文件采集器的 `OpenTracker` 按
    /// (进程实例, 标准化路径) × 60s 窗口聚合产出；摘要事件本身复用窗口内
    /// **首条** Open 的归因（`process_instance_id` / `collector.process_attribution` /
    /// `object_id`），`count/first_at/last_at` 是窗口聚合事实而非单事件属性。
    /// 消费者清单：**当前无任何检测/关联规则消费此字段**（detection 仅覆盖
    /// Network/Dns/Process），唯一去向是随 payload JSON 持久化到事件存储，
    /// 供事后按 `operation=open` 查询取证。回放等价性：重放同一批原始事件
    /// 产出相同 event_id 与相同摘要载荷，由存储层幂等吸收，不重复计数。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_summary: Option<FileOpenSummary>,
    /// 标准化路径（Win32）。无法确定时为空串，并在 `completeness` 标记 `path`。
    pub path: String,
    /// 提供程序给出的原始路径（未规范化）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_path: Option<String>,
    /// 重命名前的标准化路径（仅重命名事件）。
    pub old_path: Option<String>,
    /// 重命名前的原始路径（仅重命名事件）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_raw_path: Option<String>,
    /// 文件对象标识（内核 `FileObject` 指针，十六进制字符串）。
    ///
    /// 以字符串而非数字表达：64 位指针超出 JSON 数字的安全整数范围，数字会丢精度。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_id: Option<String>,
    pub sha256: Option<String>,
    /// 文件大小。ETW 文件事件不提供文件长度（`IOSize` 是本次 I/O 传输长度，不是文件大小），
    /// 因此本采集器不填该字段，只在 `completeness` 中标记缺失。
    pub size: Option<u64>,
    pub signature_status: u8,
    pub risk_tags: Vec<String>,
    /// 缺失字段的稳定标识集合。为空表示该事件所需字段全部取到。
    #[serde(default)]
    pub completeness: Vec<String>,
    /// 采集器元数据（提供程序、事件 ID/版本、文件对象/文件键、路径来源、进程关联状态）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collector: Option<FileCollectorMetadata>,
}

/// 同一进程实例和路径在一个窗口内的 Open 记录。
///
/// 窗口参数与对账口径见采集器配置 `persist_open_summary_only` 的文档；
/// `count` 是该窗口内折叠的原始 Open 事件数（不含被 excluded_paths 过滤者）。
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct FileOpenSummary {
    pub count: u64,
    pub first_at: DateTime<Utc>,
    pub last_at: DateTime<Utc>,
}

/// 文件事件采集器元数据。用于审计"事件从哪条记录、以何种关联方式标准化而来"。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct FileCollectorMetadata {
    /// 提供程序名称。
    pub provider: String,
    /// 提供程序事件 ID。
    pub provider_event_id: u16,
    /// 提供程序事件版本。
    pub provider_event_version: u8,
    /// ETW 记录时间（与事件发生时间可能不同）。
    pub recorded_at: DateTime<Utc>,
    /// 内核文件对象指针（十六进制字符串，与 `object_id` 相同，便于按事件取证）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_object: Option<String>,
    /// 内核文件键（FCB 指针，十六进制字符串）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_key: Option<String>,
    /// 路径来源：`event` / `file_object` / `file_key`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_source: Option<String>,
    /// 进程关联状态：`live_instance` / `recent_exit` / `unmatched` / `mismatch`。
    pub process_attribution: String,
    /// 创建事件请求的属性位（`CreateAttributes`）。仅作取证原值，不作为文件属性对外声称。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create_attributes: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FileOperation {
    Create,
    Modify,
    Delete,
    Move,
    Rename,
    Access,
    /// 打开已存在的对象（阶段 3 / M2：ETW `Create` 事件的处置方式不可得，按打开处理）。
    Open,
    /// 读取（阶段 3 / M2）。
    Read,
    /// 写入（阶段 3 / M2）。
    Write,
    /// 关闭句柄（阶段 3 / M2）。
    Close,
    AttributeChange,
}

impl FileOperation {
    /// 稳定文本口径。与数据库 `file_event.operation` 及查询过滤参数一致。
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Modify => "modify",
            Self::Delete => "delete",
            Self::Move => "move",
            Self::Rename => "rename",
            Self::Access => "access",
            Self::Open => "open",
            Self::Read => "read",
            Self::Write => "write",
            Self::Close => "close",
            Self::AttributeChange => "attribute_change",
        }
    }

    /// 解析查询参数中的操作类型。大小写敏感（与 `as_str` 一致），未知值返回 `None`。
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "create" => Self::Create,
            "modify" => Self::Modify,
            "delete" => Self::Delete,
            "move" => Self::Move,
            "rename" => Self::Rename,
            "access" => Self::Access,
            "open" => Self::Open,
            "read" => Self::Read,
            "write" => Self::Write,
            "close" => Self::Close,
            "attribute_change" => Self::AttributeChange,
            _ => return None,
        })
    }
}

/// `network` 事件载荷（V1 仅元数据，对应 ADR R1）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct NetworkPayload {
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub direction: String,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub state: String,
    /// 缺失字段的稳定标识集合。空表示所需元数据全部取得。
    #[serde(default)]
    pub completeness: Vec<String>,
    /// 产生该连接的进程 ID（提供程序直接给出，未做归因修正）。
    ///
    /// 独立于 `process_instance_id`：PID 可能为 0/4（System/Idle）无法归因，
    /// 但 PID 本身仍是真实采集值，因此单独保留，供按 PID 查询使用。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// 采集器元数据；旧数据保持兼容。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collector: Option<NetworkCollectorMetadata>,
}

/// 网络事件采集器元数据。仅记录元数据来源，不包含任何网络负载。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct NetworkCollectorMetadata {
    pub provider: String,
    pub event_id: u16,
    pub event_version: u8,
    pub conn_id: Option<String>,
    pub attribution: String,
}

/// `dns` 事件载荷。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DnsPayload {
    /// 查询名。**原样保留**：大小写、末尾点、非 ASCII 不做任何改写。
    pub query_name: String,
    /// 查询类型（`A` / `AAAA` / ... ；未知类型为十进制数字文本）。
    pub query_type: String,
    /// 应答地址。缺失或为空时为空数组，绝不用占位地址顶替。
    pub answer_ips: Vec<String>,
    pub response_code: u16,
    pub duration_ms: u64,
    /// 查询结果四态：`success` / `no_records` / `failure` / `timeout`（阶段 3 / M3）。
    #[serde(default)]
    pub query_status: String,
    /// 缺失字段的稳定标识集合。空表示所需字段全部取得。
    #[serde(default)]
    pub completeness: Vec<String>,
    /// 采集器元数据；旧数据保持兼容。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collector: Option<DnsCollectorMetadata>,
    /// 真正发起查询的进程 PID（缺失时为 `None`，不伪造）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}

/// DNS 查询采集器元数据。仅记录元数据来源，不包含任何应答内容。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DnsCollectorMetadata {
    pub provider: String,
    pub event_id: u16,
    pub event_version: u8,
    /// 提供程序返回的原始状态码（`QueryStatus` / `Status`），缺失为 `None`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u32>,
    /// 进程关联状态：`live_instance` / `recent_exit` / `unmatched` / `mismatch`。
    pub attribution: String,
}

/// `system` 事件载荷。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SystemPayload {
    pub metric: String,
    pub value: f64,
    pub unit: String,
}

/// `api` 事件载荷。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ApiPayload {
    pub provider: String,
    pub api_name: String,
    pub operation: String,
    pub target: Option<String>,
    pub redacted_params: Option<serde_json::Value>,
}

/// `security` 事件载荷。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SecurityPayload {
    pub finding_type: String,
    pub detail: serde_json::Value,
}

/// `alert` 事件载荷。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AlertPayload {
    pub rule_id: String,
    pub title: String,
    pub trigger_event_id: String,
    pub evidence: Option<serde_json::Value>,
}

/// `alert` 事件中的风险检测载荷（阶段 4 / M5-D）。
///
/// 风险事件是标准 `UnifiedEvent`（`EventType::Alert`），payload 携带规则与证据，
/// 经既有流水线 → WAL → MySQL 落库，不新开持久化路径、不改数据库结构。
/// 所有字段均为具体值或显式空值，禁止用占位值伪装命中。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub struct RiskEventPayload {
    /// 命中的规则 ID（稳定标识，如 `net.high_conn_rate.v1`）。
    pub rule_id: String,
    /// 命中时的规则版本（可追踪，如 `1.0.0`）。
    pub rule_version: String,
    /// 风险等级文本（`low` / `medium` / `high` / `critical`）。
    pub risk_level: String,
    /// 人类可读的命中原因。
    pub reason: String,
    /// 置信度（0.0..=1.0），低置信度必须显式标注，不得当作确定结论。
    pub confidence: f64,
    /// 证据字段：时间窗口、计数、阈值、被观测到的目标/域名样本等。
    pub evidence: serde_json::Value,
    /// 触发该命中的原始事件 ID（可多条，如窗口聚合）。
    pub source_event_ids: Vec<String>,
    /// 检测时间（UTC，规则执行时刻）。
    pub detected_at: DateTime<Utc>,
    /// 原始事件时间（UTC，窗口内最早/代表事件时间）。
    pub source_event_time: DateTime<Utc>,
}

/// `audit` 事件载荷。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AuditPayload {
    pub actor: String,
    pub action: String,
    pub target: String,
    pub result: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_payload_roundtrip() {
        let payload = ProcessPayload {
            action: ProcessAction::Start,
            pid: 4242,
            parent_pid: Some(4),
            image_path: "C:\\Windows\\System32\\svchost.exe".to_string(),
            command_line: None,
            user_name: Some("SYSTEM".to_string()),
            signature_status: 1,
            signer: Some("Microsoft Windows".to_string()),
            sha256: None,
            process_name: Some("svchost.exe".to_string()),
            user_sid: None,
            session_id: Some(0),
            exit_status: None,
            completeness: Vec::new(),
            collector: None,
        };
        let json = serde_json::to_string(&payload).unwrap();
        let decoded: ProcessPayload = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.pid, 4242);
        assert_eq!(decoded.action, ProcessAction::Start);
        assert_eq!(decoded.process_name.as_deref(), Some("svchost.exe"));
    }

    /// 旧版载荷（无新增字段）必须仍可反序列化。
    #[test]
    fn legacy_process_payload_still_deserializes() {
        let legacy = serde_json::json!({
            "action": "start",
            "pid": 4242,
            "parent_pid": 4,
            "image_path": "C:////Windows////System32////svchost.exe",
            "command_line": null,
            "user_name": "SYSTEM",
            "signature_status": 1,
            "signer": null,
            "sha256": null
        });
        let decoded: ProcessPayload = serde_json::from_value(legacy).unwrap();
        assert_eq!(decoded.pid, 4242);
        assert!(decoded.process_name.is_none());
        assert!(decoded.completeness.is_empty());
        assert!(decoded.collector.is_none());
    }

    #[test]
    fn network_payload_is_metadata_only() {
        let json = serde_json::to_string(&NetworkPayload {
            protocol: "tcp".to_string(),
            local_addr: "127.0.0.1".to_string(),
            local_port: 51000,
            remote_addr: "1.1.1.1".to_string(),
            remote_port: 443,
            direction: "outbound".to_string(),
            bytes_sent: 100,
            bytes_recv: 200,
            state: "established".to_string(),
            completeness: Vec::new(),
            pid: Some(4242),
            collector: None,
        })
        .unwrap();
        assert!(!json.contains("payload_data"));
    }

    #[test]
    fn file_payload_roundtrips_with_m2_fields() {
        let payload = FilePayload {
            operation: FileOperation::Rename,
            open_summary: None,
            path: r"C:\Temp\b.txt".to_string(),
            raw_path: Some(r"\Device\HarddiskVolume3\Temp\b.txt".to_string()),
            old_path: Some(r"C:\Temp\a.txt".to_string()),
            old_raw_path: Some(r"\Device\HarddiskVolume3\Temp\a.txt".to_string()),
            object_id: Some("0xffffab8462d9ad90".to_string()),
            sha256: None,
            size: None,
            signature_status: 0,
            risk_tags: Vec::new(),
            completeness: vec!["size".to_string(), "file_attributes".to_string()],
            collector: Some(FileCollectorMetadata {
                provider: "Microsoft-Windows-Kernel-File".to_string(),
                provider_event_id: 27,
                provider_event_version: 1,
                recorded_at: Utc::now(),
                file_object: Some("0xffffab8462d9ad90".to_string()),
                file_key: Some("0xffff8201d4b588d0".to_string()),
                path_source: Some("event".to_string()),
                process_attribution: "live_instance".to_string(),
                create_attributes: None,
            }),
        };
        let json = serde_json::to_string(&payload).unwrap();
        let decoded: FilePayload = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.operation, FileOperation::Rename);
        assert_eq!(decoded.operation.as_str(), "rename");
        assert_eq!(decoded.old_path.as_deref(), Some(r"C:\Temp\a.txt"));
        assert_eq!(decoded.completeness.len(), 2);
        assert_eq!(
            decoded.collector.unwrap().process_attribution,
            "live_instance"
        );
    }

    /// 阶段 2 的文件载荷（无 M2 字段）必须仍可反序列化。
    #[test]
    fn legacy_file_payload_still_deserializes() {
        let legacy = serde_json::json!({
            "operation": "create",
            "path": "C:\\Temp\\a.txt",
            "old_path": null,
            "sha256": null,
            "size": 12,
            "signature_status": 0,
            "risk_tags": []
        });
        let decoded: FilePayload = serde_json::from_value(legacy).unwrap();
        assert_eq!(decoded.operation, FileOperation::Create);
        assert_eq!(decoded.size, Some(12));
        assert!(decoded.raw_path.is_none());
        assert!(decoded.object_id.is_none());
        assert!(decoded.collector.is_none());
    }
}
