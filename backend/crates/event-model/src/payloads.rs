//! 各类事件的 payload 结构定义。
//!
//! 这些结构用于采集器构造 payload 与查询端反序列化，实际存储为 JSON。
//! 所有可能包含敏感信息的字段（如命令行）在写入日志前必须脱敏。

use serde::{Deserialize, Serialize};

/// `process` 事件载荷。注意：PID 仅为辅助属性，关联必须使用事件外层的实例标识。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ProcessPayload {
    pub action: ProcessAction,
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub image_path: String,
    pub command_line: Option<String>,
    pub user_name: Option<String>,
    pub signature_status: u8,
    pub signer: Option<String>,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProcessAction {
    Start,
    Exit,
}

/// `file` 事件载荷。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct FilePayload {
    pub operation: FileOperation,
    pub path: String,
    pub old_path: Option<String>,
    pub sha256: Option<String>,
    pub size: Option<u64>,
    pub signature_status: u8,
    pub risk_tags: Vec<String>,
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
    AttributeChange,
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
}

/// `dns` 事件载荷。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DnsPayload {
    pub query_name: String,
    pub query_type: String,
    pub answer_ips: Vec<String>,
    pub response_code: u16,
    pub duration_ms: u64,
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
        };
        let json = serde_json::to_string(&payload).unwrap();
        let decoded: ProcessPayload = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.pid, 4242);
        assert_eq!(decoded.action, ProcessAction::Start);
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
        })
        .unwrap();
        assert!(!json.contains("payload_data"));
    }
}
