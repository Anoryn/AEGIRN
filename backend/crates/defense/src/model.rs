//! V2 统一安全模型：威胁事件、进程/网络身份与严重程度。
//!
//! 所有检测模块（YARA、扫描、行为、反勒索、网络、文件防护）统一产出
//! [`ThreatEvent`]，由响应编排器按策略处理，禁止模块自行执行任意系统操作。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::identity::FileIdentity;

/// 严重程度（与既有告警口径一致）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "low" | "info" => Some(Self::Low),
            "medium" | "med" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    /// 默认风险分区间下界。
    pub fn base_score(self) -> u8 {
        match self {
            Self::Low => 25,
            Self::Medium => 50,
            Self::High => 75,
            Self::Critical => 92,
        }
    }
}

/// 进程身份。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub name: String,
    pub path: Option<String>,
    pub command_line: Option<String>,
    pub parent_pid: Option<u32>,
    pub parent_path: Option<String>,
    pub user: Option<String>,
}

impl ProcessIdentity {
    pub fn new(pid: u32, name: impl Into<String>) -> Self {
        Self {
            pid,
            name: name.into(),
            path: None,
            command_line: None,
            parent_pid: None,
            parent_path: None,
            user: None,
        }
    }
}

/// 关联网络信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInfo {
    pub remote_ip: Option<String>,
    pub remote_port: Option<u16>,
    pub protocol: Option<String>,
    pub domain: Option<String>,
}

/// 威胁事件来源模块。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceModule {
    Yara,
    Signature,
    Scan,
    Behavior,
    Ransomware,
    Network,
    FileGuard,
    Intel,
    SelfProtection,
    Manual,
}

impl SourceModule {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Yara => "yara",
            Self::Signature => "signature",
            Self::Scan => "scan",
            Self::Behavior => "behavior",
            Self::Ransomware => "ransomware",
            Self::Network => "network",
            Self::FileGuard => "file_guard",
            Self::Intel => "intel",
            Self::SelfProtection => "self_protection",
            Self::Manual => "manual",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "yara" => Some(Self::Yara),
            "signature" => Some(Self::Signature),
            "scan" => Some(Self::Scan),
            "behavior" => Some(Self::Behavior),
            "ransomware" => Some(Self::Ransomware),
            "network" => Some(Self::Network),
            "file_guard" => Some(Self::FileGuard),
            "intel" => Some(Self::Intel),
            "self_protection" => Some(Self::SelfProtection),
            "manual" => Some(Self::Manual),
            _ => None,
        }
    }
}

/// 统一威胁事件。所有检测模块统一提交，响应编排器消费。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreatEvent {
    pub id: String,
    pub dedup_key: Option<String>,
    pub event_time: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub source_module: String,
    pub threat_type: String,
    pub severity: Severity,
    /// 0..=100，由检测模块按多信号综合评分。
    pub risk_score: u8,
    pub message: String,
    /// open | acknowledged | resolved | false_positive
    pub status: String,
    pub file_identity: Option<FileIdentity>,
    pub process_identity: Option<ProcessIdentity>,
    pub network_info: Option<NetworkInfo>,
    pub mitre_attack: Vec<String>,
    pub rule_id: Option<String>,
    pub evidence_refs: Vec<String>,
    /// pending | planned | executing | responded | failed | skipped
    pub response_state: String,
    pub response_action_id: Option<String>,
}

impl ThreatEvent {
    pub fn new(
        source_module: SourceModule,
        threat_type: impl Into<String>,
        severity: Severity,
        risk_score: u8,
        message: impl Into<String>,
    ) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4().to_string(),
            dedup_key: None,
            event_time: now,
            created_at: now,
            source_module: source_module.as_str().to_string(),
            threat_type: threat_type.into(),
            severity,
            risk_score: risk_score.min(100),
            message: message.into(),
            status: "open".to_string(),
            file_identity: None,
            process_identity: None,
            network_info: None,
            mitre_attack: Vec::new(),
            rule_id: None,
            evidence_refs: Vec::new(),
            response_state: "pending".to_string(),
            response_action_id: None,
        }
    }

    pub fn with_dedup_key(mut self, key: impl Into<String>) -> Self {
        self.dedup_key = Some(key.into());
        self
    }

    pub fn with_rule(mut self, rule_id: impl Into<String>) -> Self {
        self.rule_id = Some(rule_id.into());
        self
    }

    pub fn with_mitre(mut self, techniques: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.mitre_attack = techniques.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_file(mut self, file: FileIdentity) -> Self {
        self.file_identity = Some(file);
        self
    }

    pub fn with_process(mut self, process: ProcessIdentity) -> Self {
        self.process_identity = Some(process);
        self
    }

    pub fn with_network(mut self, network: NetworkInfo) -> Self {
        self.network_info = Some(network);
        self
    }

    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence_refs.push(evidence.into());
        self
    }

    /// 按严重程度与方法计算风险分并夹取到 0..=100。
    pub fn score(mut self, risk_score: u8) -> Self {
        self.risk_score = risk_score.min(100);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threat_event_builder_sets_fields() {
        let event = ThreatEvent::new(
            SourceModule::Yara,
            "malware",
            Severity::High,
            82,
            "YARA rule matched",
        )
        .with_rule("yara.TestRule")
        .with_mitre(["T1059"])
        .with_dedup_key("abc")
        .with_network(NetworkInfo {
            remote_ip: Some("203.0.113.10".into()),
            remote_port: Some(443),
            protocol: Some("tcp".into()),
            domain: None,
        });
        assert_eq!(event.source_module, "yara");
        assert_eq!(event.risk_score, 82);
        assert_eq!(event.status, "open");
        assert_eq!(event.response_state, "pending");
        assert_eq!(event.mitre_attack, vec!["T1059"]);
        assert_eq!(event.network_info.unwrap().remote_port, Some(443));
    }

    #[test]
    fn severity_roundtrip_and_scores_are_ordered() {
        for severity in [
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ] {
            assert_eq!(Severity::parse(severity.as_str()), Some(severity));
        }
        assert!(Severity::Low.base_score() < Severity::Critical.base_score());
        assert_eq!(SourceModule::parse("ransomware"), Some(SourceModule::Ransomware));
    }
}
