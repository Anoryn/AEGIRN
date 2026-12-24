//! 文件信誉与信任等级：白名单 / 黑名单 / 灰名单 / 签名者信任 / YARA 误报排除。
//!
//! 评估输入是真实采集的 [`FileIdentity`]，输出带分值与依据的
//! [`ReputationVerdict`]。默认安全：未知文件保持 `Unknown`，不会被误标为可信。

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::identity::{FileIdentity, SignatureStatus};

/// 信誉等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// 明确可信（白名单哈希 / 信任路径 / 受信签名者）。
    Trusted,
    /// 无恶意证据（如有效签名且可信）。
    Clean,
    /// 未知，需要进一步检测。
    Unknown,
    /// 可疑（灰名单 / 签名不受信）。
    Suspicious,
    /// 明确恶意（黑名单哈希 / 签名篡改）。
    Malicious,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::Clean => "clean",
            Self::Unknown => "unknown",
            Self::Suspicious => "suspicious",
            Self::Malicious => "malicious",
        }
    }
}

/// 信誉评估结论。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationVerdict {
    pub level: Verdict,
    /// 0..=100，越高越危险。
    pub risk_score: u8,
    pub reasons: Vec<String>,
    /// 命中的名单条目（若有）。
    pub matched: Option<String>,
}

impl ReputationVerdict {
    fn new(level: Verdict, risk_score: u8, reason: impl Into<String>) -> Self {
        Self {
            level,
            risk_score,
            reasons: vec![reason.into()],
            matched: None,
        }
    }

    fn with_match(mut self, matched: impl Into<String>) -> Self {
        self.matched = Some(matched.into());
        self
    }
}

/// 名单条目类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListKind {
    /// 恶意 SHA-256。
    HashBlack,
    /// 可信 SHA-256。
    HashWhite,
    /// 灰名单 SHA-256（需复核，不直接判恶意）。
    HashGray,
    /// 恶意路径前缀（规范化小写）。
    PathBlackPrefix,
    /// 可信路径前缀（规范化小写）。
    PathWhitePrefix,
    /// 受信任的签名者主题名（小写包含匹配）。
    SignerTrusted,
    /// YARA 误报排除：`rule_id` 或 `rule_id@路径前缀`。
    YaraExclusion,
}

impl ListKind {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "hash_black" => Some(Self::HashBlack),
            "hash_white" => Some(Self::HashWhite),
            "hash_gray" => Some(Self::HashGray),
            "path_black_prefix" => Some(Self::PathBlackPrefix),
            "path_white_prefix" => Some(Self::PathWhitePrefix),
            "signer_trusted" => Some(Self::SignerTrusted),
            "yara_exclusion" => Some(Self::YaraExclusion),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::HashBlack => "hash_black",
            Self::HashWhite => "hash_white",
            Self::HashGray => "hash_gray",
            Self::PathBlackPrefix => "path_black_prefix",
            Self::PathWhitePrefix => "path_white_prefix",
            Self::SignerTrusted => "signer_trusted",
            Self::YaraExclusion => "yara_exclusion",
        }
    }
}

/// 一条名单记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListEntry {
    pub kind: ListKind,
    pub value: String,
    pub note: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// 规范化路径前缀：统一分隔符、转小写、去掉末尾分隔符（盘符根除外）。
pub fn normalize_path(raw: &str) -> String {
    let mut value = raw.trim().replace('/', "\\").to_ascii_lowercase();
    while value.len() > 3 && value.ends_with('\\') {
        value.pop();
    }
    value
}

/// 规范化 SHA-256：64 位十六进制小写。
pub fn normalize_hash(raw: &str) -> Option<String> {
    let value = raw.trim().to_ascii_lowercase();
    (value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())).then_some(value)
}

fn normalize_value(kind: ListKind, raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("list value must not be empty".to_string());
    }
    if raw.len() > 1024 {
        return Err("list value too long".to_string());
    }
    match kind {
        ListKind::HashBlack | ListKind::HashWhite | ListKind::HashGray => {
            normalize_hash(raw).ok_or_else(|| "sha256 must be 64 hex characters".to_string())
        }
        ListKind::PathBlackPrefix | ListKind::PathWhitePrefix => Ok(normalize_path(raw)),
        ListKind::SignerTrusted => Ok(raw.to_ascii_lowercase()),
        ListKind::YaraExclusion => {
            let mut parts = raw.splitn(2, '@');
            let rule = parts.next().unwrap_or("").trim();
            if rule.is_empty() {
                return Err("yara exclusion requires a rule id".to_string());
            }
            match parts.next() {
                Some(path) => Ok(format!("{}@{}", rule, normalize_path(path))),
                None => Ok(rule.to_string()),
            }
        }
    }
}

/// 进程内文件信誉与名单存储（可序列化持久化）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReputationStore {
    /// 以 `kind:value` 为键，去重且有序，保证序列化稳定。
    entries: BTreeMap<String, ListEntry>,
}

impl ReputationStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Ok(Self::new());
        }
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        serde_json::from_str(&text).map_err(|e| e.to_string())
    }

    /// 原子写盘：先写临时文件再替换，避免半写状态。
    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let tmp = path.with_extension("json.tmp");
        let body = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, body).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    }

    /// 添加名单条目，重复添加幂等。
    pub fn add(&mut self, kind: ListKind, raw_value: &str, note: Option<String>) -> Result<&ListEntry, String> {
        let value = normalize_value(kind, raw_value)?;
        let key = format!("{}:{}", kind.as_str(), value);
        self.entries.entry(key.clone()).or_insert_with(|| ListEntry {
            kind,
            value,
            note,
            created_at: Utc::now(),
        });
        Ok(self.entries.get(&key).expect("entry inserted above"))
    }

    /// 删除条目，返回是否实际删除。
    pub fn remove(&mut self, kind: ListKind, raw_value: &str) -> Result<bool, String> {
        let value = normalize_value(kind, raw_value)?;
        let key = format!("{}:{}", kind.as_str(), value);
        Ok(self.entries.remove(&key).is_some())
    }

    pub fn list(&self) -> Vec<ListEntry> {
        self.entries.values().cloned().collect()
    }

    pub fn list_kind(&self, kind: ListKind) -> Vec<&ListEntry> {
        self.entries.values().filter(|e| e.kind == kind).collect()
    }

    pub fn has_hash(&self, kind: ListKind, sha256: &str) -> bool {
        self.entries
            .contains_key(&format!("{}:{}", kind.as_str(), sha256.to_ascii_lowercase()))
    }

    pub fn is_path_trusted(&self, path: &str) -> bool {
        let path = normalize_path(path);
        self.entries
            .values()
            .filter(|e| e.kind == ListKind::PathWhitePrefix)
            .any(|e| path == e.value || path.starts_with(&format!("{}\\", e.value)))
    }

    pub fn is_path_blocked(&self, path: &str) -> bool {
        let path = normalize_path(path);
        self.entries
            .values()
            .filter(|e| e.kind == ListKind::PathBlackPrefix)
            .any(|e| path == e.value || path.starts_with(&format!("{}\\", e.value)))
    }

    pub fn is_signer_trusted(&self, signer: &str) -> bool {
        let signer = signer.to_ascii_lowercase();
        self.entries
            .values()
            .filter(|e| e.kind == ListKind::SignerTrusted)
            .any(|e| signer.contains(&e.value))
    }

    /// 判断某条 YARA 命中是否被误报排除（规则级或规则+路径级）。
    pub fn is_yara_excluded(&self, rule_id: &str, path: &str) -> bool {
        let path = normalize_path(path);
        let rule_id = rule_id.trim();
        self.entries
            .values()
            .filter(|e| e.kind == ListKind::YaraExclusion)
            .any(|e| match e.value.split_once('@') {
                Some((rule, prefix)) => rule == rule_id && (path == prefix || path.starts_with(&format!("{prefix}\\"))),
                None => e.value == rule_id,
            })
    }

    /// 全部 YARA 排除规则（用于扫描前过滤）。
    pub fn yara_exclusions(&self) -> HashSet<String> {
        self.entries
            .values()
            .filter(|e| e.kind == ListKind::YaraExclusion)
            .map(|e| e.value.clone())
            .collect()
    }

    /// 依据真实文件身份计算信誉结论。
    pub fn evaluate(&self, identity: &FileIdentity) -> ReputationVerdict {
        if self.has_hash(ListKind::HashBlack, &identity.sha256) {
            return ReputationVerdict::new(Verdict::Malicious, 100, "sha256 in malicious blocklist")
                .with_match(format!("hash_black:{}", identity.sha256));
        }
        if self.has_hash(ListKind::HashWhite, &identity.sha256) {
            return ReputationVerdict::new(Verdict::Trusted, 0, "sha256 in trusted allowlist")
                .with_match(format!("hash_white:{}", identity.sha256));
        }
        if self.is_path_blocked(&identity.path) {
            return ReputationVerdict::new(Verdict::Malicious, 95, "path matches blocked prefix")
                .with_match("path_black_prefix");
        }
        if self.is_path_trusted(&identity.path) {
            return ReputationVerdict::new(Verdict::Trusted, 0, "path matches trusted prefix")
                .with_match("path_white_prefix");
        }
        if self.has_hash(ListKind::HashGray, &identity.sha256) {
            return ReputationVerdict::new(Verdict::Suspicious, 50, "sha256 in gray list")
                .with_match(format!("hash_gray:{}", identity.sha256));
        }

        match identity.signature.status {
            SignatureStatus::Valid => {
                if let Some(signer) = identity.signature.signer.as_deref() {
                    if self.is_signer_trusted(signer) {
                        return ReputationVerdict::new(Verdict::Trusted, 5, "valid signature by trusted signer")
                            .with_match(format!("signer_trusted:{signer}"));
                    }
                }
                ReputationVerdict::new(Verdict::Clean, 10, "valid Authenticode signature")
            }
            SignatureStatus::ValidUntrusted => {
                ReputationVerdict::new(Verdict::Suspicious, 45, "signature valid but chain untrusted")
            }
            SignatureStatus::HashMismatch => {
                ReputationVerdict::new(Verdict::Malicious, 95, "Authenticode digest mismatch (tampered)")
            }
            SignatureStatus::Untrusted => {
                ReputationVerdict::new(Verdict::Suspicious, 40, "signature untrusted, expired or revoked")
            }
            SignatureStatus::NotSigned => {
                // 未签名文件本身不是恶意证据；仅保持未知。
                ReputationVerdict::new(Verdict::Unknown, 30, "file is not digitally signed")
            }
            SignatureStatus::Unsupported => {
                ReputationVerdict::new(Verdict::Unknown, 30, "signature verification unsupported on this platform")
            }
            SignatureStatus::Error => {
                ReputationVerdict::new(Verdict::Unknown, 35, "signature verification returned an error")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{PeInfo, SignatureInfo};

    fn sample(hash: &str, path: &str, sig: SignatureInfo) -> FileIdentity {
        FileIdentity {
            path: path.to_string(),
            sha256: hash.to_string(),
            size: 10,
            created_at: None,
            modified_at: None,
            pe: None::<PeInfo>,
            pe_error: None,
            signature: sig,
        }
    }

    fn unsigned() -> SignatureInfo {
        SignatureInfo {
            status: SignatureStatus::NotSigned,
            signer: None,
            issuer: None,
            detail: None,
        }
    }

    #[test]
    fn hash_lists_drive_verdicts() {
        let mut store = ReputationStore::new();
        let h = "a".repeat(64);
        store.add(ListKind::HashBlack, &h, None).unwrap();
        let verdict = store.evaluate(&sample(&h, r"C:\tmp\a.exe", unsigned()));
        assert_eq!(verdict.level, Verdict::Malicious);
        assert_eq!(verdict.risk_score, 100);

        store.remove(ListKind::HashBlack, &h).unwrap();
        store.add(ListKind::HashWhite, &h, None).unwrap();
        assert_eq!(store.evaluate(&sample(&h, r"C:\tmp\a.exe", unsigned())).level, Verdict::Trusted);

        store.add(ListKind::HashGray, &"b".repeat(64), None).unwrap();
        assert_eq!(
            store.evaluate(&sample(&"b".repeat(64), r"C:\tmp\b.exe", unsigned())).level,
            Verdict::Suspicious
        );
    }

    #[test]
    fn path_and_signer_rules_apply() {
        let mut store = ReputationStore::new();
        store.add(ListKind::PathWhitePrefix, r"C:\Program Files\Corp", None).unwrap();
        let trust = sample(&"c".repeat(64), r"c:\program files\corp\app.exe", unsigned());
        assert_eq!(store.evaluate(&trust).level, Verdict::Trusted);

        let signed = sample(
            &"d".repeat(64),
            r"C:\elsewhere\app.exe",
            SignatureInfo {
                status: SignatureStatus::Valid,
                signer: Some("Corp Ltd".to_string()),
                issuer: None,
                detail: None,
            },
        );
        assert_eq!(store.evaluate(&signed).level, Verdict::Clean);
        store.add(ListKind::SignerTrusted, "corp ltd", None).unwrap();
        assert_eq!(store.evaluate(&signed).level, Verdict::Trusted);

        let tampered = sample(
            &"e".repeat(64),
            r"C:\elsewhere\bad.exe",
            SignatureInfo {
                status: SignatureStatus::HashMismatch,
                signer: Some("Corp Ltd".to_string()),
                issuer: None,
                detail: None,
            },
        );
        assert_eq!(store.evaluate(&tampered).level, Verdict::Malicious);
    }

    #[test]
    fn yara_exclusions_are_rule_or_rule_path() {
        let mut store = ReputationStore::new();
        store.add(ListKind::YaraExclusion, "TestRule", None).unwrap();
        store
            .add(ListKind::YaraExclusion, "Other@C:\\Tools", None)
            .unwrap();
        assert!(store.is_yara_excluded("TestRule", r"C:\any\file.bin"));
        assert!(store.is_yara_excluded("Other", r"c:\tools\a.exe"));
        assert!(!store.is_yara_excluded("Other", r"C:\Windows\a.exe"));
        assert!(!store.is_yara_excluded("Unknown", r"C:\Tools\a.exe"));
    }

    #[test]
    fn invalid_values_are_rejected() {
        let mut store = ReputationStore::new();
        assert!(store.add(ListKind::HashBlack, "xyz", None).is_err());
        assert!(store.add(ListKind::PathWhitePrefix, "   ", None).is_err());
        assert!(store.add(ListKind::YaraExclusion, "@C:\\x", None).is_err());
    }

    #[test]
    fn save_and_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reputation.json");
        let mut store = ReputationStore::new();
        store.add(ListKind::HashBlack, &"f".repeat(64), Some("test".into())).unwrap();
        store.save(&path).unwrap();
        let loaded = ReputationStore::load(&path).unwrap();
        assert!(loaded.has_hash(ListKind::HashBlack, &"f".repeat(64)));
    }
}
