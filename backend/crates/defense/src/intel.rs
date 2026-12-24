//! 威胁情报库与带签名更新包（IOC + YARA 规则）。
//!
//! 安全约束：
//! - 未通过 Ed25519 签名校验或版本重放检查的更新包绝不进入生产策略；
//! - 应用前保存快照，失败或人工要求时可回滚到上一版本；
//! - IOC 支持有效期，过期条目不参与匹配；
//! - 版本化管理 SHA-256 / IP / 域名 / YARA 规则。

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::identity::hex;
use crate::model::Severity;
use crate::selfprotect::{decode_hex, verifying_key_from_hex};

/// IOC 类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IocKind {
    Sha256,
    Ip,
    Domain,
    /// YARA 规则标识（规则正文单独存放于 `IntelStore::yara_rules`）。
    Yara,
}

impl IocKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Ip => "ip",
            Self::Domain => "domain",
            Self::Yara => "yara",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "sha256" | "hash" => Some(Self::Sha256),
            "ip" | "ipv4" | "ipv6" => Some(Self::Ip),
            "domain" => Some(Self::Domain),
            "yara" => Some(Self::Yara),
            _ => None,
        }
    }
}

/// 单条 IOC。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ioc {
    pub kind: IocKind,
    /// 规范化后的值。
    pub value: String,
    pub severity: Severity,
    pub source: String,
    pub description: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

impl Ioc {
    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_none_or(|expiry| expiry > now)
    }
}

fn normalize_value(kind: IocKind, raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("ioc value must not be empty".to_string());
    }
    match kind {
        IocKind::Sha256 => {
            let value = raw.to_ascii_lowercase();
            if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
                Ok(value)
            } else {
                Err("sha256 ioc must be 64 hex characters".to_string())
            }
        }
        IocKind::Ip => raw
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.to_string())
            .map_err(|_| "invalid ip address".to_string()),
        IocKind::Domain => {
            let value = raw.trim_end_matches('.').to_ascii_lowercase();
            if value.is_empty()
                || value.len() > 254
                || !value.contains('.')
                || value.split('.').any(|label| label.is_empty() || label.len() > 63)
                || value.bytes().any(|b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'.'))
            {
                Err("invalid domain".to_string())
            } else {
                Ok(value)
            }
        }
        IocKind::Yara => {
            if raw.len() > 128 || raw.chars().any(char::is_whitespace) {
                Err("invalid yara rule identifier".to_string())
            } else {
                Ok(raw.to_string())
            }
        }
    }
}

/// 情报库错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IntelError {
    #[error("invalid ioc: {0}")]
    InvalidIoc(String),
    #[error("signature verification failed: {0}")]
    Signature(String),
    #[error("update rejected: {0}")]
    Rejected(String),
}

/// 情报更新包条目（支持增量删除）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleEntry {
    pub ioc: Ioc,
    #[serde(default)]
    pub removed: bool,
}

/// 情报 / 规则包内容（确定性序列化：BTreeMap 保证顺序）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntelBundle {
    pub version: String,
    pub created_at: DateTime<Utc>,
    /// 增量包只更新条目，不清理未提及的既有条目；全量包会替换全部 IOC。
    pub incremental: bool,
    pub entries: Vec<BundleEntry>,
    /// YARA 规则 id → 规则源码（增量：按 id 覆盖；全量：整体替换）。
    #[serde(default)]
    pub yara_rules: BTreeMap<String, String>,
}

/// 带签名的更新包。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedIntelBundle {
    pub bundle: IntelBundle,
    /// 对 `serde_json::to_vec(&bundle)` 的 Ed25519 签名（hex）。
    pub signature: String,
}

/// 对更新包签名。
pub fn sign_bundle(bundle: &IntelBundle, key: &SigningKey) -> Result<SignedIntelBundle, IntelError> {
    let bytes = serde_json::to_vec(bundle).map_err(|e| IntelError::Rejected(e.to_string()))?;
    Ok(SignedIntelBundle {
        signature: hex(&key.sign(&bytes).to_bytes()),
        bundle: bundle.clone(),
    })
}

/// 校验更新包签名（不修改任何状态）。
pub fn verify_bundle(
    signed: &SignedIntelBundle,
    public_key: &VerifyingKey,
) -> Result<(), IntelError> {
    let sig_bytes = decode_hex(&signed.signature).map_err(IntelError::Signature)?;
    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| IntelError::Signature("signature must be 64 bytes".to_string()))?;
    let signature = Signature::from_bytes(&sig_array);
    let bytes = serde_json::to_vec(&signed.bundle).map_err(|e| IntelError::Signature(e.to_string()))?;
    public_key
        .verify(&bytes, &signature)
        .map_err(|_| IntelError::Signature("ed25519 signature mismatch".to_string()))
}

/// 更新应用结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyReport {
    pub version: String,
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
    pub expired_skipped: usize,
    pub yara_rules_updated: usize,
}

/// 情报命中。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntelMatch {
    pub ioc: Ioc,
    /// 匹配到的观测值（hash / ip / domain / rule id）。
    pub observable: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Snapshot {
    version: String,
    iocs: BTreeMap<String, Ioc>,
    yara_rules: BTreeMap<String, String>,
}

/// 版本化威胁情报库。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntelStore {
    version: String,
    iocs: BTreeMap<String, Ioc>,
    yara_rules: BTreeMap<String, String>,
    /// 每次成功应用前的快照（有界，最新在后）。
    history: Vec<Snapshot>,
    applied_versions: Vec<String>,
}

const MAX_HISTORY: usize = 32;

impl Default for IntelStore {
    fn default() -> Self {
        Self::new("0")
    }
}

impl IntelStore {
    pub fn new(version: impl Into<String>) -> Self {
        Self {
            version: version.into(),
            iocs: BTreeMap::new(),
            yara_rules: BTreeMap::new(),
            history: Vec::new(),
            applied_versions: Vec::new(),
        }
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn yara_rules(&self) -> &BTreeMap<String, String> {
        &self.yara_rules
    }

    pub fn iocs(&self) -> impl Iterator<Item = &Ioc> {
        self.iocs.values()
    }

    pub fn ioc_count(&self) -> usize {
        self.iocs.len()
    }

    pub fn applied_versions(&self) -> &[String] {
        &self.applied_versions
    }

    fn key(kind: IocKind, value: &str) -> String {
        format!("{}:{}", kind.as_str(), value)
    }

    /// 新增或更新一条 IOC（值会规范化）。
    pub fn upsert_ioc(&mut self, ioc: Ioc) -> Result<(), IntelError> {
        let value = normalize_value(ioc.kind, &ioc.value).map_err(IntelError::InvalidIoc)?;
        let normalized = Ioc { value: value.clone(), ..ioc };
        self.iocs.insert(Self::key(normalized.kind, &value), normalized);
        Ok(())
    }

    pub fn remove_ioc(&mut self, kind: IocKind, raw_value: &str) -> Result<bool, IntelError> {
        let value = normalize_value(kind, raw_value).map_err(IntelError::InvalidIoc)?;
        Ok(self.iocs.remove(&Self::key(kind, &value)).is_some())
    }

    /// 校验签名与版本后原子应用更新包。失败时不修改任何状态。
    pub fn apply_bundle(
        &mut self,
        signed: &SignedIntelBundle,
        public_key: &VerifyingKey,
    ) -> Result<ApplyReport, IntelError> {
        verify_bundle(signed, public_key)?;
        let bundle = &signed.bundle;
        if bundle.version.trim().is_empty() {
            return Err(IntelError::Rejected("bundle version is empty".to_string()));
        }
        if self.applied_versions.iter().any(|v| v == &bundle.version) {
            return Err(IntelError::Rejected(format!(
                "bundle version {} already applied (replay rejected)",
                bundle.version
            )));
        }
        // 先在副本上应用并校验全部条目，确保失败不污染当前状态。
        let mut next_iocs = if bundle.incremental {
            self.iocs.clone()
        } else {
            BTreeMap::new()
        };
        let mut next_yara = if bundle.incremental {
            self.yara_rules.clone()
        } else {
            BTreeMap::new()
        };
        let now = Utc::now();
        let mut added = 0;
        let mut updated = 0;
        let mut removed = 0;
        let mut expired_skipped = 0;
        for entry in &bundle.entries {
            let value = normalize_value(entry.ioc.kind, &entry.ioc.value)
                .map_err(IntelError::InvalidIoc)?;
            let key = Self::key(entry.ioc.kind, &value);
            if entry.removed {
                if next_iocs.remove(&key).is_some() {
                    removed += 1;
                }
                continue;
            }
            if !entry.ioc.is_active(now) {
                expired_skipped += 1;
                continue;
            }
            let normalized = Ioc { value, ..entry.ioc.clone() };
            if next_iocs.insert(key, normalized).is_some() {
                updated += 1;
            } else {
                added += 1;
            }
        }
        for (rule_id, source) in &bundle.yara_rules {
            if rule_id.trim().is_empty() || source.trim().is_empty() {
                return Err(IntelError::Rejected("yara rule id/source must not be empty".to_string()));
            }
        }
        let yara_rules_updated = bundle.yara_rules.len();
        for (rule_id, source) in &bundle.yara_rules {
            next_yara.insert(rule_id.clone(), source.clone());
        }

        // 提交：先保存快照再替换。
        self.history.push(Snapshot {
            version: self.version.clone(),
            iocs: self.iocs.clone(),
            yara_rules: self.yara_rules.clone(),
        });
        if self.history.len() > MAX_HISTORY {
            self.history.remove(0);
        }
        self.iocs = next_iocs;
        self.yara_rules = next_yara;
        self.version = bundle.version.clone();
        self.applied_versions.push(bundle.version.clone());
        Ok(ApplyReport {
            version: bundle.version.clone(),
            added,
            updated,
            removed,
            expired_skipped,
            yara_rules_updated,
        })
    }

    /// 回滚到上一个版本（恢复应用前的完整快照）。
    pub fn rollback(&mut self) -> Result<String, IntelError> {
        let snapshot = self
            .history
            .pop()
            .ok_or_else(|| IntelError::Rejected("no previous intel version to roll back to".to_string()))?;
        let restored = snapshot.version.clone();
        self.iocs = snapshot.iocs;
        self.yara_rules = snapshot.yara_rules;
        self.version = snapshot.version;
        // 保留 applied_versions：回滚后的旧版本仍视为已应用，防止被再次重放。
        Ok(restored)
    }

    fn active(&self, kind: IocKind, value: &str, now: DateTime<Utc>) -> Option<&Ioc> {
        self.iocs
            .get(&Self::key(kind, value))
            .filter(|ioc| ioc.is_active(now))
    }

    pub fn lookup_hash(&self, sha256: &str) -> Option<&Ioc> {
        self.active(IocKind::Sha256, &sha256.to_ascii_lowercase(), Utc::now())
    }

    pub fn lookup_ip(&self, ip: &str) -> Option<&Ioc> {
        let normalized = ip.trim().parse::<std::net::IpAddr>().ok()?.to_string();
        self.active(IocKind::Ip, &normalized, Utc::now())
    }

    pub fn lookup_domain(&self, domain: &str) -> Option<&Ioc> {
        let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        // 精确匹配 + 父域匹配（例如情报为 evil.com 时命中 sub.evil.com）。
        if let Some(ioc) = self.active(IocKind::Domain, &normalized, Utc::now()) {
            return Some(ioc);
        }
        let mut current = normalized.as_str();
        while let Some((_, parent)) = current.split_once('.') {
            if let Some(ioc) = self.active(IocKind::Domain, parent, Utc::now()) {
                return Some(ioc);
            }
            current = parent;
        }
        None
    }

    /// 批量匹配观测值（hash / ips / domains），返回去重后的命中列表。
    pub fn match_observables(
        &self,
        sha256: Option<&str>,
        ips: &[String],
        domains: &[String],
    ) -> Vec<IntelMatch> {
        let mut matches = Vec::new();
        if let Some(hash) = sha256 {
            if let Some(ioc) = self.lookup_hash(hash) {
                matches.push(IntelMatch { ioc: ioc.clone(), observable: hash.to_string() });
            }
        }
        for ip in ips {
            if let Some(ioc) = self.lookup_ip(ip) {
                matches.push(IntelMatch { ioc: ioc.clone(), observable: ip.clone() });
            }
        }
        for domain in domains {
            if let Some(ioc) = self.lookup_domain(domain) {
                matches.push(IntelMatch { ioc: ioc.clone(), observable: domain.clone() });
            }
        }
        matches
    }

    /// 从文本/CSV 导入 IOC（每行 `kind,value[,severity[,description]]`），跳过空行与 `#` 注释。
    pub fn import_csv(&mut self, text: &str, source: &str) -> Result<usize, IntelError> {
        let mut count = 0;
        for (line_no, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split(',').map(str::trim).collect();
            if parts.len() < 2 {
                return Err(IntelError::InvalidIoc(format!("line {}: expected kind,value", line_no + 1)));
            }
            let kind = IocKind::parse(parts[0])
                .ok_or_else(|| IntelError::InvalidIoc(format!("line {}: unknown kind {}", line_no + 1, parts[0])))?;
            let severity = parts
                .get(2)
                .and_then(|s| Severity::parse(s))
                .unwrap_or(Severity::Medium);
            let description = parts.get(3).map(|s| s.to_string());
            self.upsert_ioc(Ioc {
                kind,
                value: parts[1].to_string(),
                severity,
                source: source.to_string(),
                description,
                expires_at: None,
            })?;
            count += 1;
        }
        Ok(count)
    }
}

/// 解析验证密钥十六进制（封装以便调用方无需直接依赖 ed25519 类型细节）。
pub fn parse_verifying_key(public_hex: &str) -> Result<VerifyingKey, IntelError> {
    verifying_key_from_hex(public_hex).map_err(IntelError::Signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> (SigningKey, VerifyingKey) {
        let signing = crate::selfprotect::generate_signing_key();
        let public = verifying_key_from_hex(&crate::selfprotect::verifying_key_hex(&signing)).unwrap();
        (signing, public)
    }

    fn ioc(kind: IocKind, value: &str, severity: Severity) -> Ioc {
        Ioc {
            kind,
            value: value.to_string(),
            severity,
            source: "test".into(),
            description: None,
            expires_at: None,
        }
    }

    #[test]
    fn normalization_rejects_invalid_iocs() {
        let mut store = IntelStore::new("0");
        assert!(store.upsert_ioc(ioc(IocKind::Sha256, "zz", Severity::High)).is_err());
        assert!(store.upsert_ioc(ioc(IocKind::Ip, "999.1.1.1", Severity::High)).is_err());
        assert!(store.upsert_ioc(ioc(IocKind::Domain, "bad domain", Severity::High)).is_err());
        assert!(store.upsert_ioc(ioc(IocKind::Sha256, &"A".repeat(64), Severity::High)).is_ok());
        let stored: Vec<_> = store.iocs().collect();
        assert_eq!(stored[0].value, "a".repeat(64));
    }

    #[test]
    fn matching_handles_domains_subdomains_and_expiry() {
        let mut store = IntelStore::new("0");
        store.upsert_ioc(ioc(IocKind::Domain, "Evil.COM.", Severity::High)).unwrap();
        store.upsert_ioc(ioc(IocKind::Ip, "203.0.113.9", Severity::High)).unwrap();
        store.upsert_ioc(ioc(IocKind::Sha256, &"a".repeat(64), Severity::High)).unwrap();
        assert!(store.lookup_domain("sub.evil.com").is_some());
        assert!(store.lookup_domain("notevil.com").is_none());
        assert!(store.lookup_ip("203.0.113.9").is_some());

        let mut expired = ioc(IocKind::Ip, "198.51.100.7", Severity::Medium);
        expired.expires_at = Some(Utc::now() - chrono::Duration::seconds(1));
        store.upsert_ioc(expired).unwrap();
        assert!(store.lookup_ip("198.51.100.7").is_none());

        let matches = store.match_observables(
            Some(&"a".repeat(64)),
            &["203.0.113.9".into()],
            &["x.evil.com".into()],
        );
        assert_eq!(matches.len(), 3);
    }

    #[test]
    fn signed_bundle_applies_and_rolls_back() {
        let (signing, public) = key();
        let mut store = IntelStore::new("0");
        let bundle = IntelBundle {
            version: "2026.12.24.1".into(),
            created_at: Utc::now(),
            incremental: true,
            entries: vec![
                BundleEntry { ioc: ioc(IocKind::Domain, "evil.example", Severity::High), removed: false },
                BundleEntry { ioc: ioc(IocKind::Ip, "203.0.113.5", Severity::Medium), removed: false },
            ],
            yara_rules: BTreeMap::from([(
                "Intel_Test".to_string(),
                "rule Intel_Test { condition: true }".to_string(),
            )]),
        };
        let signed = sign_bundle(&bundle, &signing).unwrap();
        let report = store.apply_bundle(&signed, &public).unwrap();
        assert_eq!(report.added, 2);
        assert_eq!(report.yara_rules_updated, 1);
        assert_eq!(store.version(), "2026.12.24.1");
        assert!(store.lookup_domain("evil.example").is_some());
        assert!(store.yara_rules().contains_key("Intel_Test"));

        // 重放同一版本被拒绝。
        assert!(store.apply_bundle(&signed, &public).is_err());

        // 第二个增量包删除域名并新增 IP。
        let bundle2 = IntelBundle {
            version: "2026.12.24.2".into(),
            created_at: Utc::now(),
            incremental: true,
            entries: vec![
                BundleEntry { ioc: ioc(IocKind::Domain, "evil.example", Severity::High), removed: true },
                BundleEntry { ioc: ioc(IocKind::Ip, "198.51.100.8", Severity::High), removed: false },
            ],
            yara_rules: BTreeMap::new(),
        };
        let signed2 = sign_bundle(&bundle2, &signing).unwrap();
        let report = store.apply_bundle(&signed2, &public).unwrap();
        assert_eq!(report.removed, 1);
        assert!(store.lookup_domain("evil.example").is_none());
        assert!(store.lookup_ip("198.51.100.8").is_some());
        assert!(store.lookup_ip("203.0.113.5").is_some(), "incremental keeps existing entries");

        // 回滚恢复上一版本。
        let restored = store.rollback().unwrap();
        assert_eq!(restored, "2026.12.24.1");
        assert!(store.lookup_domain("evil.example").is_some());
        assert!(store.lookup_ip("198.51.100.8").is_none());
    }

    #[test]
    fn tampered_or_unsigned_bundle_is_rejected_without_state_change() {
        let (signing, public) = key();
        let mut store = IntelStore::new("0");
        let mut bundle = IntelBundle {
            version: "1".into(),
            created_at: Utc::now(),
            incremental: false,
            entries: vec![BundleEntry {
                ioc: ioc(IocKind::Sha256, &"b".repeat(64), Severity::Critical),
                removed: false,
            }],
            yara_rules: BTreeMap::new(),
        };
        let signed = sign_bundle(&bundle, &signing).unwrap();
        bundle.entries.clear();
        let tampered = SignedIntelBundle { bundle, signature: signed.signature };
        assert!(store.apply_bundle(&tampered, &public).is_err());
        assert_eq!(store.ioc_count(), 0);
        assert_eq!(store.version(), "0");

        let (other, _) = key();
        let signed_by_other = sign_bundle(&tampered.bundle, &other).unwrap();
        assert!(store.apply_bundle(&signed_by_other, &public).is_err());
    }

    #[test]
    fn csv_import_parses_lines_and_reports_errors() {
        let mut store = IntelStore::new("0");
        let imported = store
            .import_csv("# comment\nsha256,aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,high,test\nip,203.0.113.77,low\n", "feed")
            .unwrap();
        assert_eq!(imported, 2);
        assert!(store.lookup_ip("203.0.113.77").is_some());
        assert!(store.import_csv("badline", "feed").is_err());
        assert!(store.import_csv("domain,not valid domain", "feed").is_err());
    }

    #[test]
    fn expired_entries_are_skipped_during_apply() {
        let (signing, public) = key();
        let mut store = IntelStore::new("0");
        let mut expired = ioc(IocKind::Domain, "old.example", Severity::Low);
        expired.expires_at = Some(Utc::now() - chrono::Duration::hours(1));
        let bundle = IntelBundle {
            version: "1".into(),
            created_at: Utc::now(),
            incremental: false,
            entries: vec![BundleEntry { ioc: expired, removed: false }],
            yara_rules: BTreeMap::new(),
        };
        let report = store.apply_bundle(&sign_bundle(&bundle, &signing).unwrap(), &public).unwrap();
        assert_eq!(report.expired_skipped, 1);
        assert_eq!(store.ioc_count(), 0);
    }
}
