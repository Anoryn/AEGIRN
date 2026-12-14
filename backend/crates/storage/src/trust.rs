//! 信任名单（白名单）：把用户确认无害的对象从同类告警中排除。
//!
//! 设计要点：
//! - 条目按 `kind + value` 唯一，值在写入前规范化（路径统一分隔符/大小写、
//!   SHA-256 统一小写），重复添加幂等；
//! - `source_rule_id` 可选：存在时只抑制该规则的告警，为空表示对该对象的所有规则生效；
//! - 告警抑制发生在**持久化之前**（`BatchWriter::write_batch`），因此历史告警不受影响，
//!   删除条目后新产生的告警立即恢复；
//! - 匹配只使用告警证据里真实出现的路径 / 进程名 / SHA-256，不做模糊猜测。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;
use aegirn_event_model::RiskEventPayload;

/// 信任类型。序列化为 snake_case，与 API / 前端一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustKind {
    ProcessPath,
    ProcessName,
    Sha256,
    FilePathPrefix,
}

impl TrustKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProcessPath => "process_path",
            Self::ProcessName => "process_name",
            Self::Sha256 => "sha256",
            Self::FilePathPrefix => "file_path_prefix",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "process_path" => Some(Self::ProcessPath),
            "process_name" => Some(Self::ProcessName),
            "sha256" => Some(Self::Sha256),
            "file_path_prefix" => Some(Self::FilePathPrefix),
            _ => None,
        }
    }
}

/// 一条信任记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustEntry {
    pub id: Uuid,
    pub kind: TrustKind,
    /// 规范化后的值（写入与读取都经过规范化）。
    pub value: String,
    pub note: Option<String>,
    pub created_at: DateTime<Utc>,
    pub source_rule_id: Option<String>,
}

/// 路径规范化：分隔符统一为 `\`、转小写、折叠重复分隔符、去掉尾部多余分隔符。
///
/// 保留 UNC 前缀（`\\server\share`）与盘符根（`c:\`）。
pub fn normalize_path(raw: &str) -> String {
    let replaced = raw.trim().replace('/', "\\").to_ascii_lowercase();
    let mut out = String::with_capacity(replaced.len());
    for ch in replaced.chars() {
        if ch == '\\' && out.ends_with('\\') {
            // 允许开头保留两个分隔符（UNC），其余重复分隔符合并。
            if out.chars().filter(|c| *c == '\\').count() >= 2 {
                continue;
            }
        }
        out.push(ch);
    }
    let is_root = out.len() == 3 && out.ends_with(":\\");
    if out.ends_with('\\') && !is_root {
        while out.ends_with('\\') {
            out.pop();
        }
    }
    out
}

/// 前缀规范化：在路径规范化基础上补一个尾部分隔符（盘符根除外）。
pub fn normalize_path_prefix(raw: &str) -> String {
    let path = normalize_path(raw);
    if path.is_empty() || path.ends_with('\\') {
        path
    } else {
        format!("{path}\\")
    }
}

/// 进程名规范化：取路径最后一段并转小写。
pub fn normalize_process_name(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    let name = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    name.to_ascii_lowercase()
}

/// SHA-256 规范化：仅接受 64 位十六进制。
pub fn normalize_sha256(raw: &str) -> Option<String> {
    let value = raw.trim().to_ascii_lowercase();
    if value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(value)
    } else {
        None
    }
}

/// 按类型规范化值；非法值返回错误说明（由 API 映射为 400）。
pub fn normalize_value(kind: TrustKind, raw: &str) -> Result<String, String> {
    let value = match kind {
        TrustKind::ProcessPath => normalize_path(raw),
        TrustKind::FilePathPrefix => normalize_path_prefix(raw),
        TrustKind::ProcessName => normalize_process_name(raw),
        TrustKind::Sha256 => {
            return normalize_sha256(raw).ok_or_else(|| {
                "sha256 must be 64 hexadecimal characters".to_string()
            })
        }
    };
    if value.is_empty() {
        return Err("value must not be empty".to_string());
    }
    Ok(value)
}

fn is_hex_sha256(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
}

/// 粗略判断字符串是否像路径。
///
/// 允许空格：Windows 标准路径大量含空格（`Start Menu`、`Program Files`），
/// 早期版本把含空格的字符串一律排除，导致启动文件夹类告警无法按
/// `file_path_prefix` 信任项抑制。盘符 / UNC 前缀已足够强，不会把普通文本误判为路径；
/// 仅相对路径（`/` + 扩展名）继续要求无空格。
fn looks_like_path(value: &str) -> bool {
    let text = value.trim();
    if text.len() < 4 || text.contains('\n') || text.contains('\r') {
        return false;
    }
    if text.contains(":\\") || text.starts_with("\\\\") {
        return true;
    }
    text.contains('/') && text.contains('.') && !text.chars().any(char::is_whitespace)
}

/// 告警证据中可用于信任匹配的对象集合。
#[derive(Debug, Default, Clone)]
pub struct AlertSubjects {
    pub paths: Vec<String>,
    pub names: Vec<String>,
    pub hashes: Vec<String>,
}

impl AlertSubjects {
    fn push_path(&mut self, path: &str) {
        let normalized = normalize_path(path);
        if normalized.is_empty() {
            return;
        }
        let name = normalize_process_name(&normalized);
        if !name.is_empty() && !self.names.contains(&name) {
            self.names.push(name);
        }
        if !self.paths.contains(&normalized) {
            self.paths.push(normalized);
        }
    }

    fn push_hash(&mut self, hash: &str) {
        if let Some(value) = normalize_sha256(hash) {
            if !self.hashes.contains(&value) {
                self.hashes.push(value);
            }
        }
    }

    fn push_name(&mut self, name: &str) {
        let value = normalize_process_name(name);
        if !value.is_empty() && !self.names.contains(&value) {
            self.names.push(value);
        }
    }
}

fn collect(value: &Value, subjects: &mut AlertSubjects, key: Option<&str>) {
    match value {
        Value::String(text) => {
            if is_hex_sha256(text.trim()) {
                subjects.push_hash(text);
                return;
            }
            if looks_like_path(text) {
                subjects.push_path(text);
                return;
            }
            if let Some(key) = key {
                let key = key.to_ascii_lowercase();
                if key.contains("process_name")
                    || key.contains("image_name")
                    || key.contains("file_name")
                {
                    subjects.push_name(text);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect(item, subjects, key);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                collect(item, subjects, Some(key));
            }
        }
        _ => {}
    }
}

/// 从告警 payload 的 evidence 中提取路径 / 进程名 / 哈希。
pub fn subjects_of(payload: &RiskEventPayload) -> AlertSubjects {
    let mut subjects = AlertSubjects::default();
    collect(&payload.evidence, &mut subjects, None);
    subjects
}

/// 该条目是否抑制这条告警。
pub fn matches(entry: &TrustEntry, payload: &RiskEventPayload, subjects: &AlertSubjects) -> bool {
    if let Some(rule_id) = entry.source_rule_id.as_deref() {
        if rule_id != payload.rule_id {
            return false;
        }
    }
    match entry.kind {
        TrustKind::ProcessPath => subjects.paths.iter().any(|path| path == &entry.value),
        TrustKind::ProcessName => subjects.names.iter().any(|name| name == &entry.value),
        TrustKind::Sha256 => subjects.hashes.iter().any(|hash| hash == &entry.value),
        TrustKind::FilePathPrefix => subjects.paths.iter().any(|path| {
            path == &entry.value
                || (entry.value.ends_with('\\') && path.starts_with(&entry.value))
                || path.starts_with(&format!("{}\\", entry.value))
        }),
    }
}

/// 过滤掉命中信任条目的告警；返回 (保留事件, 被抑制数量)。
///
/// 非告警事件原样保留；告警 payload 无法解析时保守保留（不因解析失败而静默丢数据）。
pub fn filter_trusted_alerts(
    events: &[aegirn_event_model::UnifiedEvent],
    entries: &[TrustEntry],
) -> (Vec<aegirn_event_model::UnifiedEvent>, u64) {
    if entries.is_empty() {
        return (events.to_vec(), 0);
    }
    let mut kept = Vec::with_capacity(events.len());
    let mut suppressed = 0u64;
    for event in events {
        if event.event_type != aegirn_event_model::EventType::Alert {
            kept.push(event.clone());
            continue;
        }
        let Ok(payload) = serde_json::from_value::<RiskEventPayload>(event.payload.clone()) else {
            kept.push(event.clone());
            continue;
        };
        let subjects = subjects_of(&payload);
        if entries
            .iter()
            .any(|entry| matches(entry, &payload, &subjects))
        {
            suppressed += 1;
            continue;
        }
        kept.push(event.clone());
    }
    (kept, suppressed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;
    use serde_json::json;
    use aegirn_app_common::DeviceId;
    use aegirn_event_model::{EventType, Severity, UnifiedEvent};

    fn payload(rule_id: &str, evidence: Value) -> RiskEventPayload {
        RiskEventPayload {
            rule_id: rule_id.to_string(),
            rule_version: "1.0.0".to_string(),
            risk_level: "high".to_string(),
            reason: "test".to_string(),
            confidence: 0.9,
            evidence,
            source_event_ids: Vec::new(),
            detected_at: Utc::now(),
            source_event_time: Utc::now(),
        }
    }

    fn entry(kind: TrustKind, value: &str, rule: Option<&str>) -> TrustEntry {
        TrustEntry {
            id: Uuid::new_v4(),
            kind,
            value: normalize_value(kind, value).unwrap(),
            note: None,
            created_at: Utc::now(),
            source_rule_id: rule.map(str::to_string),
        }
    }

    #[test]
    fn normalizes_windows_paths_and_hashes() {
        assert_eq!(
            normalize_path("C:/Users/Public/../Public/Tool.exe"),
            "c:\\users\\public\\..\\public\\tool.exe"
        );
        assert_eq!(normalize_path("C:\\Users\\Public\\"), "c:\\users\\public");
        assert_eq!(normalize_path("C:\\"), "c:\\");
        assert_eq!(normalize_path_prefix("C:\\Users\\Public"), "c:\\users\\public\\");
        assert_eq!(normalize_process_name("C:\\Tools\\Agent.EXE"), "agent.exe");
        assert!(normalize_sha256(&"A".repeat(64)).is_some());
        assert!(normalize_sha256("not-a-hash").is_none());
    }

    #[test]
    fn path_and_name_entries_suppress_matching_alerts() {
        let payload = payload(
            "proc.parent_child_combo",
            json!({"child_image_path": "C:\\Users\\Public\\tool.exe"}),
        );
        let subjects = subjects_of(&payload);
        assert!(matches(
            &entry(TrustKind::ProcessPath, "c:\\users\\public\\tool.exe", None),
            &payload,
            &subjects
        ));
        assert!(matches(
            &entry(TrustKind::ProcessName, "TOOL.EXE", None),
            &payload,
            &subjects
        ));
        assert!(!matches(
            &entry(TrustKind::ProcessPath, "c:\\other\\tool.exe", None),
            &payload,
            &subjects
        ));
    }

    #[test]
    fn persistence_alert_evidence_matches_process_and_file_trust() {
        // 与 `aegirn-collector-core` 的 `detect.persistence_*` 证据形状保持一致：
        // 注册表自启动告警带 image_path / process_name，启动文件夹告警带 file_path。
        let registry = payload(
            "detect.persistence_registry_run",
            json!({
                "kind": "detect.persistence_registry_run",
                "pid": 4242,
                "process_name": "evil.exe",
                "image_path": "C:\\Users\\Public\\evil.exe",
                "registry_key_path": "\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                "registry_value_name": "Updater",
                "registry_value_data": "C:\\Users\\Public\\evil.exe",
            }),
        );
        let subjects = subjects_of(&registry);
        assert!(matches(
            &entry(TrustKind::ProcessPath, "C:\\Users\\Public\\evil.exe", None),
            &registry,
            &subjects
        ));
        assert!(matches(
            &entry(TrustKind::ProcessName, "EVIL.EXE", None),
            &registry,
            &subjects
        ));

        let startup = payload(
            "detect.persistence_startup_folder",
            json!({
                "kind": "detect.persistence_startup_folder",
                "file_path": "C:\\Users\\Public\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\agent.lnk",
            }),
        );
        let subjects = subjects_of(&startup);
        assert!(matches(
            &entry(
                TrustKind::FilePathPrefix,
                "C:\\Users\\Public\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
                None
            ),
            &startup,
            &subjects
        ));
    }

    #[test]
    fn sha256_and_prefix_entries_match() {
        let hash = "b".repeat(64);
        let payload = payload(
            "detect.malicious_file_drop",
            json!({"path": "C:\\Users\\Public\\dropper.exe", "sha256": hash}),
        );
        let subjects = subjects_of(&payload);
        assert!(matches(
            &entry(TrustKind::Sha256, &hash, None),
            &payload,
            &subjects
        ));
        assert!(matches(
            &entry(TrustKind::FilePathPrefix, "C:\\Users\\Public", None),
            &payload,
            &subjects
        ));
    }

    #[test]
    fn rule_scoped_entry_only_suppresses_that_rule() {
        let payload = payload("rule.a", json!({"path": "C:\\Tools\\a.exe"}));
        let subjects = subjects_of(&payload);
        assert!(matches(
            &entry(TrustKind::ProcessPath, "C:\\Tools\\a.exe", Some("rule.a")),
            &payload,
            &subjects
        ));
        assert!(!matches(
            &entry(TrustKind::ProcessPath, "C:\\Tools\\a.exe", Some("rule.b")),
            &payload,
            &subjects
        ));
    }

    #[test]
    fn filter_keeps_non_alerts_and_drops_trusted_alerts() {
        let device = DeviceId::new();
        let trusted = payload("rule.a", json!({"path": "C:\\Tools\\a.exe"}));
        let mut alert = UnifiedEvent::alert(
            device,
            Utc::now(),
            serde_json::to_value(&trusted).unwrap(),
            Severity::High,
            None,
        );
        alert.event_time = Utc::now() - TimeDelta::seconds(1);
        let mut normal = UnifiedEvent::new(
            device,
            EventType::Process,
            Utc::now(),
            "test",
            Severity::Info,
            json!({"action": "start"}),
        );
        normal.event_time = alert.event_time;
        let entries = vec![entry(TrustKind::ProcessPath, "C:\\Tools\\a.exe", None)];
        let (kept, suppressed) = filter_trusted_alerts(&[alert, normal], &entries);
        assert_eq!(suppressed, 1);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].event_type, EventType::Process);
    }
}
