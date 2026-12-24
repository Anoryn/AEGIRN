//! YARA 检测引擎（基于成熟的 `yara-x` 纯 Rust 实现）。
//!
//! 特性：
//! - 多规则集管理，独立编译；单个规则集编译失败不影响其他规则集与主服务；
//! - 规则集支持启用 / 禁用、版本记录与源码留存；
//! - 支持扫描文件与内存数据；
//! - 提取规则标签、元数据与严重级别，供统一威胁事件关联；
//! - 误报排除由 `ReputationStore::is_yara_excluded` 在扫描层完成。

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::model::Severity;

/// 规则集元数据（只读视图）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSetInfo {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub version: String,
    /// 源码中声明的规则数量（`rule <name>`）。
    pub rule_count: usize,
    pub source_bytes: usize,
    pub updated_at: DateTime<Utc>,
    /// 编译错误（存在时该规则集不会参与扫描，但不影响其他规则集）。
    pub error: Option<String>,
}

/// 单条 YARA 命中。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct YaraMatch {
    pub rule_set: String,
    pub rule_id: String,
    pub namespace: String,
    pub tags: Vec<String>,
    pub metadata: Value,
    pub severity: Severity,
    pub score: u8,
}

struct RuleSetEntry {
    info: RuleSetInfo,
    source: String,
    compiled: Option<yara_x::Rules>,
}

/// 多规则集 YARA 引擎。
#[derive(Default)]
pub struct YaraEngine {
    sets: BTreeMap<String, RuleSetEntry>,
}

impl YaraEngine {
    pub fn new() -> Self {
        Self::default()
    }

    fn validate_id(id: &str) -> Result<(), String> {
        let trimmed = id.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            return Err("rule set id must be 1..=64 characters".to_string());
        }
        if !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return Err("rule set id may only contain [A-Za-z0-9._-]".to_string());
        }
        Ok(())
    }

    fn compile(source: &str) -> Result<yara_x::Rules, String> {
        let mut compiler = yara_x::Compiler::new();
        compiler
            .add_source(source)
            .map_err(|error| format!("YARA compile error: {error}"))?;
        let rules = compiler.build();
        Ok(rules)
    }

    fn count_rules(source: &str) -> usize {
        source
            .lines()
            .filter(|line| {
                let trimmed = line.trim_start();
                trimmed.starts_with("rule ") || trimmed.starts_with("private rule ")
            })
            .count()
    }

    /// 新增或更新规则集。编译失败时返回错误且不替换已存在的同名规则集。
    pub fn add_rule_set(
        &mut self,
        id: &str,
        name: &str,
        source: &str,
        enabled: bool,
    ) -> Result<RuleSetInfo, String> {
        Self::validate_id(id)?;
        if source.trim().is_empty() {
            return Err("rule source must not be empty".to_string());
        }
        if source.len() > 4 * 1024 * 1024 {
            return Err("rule source exceeds 4 MiB limit".to_string());
        }
        let compiled = Self::compile(source)?;
        let version = self
            .sets
            .get(id)
            .map(|entry| bump_version(&entry.info.version))
            .unwrap_or_else(|| "1.0.0".to_string());
        let info = RuleSetInfo {
            id: id.to_string(),
            name: if name.trim().is_empty() { id.to_string() } else { name.trim().to_string() },
            enabled,
            version,
            rule_count: Self::count_rules(source),
            source_bytes: source.len(),
            updated_at: Utc::now(),
            error: None,
        };
        self.sets.insert(
            id.to_string(),
            RuleSetEntry {
                info: info.clone(),
                source: source.to_string(),
                compiled: Some(compiled),
            },
        );
        Ok(info)
    }

    /// 记录一个无法编译的规则集（启动加载损坏规则文件时使用；不参与扫描）。
    pub fn record_external_error(
        &mut self,
        id: &str,
        name: &str,
        source: &str,
        _enabled: bool,
        error: &str,
    ) {
        let info = RuleSetInfo {
            id: id.to_string(),
            name: if name.trim().is_empty() { id.to_string() } else { name.to_string() },
            enabled: false,
            version: "0.0.0".to_string(),
            rule_count: 0,
            source_bytes: source.len(),
            updated_at: Utc::now(),
            error: Some(error.to_string()),
        };
        self.sets.insert(
            id.to_string(),
            RuleSetEntry {
                info,
                source: source.to_string(),
                compiled: None,
            },
        );
    }

    pub fn rule_set_version(&self, id: &str) -> Option<String> {
        self.sets.get(id).map(|entry| entry.info.version.clone())
    }

    pub fn set_version(&mut self, id: &str, version: &str) -> Result<(), String> {
        let entry = self
            .sets
            .get_mut(id)
            .ok_or_else(|| "rule set not found".to_string())?;
        entry.info.version = version.to_string();
        Ok(())
    }

    pub fn rule_set_source(&self, id: &str) -> Option<&str> {
        self.sets.get(id).map(|entry| entry.source.as_str())
    }

    pub fn list_rule_sets(&self) -> Vec<RuleSetInfo> {
        self.sets.values().map(|entry| entry.info.clone()).collect()
    }

    pub fn get_rule_set(&self, id: &str) -> Option<RuleSetInfo> {
        self.sets.get(id).map(|entry| entry.info.clone())
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> Result<RuleSetInfo, String> {
        let entry = self
            .sets
            .get_mut(id)
            .ok_or_else(|| "rule set not found".to_string())?;
        if enabled && entry.compiled.is_none() {
            return Err("rule set has compile errors and cannot be enabled".to_string());
        }
        entry.info.enabled = enabled;
        entry.info.updated_at = Utc::now();
        Ok(entry.info.clone())
    }

    pub fn remove_rule_set(&mut self, id: &str) -> bool {
        self.sets.remove(id).is_some()
    }

    /// 所有启用且编译成功的规则集中的规则总数。
    pub fn enabled_rule_count(&self) -> usize {
        self.sets
            .values()
            .filter(|entry| entry.info.enabled && entry.compiled.is_some())
            .map(|entry| entry.info.rule_count)
            .sum()
    }

    pub fn has_compile_errors(&self) -> bool {
        self.sets.values().any(|entry| entry.info.error.is_some())
    }

    fn scan_with<F>(&self, mut run: F) -> Result<Vec<YaraMatch>, String>
    where
        F: FnMut(&mut yara_x::Scanner) -> Result<Vec<RawMatch>, String>,
    {
        let mut all = Vec::new();
        for entry in self.sets.values() {
            if !entry.info.enabled {
                continue;
            }
            let Some(rules) = &entry.compiled else {
                continue;
            };
            let mut scanner = yara_x::Scanner::new(rules);
            for raw in run(&mut scanner)? {
                all.push(YaraMatch {
                    rule_set: entry.info.id.clone(),
                    rule_id: raw.rule_id,
                    namespace: raw.namespace,
                    tags: raw.tags,
                    severity: raw.severity,
                    score: raw.score,
                    metadata: raw.metadata,
                });
            }
        }
        Ok(all)
    }

    /// 扫描文件。任意启用规则集扫描失败都会返回错误（由调用方记录，不崩溃）。
    pub fn scan_file(&mut self, path: &std::path::Path) -> Result<Vec<YaraMatch>, String> {
        self.scan_with(|scanner| {
            let results = scanner
                .scan_file(path)
                .map_err(|error| format!("YARA scan_file failed: {error}"))?;
            Ok(extract_matches(&results))
        })
    }

    /// 扫描内存数据（可访问的内存缓冲区）。
    pub fn scan_bytes(&mut self, data: &[u8]) -> Result<Vec<YaraMatch>, String> {
        self.scan_with(|scanner| {
            let results = scanner
                .scan(data)
                .map_err(|error| format!("YARA scan failed: {error}"))?;
            Ok(extract_matches(&results))
        })
    }
}

struct RawMatch {
    rule_id: String,
    namespace: String,
    tags: Vec<String>,
    metadata: Value,
    severity: Severity,
    score: u8,
}

fn extract_matches<'a>(results: &'a yara_x::ScanResults<'a, '_>) -> Vec<RawMatch> {
    let mut out = Vec::new();
    for rule in results.matching_rules() {
        let mut metadata = Map::new();
        let mut severity: Option<Severity> = None;
        let mut score: Option<u8> = None;
        for (key, value) in rule.metadata() {
            let json_value = match value {
                yara_x::MetaValue::Integer(v) => Value::from(v),
                yara_x::MetaValue::Float(v) => Value::from(v),
                yara_x::MetaValue::Bool(v) => Value::from(v),
                yara_x::MetaValue::String(v) => Value::from(v),
                yara_x::MetaValue::Bytes(bytes) => {
                    Value::from(crate::identity::hex(bytes))
                }
            };
            if key.eq_ignore_ascii_case("severity") {
                if let Some(text) = json_value.as_str() {
                    severity = Severity::parse(text);
                }
            }
            if key.eq_ignore_ascii_case("score") {
                score = json_value.as_u64().map(|v| v.min(100) as u8);
            }
            metadata.insert(key.to_string(), json_value);
        }
        let tags: Vec<String> = rule.tags().map(|tag| tag.identifier().to_string()).collect();
        let severity = severity.unwrap_or_else(|| {
            if tags.iter().any(|tag| tag.eq_ignore_ascii_case("critical")) {
                Severity::Critical
            } else {
                Severity::High
            }
        });
        out.push(RawMatch {
            rule_id: rule.identifier().to_string(),
            namespace: rule.namespace().to_string(),
            tags,
            metadata: Value::Object(metadata),
            severity,
            score: score.unwrap_or(severity.base_score()),
        });
    }
    out
}

fn bump_version(version: &str) -> String {
    let mut parts: Vec<u32> = version
        .split('.')
        .filter_map(|part| part.parse::<u32>().ok())
        .collect();
    if parts.is_empty() {
        return "1.0.0".to_string();
    }
    while parts.len() < 3 {
        parts.push(0);
    }
    parts[2] = parts[2].saturating_add(1);
    format!("{}.{}.{}", parts[0], parts[1], parts[2])
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE_A: &str = r#"
rule Test_A : test {
    meta:
        severity = "high"
        score = 70
        description = "test rule A"
    strings:
        $a = "AEGIRN_TEST_MARKER"
    condition:
        $a
}
"#;

    const RULE_B: &str = r#"
rule Test_B : critical {
    strings:
        $a = { 4D 5A 90 00 }
    condition:
        $a
}
"#;

    #[test]
    fn compiles_and_scans_bytes_with_metadata() {
        let mut engine = YaraEngine::new();
        let info = engine.add_rule_set("base", "Base Rules", RULE_A, true).unwrap();
        assert_eq!(info.rule_count, 1);
        assert_eq!(info.version, "1.0.0");
        assert!(info.error.is_none());

        let matches = engine.scan_bytes(b"xx AEGIRN_TEST_MARKER yy").unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].rule_id, "Test_A");
        assert_eq!(matches[0].rule_set, "base");
        assert!(matches[0].tags.contains(&"test".to_string()));
        assert_eq!(matches[0].severity, Severity::High);
        assert_eq!(matches[0].score, 70);
        assert_eq!(matches[0].metadata["description"], "test rule A");
        assert_eq!(matches[0].namespace, "default");
    }

    #[test]
    fn scans_file_and_multiple_rule_sets() {
        let mut engine = YaraEngine::new();
        engine.add_rule_set("a", "A", RULE_A, true).unwrap();
        engine.add_rule_set("b", "B", RULE_B, true).unwrap();
        assert_eq!(engine.enabled_rule_count(), 2);
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sample.bin");
        std::fs::write(&file, b"MZ\x90\x00 AEGIRN_TEST_MARKER").unwrap();
        let matches = engine.scan_file(&file).unwrap();
        assert_eq!(matches.len(), 2);
        let b = matches.iter().find(|m| m.rule_id == "Test_B").unwrap();
        assert_eq!(b.severity, Severity::Critical, "critical tag inferred");
        assert_eq!(b.rule_set, "b");
    }

    #[test]
    fn invalid_rule_is_rejected_without_breaking_existing_sets() {
        let mut engine = YaraEngine::new();
        engine.add_rule_set("good", "Good", RULE_A, true).unwrap();
        let err = engine.add_rule_set("bad", "Bad", "rule Broken { condition: $undefined }", true).unwrap_err();
        assert!(!err.is_empty());
        assert!(engine.get_rule_set("bad").is_none(), "failed compile must not be registered");
        // 已有规则集仍能正常工作。
        assert_eq!(engine.scan_bytes(b"AEGIRN_TEST_MARKER").unwrap().len(), 1);
    }

    #[test]
    fn enable_disable_and_version_bump() {
        let mut engine = YaraEngine::new();
        engine.add_rule_set("set", "Set", RULE_A, true).unwrap();
        assert_eq!(engine.scan_bytes(b"AEGIRN_TEST_MARKER").unwrap().len(), 1);

        engine.set_enabled("set", false).unwrap();
        assert!(engine.scan_bytes(b"AEGIRN_TEST_MARKER").unwrap().is_empty());
        assert_eq!(engine.enabled_rule_count(), 0);

        engine.set_enabled("set", true).unwrap();
        let info = engine.add_rule_set("set", "Set v2", RULE_A, true).unwrap();
        assert_eq!(info.version, "1.0.1");
        assert_eq!(engine.list_rule_sets().len(), 1);

        assert!(engine.set_enabled("missing", true).is_err());
        assert!(engine.remove_rule_set("set"));
        assert!(!engine.remove_rule_set("set"));
        assert!(engine.add_rule_set("bad id", "x", RULE_A, true).is_err());
        assert!(engine.add_rule_set("set2", "x", "", true).is_err());
    }

    #[test]
    fn failed_rule_set_from_disk_is_reported_and_cannot_be_enabled() {
        let mut engine = YaraEngine::new();
        engine.record_external_error("broken", "Broken", "not yara", true, "parse error");
        let info = engine.get_rule_set("broken").unwrap();
        assert!(info.error.is_some());
        assert!(!info.enabled);
        assert!(engine.has_compile_errors());
        assert!(engine.set_enabled("broken", true).is_err());
        assert!(engine.scan_bytes(b"anything").unwrap().is_empty());
    }
}
