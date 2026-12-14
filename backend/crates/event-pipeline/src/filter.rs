//! 事件过滤（阶段 2 / M2）。
//!
//! 过滤规则支持配置与版本管理；所有过滤行为必须计入统计，禁止静默丢弃。

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tracing::debug;
use aegirn_app_common::{AEGIRNError, AEGIRNResult};
use aegirn_event_model::{EventType, Severity, UnifiedEvent};

/// 过滤动作。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FilterAction {
    Allow,
    Deny,
}

/// 单条过滤规则。多个条件为 AND 关系（全部匹配才触发动作）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FilterRule {
    pub id: String,
    pub action: FilterAction,
    pub enabled: bool,
    /// 匹配这些事件类型（为空表示不限）。
    pub event_types: Vec<EventType>,
    /// 匹配这些来源前缀（为空表示不限）。
    pub source_prefixes: Vec<String>,
    /// 最低严重级别（None 表示不限）。
    pub min_severity: Option<Severity>,
    /// 采集范围路径前缀（用于文件事件，为空表示不限）。
    pub path_prefixes: Vec<String>,
    /// 排除的路径片段（命中即排除，用于敏感/临时目录）。
    pub exclude_path_contains: Vec<String>,
}

impl Default for FilterRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            action: FilterAction::Deny,
            enabled: true,
            event_types: Vec::new(),
            source_prefixes: Vec::new(),
            min_severity: None,
            path_prefixes: Vec::new(),
            exclude_path_contains: Vec::new(),
        }
    }
}

fn path_of(event: &UnifiedEvent) -> Option<&str> {
    event.payload.get("path").and_then(|v| v.as_str())
}

impl FilterRule {
    fn matches(&self, event: &UnifiedEvent) -> bool {
        if !self.enabled {
            return false;
        }

        if !self.event_types.is_empty() && !self.event_types.contains(&event.event_type) {
            return false;
        }

        if !self.source_prefixes.is_empty()
            && !self
                .source_prefixes
                .iter()
                .any(|p| event.source.starts_with(p))
        {
            return false;
        }

        if let Some(min) = self.min_severity {
            if event.severity < min {
                return false;
            }
        }

        if let Some(path) = path_of(event) {
            // path_prefixes 限定采集范围；exclude_path_contains 指定要排除（拒绝）的路径片段。
            // 两者同时存在时为 AND 关系：范围内且命中排除片段才触发规则动作。
            if !self.path_prefixes.is_empty()
                && !self.path_prefixes.iter().any(|p| path.starts_with(p))
            {
                return false;
            }
            if !self.exclude_path_contains.is_empty()
                && !self
                    .exclude_path_contains
                    .iter()
                    .any(|frag| path.contains(frag))
            {
                return false;
            }
        } else if !self.path_prefixes.is_empty() || !self.exclude_path_contains.is_empty() {
            // 规则限定路径但事件无路径字段 → 不匹配
            return false;
        }

        true
    }
}

/// 过滤配置（含版本号，支持版本管理与热更新）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FilterConfig {
    pub version: u32,
    pub rules: Vec<FilterRule>,
}

impl Default for FilterConfig {
    fn default() -> Self {
        Self {
            version: 1,
            rules: Vec::new(),
        }
    }
}

impl FilterConfig {
    pub fn validate(&self) -> AEGIRNResult<()> {
        let mut ids = HashSet::new();
        for rule in &self.rules {
            if rule.id.is_empty() {
                return Err(AEGIRNError::Config(
                    "filter rule id must not be empty".to_string(),
                ));
            }
            if !ids.insert(rule.id.clone()) {
                return Err(AEGIRNError::Config(format!(
                    "duplicate filter rule id: {}",
                    rule.id
                )));
            }
        }
        Ok(())
    }
}

/// 过滤结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterOutcome {
    Allow,
    Denied { rule_id: String },
}

/// 过滤统计（可观测性）。
#[derive(Debug, Default)]
pub struct FilterStats {
    pub evaluated: AtomicU64,
    pub allowed: AtomicU64,
    pub denied: AtomicU64,
    pub denied_by_rule: std::sync::Mutex<HashMap<String, u64>>,
}

use std::collections::HashMap;

impl FilterStats {
    pub fn snapshot(&self) -> FilterStatsSnapshot {
        let by_rule = self
            .denied_by_rule
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();
        FilterStatsSnapshot {
            evaluated: self.evaluated.load(Ordering::Relaxed),
            allowed: self.allowed.load(Ordering::Relaxed),
            denied: self.denied.load(Ordering::Relaxed),
            denied_by_rule: by_rule,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterStatsSnapshot {
    pub evaluated: u64,
    pub allowed: u64,
    pub denied: u64,
    pub denied_by_rule: HashMap<String, u64>,
}

/// 过滤引擎。持有当前配置与统计，支持热更新规则集。
pub struct FilterEngine {
    config: Arc<tokio::sync::RwLock<FilterConfig>>,
    stats: Arc<FilterStats>,
}

impl FilterEngine {
    pub fn new(config: FilterConfig) -> AEGIRNResult<Self> {
        config.validate()?;
        Ok(Self {
            config: Arc::new(tokio::sync::RwLock::new(config)),
            stats: Arc::new(FilterStats::default()),
        })
    }

    /// 热更新过滤规则（版本必须递增）。
    pub async fn update(&self, next: FilterConfig) -> AEGIRNResult<()> {
        next.validate()?;
        let mut guard = self.config.write().await;
        if next.version <= guard.version {
            return Err(AEGIRNError::Config(format!(
                "filter config version must increase: current={}, next={}",
                guard.version, next.version
            )));
        }
        *guard = next;
        Ok(())
    }

    pub async fn version(&self) -> u32 {
        self.config.read().await.version
    }

    pub fn stats(&self) -> Arc<FilterStats> {
        self.stats.clone()
    }

    /// 评估事件。规则按序匹配，第一个命中的规则决定结果。
    pub async fn evaluate(&self, event: &UnifiedEvent) -> FilterOutcome {
        self.stats.evaluated.fetch_add(1, Ordering::Relaxed);
        let guard = self.config.read().await;

        for rule in &guard.rules {
            if rule.matches(event) {
                match rule.action {
                    FilterAction::Allow => {
                        self.stats.allowed.fetch_add(1, Ordering::Relaxed);
                        debug!(rule = %rule.id, "event allowed by filter");
                        return FilterOutcome::Allow;
                    }
                    FilterAction::Deny => {
                        self.stats.denied.fetch_add(1, Ordering::Relaxed);
                        if let Ok(mut map) = self.stats.denied_by_rule.lock() {
                            *map.entry(rule.id.clone()).or_insert(0) += 1;
                        }
                        debug!(rule = %rule.id, "event denied by filter");
                        return FilterOutcome::Denied {
                            rule_id: rule.id.clone(),
                        };
                    }
                }
            }
        }

        // 默认允许（无规则命中）
        self.stats.allowed.fetch_add(1, Ordering::Relaxed);
        FilterOutcome::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use aegirn_app_common::DeviceId;
    use aegirn_event_model::Severity;

    fn event(
        event_type: EventType,
        source: &str,
        severity: Severity,
        path: Option<&str>,
    ) -> UnifiedEvent {
        let mut payload = serde_json::json!({});
        if let Some(p) = path {
            payload = serde_json::json!({"path": p});
        }
        UnifiedEvent::new(
            DeviceId::new(),
            event_type,
            Utc::now(),
            source,
            severity,
            payload,
        )
    }

    #[test]
    fn config_rejects_duplicate_ids() {
        let cfg = FilterConfig {
            version: 1,
            rules: vec![
                FilterRule {
                    id: "r1".into(),
                    ..Default::default()
                },
                FilterRule {
                    id: "r1".into(),
                    ..Default::default()
                },
            ],
        };
        assert!(cfg.validate().is_err());
    }

    #[tokio::test]
    async fn filters_by_event_type() {
        let cfg = FilterConfig {
            version: 1,
            rules: vec![FilterRule {
                id: "deny-dns".into(),
                action: FilterAction::Deny,
                event_types: vec![EventType::Dns],
                ..Default::default()
            }],
        };
        let engine = FilterEngine::new(cfg).unwrap();

        assert!(matches!(
            engine
                .evaluate(&event(EventType::Dns, "test", Severity::Info, None))
                .await,
            FilterOutcome::Denied { .. }
        ));
        assert_eq!(
            engine
                .evaluate(&event(EventType::Process, "test", Severity::Info, None))
                .await,
            FilterOutcome::Allow
        );
    }

    #[tokio::test]
    async fn filters_by_source_prefix() {
        let cfg = FilterConfig {
            version: 1,
            rules: vec![FilterRule {
                id: "deny-debug".into(),
                action: FilterAction::Deny,
                source_prefixes: vec!["debug.".into()],
                ..Default::default()
            }],
        };
        let engine = FilterEngine::new(cfg).unwrap();
        assert!(matches!(
            engine
                .evaluate(&event(
                    EventType::Process,
                    "debug.test",
                    Severity::Info,
                    None
                ))
                .await,
            FilterOutcome::Denied { .. }
        ));
        assert_eq!(
            engine
                .evaluate(&event(
                    EventType::Process,
                    "etw.kernel",
                    Severity::Info,
                    None
                ))
                .await,
            FilterOutcome::Allow
        );
    }

    #[tokio::test]
    async fn filters_by_severity() {
        let cfg = FilterConfig {
            version: 1,
            rules: vec![FilterRule {
                id: "deny-low".into(),
                action: FilterAction::Deny,
                min_severity: Some(Severity::High),
                ..Default::default()
            }],
        };
        let engine = FilterEngine::new(cfg).unwrap();
        assert_eq!(
            engine
                .evaluate(&event(EventType::File, "test", Severity::Low, None))
                .await,
            FilterOutcome::Allow
        );
        assert!(matches!(
            engine
                .evaluate(&event(EventType::File, "test", Severity::High, None))
                .await,
            FilterOutcome::Denied { .. }
        ));
    }

    #[tokio::test]
    async fn exclusion_and_path_scope() {
        let cfg = FilterConfig {
            version: 1,
            rules: vec![FilterRule {
                id: "scope-temp".into(),
                action: FilterAction::Deny,
                event_types: vec![EventType::File],
                path_prefixes: vec!["C:\\Users\\".into()],
                exclude_path_contains: vec!["\\Temp\\".into()],
                ..Default::default()
            }],
        };
        let engine = FilterEngine::new(cfg).unwrap();

        assert_eq!(
            engine
                .evaluate(&event(
                    EventType::File,
                    "test",
                    Severity::Info,
                    Some("C:\\Users\\alice\\doc.txt")
                ))
                .await,
            FilterOutcome::Allow
        );
        assert!(matches!(
            engine
                .evaluate(&event(
                    EventType::File,
                    "test",
                    Severity::Info,
                    Some("C:\\Users\\alice\\Temp\\x.txt")
                ))
                .await,
            FilterOutcome::Denied { .. }
        ));
        assert_eq!(
            engine
                .evaluate(&event(
                    EventType::File,
                    "test",
                    Severity::Info,
                    Some("D:\\data\\x.txt")
                ))
                .await,
            FilterOutcome::Allow
        );
    }

    #[tokio::test]
    async fn stats_record_all_decisions() {
        let cfg = FilterConfig {
            version: 1,
            rules: vec![FilterRule {
                id: "deny-dns".into(),
                action: FilterAction::Deny,
                event_types: vec![EventType::Dns],
                ..Default::default()
            }],
        };
        let engine = FilterEngine::new(cfg).unwrap();
        engine
            .evaluate(&event(EventType::Dns, "test", Severity::Info, None))
            .await;
        engine
            .evaluate(&event(EventType::Process, "test", Severity::Info, None))
            .await;

        let stats = engine.stats().snapshot();
        assert_eq!(stats.evaluated, 2);
        assert_eq!(stats.denied, 1);
        assert_eq!(stats.allowed, 1);
        assert_eq!(stats.denied_by_rule.get("deny-dns"), Some(&1));
    }

    #[tokio::test]
    async fn hot_update_requires_version_increase() {
        let cfg = FilterConfig {
            version: 1,
            rules: vec![],
        };
        let engine = FilterEngine::new(cfg).unwrap();
        let bad = FilterConfig {
            version: 1,
            rules: vec![],
        };
        assert!(engine.update(bad).await.is_err());
        let good = FilterConfig {
            version: 2,
            rules: vec![],
        };
        assert!(engine.update(good).await.is_ok());
        assert_eq!(engine.version().await, 2);
    }
}
