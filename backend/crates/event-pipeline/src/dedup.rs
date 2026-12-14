//! 事件去重（阶段 2 / M4）。
//!
//! 基于事件指纹 + 时间窗口去重，按事件类型配置不同策略。
//! 关键保护：高危事件默认不去重，避免误删具有独立安全意义的事件。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tracing::debug;
use aegirn_app_common::AEGIRNResult;
use aegirn_event_model::{EventType, Severity, UnifiedEvent};

/// 单类型去重策略。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DedupPolicy {
    /// 是否启用该类型去重。
    pub enabled: bool,
    /// 去重时间窗口（秒）。
    pub window_sec: u64,
    /// 参与指纹计算的 payload 字段路径（为空表示使用整个 payload）。
    pub payload_fields: Vec<String>,
    /// 是否对该类型所有严重级别去重（false 时仅低危去重）。
    pub include_high_severity: bool,
}

impl Default for DedupPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            window_sec: 60,
            payload_fields: Vec::new(),
            include_high_severity: false,
        }
    }
}

/// 去重配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DedupConfig {
    pub version: u32,
    /// 各事件类型的策略（未列出的类型使用 default_policy）。
    pub policies: HashMap<String, DedupPolicy>,
    pub default_policy: DedupPolicy,
    /// 缓存清理间隔（秒）。
    pub cleanup_interval_sec: u64,
    /// 缓存最大条目数（防止内存无界增长）。
    pub max_entries: usize,
}

impl Default for DedupConfig {
    fn default() -> Self {
        let mut policies = HashMap::new();
        policies.insert(
            "network".to_string(),
            DedupPolicy {
                window_sec: 30,
                ..Default::default()
            },
        );
        policies.insert(
            "dns".to_string(),
            DedupPolicy {
                window_sec: 30,
                ..Default::default()
            },
        );
        policies.insert(
            "file".to_string(),
            DedupPolicy {
                window_sec: 120,
                ..Default::default()
            },
        );
        Self {
            version: 1,
            policies,
            default_policy: DedupPolicy::default(),
            cleanup_interval_sec: 300,
            max_entries: 100_000,
        }
    }
}

/// 去重结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DedupOutcome {
    Unique,
    Duplicate { fingerprint: String },
}

/// 去重统计。
#[derive(Debug, Default)]
pub struct DedupStats {
    pub checked: AtomicU64,
    pub unique: AtomicU64,
    pub duplicate: AtomicU64,
    pub protected_high_severity: AtomicU64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedupStatsSnapshot {
    pub checked: u64,
    pub unique: u64,
    pub duplicate: u64,
    pub protected_high_severity: u64,
}

impl DedupStats {
    pub fn snapshot(&self) -> DedupStatsSnapshot {
        DedupStatsSnapshot {
            checked: self.checked.load(Ordering::Relaxed),
            unique: self.unique.load(Ordering::Relaxed),
            duplicate: self.duplicate.load(Ordering::Relaxed),
            protected_high_severity: self.protected_high_severity.load(Ordering::Relaxed),
        }
    }
}

/// 去重引擎。
pub struct DedupEngine {
    config: Arc<RwLock<DedupConfig>>,
    /// fingerprint -> 首次出现的时间戳（秒）
    cache: Arc<RwLock<HashMap<String, i64>>>,
    stats: Arc<DedupStats>,
}

impl DedupEngine {
    pub fn new(config: DedupConfig) -> AEGIRNResult<Self> {
        if config.max_entries == 0 {
            return Err(aegirn_app_common::AEGIRNError::Config(
                "dedup.max_entries must be > 0".to_string(),
            ));
        }
        Ok(Self {
            config: Arc::new(RwLock::new(config)),
            cache: Arc::new(RwLock::new(HashMap::new())),
            stats: Arc::new(DedupStats::default()),
        })
    }

    pub fn stats(&self) -> Arc<DedupStats> {
        self.stats.clone()
    }

    /// 热更新去重配置（版本必须递增）。
    pub async fn update(&self, next: DedupConfig) -> AEGIRNResult<()> {
        let mut guard = self.config.write().await;
        if next.version <= guard.version {
            return Err(aegirn_app_common::AEGIRNError::Config(
                "dedup config version must increase".to_string(),
            ));
        }
        *guard = next;
        Ok(())
    }

    fn policy_for(config: &DedupConfig, event_type: EventType) -> DedupPolicy {
        config
            .policies
            .get(event_type.as_str())
            .cloned()
            .unwrap_or_else(|| config.default_policy.clone())
    }

    /// 计算事件指纹。
    /// 结合 source、event_type、process_instance_id 与（可配置的）payload 字段。
    /// 不使用 PID / 时间戳作为唯一依据。
    pub fn fingerprint(event: &UnifiedEvent, fields: &[String]) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(event.source.as_bytes());
        hasher.update(event.event_type.as_str().as_bytes());
        hasher.update(
            event
                .process_instance_id
                .map(|v| v.to_string())
                .unwrap_or_default()
                .as_bytes(),
        );

        if fields.is_empty() {
            hasher.update(event.payload.to_string().as_bytes());
        } else {
            for field in fields {
                if let Some(value) = event.payload.get(field) {
                    hasher.update(field.as_bytes());
                    hasher.update(value.to_string().as_bytes());
                }
            }
        }
        format!("{:x}", hasher.finalize())
    }

    /// 检查事件是否重复。
    pub async fn check(&self, event: &UnifiedEvent) -> DedupOutcome {
        self.stats.checked.fetch_add(1, Ordering::Relaxed);
        let config = self.config.read().await;
        let policy = Self::policy_for(&config, event.event_type);

        if !policy.enabled {
            self.stats.unique.fetch_add(1, Ordering::Relaxed);
            return DedupOutcome::Unique;
        }

        // 高危事件保护：默认不去重
        if event.severity >= Severity::High && !policy.include_high_severity {
            self.stats
                .protected_high_severity
                .fetch_add(1, Ordering::Relaxed);
            self.stats.unique.fetch_add(1, Ordering::Relaxed);
            return DedupOutcome::Unique;
        }

        let fingerprint = Self::fingerprint(event, &policy.payload_fields);
        let now = event.event_time.timestamp();
        let mut cache = self.cache.write().await;

        // 清理过期与超限
        cache.retain(|_, ts| now - *ts < policy.window_sec as i64);
        if cache.len() >= config.max_entries {
            cache.clear();
            debug!("dedup cache cleared due to size limit");
        }

        if let Some(first_seen) = cache.get(&fingerprint) {
            if now - *first_seen < policy.window_sec as i64 {
                self.stats.duplicate.fetch_add(1, Ordering::Relaxed);
                return DedupOutcome::Duplicate {
                    fingerprint: fingerprint.clone(),
                };
            }
        }

        cache.insert(fingerprint.clone(), now);
        self.stats.unique.fetch_add(1, Ordering::Relaxed);
        DedupOutcome::Unique
    }

    /// 清理过期缓存条目。使用最大窗口保守清理（保留仍可能有效的条目）。
    pub async fn cleanup(&self) -> usize {
        let config = self.config.read().await;
        let max_window = config
            .policies
            .values()
            .map(|p| p.window_sec)
            .max()
            .unwrap_or(0)
            .max(config.default_policy.window_sec) as i64;
        let now = chrono::Utc::now().timestamp();
        let mut cache = self.cache.write().await;
        let before = cache.len();
        cache.retain(|_, ts| now - *ts < max_window);
        before - cache.len()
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
        payload: serde_json::Value,
    ) -> UnifiedEvent {
        UnifiedEvent::new(
            DeviceId::new(),
            event_type,
            Utc::now(),
            source,
            severity,
            payload,
        )
    }

    #[tokio::test]
    async fn detects_duplicate_in_window() {
        let engine = DedupEngine::new(DedupConfig::default()).unwrap();
        let e1 = event(
            EventType::Network,
            "wfp",
            Severity::Low,
            serde_json::json!({"remote_addr": "1.2.3.4"}),
        );
        let e2 = e1.clone();
        assert_eq!(engine.check(&e1).await, DedupOutcome::Unique);
        assert!(matches!(
            engine.check(&e2).await,
            DedupOutcome::Duplicate { .. }
        ));
        assert_eq!(engine.stats().snapshot().duplicate, 1);
    }

    #[tokio::test]
    async fn different_payload_is_not_duplicate() {
        let engine = DedupEngine::new(DedupConfig::default()).unwrap();
        let e1 = event(
            EventType::Network,
            "wfp",
            Severity::Low,
            serde_json::json!({"remote_addr": "1.2.3.4"}),
        );
        let e2 = event(
            EventType::Network,
            "wfp",
            Severity::Low,
            serde_json::json!({"remote_addr": "5.6.7.8"}),
        );
        assert_eq!(engine.check(&e1).await, DedupOutcome::Unique);
        assert_eq!(engine.check(&e2).await, DedupOutcome::Unique);
    }

    #[tokio::test]
    async fn protects_high_severity_events() {
        let engine = DedupEngine::new(DedupConfig::default()).unwrap();
        let e = event(
            EventType::Security,
            "detection",
            Severity::Critical,
            serde_json::json!({"finding": "test"}),
        );
        assert_eq!(engine.check(&e).await, DedupOutcome::Unique);
        assert_eq!(engine.check(&e).await, DedupOutcome::Unique);
        assert_eq!(engine.stats().snapshot().protected_high_severity, 2);
    }

    #[tokio::test]
    async fn configured_fields_only() {
        let mut config = DedupConfig::default();
        config.default_policy = DedupPolicy {
            payload_fields: vec!["remote_addr".to_string()],
            include_high_severity: false,
            ..Default::default()
        };
        let engine = DedupEngine::new(config).unwrap();
        let e1 = event(
            EventType::System,
            "test",
            Severity::Low,
            serde_json::json!({"remote_addr": "1.1.1.1", "bytes": 10}),
        );
        let e2 = event(
            EventType::System,
            "test",
            Severity::Low,
            serde_json::json!({"remote_addr": "1.1.1.1", "bytes": 999}),
        );
        assert_eq!(engine.check(&e1).await, DedupOutcome::Unique);
        assert!(matches!(
            engine.check(&e2).await,
            DedupOutcome::Duplicate { .. }
        ));
    }

    #[tokio::test]
    async fn disabled_policy_allows_all() {
        let mut config = DedupConfig::default();
        config.default_policy.enabled = false;
        let engine = DedupEngine::new(config).unwrap();
        let e = event(
            EventType::Process,
            "test",
            Severity::Low,
            serde_json::json!({}),
        );
        assert_eq!(engine.check(&e).await, DedupOutcome::Unique);
        assert_eq!(engine.check(&e).await, DedupOutcome::Unique);
    }

    #[tokio::test]
    async fn hot_update_version_check() {
        let engine = DedupEngine::new(DedupConfig::default()).unwrap();
        let bad = DedupConfig {
            version: 1,
            ..Default::default()
        };
        assert!(engine.update(bad).await.is_err());
        let good = DedupConfig {
            version: 2,
            ..Default::default()
        };
        assert!(engine.update(good).await.is_ok());
    }

    #[test]
    fn fingerprint_is_deterministic() {
        let e = event(
            EventType::Dns,
            "dns",
            Severity::Low,
            serde_json::json!({"q": "x"}),
        );
        let f1 = DedupEngine::fingerprint(&e, &[]);
        let f2 = DedupEngine::fingerprint(&e, &[]);
        assert_eq!(f1, f2);
    }
}
