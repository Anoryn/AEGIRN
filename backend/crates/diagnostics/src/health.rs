use std::collections::HashMap;
use std::sync::RwLock;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use aegirn_app_common::AEGIRNResult;
use aegirn_app_core::{HealthStatus, ModuleHealth};

/// 服务整体状态。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OverallStatus {
    Healthy,
    Degraded,
    Unhealthy,
}

/// 健康检查响应体。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthReport {
    pub status: OverallStatus,
    pub generated_at: DateTime<Utc>,
    pub modules: Vec<ModuleHealth>,
}

impl HealthReport {
    /// 根据模块状态聚合整体状态。规则：
    /// - 任一 `Unhealthy` → `Unhealthy`
    /// - 否则任一 `Degraded`/`Starting` → `Degraded`
    /// - 否则 `Healthy`
    pub fn from_modules(modules: Vec<ModuleHealth>) -> Self {
        let status = if modules
            .iter()
            .any(|m| m.status == HealthStatus::Unhealthy)
        {
            OverallStatus::Unhealthy
        } else if modules.iter().any(|m| {
            matches!(m.status, HealthStatus::Degraded | HealthStatus::Starting)
        }) {
            OverallStatus::Degraded
        } else {
            OverallStatus::Healthy
        };

        Self {
            status,
            generated_at: Utc::now(),
            modules,
        }
    }
}

/// 线程安全的模块健康状态注册表。
#[derive(Debug, Default)]
pub struct HealthAggregator {
    modules: RwLock<HashMap<String, ModuleHealth>>,
}

impl Clone for HealthAggregator {
    fn clone(&self) -> Self {
        let snapshot = self
            .modules
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        Self {
            modules: RwLock::new(snapshot),
        }
    }
}

impl HealthAggregator {
    pub fn new() -> Self {
        Self::default()
    }

    /// 注册或更新一个模块的健康状态。
    pub fn update(&self, health: ModuleHealth) -> AEGIRNResult<()> {
        let mut guard = self
            .modules
            .write()
            .map_err(|_| aegirn_app_common::AEGIRNError::Internal("health lock poisoned".to_string()))?;
        guard.insert(health.name.clone(), health);
        Ok(())
    }

    /// 生成当前健康报告。模块按名称排序，保证输出稳定。
    pub fn report(&self) -> AEGIRNResult<HealthReport> {
        let guard = self
            .modules
            .read()
            .map_err(|_| aegirn_app_common::AEGIRNError::Internal("health lock poisoned".to_string()))?;
        let mut modules: Vec<ModuleHealth> = guard.values().cloned().collect();
        modules.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(HealthReport::from_modules(modules))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_precedence() {
        let report = HealthReport::from_modules(vec![
            ModuleHealth::healthy("a"),
            ModuleHealth::new("b", HealthStatus::Degraded),
        ]);
        assert_eq!(report.status, OverallStatus::Degraded);

        let report = HealthReport::from_modules(vec![
            ModuleHealth::healthy("a"),
            ModuleHealth::new("b", HealthStatus::Unhealthy),
        ]);
        assert_eq!(report.status, OverallStatus::Unhealthy);
    }

    #[test]
    fn aggregator_is_sorted() {
        let agg = HealthAggregator::new();
        agg.update(ModuleHealth::healthy("z")).unwrap();
        agg.update(ModuleHealth::healthy("a")).unwrap();
        let report = agg.report().unwrap();
        assert_eq!(report.status, OverallStatus::Healthy);
        assert_eq!(report.modules[0].name, "a");
    }
}
