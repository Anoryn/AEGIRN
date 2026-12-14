use std::path::PathBuf;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use aegirn_app_common::{DeviceId, AEGIRNResult};

/// 模块健康状态。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum HealthStatus {
    Starting,
    Healthy,
    Degraded,
    Unhealthy,
    Stopped,
}

/// 模块健康快照，供 diagnostics 与 API 聚合展示。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleHealth {
    pub name: String,
    pub status: HealthStatus,
    pub message: Option<String>,
}

impl ModuleHealth {
    pub fn new(name: impl Into<String>, status: HealthStatus) -> Self {
        Self {
            name: name.into(),
            status,
            message: None,
        }
    }

    pub fn healthy(name: impl Into<String>) -> Self {
        Self::new(name, HealthStatus::Healthy)
    }

    pub fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = Some(message.into());
        self
    }
}

/// 模块启动上下文。由 `app` 二进制构造并传给所有模块。
#[derive(Debug, Clone)]
pub struct ModuleContext {
    pub device_id: DeviceId,
    pub data_dir: PathBuf,
}

/// 所有后台模块的统一生命周期接口。
///
/// 实现者必须保证：
/// - `start` 幂等，重复调用不产生重复任务；
/// - `stop` 可中断阻塞等待，支持优雅关闭；
/// - `health` 不抛错，只返回可展示的状态。
#[async_trait]
pub trait Module: Send + Sync {
    fn name(&self) -> &'static str;

    async fn start(&mut self, ctx: &ModuleContext) -> AEGIRNResult<()>;

    async fn stop(&mut self) -> AEGIRNResult<()>;

    async fn health(&self) -> ModuleHealth;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_serialization_is_stable() {
        let health = ModuleHealth::healthy("collector-windows").with_message("running");
        let json = serde_json::to_string(&health).unwrap();
        assert!(json.contains("\"status\":\"healthy\""));
        let decoded: ModuleHealth = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.status, HealthStatus::Healthy);
    }

    #[tokio::test]
    async fn dummy_module_lifecycle() {
        struct Dummy;

        #[async_trait]
        impl Module for Dummy {
            fn name(&self) -> &'static str {
                "dummy"
            }
            async fn start(&mut self, _ctx: &ModuleContext) -> AEGIRNResult<()> {
                Ok(())
            }
            async fn stop(&mut self) -> AEGIRNResult<()> {
                Ok(())
            }
            async fn health(&self) -> ModuleHealth {
                ModuleHealth::healthy(self.name())
            }
        }

        let ctx = ModuleContext {
            device_id: DeviceId::new(),
            data_dir: PathBuf::from("."),
        };
        let mut module = Dummy;
        module.start(&ctx).await.unwrap();
        assert_eq!(module.health().await.status, HealthStatus::Healthy);
        module.stop().await.unwrap();
    }
}
