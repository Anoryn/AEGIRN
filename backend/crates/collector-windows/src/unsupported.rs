//! 非 Windows 平台的占位实现。
//!
//! 本模块的验收目标是 Windows 真实进程采集；其它平台只保证工作区可编译，
//! 明确返回 `E_NOT_IMPLEMENTED`，不提供任何模拟事件。

use std::sync::Arc;

use async_trait::async_trait;
use usp_app_common::{DeviceId, USPError, USPResult};
use usp_app_core::{HealthStatus, Module, ModuleContext, ModuleHealth};
use usp_collector_core::{CollectorMetrics, CollectorMetricsSnapshot, ProcessCollectorConfig, ResolvedEventSink};

use crate::{CollectorState, CollectorStatus};

pub struct WindowsProcessCollector {
    config: ProcessCollectorConfig,
    _sink: Arc<dyn ResolvedEventSink>,
    state: CollectorState,
    last_error: Option<String>,
}

impl WindowsProcessCollector {
    pub fn new(config: ProcessCollectorConfig, sink: Arc<dyn ResolvedEventSink>) -> Self {
        Self {
            config,
            _sink: sink,
            state: CollectorState::Stopped,
            last_error: None,
        }
    }

    pub fn config(&self) -> &ProcessCollectorConfig {
        &self.config
    }

    pub fn metrics(&self) -> Arc<CollectorMetrics> {
        Arc::new(CollectorMetrics::default())
    }

    pub fn status(&self) -> CollectorStatus {
        let mut status = CollectorStatus::new(self.config.session_name.clone());
        status.state = self.state;
        status.last_error = self.last_error.clone();
        status.metrics = CollectorMetricsSnapshot::default();
        status
    }

    pub async fn start_with_device(&mut self, _device_id: DeviceId) -> USPResult<()> {
        let error = USPError::NotImplemented("windows_process_collector");
        self.state = CollectorState::Failed;
        self.last_error = Some(error.to_string());
        Err(error)
    }

    pub async fn stop_collector(&mut self) -> USPResult<()> {
        self.state = CollectorState::Stopped;
        Ok(())
    }
}

#[async_trait]
impl Module for WindowsProcessCollector {
    fn name(&self) -> &'static str {
        "collector-windows"
    }

    async fn start(&mut self, ctx: &ModuleContext) -> USPResult<()> {
        self.start_with_device(ctx.device_id).await
    }

    async fn stop(&mut self) -> USPResult<()> {
        self.stop_collector().await
    }

    async fn health(&self) -> ModuleHealth {
        ModuleHealth::new(self.name(), HealthStatus::Unhealthy)
            .with_message("windows process collector is unavailable on this platform")
    }
}
