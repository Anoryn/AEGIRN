//! 非 Windows 平台的占位实现。
//!
//! 本模块的验收目标是 Windows 真实进程采集；其它平台只保证工作区可编译，
//! 明确返回 `E_NOT_IMPLEMENTED`，不提供任何模拟事件。

use std::sync::Arc;

use async_trait::async_trait;
use usp_app_common::{DeviceId, USPError, USPResult};
use usp_app_core::{HealthStatus, Module, ModuleContext, ModuleHealth};
use usp_collector_core::{
    CollectorMetrics, CollectorMetricsSnapshot, FileCollectorConfig, FileCollectorMetrics,
    FileMetricsSnapshot, InstanceTracker, ProcessCollectorConfig, ResolvedEventSink,
    ResolvedFileEventSink,
};

use crate::{CollectorState, CollectorStatus, FileCollectorStatus};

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

    /// 非 Windows 平台没有实例追踪表，返回空句柄以保持调用面一致。
    pub fn tracker(&self) -> Arc<std::sync::Mutex<InstanceTracker>> {
        Arc::new(std::sync::Mutex::new(InstanceTracker::new(
            DeviceId::new(),
            1,
        )))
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

/// 非 Windows 平台的文件采集器占位实现：明确不可用，不产生模拟事件。
pub struct WindowsFileCollector {
    config: FileCollectorConfig,
    _sink: Arc<dyn ResolvedFileEventSink>,
    state: CollectorState,
    last_error: Option<String>,
}

impl WindowsFileCollector {
    pub fn new(
        config: FileCollectorConfig,
        sink: Arc<dyn ResolvedFileEventSink>,
        _tracker: Option<Arc<std::sync::Mutex<InstanceTracker>>>,
    ) -> Self {
        Self {
            config,
            _sink: sink,
            state: CollectorState::Stopped,
            last_error: None,
        }
    }

    pub fn config(&self) -> &FileCollectorConfig {
        &self.config
    }

    pub fn metrics(&self) -> Arc<FileCollectorMetrics> {
        Arc::new(FileCollectorMetrics::default())
    }

    pub fn status(&self) -> FileCollectorStatus {
        let mut status = FileCollectorStatus::new(self.config.session_name.clone());
        status.state = self.state;
        status.last_error = self.last_error.clone();
        status.metrics = FileMetricsSnapshot::default();
        status
    }

    pub async fn start_with_device(&mut self, _device_id: DeviceId) -> USPResult<()> {
        let error = USPError::NotImplemented("windows_file_collector");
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
impl Module for WindowsFileCollector {
    fn name(&self) -> &'static str {
        "collector-file"
    }

    async fn start(&mut self, ctx: &ModuleContext) -> USPResult<()> {
        self.start_with_device(ctx.device_id).await
    }

    async fn stop(&mut self) -> USPResult<()> {
        self.stop_collector().await
    }

    async fn health(&self) -> ModuleHealth {
        ModuleHealth::new(self.name(), HealthStatus::Unhealthy)
            .with_message("windows file collector is unavailable on this platform")
    }
}
