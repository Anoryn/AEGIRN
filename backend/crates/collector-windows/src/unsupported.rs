//! 非 Windows 平台的占位实现。
//!
//! 本模块的验收目标是 Windows 真实进程采集；其它平台只保证工作区可编译，
//! 明确返回 `E_NOT_IMPLEMENTED`，不提供任何模拟事件。

use std::sync::Arc;

use async_trait::async_trait;
use aegirn_app_common::{DeviceId, AEGIRNError, AEGIRNResult};
use aegirn_app_core::{HealthStatus, Module, ModuleContext, ModuleHealth};
use aegirn_collector_core::{
    CollectorMetrics, CollectorMetricsSnapshot, FileCollectorConfig, FileCollectorMetrics,
    DnsCollectorConfig, DnsCollectorMetrics, DnsEventSink, DnsMetricsSnapshot, FileMetricsSnapshot,
    InstanceTracker, NetworkCollectorConfig, NetworkCollectorMetrics, NetworkEventSink,
    NetworkMetricsSnapshot, PersistenceCollectorMetrics, PersistenceEventSink,
    PersistenceMetricsSnapshot, ProcessCollectorConfig, RegistryCollectorConfig, ResolvedEventSink,
    ResolvedFileEventSink,
};

use crate::{
    CollectorState, CollectorStatus, DnsCollectorStatus, FileCollectorStatus, NetworkCollectorStatus,
};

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

    pub fn health_snapshot(&self) -> ModuleHealth {
        ModuleHealth::new("collector-windows", HealthStatus::Unhealthy)
            .with_message("windows process collector is unavailable on this platform")
    }

    pub async fn start_with_device(&mut self, _device_id: DeviceId) -> AEGIRNResult<()> {
        let error = AEGIRNError::NotImplemented("windows_process_collector");
        self.state = CollectorState::Failed;
        self.last_error = Some(error.to_string());
        Err(error)
    }

    pub async fn stop_collector(&mut self) -> AEGIRNResult<()> {
        self.state = CollectorState::Stopped;
        Ok(())
    }
}

#[async_trait]
impl Module for WindowsProcessCollector {
    fn name(&self) -> &'static str {
        "collector-windows"
    }

    async fn start(&mut self, ctx: &ModuleContext) -> AEGIRNResult<()> {
        self.start_with_device(ctx.device_id).await
    }

    async fn stop(&mut self) -> AEGIRNResult<()> {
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

    pub fn health_snapshot(&self) -> ModuleHealth {
        ModuleHealth::new("collector-file", HealthStatus::Unhealthy)
            .with_message("windows file collector is unavailable on this platform")
    }

    pub async fn start_with_device(&mut self, _device_id: DeviceId) -> AEGIRNResult<()> {
        let error = AEGIRNError::NotImplemented("windows_file_collector");
        self.state = CollectorState::Failed;
        self.last_error = Some(error.to_string());
        Err(error)
    }

    pub async fn stop_collector(&mut self) -> AEGIRNResult<()> {
        self.state = CollectorState::Stopped;
        Ok(())
    }
}

#[async_trait]
impl Module for WindowsFileCollector {
    fn name(&self) -> &'static str {
        "collector-file"
    }

    async fn start(&mut self, ctx: &ModuleContext) -> AEGIRNResult<()> {
        self.start_with_device(ctx.device_id).await
    }

    async fn stop(&mut self) -> AEGIRNResult<()> {
        self.stop_collector().await
    }

    async fn health(&self) -> ModuleHealth {
        ModuleHealth::new(self.name(), HealthStatus::Unhealthy)
            .with_message("windows file collector is unavailable on this platform")
    }
}

/// 非 Windows 平台网络采集器占位：明确不可用，不产生模拟事件。
pub struct WindowsNetworkCollector {
    config: NetworkCollectorConfig,
    _sink: Arc<dyn NetworkEventSink>,
}

impl WindowsNetworkCollector {
    pub fn new(
        config: NetworkCollectorConfig,
        sink: Arc<dyn NetworkEventSink>,
        _tracker: Option<Arc<std::sync::Mutex<InstanceTracker>>>,
    ) -> Self {
        Self {
            config,
            _sink: sink,
        }
    }
    pub fn config(&self) -> &NetworkCollectorConfig {
        &self.config
    }
    pub fn metrics(&self) -> Arc<NetworkCollectorMetrics> {
        Arc::new(NetworkCollectorMetrics::default())
    }
    pub fn status(&self) -> NetworkCollectorStatus {
        NetworkCollectorStatus::new(self.config.session_name.clone())
    }
    pub fn health_snapshot(&self) -> ModuleHealth {
        ModuleHealth::new("collector-network", HealthStatus::Unhealthy)
            .with_message("windows network collector is unavailable on this platform")
    }
    pub async fn start_with_device(&mut self, _device: DeviceId) -> AEGIRNResult<()> {
        Err(AEGIRNError::NotImplemented("windows_network_collector"))
    }
    pub async fn stop_collector(&mut self) -> AEGIRNResult<()> {
        Ok(())
    }
}

#[async_trait]
impl Module for WindowsNetworkCollector {
    fn name(&self) -> &'static str {
        "collector-network"
    }
    async fn start(&mut self, ctx: &ModuleContext) -> AEGIRNResult<()> {
        self.start_with_device(ctx.device_id).await
    }
    async fn stop(&mut self) -> AEGIRNResult<()> {
        self.stop_collector().await
    }
    async fn health(&self) -> ModuleHealth {
        ModuleHealth::new(self.name(), HealthStatus::Unhealthy)
            .with_message("windows network collector is unavailable on this platform")
    }
}

/// 非 Windows 平台 DNS 采集器占位：明确不可用，不产生模拟事件。
pub struct WindowsDnsCollector {
    config: DnsCollectorConfig,
    _sink: Arc<dyn DnsEventSink>,
}

impl WindowsDnsCollector {
    pub fn new(config: DnsCollectorConfig, sink: Arc<dyn DnsEventSink>) -> Self {
        Self {
            config,
            _sink: sink,
        }
    }
    pub fn with_tracker(self, _tracker: Option<Arc<std::sync::Mutex<InstanceTracker>>>) -> Self {
        self
    }
    pub fn config(&self) -> &DnsCollectorConfig {
        &self.config
    }
    pub fn metrics(&self) -> Arc<DnsCollectorMetrics> {
        Arc::new(DnsCollectorMetrics::default())
    }
    pub fn status(&self) -> DnsCollectorStatus {
        DnsCollectorStatus::new(self.config.session_name.clone())
    }
    pub fn health_snapshot(&self) -> ModuleHealth {
        ModuleHealth::new("collector-dns", HealthStatus::Unhealthy)
            .with_message("windows dns collector is unavailable on this platform")
    }
    pub async fn start_with_device(&mut self, _device: DeviceId) -> AEGIRNResult<()> {
        Err(AEGIRNError::NotImplemented("windows_dns_collector"))
    }
    pub async fn stop_collector(&mut self) -> AEGIRNResult<()> {
        Ok(())
    }
}

#[async_trait]
impl Module for WindowsDnsCollector {
    fn name(&self) -> &'static str {
        "collector-dns"
    }
    async fn start(&mut self, ctx: &ModuleContext) -> AEGIRNResult<()> {
        self.start_with_device(ctx.device_id).await
    }
    async fn stop(&mut self) -> AEGIRNResult<()> {
        self.stop_collector().await
    }
    async fn health(&self) -> ModuleHealth {
        ModuleHealth::new(self.name(), HealthStatus::Unhealthy)
            .with_message("windows dns collector is unavailable on this platform")
    }
}

/// 非 Windows 平台的持久化防护状态占位。
#[derive(Debug, Clone, serde::Serialize)]
pub struct RegistryCollectorStatus {
    pub state: CollectorState,
    pub session_name: String,
}

impl RegistryCollectorStatus {
    pub fn new(session_name: impl Into<String>) -> Self {
        Self {
            state: CollectorState::Stopped,
            session_name: session_name.into(),
        }
    }
}

/// 非 Windows 平台持久化防护采集器占位：明确不可用，不产生模拟事件。
pub struct WindowsRegistryCollector {
    config: RegistryCollectorConfig,
    _sink: Arc<dyn PersistenceEventSink>,
}

impl WindowsRegistryCollector {
    pub fn new(config: RegistryCollectorConfig, sink: Arc<dyn PersistenceEventSink>) -> Self {
        Self {
            config,
            _sink: sink,
        }
    }
    pub fn with_tracker(self, _tracker: Option<Arc<std::sync::Mutex<InstanceTracker>>>) -> Self {
        self
    }
    pub fn config(&self) -> &RegistryCollectorConfig {
        &self.config
    }
    pub fn metrics(&self) -> Arc<PersistenceCollectorMetrics> {
        Arc::new(PersistenceCollectorMetrics::default())
    }
    pub fn status(&self) -> RegistryCollectorStatus {
        RegistryCollectorStatus::new(self.config.session_name.clone())
    }
    pub fn health_snapshot(&self) -> ModuleHealth {
        ModuleHealth::new("collector-registry", HealthStatus::Unhealthy)
            .with_message("windows persistence collector is unavailable on this platform")
    }
    pub async fn start_with_device(&mut self, _device: DeviceId) -> AEGIRNResult<()> {
        Err(AEGIRNError::NotImplemented("windows_registry_collector"))
    }
    pub async fn stop_collector(&mut self) -> AEGIRNResult<()> {
        Ok(())
    }
}

#[async_trait]
impl Module for WindowsRegistryCollector {
    fn name(&self) -> &'static str {
        "collector-registry"
    }
    async fn start(&mut self, ctx: &ModuleContext) -> AEGIRNResult<()> {
        self.start_with_device(ctx.device_id).await
    }
    async fn stop(&mut self) -> AEGIRNResult<()> {
        self.stop_collector().await
    }
    async fn health(&self) -> ModuleHealth {
        ModuleHealth::new(self.name(), HealthStatus::Unhealthy)
            .with_message("windows persistence collector is unavailable on this platform")
    }
}
