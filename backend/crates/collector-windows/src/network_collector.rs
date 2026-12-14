//! Windows 网络事件采集器：独立 ETW 会话、单线程分发、连接字节归并。

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::sync::mpsc::Receiver;
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};
use aegirn_app_common::{DeviceId, AEGIRNError, AEGIRNResult};
use aegirn_app_core::{HealthStatus, Module, ModuleContext, ModuleHealth};
use aegirn_collector_core::{
    channel, network_fields, InstanceTracker, NetworkCollectorConfig, NetworkCollectorMetrics,
    NetworkDirection, NetworkEventSink, NetworkProcessAttribution, RawNetworkEvent, SubmitOutcome,
};

use crate::constants::{KERNEL_NETWORK_PROVIDER, NETWORK_KEYWORDS};
use crate::etw::{EtwSession, ProviderSpec};
use crate::network_decode::NetworkCallbackContext;
use crate::session::{probe, ProbeReport};
use crate::{session_exists_named, CollectorState, NetworkCollectorStatus};

const CONNECTION_CACHE_CAPACITY: usize = 16_384;

pub struct WindowsNetworkCollector {
    config: NetworkCollectorConfig,
    sink: Arc<dyn NetworkEventSink>,
    metrics: Arc<NetworkCollectorMetrics>,
    tracker: Option<Arc<Mutex<InstanceTracker>>>,
    session: Option<EtwSession>,
    bridge: Option<aegirn_collector_core::bridge::Bridge<RawNetworkEvent>>,
    dispatcher: Option<JoinHandle<()>>,
    state: CollectorState,
    last_error: Option<String>,
    probe: ProbeReport,
}

impl WindowsNetworkCollector {
    pub fn new(
        config: NetworkCollectorConfig,
        sink: Arc<dyn NetworkEventSink>,
        tracker: Option<Arc<Mutex<InstanceTracker>>>,
    ) -> Self {
        let probe = ProbeReport {
            elevated: false,
            stale_session: false,
            session_name: config.session_name.clone(),
            message: "not probed".to_string(),
        };
        Self {
            config,
            sink,
            metrics: Arc::new(NetworkCollectorMetrics::default()),
            tracker,
            session: None,
            bridge: None,
            dispatcher: None,
            state: CollectorState::Stopped,
            last_error: None,
            probe,
        }
    }

    pub fn config(&self) -> &NetworkCollectorConfig {
        &self.config
    }
    pub fn metrics(&self) -> Arc<NetworkCollectorMetrics> {
        self.metrics.clone()
    }

    pub fn status(&self) -> NetworkCollectorStatus {
        NetworkCollectorStatus {
            state: self.state,
            session_name: self.config.session_name.clone(),
            session_started_at: self.session.as_ref().map(|session| session.started_at()),
            session_active: self
                .session
                .as_ref()
                .is_some_and(|session| session.is_running()),
            provider_enabled: self
                .session
                .as_ref()
                .is_some_and(|session| session.provider_enabled()),
            include_send_recv: self.config.include_send_recv,
            process_tracking: self.tracker.is_some(),
            last_error: self.last_error.clone(),
            metrics: self.metrics.snapshot(),
        }
    }

    pub async fn start_with_device(&mut self, device_id: DeviceId) -> AEGIRNResult<()> {
        if matches!(
            self.state,
            CollectorState::Running | CollectorState::Degraded
        ) {
            if self
                .session
                .as_ref()
                .is_some_and(EtwSession::is_running)
            {
                return Ok(());
            }

            warn!(session = %self.config.session_name, "network ETW consumer exited; restarting collector");
            self.stop_collector().await?;
        }
        self.config.validate()?;
        self.state = CollectorState::Starting;
        self.last_error = None;
        let _ = device_id;
        self.probe = probe(&self.config.session_name);
        if !self.probe.elevated {
            warn!(session = %self.config.session_name, "current token is not elevated; Kernel-Network will likely be denied");
        }
        let (bridge, receiver) = channel::<RawNetworkEvent>(self.config.bridge_capacity);
        let callback = Arc::new(NetworkCallbackContext::new(
            self.metrics.clone(),
            bridge.clone(),
            self.config.include_send_recv,
        ));
        let providers = [ProviderSpec::new(
            KERNEL_NETWORK_PROVIDER,
            "Microsoft-Windows-Kernel-Network",
            NETWORK_KEYWORDS,
        )];
        let session = match EtwSession::start(&self.config.session_name, &providers, callback) {
            Ok(session) => session,
            Err(error) => {
                self.state = CollectorState::Failed;
                self.last_error = Some(describe(&error));
                error!(code = error.code(), "network collector failed to start");
                return Err(error);
            }
        };
        let tracker = if self.config.resolve_process_instance {
            self.tracker.clone()
        } else {
            None
        };
        self.session = Some(session);
        self.bridge = Some(bridge);
        self.dispatcher = Some(tokio::spawn(dispatch_loop(
            receiver,
            self.sink.clone(),
            self.metrics.clone(),
            tracker,
            self.config.include_send_recv,
        )));
        self.state = CollectorState::Running;
        info!(session = %self.config.session_name, keywords = format_args!("0x{NETWORK_KEYWORDS:x}"), include_send_recv = self.config.include_send_recv, "network collector running");
        Ok(())
    }

    pub async fn stop_collector(&mut self) -> AEGIRNResult<()> {
        if self.state == CollectorState::Stopped {
            return Ok(());
        }
        self.state = CollectorState::Stopping;
        let mut result = Ok(());
        if let Some(session) = self.session.take() {
            match tokio::task::spawn_blocking(move || {
                let mut session = session;
                session.stop()
            })
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(error)) => result = Err(error),
                Err(join_error) => {
                    result = Err(AEGIRNError::Internal(format!(
                        "network ETW stop task failed: {join_error}"
                    )))
                }
            }
        }
        // EtwSession::stop 已按 CloseTrace → ControlTraceW(STOP) → join 执行。
        if session_exists_named(&self.config.session_name) {
            result = Err(AEGIRNError::Internal(
                "network ETW session still exists after stop".to_string(),
            ));
        }
        drop(self.bridge.take());
        if let Some(dispatcher) = self.dispatcher.take() {
            match tokio::time::timeout(
                Duration::from_millis(self.config.shutdown_timeout_ms),
                dispatcher,
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    result = Err(AEGIRNError::Internal(format!(
                        "network dispatcher failed: {error}"
                    )))
                }
                Err(_) => result = Err(AEGIRNError::Timeout),
            }
        }
        self.state = if result.is_ok() {
            CollectorState::Stopped
        } else {
            CollectorState::Failed
        };
        if let Err(error) = &result {
            self.last_error = Some(describe(error));
        }
        info!(state = self.state.as_str(), "network collector stopped");
        result
    }

    fn health_status(&self) -> HealthStatus {
        match self.state {
            CollectorState::Starting => HealthStatus::Starting,
            CollectorState::Running
                if self.metrics.snapshot().has_loss()
                    || !self.session.as_ref().is_some_and(EtwSession::is_running) =>
            {
                HealthStatus::Degraded
            }
            CollectorState::Running => HealthStatus::Healthy,
            CollectorState::Degraded => HealthStatus::Degraded,
            CollectorState::Stopping | CollectorState::Stopped => HealthStatus::Stopped,
            CollectorState::Failed => HealthStatus::Unhealthy,
        }
    }

    fn health_message(&self) -> String {
        format!(
            "state={} session={} session_active={} elevated={} send_recv={} process_tracking={} {}",
            self.state.as_str(),
            self.config.session_name,
            self.session.as_ref().is_some_and(EtwSession::is_running),
            self.probe.elevated,
            self.config.include_send_recv,
            self.tracker.is_some(),
            self.metrics.snapshot().summary()
        )
    }
}

impl WindowsNetworkCollector {
    /// 同步健康快照。与 `Module::health` 等价但不含任何 await，
    /// 供 bootstrap 健康刷新任务在不持 tokio 锁跨 await 的前提下取样。
    pub fn health_snapshot(&self) -> ModuleHealth {
        ModuleHealth::new(self.name(), self.health_status()).with_message(self.health_message())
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
        self.health_snapshot()
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct ConnectionBytes {
    sent: u64,
    recv: u64,
    last_seen: Option<DateTime<Utc>>,
}

/// 有界连接归并表。仅跟踪 connid，不以五元组猜测连接身份。
#[derive(Debug)]
struct ConnectionCache {
    entries: HashMap<u64, ConnectionBytes>,
    eviction_order: BTreeSet<(DateTime<Utc>, u64)>,
    capacity: usize,
}

impl ConnectionCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            eviction_order: BTreeSet::new(),
            capacity: CONNECTION_CACHE_CAPACITY,
        }
    }

    #[cfg(test)]
    fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            eviction_order: BTreeSet::new(),
            capacity,
        }
    }

    fn observe(&mut self, event: &mut RawNetworkEvent, include_send_recv: bool) {
        let Some(conn_id) = event.conn_id else { return };
        let now = event.timestamp;
        if let Some(last_seen) = self
            .entries
            .get(&conn_id)
            .and_then(|entry| entry.last_seen)
        {
            self.eviction_order.remove(&(last_seen, conn_id));
        } else if self.entries.len() >= self.capacity {
            if let Some(oldest) = self.eviction_order.pop_first() {
                self.entries.remove(&oldest.1);
            }
        }
        let entry = self.entries.entry(conn_id).or_default();
        if include_send_recv {
            match event.direction {
                NetworkDirection::Outbound => entry.sent = entry.sent.saturating_add(event.bytes),
                NetworkDirection::Inbound => entry.recv = entry.recv.saturating_add(event.bytes),
                _ => {}
            }
            event.bytes_sent = Some(entry.sent);
            event.bytes_recv = Some(entry.recv);
            event
                .missing
                .retain(|field| *field != network_fields::BYTES);
        } else {
            // 开关关闭时生命周期事件不声称知道连接字节数。
            event.bytes_sent = None;
            event.bytes_recv = None;
            if !event.missing.contains(&network_fields::BYTES) {
                event.missing.push(network_fields::BYTES);
            }
        }
        entry.last_seen = Some(now);
        self.eviction_order.insert((now, conn_id));
        if event.event_id == 13 {
            self.entries.remove(&conn_id);
            self.eviction_order.remove(&(now, conn_id));
        }
    }
}

async fn dispatch_loop(
    mut receiver: Receiver<RawNetworkEvent>,
    sink: Arc<dyn NetworkEventSink>,
    metrics: Arc<NetworkCollectorMetrics>,
    tracker: Option<Arc<Mutex<InstanceTracker>>>,
    include_send_recv: bool,
) {
    let mut connections = ConnectionCache::new();
    while let Some(mut raw) = receiver.recv().await {
        if raw.pid == 0 || raw.pid == u32::MAX {
            NetworkCollectorMetrics::inc(&metrics.malformed);
            continue;
        }
        connections.observe(&mut raw, include_send_recv);
        let process = attribute(&tracker, &raw);
        if !process.is_matched() {
            NetworkCollectorMetrics::inc(&metrics.unattributed);
        }
        let resolved = aegirn_collector_core::ResolvedNetworkEvent { raw, process };
        match sink.submit(resolved).await {
            Ok(SubmitOutcome::Accepted) => NetworkCollectorMetrics::inc(&metrics.submitted),
            Ok(SubmitOutcome::Dropped | SubmitOutcome::ProtectionFailed) => {
                NetworkCollectorMetrics::inc(&metrics.pipeline_dropped);
                warn!("network event dropped by pipeline backpressure");
            }
            Ok(SubmitOutcome::Closed) => break,
            Err(error) => {
                NetworkCollectorMetrics::inc(&metrics.sink_errors);
                warn!(code = error.code(), "network sink rejected event");
            }
        }
    }
    debug!("network collector dispatcher drained and exited");
}

fn attribute(
    tracker: &Option<Arc<Mutex<InstanceTracker>>>,
    raw: &RawNetworkEvent,
) -> NetworkProcessAttribution {
    let Some(tracker) = tracker.as_ref() else {
        return NetworkProcessAttribution::Unmatched;
    };
    // 先查追踪表；未命中时按 OS 真实创建时间收养（前置进程 / start 事件晚到）。
    let resolution = lock(tracker).resolve_or_adopt(raw.pid, raw.timestamp, crate::paths::process_identity);
    if resolution.mismatched {
        return NetworkProcessAttribution::Mismatch;
    }
    if let Some(live) = resolution.live {
        return NetworkProcessAttribution::Live {
            instance_id: live.instance_id,
            correlation: live.correlation,
        };
    }
    NetworkProcessAttribution::Unmatched
}

fn lock<T>(mutex: &Arc<Mutex<T>>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn describe(error: &AEGIRNError) -> String {
    format!("{}: {}", error.code(), error)
        .chars()
        .take(300)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(conn_id: u64, direction: NetworkDirection, bytes: u64) -> RawNetworkEvent {
        RawNetworkEvent {
            event_id: 10,
            event_version: 0,
            pid: 4242,
            protocol: aegirn_collector_core::NetworkProtocol::Tcp,
            direction,
            local_addr: None,
            remote_addr: None,
            local_port: None,
            remote_port: None,
            bytes,
            bytes_sent: None,
            bytes_recv: None,
            conn_id: Some(conn_id),
            timestamp: DateTime::parse_from_rfc3339("2026-12-11T10:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
            missing: vec![network_fields::BYTES],
        }
    }

    #[test]
    fn connection_bytes_accumulate_only_when_enabled() {
        let mut cache = ConnectionCache::new();
        let mut send = event(7, NetworkDirection::Outbound, 10);
        cache.observe(&mut send, true);
        assert_eq!(send.bytes_sent, Some(10));
        let mut recv = event(7, NetworkDirection::Inbound, 4);
        cache.observe(&mut recv, true);
        assert_eq!((recv.bytes_sent, recv.bytes_recv), (Some(10), Some(4)));

        let mut off = event(8, NetworkDirection::Other, 0);
        off.event_id = 13;
        cache.observe(&mut off, false);
        assert_eq!(off.bytes, 0);
        assert!(off.missing.contains(&network_fields::BYTES));
    }

    #[test]
    fn disconnect_closes_connection_cache_entry() {
        let mut cache = ConnectionCache::new();
        cache.observe(&mut event(9, NetworkDirection::Outbound, 5), true);
        assert_eq!(cache.entries.len(), 1);
        let mut close = event(9, NetworkDirection::Other, 0);
        close.event_id = 13;
        cache.observe(&mut close, true);
        assert_eq!((close.bytes_sent, close.bytes_recv), (Some(5), Some(0)));
        assert!(cache.entries.is_empty());
        assert!(cache.eviction_order.is_empty());
    }

    #[test]
    fn connection_cache_evicts_oldest_without_scanning_entries() {
        let mut cache = ConnectionCache::with_capacity(2);
        let first = event_at(1, 1);
        let second = event_at(2, 2);
        let third = event_at(3, 3);

        cache.observe(&mut first.clone(), false);
        cache.observe(&mut second.clone(), false);
        cache.observe(&mut third.clone(), false);

        assert!(!cache.entries.contains_key(&1));
        assert!(cache.entries.contains_key(&2));
        assert!(cache.entries.contains_key(&3));
        assert_eq!(cache.entries.len(), 2);
        assert_eq!(cache.eviction_order.len(), 2);
    }

    fn event_at(conn_id: u64, second: u32) -> RawNetworkEvent {
        let mut event = event(conn_id, NetworkDirection::Outbound, 0);
        event.timestamp = DateTime::parse_from_rfc3339(&format!(
            "2026-12-11T10:00:{second:02}Z"
        ))
        .unwrap()
        .with_timezone(&Utc);
        event
    }
}
