//! Windows 网络事件采集器：独立 ETW 会话、单线程分发、连接字节归并。

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};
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

/// 关闭（event 13）后的复用宽限窗：该时长内迟到的同 `connid` 事件仍归属原连接
/// 实例；宽限窗过后同 `connid` 再次出现才推进 generation。固定时长、不随迟到
/// 事件延长，墓碑随 LRU 淘汰，保证跟踪表有界。
const CONNECTION_REUSE_GRACE: TimeDelta = TimeDelta::seconds(15);

/// 进程内纪元序号：保证同进程内两次构建的连接缓存纪元必不相同
///（采集器 stop/start 重启也会得到新纪元）。
static EPOCH_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// 会话纪元：系统启动以来的纳秒数 XOR 进程内递增序号。跨进程重启纳秒必不同；
/// 同进程重启序号必不同。最终 ID 形如 `<epoch:x>-<connid>[-<generation>]`。
fn new_session_epoch() -> u64 {
    let sequence = EPOCH_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos() as u64)
        .unwrap_or(0);
    nanos ^ sequence.rotate_left(32)
}

/// 稳定连接标识：generation 0 省略后缀，复用代从 1 起显式携带。
fn stable_conn_id(epoch: u64, conn_id: u64, generation: u32) -> String {
    if generation == 0 {
        format!("{epoch:x}-{conn_id}")
    } else {
        format!("{epoch:x}-{conn_id}-{generation}")
    }
}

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
}

/// 单个内核 `connid` 的连接实例状态。`closed_at` 为 `None` 表示活跃；
/// 关闭后保留墓碑（含 generation）以容纳宽限窗内迟到的同连接事件。
#[derive(Debug)]
struct ConnectionEntry {
    generation: u32,
    bytes: ConnectionBytes,
    closed_at: Option<DateTime<Utc>>,
    /// 最近一次事件时间，作为 LRU 淘汰键（活跃与墓碑共用）。
    activity: DateTime<Utc>,
}

/// 有界连接归并表 + 稳定连接 ID 生命周期管理。仅跟踪内核 `connid`，
/// 不以五元组或 PID 猜测连接身份：纪元隔离采集器重启，generation 隔离
/// 同一 `connid` 在关闭后被内核复用。
#[derive(Debug)]
struct ConnectionCache {
    epoch: u64,
    entries: HashMap<u64, ConnectionEntry>,
    eviction_order: BTreeSet<(DateTime<Utc>, u64)>,
    capacity: usize,
}

impl ConnectionCache {
    fn new() -> Self {
        Self::with_epoch_and_capacity(new_session_epoch(), CONNECTION_CACHE_CAPACITY)
    }

    fn with_epoch_and_capacity(epoch: u64, capacity: usize) -> Self {
        Self {
            epoch,
            entries: HashMap::new(),
            eviction_order: BTreeSet::new(),
            capacity,
        }
    }

    #[cfg(test)]
    fn with_epoch(epoch: u64) -> Self {
        Self::with_epoch_and_capacity(epoch, CONNECTION_CACHE_CAPACITY)
    }

    #[cfg(test)]
    fn with_capacity(capacity: usize) -> Self {
        Self::with_epoch_and_capacity(new_session_epoch(), capacity)
    }

    fn observe(&mut self, event: &mut RawNetworkEvent, include_send_recv: bool) {
        let Some(conn_id) = event.conn_id else { return };
        let now = event.timestamp;
        // 两个分支（存量条目 / 新建条目）都会在读取前为 generation 赋值。
        let mut generation;
        let mut previous_key = None;
        match self.entries.get(&conn_id) {
            Some(entry) => {
                previous_key = Some((entry.activity, conn_id));
                generation = entry.generation;
                if let Some(closed_at) = entry.closed_at {
                    if now - closed_at > CONNECTION_REUSE_GRACE {
                        // 宽限窗过后同 `connid` 再次出现：内核复用，推进 generation。
                        generation = entry.generation.checked_add(1).unwrap_or(u32::MAX);
                        let entry = self.entries.get_mut(&conn_id).expect("entry checked above");
                        entry.generation = generation;
                        entry.closed_at = None;
                        entry.bytes = ConnectionBytes::default();
                    }
                }
            }
            None => {
                if self.entries.len() >= self.capacity {
                    if let Some(oldest) = self.eviction_order.pop_first() {
                        self.entries.remove(&oldest.1);
                    }
                }
                self.entries.insert(
                    conn_id,
                    ConnectionEntry {
                        generation: 0,
                        bytes: ConnectionBytes::default(),
                        closed_at: None,
                        activity: now,
                    },
                );
                generation = 0;
            }
        }
        if let Some(key) = previous_key {
            self.eviction_order.remove(&key);
        }
        let entry = self.entries.get_mut(&conn_id).expect("entry present");
        if include_send_recv {
            match event.direction {
                NetworkDirection::Outbound => {
                    entry.bytes.sent = entry.bytes.sent.saturating_add(event.bytes)
                }
                NetworkDirection::Inbound => {
                    entry.bytes.recv = entry.bytes.recv.saturating_add(event.bytes)
                }
                _ => {}
            }
            event.bytes_sent = Some(entry.bytes.sent);
            event.bytes_recv = Some(entry.bytes.recv);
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
        entry.activity = now;
        event.stable_conn_id = Some(stable_conn_id(self.epoch, conn_id, generation));
        self.eviction_order.insert((now, conn_id));
        if event.event_id == 13 {
            // 关闭：保留墓碑与 generation，宽限窗内迟到的同连接事件仍归属原 ID；
            // 重复关闭事件不延长宽限窗。墓碑参与 LRU 淘汰，表仍有界。
            if let Some(entry) = self.entries.get_mut(&conn_id) {
                if entry.closed_at.is_none() {
                    entry.closed_at = Some(now);
                }
            }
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
            stable_conn_id: None,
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
        // 关闭保留墓碑（generation 记账），宽限窗内迟到事件仍归属原连接实例。
        let tombstone = cache.entries.get(&9).expect("tombstone kept for grace");
        assert!(tombstone.closed_at.is_some());
        assert_eq!(cache.eviction_order.len(), 1);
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

    #[test]
    fn stable_conn_id_is_stable_within_connection_lifecycle() {
        const EPOCH: u64 = 0x18f3_a2b1_c4d5;
        let mut cache = ConnectionCache::with_epoch(EPOCH);
        let mut first = event(77, NetworkDirection::Outbound, 10);
        cache.observe(&mut first, true);
        let mut second = event(77, NetworkDirection::Inbound, 4);
        second.timestamp = event_at(77, 5).timestamp;
        cache.observe(&mut second, true);
        // 同一连接生命周期内 ID 稳定，且格式为 `<epoch:x>-<connid>`（generation 0 省略）。
        let expected = format!("{EPOCH:x}-77");
        assert_eq!(first.stable_conn_id.as_deref(), Some(expected.as_str()));
        assert_eq!(second.stable_conn_id, first.stable_conn_id);
    }

    #[test]
    fn reused_conn_id_after_close_gets_new_generation() {
        const EPOCH: u64 = 0xabcd;
        let mut cache = ConnectionCache::with_epoch(EPOCH);
        let mut open = event(55, NetworkDirection::Outbound, 10);
        cache.observe(&mut open, true);
        let original = open.stable_conn_id.clone().unwrap();
        let mut close = event(55, NetworkDirection::Other, 0);
        close.event_id = 13;
        cache.observe(&mut close, true);

        // 宽限窗外同 connid 复用：generation 前进，最终 ID 必须不同。
        let mut reused = event_at(55, 20); // 关闭后 20s > 15s 宽限窗
        cache.observe(&mut reused, true);
        let expected = format!("{EPOCH:x}-55-1");
        assert_ne!(reused.stable_conn_id.as_deref(), Some(original.as_str()));
        assert_eq!(reused.stable_conn_id.as_deref(), Some(expected.as_str()));
        // 复用连接的字节数从零重新累计（本事件 bytes=0），不串到旧实例。
        assert_eq!((reused.bytes_sent, reused.bytes_recv), (Some(0), Some(0)));

        // 再次关闭 + 再次复用：generation 继续前进。
        let mut close2 = event(55, NetworkDirection::Other, 0);
        close2.event_id = 13;
        close2.timestamp = reused.timestamp;
        cache.observe(&mut close2, true);
        let mut reused_again = event_at(55, 40);
        cache.observe(&mut reused_again, true);
        assert_eq!(
            reused_again.stable_conn_id.as_deref(),
            Some(format!("{EPOCH:x}-55-2").as_str())
        );
    }

    #[test]
    fn late_events_within_grace_keep_original_id() {
        const EPOCH: u64 = 0xabcd;
        let mut cache = ConnectionCache::with_epoch(EPOCH);
        let mut open = event(55, NetworkDirection::Outbound, 10);
        cache.observe(&mut open, true);
        let original = open.stable_conn_id.clone().unwrap();
        let mut close = event(55, NetworkDirection::Other, 0);
        close.event_id = 13;
        cache.observe(&mut close, true);

        // 关闭后 15s（边界内）迟到的同连接事件：仍归属原 ID，不触发 generation 前进。
        let mut late = event_at(55, 15);
        late.direction = NetworkDirection::Inbound;
        late.bytes = 7;
        cache.observe(&mut late, true);
        assert_eq!(late.stable_conn_id.as_deref(), Some(original.as_str()));
        // 迟到事件的字节数仍计入同一连接实例。
        assert_eq!((late.bytes_sent, late.bytes_recv), (Some(10), Some(7)));

        // 边界之后才前进 generation。
        let mut after_grace = event_at(55, 16);
        cache.observe(&mut after_grace, true);
        assert_eq!(
            after_grace.stable_conn_id.as_deref(),
            Some(format!("{EPOCH:x}-55-1").as_str())
        );
    }

    #[test]
    fn connection_cache_with_tombstones_stays_bounded() {
        let mut cache = ConnectionCache::with_capacity(2);
        // conn 1 活跃，conn 2 关闭成墓碑，conn 3/4 进来后总数仍不超容量。
        cache.observe(&mut event(1, NetworkDirection::Outbound, 0), false);
        let mut close = event(2, NetworkDirection::Other, 0);
        close.event_id = 13;
        cache.observe(&mut close, false);
        cache.observe(&mut event_at(3, 1), false);
        assert_eq!(cache.entries.len(), 2);
        cache.observe(&mut event_at(4, 2), false);
        assert!(cache.entries.len() <= 2);
        assert!(cache.eviction_order.len() <= 2);
        // 最旧的活跃条目与墓碑都按 LRU 淘汰。
        assert!(!cache.entries.contains_key(&1));
        assert!(!cache.entries.contains_key(&2));
    }

    #[test]
    fn collector_restart_produces_fresh_epoch_and_ids() {
        let mut first = ConnectionCache::new();
        let mut second = ConnectionCache::new();
        let mut left = event(9, NetworkDirection::Outbound, 1);
        first.observe(&mut left, true);
        let mut right = event(9, NetworkDirection::Outbound, 1);
        second.observe(&mut right, true);
        // 同进程内重启（重建缓存）：纪元必不同，同 connid 的最终 ID 不复用。
        assert_ne!(first.epoch, second.epoch);
        assert_ne!(left.stable_conn_id, right.stable_conn_id);
        // 两条 ID 都含纪元前缀且 generation 为 0 时省略后缀。
        for id in [left.stable_conn_id.as_deref(), right.stable_conn_id.as_deref()] {
            let id = id.expect("stable id assigned");
            let (epoch, conn) = id.rsplit_once('-').expect("epoch-connid format");
            assert_eq!(conn, "9");
            assert!(epoch.chars().all(|c| c.is_ascii_hexdigit()));
        }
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
