//! Windows DNS 查询采集器编排（阶段 3 / M3-B）：会话生命周期、查询配对、
//! 进程归因、下游投递与健康状态。
//!
//! 与文件采集器的关键差别：
//! - 使用独立 ETW 会话（`AEGIRN-DnsCollector`），DNS 事件不挤占进程/文件/网络队列；
//! - 一次查询分散在**两条事件**里（开始 3006/3016、结束 3008/3018），因此分发任务内维护
//!   唯一的 [`DnsQueryPairer`]，按到达顺序配对，并对配对超时设定时器兜底；
//! - 配对超时**不丢事件**：产出一条 `timeout` 事件（查询发生了本身是事实），
//!   同时计入 `pair_timeout_miss`；
//! - 日志中的查询名一律脱敏（[`redact_query_name`]），载荷中的查询名保持原样。

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::mpsc::Receiver;
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};
use aegirn_app_common::{DeviceId, AEGIRNError, AEGIRNResult};
use aegirn_app_core::{HealthStatus, Module, ModuleContext, ModuleHealth};
use aegirn_collector_core::{
    channel, redact_query_name, DnsCollectorConfig, DnsCollectorMetrics, DnsEventNormalizer,
    DnsEventSink, DnsMetricsSnapshot, DnsQueryPairer, InstanceTracker, PairedQuery,
    ProcessAttribution, QueryState, RawDnsEvent, ResolvedDnsEvent, SubmitOutcome,
};

use crate::dns_decode::{DnsCallbackContext, DNS_CLIENT_PROVIDER, DNS_KEYWORDS};
use crate::etw::{EtwSession, ProviderSpec};
use crate::session::{probe, ProbeReport};
use crate::{session_exists_named, CollectorState};

/// 并发挂起查询上限。超出时最早的查询按超时结案（不丢弃）。
const PENDING_PAIR_CAPACITY: usize = 4_096;

/// DNS 采集器对外状态快照（健康检查与诊断使用）。
#[derive(Debug, Clone, Serialize)]
pub struct DnsCollectorStatus {
    pub state: CollectorState,
    pub session_name: String,
    pub session_started_at: Option<DateTime<Utc>>,
    pub session_active: bool,
    pub provider_enabled: bool,
    /// 查询配对窗口（毫秒）。
    pub pair_timeout_ms: u64,
    /// 是否与进程采集器共用实例追踪表（决定进程归因能力）。
    pub process_tracking: bool,
    pub last_error: Option<String>,
    pub metrics: DnsMetricsSnapshot,
}

impl DnsCollectorStatus {
    /// 未启动状态的快照（非 Windows 平台占位实现与诊断使用）。
    pub fn new(session_name: impl Into<String>) -> Self {
        Self {
            state: CollectorState::Stopped,
            session_name: session_name.into(),
            session_started_at: None,
            session_active: false,
            provider_enabled: false,
            pair_timeout_ms: 0,
            process_tracking: false,
            last_error: None,
            metrics: DnsMetricsSnapshot::default(),
        }
    }
}

/// Windows DNS 查询采集器。由 `bootstrap` 注册为模块，生命周期与常驻服务一致。
pub struct WindowsDnsCollector {
    config: DnsCollectorConfig,
    sink: Arc<dyn DnsEventSink>,
    metrics: Arc<DnsCollectorMetrics>,
    /// M1 的进程实例追踪表（共享句柄）。`None` 表示进程采集器未运行。
    tracker: Option<Arc<Mutex<InstanceTracker>>>,
    session: Option<EtwSession>,
    bridge: Option<aegirn_collector_core::bridge::Bridge<RawDnsEvent>>,
    dispatcher: Option<JoinHandle<()>>,
    state: CollectorState,
    last_error: Option<String>,
    probe: ProbeReport,
}

impl WindowsDnsCollector {
    pub fn new(config: DnsCollectorConfig, sink: Arc<dyn DnsEventSink>) -> Self {
        let probe = ProbeReport {
            elevated: false,
            stale_session: false,
            session_name: config.session_name.clone(),
            message: "not probed".to_string(),
        };
        Self {
            config,
            sink,
            metrics: Arc::new(DnsCollectorMetrics::default()),
            tracker: None,
            session: None,
            bridge: None,
            dispatcher: None,
            state: CollectorState::Stopped,
            last_error: None,
            probe,
        }
    }

    /// 注入 M1 的进程实例追踪表（与进程/文件采集器共享同一份实例标识）。
    pub fn with_tracker(mut self, tracker: Option<Arc<Mutex<InstanceTracker>>>) -> Self {
        self.tracker = tracker;
        self
    }

    pub fn config(&self) -> &DnsCollectorConfig {
        &self.config
    }

    pub fn metrics(&self) -> Arc<DnsCollectorMetrics> {
        self.metrics.clone()
    }

    pub fn status(&self) -> DnsCollectorStatus {
        DnsCollectorStatus {
            state: self.state,
            session_name: self.config.session_name.clone(),
            session_started_at: self.session.as_ref().map(|session| session.started_at()),
            session_active: self.session.as_ref().is_some_and(|session| session.is_running()),
            provider_enabled: self
                .session
                .as_ref()
                .is_some_and(|session| session.provider_enabled()),
            pair_timeout_ms: self.config.pair_timeout_ms,
            process_tracking: self.tracker.is_some(),
            last_error: self.last_error.clone(),
            metrics: self.metrics.snapshot(),
        }
    }

    /// 启动采集。幂等：已在运行时直接返回成功。
    pub async fn start_with_device(&mut self, device_id: DeviceId) -> AEGIRNResult<()> {
        if matches!(self.state, CollectorState::Running | CollectorState::Degraded) {
            return Ok(());
        }
        self.config.validate()?;
        self.state = CollectorState::Starting;
        self.last_error = None;

        self.probe = probe(&self.config.session_name);
        info!(
            session = %self.config.session_name,
            elevated = self.probe.elevated,
            stale_session = self.probe.stale_session,
            pair_timeout_ms = self.config.pair_timeout_ms,
            process_tracking = self.tracker.is_some(),
            "ETW dns capture capability probed"
        );
        if !self.probe.elevated {
            warn!(
                session = %self.config.session_name,
                "current token is not elevated; ETW DNS-Client provider will likely be denied"
            );
        }

        let (bridge, receiver) = channel::<RawDnsEvent>(self.config.bridge_capacity);
        let callback = Arc::new(DnsCallbackContext::new(self.metrics.clone(), bridge.clone()));
        let providers = [ProviderSpec::new(
            DNS_CLIENT_PROVIDER,
            "Microsoft-Windows-DNS-Client",
            DNS_KEYWORDS,
        )];

        let session = match EtwSession::start(&self.config.session_name, &providers, callback) {
            Ok(session) => session,
            Err(error) => {
                self.state = CollectorState::Failed;
                self.last_error = Some(describe(&error));
                error!(
                    code = error.code(),
                    session = %self.config.session_name,
                    "dns collector failed to start"
                );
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
            DnsEventNormalizer::new(device_id),
            tracker,
            Duration::from_millis(self.config.pair_timeout_ms),
        )));
        self.state = CollectorState::Running;

        info!(
            session = %self.config.session_name,
            keywords = format_args!("0x{DNS_KEYWORDS:x}"),
            bridge_capacity = self.config.bridge_capacity,
            pair_timeout_ms = self.config.pair_timeout_ms,
            "dns collector running"
        );
        Ok(())
    }

    /// 停止采集：关闭会话 → 关闭桥接 → 等待分发任务排空（挂起查询按超时结案）。
    pub async fn stop_collector(&mut self) -> AEGIRNResult<()> {
        if self.state == CollectorState::Stopped {
            return Ok(());
        }
        self.state = CollectorState::Stopping;

        let mut result = Ok(());
        if let Some(session) = self.session.take() {
            // 会话停止会 join 消费线程，放到阻塞池执行，避免占用异步执行器。
            match tokio::task::spawn_blocking(move || {
                let mut session = session;
                session.stop()
            })
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    error!(code = error.code(), "dns ETW session stop failed");
                    result = Err(error);
                }
                Err(join_error) => {
                    result = Err(AEGIRNError::Internal(format!(
                        "dns ETW session stop task failed: {join_error}"
                    )));
                }
            }
        }
        // 停止后不得残留同名会话（残留会让下次启动拿到孤儿会话）。
        if session_exists_named(&self.config.session_name) {
            result = Err(AEGIRNError::Windows(
                "dns ETW session still exists after stop".to_string(),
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
                Ok(Err(join_error)) => {
                    error!(%join_error, "dns collector dispatcher terminated abnormally");
                    result = Err(AEGIRNError::Internal(
                        "dns collector dispatcher terminated abnormally".to_string(),
                    ));
                }
                Err(_) => {
                    error!("dns collector dispatcher drain timed out");
                    result = Err(AEGIRNError::Timeout);
                }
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
        info!(state = self.state.as_str(), "dns collector stopped");
        result
    }

    fn health_status(&self) -> HealthStatus {
        match self.state {
            CollectorState::Starting => HealthStatus::Starting,
            CollectorState::Running => {
                if self.metrics.snapshot().has_loss() {
                    HealthStatus::Degraded
                } else {
                    HealthStatus::Healthy
                }
            }
            CollectorState::Degraded => HealthStatus::Degraded,
            CollectorState::Stopping | CollectorState::Stopped => HealthStatus::Stopped,
            CollectorState::Failed => HealthStatus::Unhealthy,
        }
    }

    fn health_message(&self) -> String {
        format!(
            "state={} session={} elevated={} pair_timeout_ms={} process_tracking={} {}",
            self.state.as_str(),
            self.config.session_name,
            self.probe.elevated,
            self.config.pair_timeout_ms,
            self.tracker.is_some(),
            self.metrics.snapshot().summary()
        )
    }
}

impl WindowsDnsCollector {
    /// 同步健康快照。与 `Module::health` 等价但不含任何 await，
    /// 供 bootstrap 健康刷新任务在不持 tokio 锁跨 await 的前提下取样。
    pub fn health_snapshot(&self) -> ModuleHealth {
        ModuleHealth::new(self.name(), self.health_status()).with_message(self.health_message())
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
        self.health_snapshot()
    }
}

/// 分发循环：单线程按到达顺序配对，配对超时由定时器推进。
///
/// 顺序性很重要：配对键依赖 `ClientPID + 归一化查询名 + QueryType`，并发处理会让
/// 开始/结束事件错序，产生假超时。
async fn dispatch_loop(
    mut receiver: Receiver<RawDnsEvent>,
    sink: Arc<dyn DnsEventSink>,
    metrics: Arc<DnsCollectorMetrics>,
    normalizer: DnsEventNormalizer,
    tracker: Option<Arc<Mutex<InstanceTracker>>>,
    pair_timeout: Duration,
) {
    let mut pairer = DnsQueryPairer::new(PENDING_PAIR_CAPACITY);
    // 定时推进配对超时：没有新事件时也必须让挂起查询结案。
    let tick = (pair_timeout / 2).max(Duration::from_millis(100));
    let mut ticker = tokio::time::interval(tick);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            received = receiver.recv() => {
                let Some(raw) = received else { break };
                if let Err(reason) = raw.validate() {
                    debug!(
                        reason,
                        name = %redact_query_name(&raw.query_name),
                        "invalid dns event rejected"
                    );
                    DnsCollectorMetrics::inc(&metrics.malformed);
                    continue;
                }
                let batch = pairer.observe(raw, Utc::now(), pair_timeout);
                if !emit_batch(batch, &sink, &metrics, &normalizer, &tracker).await {
                    debug!("dns pipeline closed; dispatcher stops accepting events");
                    return;
                }
            }
            _ = ticker.tick() => {
                let batch = pairer.expire(Utc::now(), pair_timeout);
                if !batch.is_empty() && !emit_batch(batch, &sink, &metrics, &normalizer, &tracker).await {
                    return;
                }
            }
        }
    }

    // 停止时排空：每个挂起查询仍以 timeout 事件交付，不静默丢弃。
    let drained = pairer.drain(Utc::now());
    let _ = emit_batch(drained, &sink, &metrics, &normalizer, &tracker).await;
    debug!("dns collector dispatcher drained and exited");
}

/// 交付一批已配对查询。返回 `false` 表示下游已关闭，分发任务应停止。
async fn emit_batch(
    batch: Vec<PairedQuery>,
    sink: &Arc<dyn DnsEventSink>,
    metrics: &Arc<DnsCollectorMetrics>,
    normalizer: &DnsEventNormalizer,
    tracker: &Option<Arc<Mutex<InstanceTracker>>>,
) -> bool {
    for query in batch {
        if query.state == QueryState::Timeout {
            DnsCollectorMetrics::inc(&metrics.pair_timeout_miss);
        }
        let pid = query.pid().unwrap_or(0);
        let at = query.event_time().unwrap_or_else(Utc::now);
        let process = attribute(tracker, pid, at);
        if !process.is_matched() {
            DnsCollectorMetrics::inc(&metrics.unattributed);
            if let Some(name) = query.query_name() {
                debug!(
                    pid,
                    name = %redact_query_name(name),
                    status = query.state.as_str(),
                    "dns query without a trusted process instance"
                );
            }
        }
        let resolved = ResolvedDnsEvent { query, process };
        // 标准化在校验失败时只丢弃该事件，不影响采集。
        if let Err(error) = normalizer.normalize(&resolved) {
            DnsCollectorMetrics::inc(&metrics.malformed);
            warn!(code = error.code(), "dns event could not be normalized");
            continue;
        }
        match sink.submit(resolved).await {
            Ok(SubmitOutcome::Accepted) => DnsCollectorMetrics::inc(&metrics.submitted),
            Ok(SubmitOutcome::Dropped) | Ok(SubmitOutcome::ProtectionFailed) => {
                DnsCollectorMetrics::inc(&metrics.pipeline_dropped);
                warn!("dns event dropped by pipeline backpressure");
            }
            Ok(SubmitOutcome::Closed) => {
                return false;
            }
            Err(error) => {
                DnsCollectorMetrics::inc(&metrics.sink_errors);
                warn!(code = error.code(), "dns sink rejected event");
            }
        }
    }
    true
}

/// PID → 进程实例归因。PID 只是属性：必须用实例创建/退出时间校验复用。
fn attribute(
    tracker: &Option<Arc<Mutex<InstanceTracker>>>,
    pid: u32,
    at: DateTime<Utc>,
) -> ProcessAttribution {
    let Some(tracker) = tracker.as_ref() else {
        return ProcessAttribution::Unmatched;
    };
    let resolution = lock(tracker).resolve_or_adopt(pid, at, crate::paths::process_identity);
    if resolution.mismatched {
        return ProcessAttribution::Mismatch;
    }
    if let Some(live) = resolution.live {
        return ProcessAttribution::Live {
            instance_id: live.instance_id,
            correlation: live.correlation,
        };
    }
    if let Some(recent) = resolution.recent {
        return ProcessAttribution::RecentExit {
            instance_id: recent.instance_id,
            correlation: recent.correlation,
        };
    }
    ProcessAttribution::Unmatched
}

/// 取锁并容忍 poisoning：采集器不因一次 panic 永久失去归因能力。
fn lock<T>(mutex: &Arc<Mutex<T>>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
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
    use std::sync::atomic::{AtomicUsize, Ordering};

    use aegirn_collector_core::{QueryPhase, EVENT_DNS_QUERY_COMPLETE, EVENT_DNS_QUERY_START};

    struct CountingSink {
        accepted: Arc<AtomicUsize>,
        statuses: Arc<Mutex<Vec<(String, String)>>>,
    }

    #[async_trait]
    impl DnsEventSink for CountingSink {
        async fn submit(&self, event: ResolvedDnsEvent) -> AEGIRNResult<SubmitOutcome> {
            self.accepted.fetch_add(1, Ordering::SeqCst);
            self.statuses.lock().unwrap().push((
                event.query.query_name().unwrap_or_default().to_string(),
                event.query.state.as_str().to_string(),
            ));
            Ok(SubmitOutcome::Accepted)
        }

        fn name(&self) -> &'static str {
            "counting-dns-sink"
        }
    }

    fn event(phase: QueryPhase, second: i64) -> RawDnsEvent {
        RawDnsEvent {
            event_id: if phase.is_start() {
                EVENT_DNS_QUERY_START
            } else {
                EVENT_DNS_QUERY_COMPLETE
            },
            event_version: 0,
            pid: 4242,
            query_name: "example.com".to_string(),
            query_type: 1,
            status_code: phase.is_start().then_some(0),
            results: if phase.is_start() {
                Vec::new()
            } else {
                vec!["203.0.113.9".to_string()]
            },
            timestamp: RawDnsEvent::truncate_to_micros(
                DateTime::from_timestamp(1_800_000_000 + second, 0).unwrap_or_else(Utc::now),
            ),
            phase,
            missing: Vec::new(),
        }
    }

    fn sink() -> (Arc<CountingSink>, Arc<AtomicUsize>, Arc<Mutex<Vec<(String, String)>>>) {
        let accepted = Arc::new(AtomicUsize::new(0));
        let statuses = Arc::new(Mutex::new(Vec::new()));
        (
            Arc::new(CountingSink {
                accepted: accepted.clone(),
                statuses: statuses.clone(),
            }),
            accepted,
            statuses,
        )
    }

    /// 开始 + 结束必须只产生一条事件。
    #[tokio::test]
    async fn start_and_complete_publish_one_query() {
        let (bridge, receiver) = channel::<RawDnsEvent>(8);
        let (sink, accepted, statuses) = sink();
        let metrics = Arc::new(DnsCollectorMetrics::default());
        let handle = tokio::spawn(dispatch_loop(
            receiver,
            sink.clone(),
            metrics.clone(),
            DnsEventNormalizer::new(DeviceId::new()),
            None,
            Duration::from_millis(5_000),
        ));
        assert!(matches!(
            bridge.try_offer(event(QueryPhase::Start, 0)),
            aegirn_collector_core::BridgeOffer::Accepted
        ));
        assert!(matches!(
            bridge.try_offer(event(QueryPhase::Complete, 1)),
            aegirn_collector_core::BridgeOffer::Accepted
        ));
        drop(bridge);
        handle.await.unwrap();
        assert_eq!(accepted.load(Ordering::SeqCst), 1, "一次查询只能有一条事件");
        assert_eq!(metrics.snapshot().submitted, 1);
        assert_eq!(metrics.snapshot().pair_timeout_miss, 0);
        let rows = statuses.lock().unwrap();
        assert_eq!(rows[0].0, "example.com");
        assert_eq!(rows[0].1, "success");
    }

    /// 只有开始事件时，停止排空仍必须交付一条 timeout 事件。
    #[tokio::test]
    async fn unfinished_query_is_drained_as_timeout() {
        let (bridge, receiver) = channel::<RawDnsEvent>(8);
        let (sink, accepted, statuses) = sink();
        let metrics = Arc::new(DnsCollectorMetrics::default());
        let handle = tokio::spawn(dispatch_loop(
            receiver,
            sink.clone(),
            metrics.clone(),
            DnsEventNormalizer::new(DeviceId::new()),
            None,
            Duration::from_millis(5_000),
        ));
        assert!(matches!(
            bridge.try_offer(event(QueryPhase::Start, 0)),
            aegirn_collector_core::BridgeOffer::Accepted
        ));
        drop(bridge);
        handle.await.unwrap();
        assert_eq!(accepted.load(Ordering::SeqCst), 1, "查询发生了就必须留下事实");
        assert_eq!(metrics.snapshot().pair_timeout_miss, 1);
        let rows = statuses.lock().unwrap();
        assert_eq!(rows[0].1, "timeout");
    }

    /// 没有跟踪表时事件保留，归因显式标记未关联。
    #[test]
    fn attribution_without_tracker_is_unmatched() {
        assert_eq!(
            attribute(&None, 4242, Utc::now()),
            ProcessAttribution::Unmatched
        );
    }
}
