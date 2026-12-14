//! 采集器编排：会话生命周期、桥接队列、实例追踪、下游投递与健康状态。

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::mpsc::Receiver;
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};
use aegirn_app_common::{DeviceId, AEGIRNError, AEGIRNResult};
use aegirn_app_core::{HealthStatus, Module, ModuleContext, ModuleHealth};
use aegirn_collector_core::{
    channel, CollectorMetrics, EventBridge, InstanceTracker,
    ProcessCollectorConfig, ProcessEventKind, RawProcessEvent, ResolvedEvent, ResolvedEventSink,
    SubmitOutcome, TrackerStatsSnapshot,
};

use crate::etw::EtwSession;
use crate::session::{probe, start_process_session, CallbackContext, ProbeReport, SessionParams};
use crate::{CollectorState, CollectorStatus};

/// Windows 进程采集器。由 `bootstrap` 注册为模块，生命周期与常驻服务一致。
pub struct WindowsProcessCollector {
    config: ProcessCollectorConfig,
    sink: Arc<dyn ResolvedEventSink>,
    metrics: Arc<CollectorMetrics>,
    tracker: Arc<Mutex<InstanceTracker>>,
    session: Option<EtwSession>,
    bridge: Option<EventBridge>,
    dispatcher: Option<JoinHandle<()>>,
    device_id: Option<DeviceId>,
    state: CollectorState,
    last_error: Option<String>,
    probe: ProbeReport,
}

impl WindowsProcessCollector {
    pub fn new(config: ProcessCollectorConfig, sink: Arc<dyn ResolvedEventSink>) -> Self {
        let probe = ProbeReport {
            elevated: false,
            stale_session: false,
            session_name: config.session_name.clone(),
            message: "not probed".to_string(),
        };
        Self {
            config,
            sink,
            metrics: Arc::new(CollectorMetrics::default()),
            // 启动前使用占位追踪器，避免 Option 带来的分支。
            tracker: Arc::new(Mutex::new(InstanceTracker::new(DeviceId::new(), 1_000))),
            session: None,
            bridge: None,
            dispatcher: None,
            device_id: None,
            state: CollectorState::Stopped,
            last_error: None,
            probe,
        }
    }

    pub fn config(&self) -> &ProcessCollectorConfig {
        &self.config
    }

    pub fn metrics(&self) -> Arc<CollectorMetrics> {
        self.metrics.clone()
    }

    /// 进程实例追踪表的共享句柄。
    ///
    /// 文件采集器复用同一份追踪表：文件事件的 PID → 实例关联必须与进程事件的实例标识
    /// 完全一致，否则两类事件无法在同一 `InstanceId` 下归并。
    pub fn tracker(&self) -> Arc<Mutex<InstanceTracker>> {
        self.tracker.clone()
    }

    fn tracker_snapshot(&self) -> Option<TrackerStatsSnapshot> {
        // 健康采样不应阻塞分发任务；拿不到锁时省略该可选字段。
        self.tracker.try_lock().ok().map(|guard| guard.stats())
    }

    pub fn status(&self) -> CollectorStatus {
        CollectorStatus {
            state: self.state,
            session_name: self.config.session_name.clone(),
            session_started_at: self.session.as_ref().map(|session| session.started_at()),
            session_active: self.session.as_ref().is_some_and(|session| session.is_running()),
            provider_enabled: self
                .session
                .as_ref()
                .is_some_and(|session| session.provider_enabled()),
            last_error: self.last_error.clone(),
            metrics: self.metrics.snapshot(self.tracker_snapshot()),
        }
    }

    /// 启动采集。幂等：已在运行时直接返回成功。
    pub async fn start_with_device(&mut self, device_id: DeviceId) -> AEGIRNResult<()> {
        if matches!(self.state, CollectorState::Running | CollectorState::Degraded) {
            return Ok(());
        }
        self.state = CollectorState::Starting;
        self.last_error = None;
        self.device_id = Some(device_id);
        self.tracker = Arc::new(Mutex::new(InstanceTracker::new(
            device_id,
            self.config.max_tracked_instances,
        )));

        self.probe = probe(&self.config.session_name);
        info!(
            session = %self.config.session_name,
            elevated = self.probe.elevated,
            stale_session = self.probe.stale_session,
            "ETW capture capability probed"
        );
        if !self.probe.elevated {
            warn!(
                session = %self.config.session_name,
                "current token is not elevated; ETW kernel provider will likely be denied"
            );
        }
        if self.probe.stale_session {
            info!(
                session = %self.config.session_name,
                "a stale ETW session with the same name exists and will be stopped"
            );
        }

        let (bridge, receiver) = channel(self.config.bridge_capacity);
        let callback = Arc::new(CallbackContext::new(
            self.metrics.clone(),
            bridge.clone(),
            self.config.resolve_image_path,
            self.config.resolve_identity,
        ));
        let params = SessionParams {
            session_name: self.config.session_name.clone(),
        };

        let session = match start_process_session(&params, callback) {
            Ok(session) => session,
            Err(error) => {
                self.state = CollectorState::Failed;
                self.last_error = Some(describe(&error));
                error!(
                    code = error.code(),
                    session = %self.config.session_name,
                    "process collector failed to start"
                );
                return Err(error);
            }
        };

        self.session = Some(session);
        self.bridge = Some(bridge);
        self.dispatcher = Some(tokio::spawn(dispatch_loop(
            receiver,
            self.tracker.clone(),
            self.sink.clone(),
            self.metrics.clone(),
        )));
        self.state = CollectorState::Running;

        info!(
            session = %self.config.session_name,
            bridge_capacity = self.config.bridge_capacity,
            max_tracked = self.config.max_tracked_instances,
            "process collector running"
        );
        Ok(())
    }

    /// 停止采集：关闭会话 → 关闭桥接 → 等待分发排空。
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
                    error!(code = error.code(), "ETW session stop failed");
                    result = Err(error);
                }
                Err(join_error) => {
                    result = Err(AEGIRNError::Internal(format!(
                        "ETW session stop task failed: {join_error}"
                    )));
                }
            }
        }

        // 关闭桥接生产端，分发任务在排空剩余事件后退出。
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
                    error!(%join_error, "collector dispatcher terminated abnormally");
                    result = Err(AEGIRNError::Internal(
                        "collector dispatcher terminated abnormally".to_string(),
                    ));
                }
                Err(_) => {
                    error!("collector dispatcher drain timed out");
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
        info!(state = self.state.as_str(), "process collector stopped");
        result
    }

    fn health_status(&self) -> HealthStatus {
        match self.state {
            CollectorState::Starting => HealthStatus::Starting,
            CollectorState::Running => {
                if self.metrics.snapshot(None).has_loss() {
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
        let snapshot = self.metrics.snapshot(self.tracker_snapshot());
        let mut message = format!(
            "state={} session={} elevated={} {}",
            self.state.as_str(),
            self.config.session_name,
            self.probe.elevated,
            snapshot.summary()
        );
        if let Some(tracker) = snapshot.tracker {
            message.push_str(&format!(
                " matched_exits={} unmatched_exits={} missed_exits={} evicted={}",
                tracker.matched_exits,
                tracker.unmatched_exits,
                tracker.missed_exits,
                tracker.evicted_instances
            ));
        }
        if let Some(error) = self.last_error.as_deref() {
            message.push_str(&format!(" last_error={error}"));
        }
        message
    }
}

impl WindowsProcessCollector {
    /// 同步健康快照。与 `Module::health` 等价但不含任何 await，
    /// 供 bootstrap 健康刷新任务在不持 tokio 锁跨 await 的前提下取样。
    pub fn health_snapshot(&self) -> ModuleHealth {
        ModuleHealth::new(self.name(), self.health_status()).with_message(self.health_message())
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
        self.health_snapshot()
    }
}

/// 分发循环：按到达顺序完成实例关联，再交给下游。
///
/// 顺序性很重要：创建与退出事件必须在同一 PID 上按序处理，否则退出会匹配到旧实例。
async fn dispatch_loop(
    mut receiver: Receiver<RawProcessEvent>,
    tracker: Arc<Mutex<InstanceTracker>>,
    sink: Arc<dyn ResolvedEventSink>,
    metrics: Arc<CollectorMetrics>,
) {
    while let Some(raw) = receiver.recv().await {
        if let Err(reason) = raw.validate() {
            debug!(reason, "invalid process event rejected");
            CollectorMetrics::inc(&metrics.invalid);
            continue;
        }

        let resolved = {
            let mut guard = tracker.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            match raw.kind {
                ProcessEventKind::Start => {
                    let outcome = guard.on_start(&raw);
                    ResolvedEvent {
                        kind: raw.kind,
                        instance_id: outcome.instance.instance_id,
                        live: Some(outcome.instance),
                        instance_matched: true,
                        raw,
                    }
                }
                ProcessEventKind::Exit => {
                    let outcome = guard.on_exit(&raw);
                    ResolvedEvent {
                        kind: raw.kind,
                        instance_id: outcome.instance_id,
                        live: outcome.live,
                        instance_matched: outcome.matched,
                        raw,
                    }
                }
            }
        };

        match sink.submit(resolved).await {
            Ok(SubmitOutcome::Accepted) => CollectorMetrics::inc(&metrics.submitted),
            Ok(SubmitOutcome::Dropped) => {
                CollectorMetrics::inc(&metrics.pipeline_dropped);
                warn!("process event dropped by pipeline backpressure");
            }
            Ok(SubmitOutcome::ProtectionFailed) => {
                CollectorMetrics::inc(&metrics.pipeline_protection_failed);
                warn!("process event protection failed: pipeline queue full");
            }
            Ok(SubmitOutcome::Closed) => {
                CollectorMetrics::inc(&metrics.pipeline_closed);
                warn!("pipeline closed; collector dispatcher stops accepting events");
                break;
            }
            Err(error) => {
                CollectorMetrics::inc(&metrics.sink_errors);
                warn!(code = error.code(), "collector sink rejected event");
            }
        }
    }
    debug!("collector dispatcher drained and exited");
}

fn describe(error: &AEGIRNError) -> String {
    let text = format!("{}: {}", error.code(), error);
    text.chars().take(300).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::time::Duration;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingSink {
        accepted: Arc<AtomicUsize>,
        outcome: SubmitOutcome,
    }

    #[async_trait]
    impl ResolvedEventSink for CountingSink {
        async fn submit(&self, _event: ResolvedEvent) -> AEGIRNResult<SubmitOutcome> {
            self.accepted.fetch_add(1, Ordering::SeqCst);
            Ok(self.outcome)
        }

        fn name(&self) -> &'static str {
            "counting-sink"
        }
    }

    fn sample_raw(pid: u32, kind: ProcessEventKind) -> RawProcessEvent {
        RawProcessEvent {
            kind,
            recorded_at: RawProcessEvent::truncate_to_micros(Utc::now()),
            pid,
            parent_pid: None,
            image_name: Some(r"C:\Windows\System32\cmd.exe".into()),
            image_path: Some(r"C:\Windows\System32\cmd.exe".into()),
            command_line: None,
            user_sid: None,
            user_name: None,
            session_id: None,
            exit_status: None,
            process_exit_time: None,
            process_create_time: None,
            provider_event_id: if kind.is_start() { 1 } else { 2 },
            provider_event_version: 3,
            missing: Vec::new(),
        }
    }

    #[tokio::test]
    async fn dispatcher_maps_start_then_exit_to_one_instance() {
        let (bridge, receiver) = channel(16);
        let tracker = Arc::new(Mutex::new(InstanceTracker::new(DeviceId::new(), 128)));
        let sink = Arc::new(CountingSink {
            accepted: Arc::new(AtomicUsize::new(0)),
            outcome: SubmitOutcome::Accepted,
        });
        let metrics = Arc::new(CollectorMetrics::default());
        let handle = tokio::spawn(dispatch_loop(
            receiver,
            tracker.clone(),
            sink.clone(),
            metrics.clone(),
        ));

        assert_eq!(bridge.try_offer(sample_raw(1000, ProcessEventKind::Start)), aegirn_collector_core::BridgeOffer::Accepted);
        assert_eq!(bridge.try_offer(sample_raw(1000, ProcessEventKind::Exit)), aegirn_collector_core::BridgeOffer::Accepted);
        drop(bridge);
        handle.await.unwrap();

        assert_eq!(sink.accepted.load(Ordering::SeqCst), 2);
        assert_eq!(metrics.snapshot(None).submitted, 2);
        assert_eq!(tracker.lock().unwrap().tracked_len(), 0);
    }

    #[tokio::test]
    async fn bridge_capacity_bounds_memory_under_flood() {
        struct SlowSink {
            accepted: Arc<AtomicUsize>,
        }

        #[async_trait]
        impl ResolvedEventSink for SlowSink {
            async fn submit(&self, _event: ResolvedEvent) -> AEGIRNResult<SubmitOutcome> {
                tokio::time::sleep(Duration::from_millis(2)).await;
                self.accepted.fetch_add(1, Ordering::SeqCst);
                Ok(SubmitOutcome::Accepted)
            }

            fn name(&self) -> &'static str {
                "slow-sink"
            }
        }

        let (bridge, receiver) = channel(64);
        let tracker = Arc::new(Mutex::new(InstanceTracker::new(DeviceId::new(), 10_000)));
        let sink = Arc::new(SlowSink {
            accepted: Arc::new(AtomicUsize::new(0)),
        });
        let metrics = Arc::new(CollectorMetrics::default());
        let handle = tokio::spawn(dispatch_loop(
            receiver,
            tracker.clone(),
            sink.clone(),
            metrics.clone(),
        ));

        let mut accepted = 0usize;
        let mut dropped = 0usize;
        for pid in 1..=2_000u32 {
            match bridge.try_offer(sample_raw(pid, ProcessEventKind::Start)) {
                aegirn_collector_core::BridgeOffer::Accepted => accepted += 1,
                aegirn_collector_core::BridgeOffer::DroppedFull => dropped += 1,
                aegirn_collector_core::BridgeOffer::Closed => break,
            }
        }
        assert!(dropped > 0, "有界队列必须在洪峰下丢弃而不是无限缓存");
        assert_eq!(accepted + dropped, 2_000, "每个事件必须有明确归宿");
        assert!(tracker.lock().unwrap().tracked_len() <= 10_000);

        drop(bridge);
        handle.await.unwrap();
        let snapshot = metrics.snapshot(None);
        assert_eq!(
            snapshot.submitted as usize, accepted,
            "已入队事件必须全部投递到下游"
        );
        assert_eq!(snapshot.pipeline_dropped, 0);
        assert!(sink.accepted.load(Ordering::SeqCst) <= accepted);
    }

    #[tokio::test]
    async fn dispatcher_counts_backpressure_outcomes() {
        let (bridge, receiver) = channel(8);
        let tracker = Arc::new(Mutex::new(InstanceTracker::new(DeviceId::new(), 128)));
        let sink = Arc::new(CountingSink {
            accepted: Arc::new(AtomicUsize::new(0)),
            outcome: SubmitOutcome::Dropped,
        });
        let metrics = Arc::new(CollectorMetrics::default());
        let handle = tokio::spawn(dispatch_loop(
            receiver,
            tracker,
            sink,
            metrics.clone(),
        ));
        let _ = bridge.try_offer(sample_raw(2000, ProcessEventKind::Start));
        drop(bridge);
        handle.await.unwrap();
        let snapshot = metrics.snapshot(None);
        assert_eq!(snapshot.submitted, 0);
        assert_eq!(snapshot.pipeline_dropped, 1);
        assert!(snapshot.has_loss());
    }
}
