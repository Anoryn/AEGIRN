//! Windows 持久化防护采集器（阶段 5）：Run/RunOnce + 计划任务（ETW）+ 启动文件夹（轮询）。
//!
//! 采集方式与既有采集器一致：**ETW 实时会话**（`Microsoft-Windows-Kernel-Registry`）
//! + 有界桥接队列 + 异步分发，不引入内核驱动、不做进程注入。
//!
//! 关键取舍：
//! - 注册表 ETW 回调只把**命中高危自启动路径**的事件放进桥接队列，避免整机注册表
//!   操作量压垮队列；路径判定在 `aegirn-collector-core`（可单测）。
//! - ETW 注册表提供程序不可用（未提权 / 被占用 / 会话启动失败）时**不崩溃**：
//!   置 `Degraded` 并把 Run 键与任务目录交给用户态轮询，启动文件夹始终由轮询覆盖。
//! - 同一 `(键路径, 值名)` 在短窗口内重复写入只产生一条告警，防"程序每秒重写 Run 值"
//!   造成的告警风暴；首次扫描只建立基线，不把历史自启动项当成新增。

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::mpsc::Receiver;
use tokio::task::JoinHandle;
use tracing::{info, warn};
use aegirn_app_common::{DeviceId, RuntimePolicy, AEGIRNError, AEGIRNResult};
use aegirn_app_core::{HealthStatus, Module, ModuleContext, ModuleHealth};
use aegirn_collector_core::{
    channel, classify_registry_path, InstanceTracker, PersistenceAlert, PersistenceAlertKind,
    PersistenceCollectorMetrics, PersistenceEventSink, PersistenceMetricsSnapshot,
    RawRegistryEvent, RegistryCollectorConfig, RegistryOperation, RegistryPersistenceTarget,
    SubmitOutcome,
};

use crate::constants::{
    KERNEL_REGISTRY_PROVIDER, REGISTRY_KEYWORDS, REGISTRY_KEYWORDS_MINIMAL,
};
use crate::etw::{EtwSession, ProviderSpec};
use crate::persistence_scan::{PersistenceScanner, ScanKind};
use crate::registry_decode::RegistryCallbackContext;
use crate::session::{probe, ProbeReport};
use crate::{session_exists_named, CollectorState};

/// 重复告警抑制窗口（秒）。同一键值在窗口内只告警一次。
const REPEAT_WINDOW_SECS: i64 = 10;
/// 重复告警抑制表容量。
const REPEAT_CAPACITY: usize = 4_096;

/// 持久化防护采集器对外状态快照。
#[derive(Debug, Clone, Serialize)]
pub struct RegistryCollectorStatus {
    pub state: CollectorState,
    pub session_name: String,
    pub session_started_at: Option<DateTime<Utc>>,
    pub session_active: bool,
    pub provider_enabled: bool,
    /// ETW 注册表提供程序是否可用（`false` 时 Run 键依赖轮询）。
    pub etw_available: bool,
    /// 分发任务是否仍在消费桥接队列（ETW 会话存活的实际依据）。
    pub dispatcher_alive: bool,
    /// 是否处于用户态轮询降级模式。
    pub polling_fallback: bool,
    pub scan_interval_sec: u64,
    pub last_scan_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub metrics: PersistenceMetricsSnapshot,
}

impl RegistryCollectorStatus {
    pub fn new(session_name: impl Into<String>) -> Self {
        Self {
            state: CollectorState::Stopped,
            session_name: session_name.into(),
            session_started_at: None,
            session_active: false,
            provider_enabled: false,
            etw_available: false,
            dispatcher_alive: false,
            polling_fallback: false,
            scan_interval_sec: 0,
            last_scan_at: None,
            last_error: None,
            metrics: PersistenceMetricsSnapshot::default(),
        }
    }
}

/// Windows 持久化防护采集器。
pub struct WindowsRegistryCollector {
    config: RegistryCollectorConfig,
    sink: Arc<dyn PersistenceEventSink>,
    metrics: Arc<PersistenceCollectorMetrics>,
    tracker: Option<Arc<Mutex<InstanceTracker>>>,
    session: Option<EtwSession>,
    bridge: Option<aegirn_collector_core::bridge::Bridge<RawRegistryEvent>>,
    dispatcher: Option<JoinHandle<()>>,
    scanner: Option<JoinHandle<()>>,
    last_scan_at: Arc<Mutex<Option<DateTime<Utc>>>>,
    dispatcher_alive: Arc<AtomicBool>,
    state: CollectorState,
    etw_available: bool,
    polling_fallback: bool,
    last_error: Option<String>,
    probe: ProbeReport,
    /// 共享运行时防护策略：持久化监测关闭（或全局暂停）时不投递告警。
    protection: Arc<RuntimePolicy>,
}

impl WindowsRegistryCollector {
    pub fn new(config: RegistryCollectorConfig, sink: Arc<dyn PersistenceEventSink>) -> Self {
        let probe = ProbeReport {
            elevated: false,
            stale_session: false,
            session_name: config.session_name.clone(),
            message: "not probed".to_string(),
        };
        Self {
            config,
            sink,
            metrics: Arc::new(PersistenceCollectorMetrics::default()),
            tracker: None,
            session: None,
            bridge: None,
            dispatcher: None,
            scanner: None,
            last_scan_at: Arc::new(Mutex::new(None)),
            dispatcher_alive: Arc::new(AtomicBool::new(false)),
            state: CollectorState::Stopped,
            etw_available: false,
            polling_fallback: false,
            last_error: None,
            probe,
            protection: Arc::new(RuntimePolicy::default()),
        }
    }

    /// 注入进程实例追踪表（与进程/文件/网络采集器共享同一份实例标识）。
    pub fn with_tracker(mut self, tracker: Option<Arc<Mutex<InstanceTracker>>>) -> Self {
        self.tracker = tracker;
        self
    }

    /// 注入共享运行时防护策略（仅服务装配期调用一次）。
    pub fn with_protection(mut self, policy: Arc<RuntimePolicy>) -> Self {
        self.protection = policy;
        self
    }

    pub fn config(&self) -> &RegistryCollectorConfig {
        &self.config
    }

    pub fn metrics(&self) -> Arc<PersistenceCollectorMetrics> {
        self.metrics.clone()
    }

    pub fn status(&self) -> RegistryCollectorStatus {
        let last_scan_at = *lock(&self.last_scan_at);
        RegistryCollectorStatus {
            state: self.state,
            session_name: self.config.session_name.clone(),
            session_started_at: self.session.as_ref().map(EtwSession::started_at),
            session_active: self.session.as_ref().is_some_and(EtwSession::is_running),
            provider_enabled: self
                .session
                .as_ref()
                .is_some_and(EtwSession::provider_enabled),
            etw_available: self.etw_available,
            dispatcher_alive: self.dispatcher_alive.load(Ordering::Relaxed),
            polling_fallback: self.polling_fallback,
            scan_interval_sec: self.config.scan_interval_sec,
            last_scan_at,
            last_error: self.last_error.clone(),
            metrics: self.metrics.snapshot(),
        }
    }

    /// 启动采集。ETW 失败时降级为轮询，默认仍视为启动成功（服务继续可用）。
    pub async fn start_with_device(&mut self, device_id: DeviceId) -> AEGIRNResult<()> {
        if matches!(self.state, CollectorState::Running | CollectorState::Degraded) {
            return Ok(());
        }
        self.config.validate()?;
        self.state = CollectorState::Starting;
        self.last_error = None;
        let _ = device_id;

        self.probe = probe(&self.config.session_name);
        info!(
            session = %self.config.session_name,
            elevated = self.probe.elevated,
            stale_session = self.probe.stale_session,
            scan_interval_sec = self.config.scan_interval_sec,
            process_tracking = self.tracker.is_some(),
            "ETW persistence capture capability probed"
        );

        // 1) 先尝试 ETW。失败不返回错误：降级轮询仍能覆盖 Run 键与任务目录。
        let etw_result = self.start_etw();
        if let Err(error) = &etw_result {
            warn!(
                code = error.code(),
                session = %self.config.session_name,
                "ETW registry provider unavailable; degrading to user-mode polling"
            );
            self.last_error = Some(describe(error));
            self.etw_available = false;
            self.polling_fallback = true;
            self.metrics.set_etw_available(false);
            self.state = CollectorState::Degraded;
            if self.config.required {
                self.state = CollectorState::Failed;
                return Err(AEGIRNError::Internal(format!(
                    "registry ETW unavailable while registry_collector.required=true: {}",
                    describe(error)
                )));
            }
        } else {
            self.etw_available = true;
            self.polling_fallback = false;
            self.metrics.set_etw_available(true);
            self.state = CollectorState::Running;
        }

        // 2) 轮询任务：启动文件夹始终监控；ETW 不可用时接管 Run 键与任务目录。
        self.scanner = Some(spawn_scanner(
            self.config.scan_interval_sec,
            self.config.watch_startup_folders,
            self.polling_fallback,
            self.config.watch_scheduled_tasks && self.polling_fallback,
            self.sink.clone(),
            self.metrics.clone(),
            self.last_scan_at.clone(),
            self.protection.clone(),
        ));

        info!(
            state = self.state.as_str(),
            etw_available = self.etw_available,
            polling_fallback = self.polling_fallback,
            "persistence collector started"
        );
        Ok(())
    }

    /// 启动 ETW 会话与分发任务。失败时回滚，不遗留会话。
    fn start_etw(&mut self) -> AEGIRNResult<()> {
        let (bridge, receiver) = channel::<RawRegistryEvent>(self.config.bridge_capacity);
        let callback = Arc::new(RegistryCallbackContext::new(
            self.metrics.clone(),
            bridge.clone(),
        ));
        let keywords = if self.config.subscribe_open_key {
            REGISTRY_KEYWORDS
        } else {
            REGISTRY_KEYWORDS_MINIMAL
        };
        let providers = [ProviderSpec::new(
            KERNEL_REGISTRY_PROVIDER,
            "Microsoft-Windows-Kernel-Registry",
            keywords,
        )];
        let session = EtwSession::start(&self.config.session_name, &providers, callback)?;

        let tracker = if self.config.resolve_process_instance {
            self.tracker.clone()
        } else {
            None
        };
        self.session = Some(session);
        self.bridge = Some(bridge);
        self.dispatcher_alive.store(true, Ordering::Relaxed);
        self.dispatcher = Some(tokio::spawn(dispatch_loop(
            receiver,
            self.sink.clone(),
            self.metrics.clone(),
            tracker,
            self.dispatcher_alive.clone(),
            self.protection.clone(),
        )));
        Ok(())
    }

    pub async fn stop_collector(&mut self) -> AEGIRNResult<()> {
        if self.state == CollectorState::Stopped {
            return Ok(());
        }
        self.state = CollectorState::Stopping;
        if let Some(scanner) = self.scanner.take() {
            scanner.abort();
            let _ = scanner.await;
        }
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
                        "registry ETW stop task failed: {join_error}"
                    )))
                }
            }
        }
        if session_exists_named(&self.config.session_name) {
            result = Err(AEGIRNError::Internal(
                "registry ETW session still exists after stop".to_string(),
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
                        "registry dispatcher failed: {error}"
                    )))
                }
                Err(_) => result = Err(AEGIRNError::Timeout),
            }
        }
        self.etw_available = false;
        self.dispatcher_alive.store(false, Ordering::Relaxed);
        self.metrics.set_etw_available(false);
        self.state = if result.is_ok() {
            CollectorState::Stopped
        } else {
            CollectorState::Failed
        };
        if let Err(error) = &result {
            self.last_error = Some(describe(error));
        }
        info!(state = self.state.as_str(), "persistence collector stopped");
        result
    }

    fn health_status(&self) -> HealthStatus {
        match self.state {
            CollectorState::Starting => HealthStatus::Starting,
            CollectorState::Running
                if !self.session.as_ref().is_some_and(EtwSession::is_running)
                    || !self.dispatcher_alive.load(Ordering::Relaxed) =>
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
            "state={} session={} etw={} fallback={} elevated={} process_tracking={} {}",
            self.state.as_str(),
            self.config.session_name,
            self.etw_available,
            self.polling_fallback,
            self.probe.elevated,
            self.tracker.is_some(),
            self.metrics.snapshot().summary()
        )
    }

    /// 同步健康快照（供 bootstrap 的健康刷新任务使用，不跨 await 持锁）。
    pub fn health_snapshot(&self) -> ModuleHealth {
        ModuleHealth::new(self.name(), self.health_status()).with_message(self.health_message())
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
        self.health_snapshot()
    }
}

/// 有界重复抑制表：同一键值在窗口内只放行一次。
struct RepeatSuppressor {
    window_secs: i64,
    entries: HashMap<String, i64>,
    order: VecDeque<(i64, String)>,
    capacity: usize,
}

impl RepeatSuppressor {
    fn new(window_secs: i64, capacity: usize) -> Self {
        Self {
            window_secs: window_secs.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    fn allow(&mut self, key: &str, now: DateTime<Utc>) -> bool {
        let timestamp = now.timestamp();
        while let Some((oldest, _)) = self.order.front() {
            if timestamp - *oldest <= self.window_secs {
                break;
            }
            if let Some((_, expired)) = self.order.pop_front() {
                self.entries.remove(&expired);
            }
        }
        if self.entries.get(key).is_some_and(|last| timestamp - *last <= self.window_secs) {
            return false;
        }
        if self.entries.len() >= self.capacity {
            if let Some((_, evicted)) = self.order.pop_front() {
                self.entries.remove(&evicted);
            }
        }
        self.entries.insert(key.to_string(), timestamp);
        self.order.push_back((timestamp, key.to_string()));
        true
    }
}

async fn dispatch_loop(
    mut receiver: Receiver<RawRegistryEvent>,
    sink: Arc<dyn PersistenceEventSink>,
    metrics: Arc<PersistenceCollectorMetrics>,
    tracker: Option<Arc<Mutex<InstanceTracker>>>,
    alive: Arc<AtomicBool>,
    protection: Arc<RuntimePolicy>,
) {
    let mut suppressor = RepeatSuppressor::new(REPEAT_WINDOW_SECS, REPEAT_CAPACITY);
    while let Some(raw) = receiver.recv().await {
        if raw.pid == 0 || raw.pid == u32::MAX {
            PersistenceCollectorMetrics::inc(&metrics.decode_errors);
            continue;
        }
        let Some(target) = classify_registry_path(&raw.key_path) else {
            PersistenceCollectorMetrics::inc(&metrics.decode_errors);
            continue;
        };
        let kind = match target {
            RegistryPersistenceTarget::Run | RegistryPersistenceTarget::RunOnce => {
                PersistenceAlertKind::RegistryRun
            }
            RegistryPersistenceTarget::ScheduledTask => PersistenceAlertKind::ScheduledTask,
        };
        // 非 SetValue 的 Run 键事件（仅建键）不携带命令值，不作为自启动写入告警。
        if kind == PersistenceAlertKind::RegistryRun
            && raw.operation != RegistryOperation::SetValue
        {
            continue;
        }
        // 运行时策略门控：持久化监测关闭（或全局暂停）时不投递告警，也不做回读/归因；
        // 采集会话与队列结构保持不变，恢复后下一事件立即恢复告警。
        if !protection.persistence_monitoring_enabled() {
            continue;
        }

        let dedupe_key = repeat_key(&raw);
        if !suppressor.allow(&dedupe_key, raw.timestamp) {
            PersistenceCollectorMetrics::inc(&metrics.repeat_suppressed);
            continue;
        }

        let attribution = attribute(&tracker, &raw);
        // 实测 Windows 11 内核注册表 ETW 不携带值内容（CapturedDataSize=0）：
        // 对 Run/RunOnce 在投递前按键路径+值名回读一次；多义（多个配置单元同名值）
        // 时回读返回 None，证据保持缺失而不是猜一个值。
        let mut value_data = raw.value_data;
        let mut value_data_source = value_data.as_ref().map(|_| "etw_event");
        if value_data.is_none() && kind == PersistenceAlertKind::RegistryRun {
            let key_path = raw.key_path.clone();
            let value_name = raw.value_name.clone();
            let readback = tokio::task::spawn_blocking(move || {
                crate::persistence_scan_registry::read_registry_value(
                    &key_path,
                    value_name.as_deref(),
                )
            })
            .await
            .ok()
            .flatten();
            if let Some(data) = readback {
                value_data = Some(data);
                value_data_source = Some("post_event_readback");
            }
        }
        let alert = PersistenceAlert {
            kind,
            event_time: raw.timestamp,
            pid: Some(raw.pid),
            process_name: attribution.process_name,
            image_path: attribution.image_path,
            process_instance_id: attribution.instance_id,
            correlation_id: attribution.correlation,
            registry_key_path: Some(raw.key_path),
            registry_value_name: raw.value_name,
            registry_value_data: value_data,
            value_data_source,
            file_path: None,
            task_name: None,
            operation: raw.operation.as_str(),
            monitor: "etw",
        };
        match sink.submit(alert).await {
            Ok(SubmitOutcome::Accepted) => PersistenceCollectorMetrics::inc(&metrics.submitted),
            Ok(SubmitOutcome::Dropped | SubmitOutcome::ProtectionFailed) => {
                PersistenceCollectorMetrics::inc(&metrics.dropped);
                warn!("persistence alert dropped by pipeline backpressure");
            }
            Ok(SubmitOutcome::Closed) => break,
            Err(error) => {
                PersistenceCollectorMetrics::inc(&metrics.sink_errors);
                warn!(code = error.code(), "persistence sink rejected alert");
            }
        }
    }
    // 队列关闭 / 会话终止：健康检查据此把 Running 降级为 Degraded。
    alive.store(false, Ordering::Relaxed);
}

struct Attribution {
    instance_id: Option<aegirn_app_common::InstanceId>,
    correlation: Option<aegirn_app_common::CorrelationId>,
    process_name: Option<String>,
    image_path: Option<String>,
}

fn attribute(
    tracker: &Option<Arc<Mutex<InstanceTracker>>>,
    raw: &RawRegistryEvent,
) -> Attribution {
    if let Some(tracker) = tracker.as_ref() {
        let resolution = lock(tracker).resolve_or_adopt(
            raw.pid,
            raw.timestamp,
            crate::paths::process_identity,
        );
        if resolution.mismatched {
            return Attribution {
                instance_id: None,
                correlation: None,
                process_name: None,
                image_path: None,
            };
        }
        if let Some(live) = resolution.live {
            return Attribution {
                instance_id: Some(live.instance_id),
                correlation: Some(live.correlation),
                process_name: live.process_name.or_else(|| {
                    live.image_path
                        .as_deref()
                        .and_then(|path| Path::new(path).file_name())
                        .and_then(|name| name.to_str())
                        .map(str::to_string)
                }),
                image_path: live.image_path,
            };
        }
    }
    // 未追踪（进程在服务启动前已存在 / start 事件尚未到达）：按真实身份补全，
    // 但不伪造 InstanceId。
    match crate::paths::process_identity(raw.pid) {
        Some((_created, image_path)) => {
            let process_name = image_path
                .as_deref()
                .and_then(|path| Path::new(path).file_name())
                .and_then(|name| name.to_str())
                .map(str::to_string);
            Attribution {
                instance_id: None,
                correlation: None,
                process_name,
                image_path,
            }
        }
        None => Attribution {
            instance_id: None,
            correlation: None,
            process_name: None,
            image_path: None,
        },
    }
}

/// 轮询任务：固定周期扫描，结果通过同一 sink 投递。
fn spawn_scanner(
    interval_secs: u64,
    watch_startup: bool,
    watch_registry: bool,
    watch_tasks: bool,
    sink: Arc<dyn PersistenceEventSink>,
    metrics: Arc<PersistenceCollectorMetrics>,
    last_scan_at: Arc<Mutex<Option<DateTime<Utc>>>>,
    protection: Arc<RuntimePolicy>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let scanner = Arc::new(Mutex::new(PersistenceScanner::new(
            watch_startup,
            watch_registry,
            watch_tasks,
        )));
        let mut timer = tokio::time::interval(Duration::from_secs(interval_secs.max(5)));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // 同一组读取错误只告警一次：权限不足的目录会每轮失败，不能每 30 秒刷一条日志。
        let mut last_errors: Option<String> = None;
        loop {
            timer.tick().await;
            let scan = {
                let scanner = scanner.clone();
                let last_scan_at = last_scan_at.clone();
                tokio::task::spawn_blocking(move || {
                    let report = lock(&scanner).scan();
                    *lock(&last_scan_at) = Some(Utc::now());
                    report
                })
                .await
            };
            let report = match scan {
                Ok(report) => report,
                Err(error) => {
                    PersistenceCollectorMetrics::inc(&metrics.scan_errors);
                    warn!(%error, "persistence scan task failed");
                    continue;
                }
            };
            PersistenceCollectorMetrics::inc(&metrics.scan_rounds);
            if !report.errors.is_empty() {
                PersistenceCollectorMetrics::inc(&metrics.scan_errors);
                let detail = report.errors.join("; ");
                if last_errors.as_deref() != Some(detail.as_str()) {
                    warn!(
                        errors = %detail,
                        items = report.item_count,
                        "persistence scan completed with read errors"
                    );
                    last_errors = Some(detail);
                }
            } else {
                last_errors = None;
            }
            for item in report.changes {
                // 运行时策略门控：持久化监测关闭（或全局暂停）时跳过投递；
                // 扫描结构不变，恢复后下一轮扫描检测到的新变化立即恢复告警。
                if !protection.persistence_monitoring_enabled() {
                    continue;
                }
                PersistenceCollectorMetrics::inc(&metrics.scan_alerts);
                let kind = match item.kind {
                    ScanKind::Run => PersistenceAlertKind::RegistryRun,
                    ScanKind::StartupFolder => PersistenceAlertKind::StartupFolder,
                    ScanKind::ScheduledTask => PersistenceAlertKind::ScheduledTask,
                };
                let alert = PersistenceAlert {
                    kind,
                    event_time: Utc::now(),
                    pid: None,
                    process_name: None,
                    image_path: None,
                    process_instance_id: None,
                    correlation_id: None,
                    registry_key_path: item.registry_key_path,
                    registry_value_name: item.registry_value_name,
                    registry_value_data: item.registry_value_data,
                    // `monitor=polling` 已表明来源；扫描值不经 ETW 事件。
                    value_data_source: None,
                    file_path: item.file_path,
                    task_name: item.task_name,
                    operation: if item.kind == ScanKind::Run {
                        "set_value"
                    } else {
                        "create_file"
                    },
                    monitor: "polling",
                };
                match sink.submit(alert).await {
                    Ok(SubmitOutcome::Accepted) => {
                        PersistenceCollectorMetrics::inc(&metrics.submitted)
                    }
                    Ok(SubmitOutcome::Dropped | SubmitOutcome::ProtectionFailed) => {
                        PersistenceCollectorMetrics::inc(&metrics.dropped)
                    }
                    Ok(SubmitOutcome::Closed) => return,
                    Err(error) => {
                        PersistenceCollectorMetrics::inc(&metrics.sink_errors);
                        warn!(code = error.code(), "persistence scan sink rejected alert");
                    }
                }
            }
        }
    })
}

/// 重复告警抑制键：`键路径 | 值名 | 操作`（统一小写，注册表路径大小写不敏感）。
///
/// 只压制"同一位置、同一值名、同一操作"的重复写入；不同值名/不同键各自独立告警，
/// 因此不会把一次安装程序写入多个 Run 值误并成一条。
fn repeat_key(raw: &RawRegistryEvent) -> String {
    format!(
        "{}|{}|{}",
        raw.key_path.to_ascii_lowercase(),
        raw.value_name.as_deref().unwrap_or_default().to_ascii_lowercase(),
        raw.operation.as_str()
    )
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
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

    fn at(second: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + second, 0).expect("timestamp")
    }

    #[test]
    fn repeat_suppressor_allows_once_per_window() {
        let mut suppressor = RepeatSuppressor::new(10, 8);
        assert!(suppressor.allow("run|updater", at(0)));
        assert!(!suppressor.allow("run|updater", at(5)));
        assert!(suppressor.allow("run|updater", at(11)));
    }

    #[test]
    fn repeat_suppressor_is_bounded() {
        let mut suppressor = RepeatSuppressor::new(10, 2);
        assert!(suppressor.allow("a", at(0)));
        assert!(suppressor.allow("b", at(0)));
        assert!(suppressor.allow("c", at(0)));
        assert_eq!(suppressor.entries.len(), 2);
    }

    #[test]
    fn repeat_suppressor_expires_entries() {
        let mut suppressor = RepeatSuppressor::new(5, 8);
        assert!(suppressor.allow("a", at(0)));
        assert!(suppressor.allow("b", at(30)));
        assert_eq!(suppressor.entries.len(), 1);
    }

    fn raw_event(key_path: &str, value_name: &str) -> RawRegistryEvent {
        RawRegistryEvent {
            event_id: 5,
            operation: RegistryOperation::SetValue,
            pid: 4242,
            timestamp: at(0),
            key_path: key_path.to_string(),
            value_name: Some(value_name.to_string()),
            value_type: Some(1),
            value_data: None,
        }
    }

    #[test]
    fn repeat_key_is_case_insensitive_and_value_scoped() {
        let left = repeat_key(&raw_event(
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "Updater",
        ));
        let right = repeat_key(&raw_event(
            r"software\microsoft\windows\currentversion\run",
            "UPDATER",
        ));
        assert_eq!(left, right, "注册表路径/值名大小写不敏感");

        let other_value = repeat_key(&raw_event(
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "Updater2",
        ));
        assert_ne!(left, other_value, "不同值名必须独立告警");
    }

    #[test]
    fn repeated_run_writes_alert_once_within_window() {
        let mut suppressor = RepeatSuppressor::new(REPEAT_WINDOW_SECS, REPEAT_CAPACITY);
        let event = raw_event(
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "Updater",
        );
        let key = repeat_key(&event);
        assert!(suppressor.allow(&key, at(0)));
        // 同一键值连续重写（每秒一次）：窗口内不再告警。
        for second in 1..=9 {
            assert!(!suppressor.allow(&key, at(second)), "second={second}");
        }
        // 窗口外恢复告警。
        assert!(suppressor.allow(&key, at(11)));
        // 另一个值名不受影响。
        let other = repeat_key(&raw_event(
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "Other",
        ));
        assert!(suppressor.allow(&other, at(2)));
    }

    struct RecordingSink {
        alerts: Mutex<Vec<(PersistenceAlertKind, Option<String>)>>,
    }

    #[async_trait]
    impl PersistenceEventSink for RecordingSink {
        async fn submit(&self, alert: PersistenceAlert) -> AEGIRNResult<SubmitOutcome> {
            self.alerts
                .lock()
                .unwrap()
                .push((alert.kind, alert.registry_value_name));
            Ok(SubmitOutcome::Accepted)
        }

        fn name(&self) -> &'static str {
            "recording-sink"
        }
    }

    fn run_key_event(value_name: &str) -> RawRegistryEvent {
        RawRegistryEvent {
            event_id: 5,
            operation: RegistryOperation::SetValue,
            pid: 4242,
            timestamp: at(0),
            key_path: r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
                .to_string(),
            value_name: Some(value_name.to_string()),
            value_type: Some(1),
            value_data: Some(r"C:\Temp\updater.exe".to_string()),
        }
    }

    async fn dispatch_one_registry_event(
        policy: Arc<RuntimePolicy>,
        value_name: &str,
    ) -> Vec<(PersistenceAlertKind, Option<String>)> {
        let (bridge, receiver) = channel::<RawRegistryEvent>(8);
        let sink = Arc::new(RecordingSink {
            alerts: Mutex::new(Vec::new()),
        });
        let alive = Arc::new(AtomicBool::new(true));
        let metrics = Arc::new(PersistenceCollectorMetrics::default());
        let handle = tokio::spawn(dispatch_loop(
            receiver,
            sink.clone(),
            metrics,
            None,
            alive,
            policy,
        ));
        assert_eq!(
            bridge.try_offer(run_key_event(value_name)),
            aegirn_collector_core::BridgeOffer::Accepted
        );
        drop(bridge);
        handle.await.unwrap();
        let alerts = sink.alerts.lock().unwrap().clone();
        alerts
    }

    #[tokio::test]
    async fn runtime_policy_gates_persistence_alert_delivery() {
        use aegirn_app_common::ProtectionFlags;

        let policy = Arc::new(RuntimePolicy::default());

        // 默认启用：Run 键写入告警正常投递。
        let delivered = dispatch_one_registry_event(policy.clone(), "UpdaterEnabled").await;
        assert_eq!(delivered.len(), 1, "enabled policy must deliver the persistence alert");
        assert_eq!(delivered[0].0, PersistenceAlertKind::RegistryRun);
        assert_eq!(delivered[0].1.as_deref(), Some("UpdaterEnabled"));

        // 关闭持久化监测：事件被消费但不投递任何告警。
        policy.replace(ProtectionFlags {
            persistence_monitoring: false,
            ..ProtectionFlags::default()
        });
        let suppressed = dispatch_one_registry_event(policy.clone(), "UpdaterDisabled").await;
        assert!(
            suppressed.is_empty(),
            "disabled persistence_monitoring must suppress alerts: {suppressed:?}"
        );

        // 运行期恢复：告警投递恢复。
        policy.replace(ProtectionFlags::default());
        let resumed = dispatch_one_registry_event(policy.clone(), "UpdaterResumed").await;
        assert_eq!(resumed.len(), 1, "persistence monitoring must resume after re-enabling");
        assert_eq!(resumed[0].1.as_deref(), Some("UpdaterResumed"));
    }
}
