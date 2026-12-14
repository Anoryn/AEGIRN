//! 文件事件采集器编排（阶段 3 / M2-B / M2-E）：会话生命周期、路径关联、
//! 进程归因、下游投递与健康状态。
//!
//! 与进程采集器的关键差别：
//! - 使用独立 ETW 会话（`AEGIRN-FileCollector`），文件洪峰不挤占进程事件队列；
//! - 路径不是事件的固有属性：`Read`/`Write`/`Close` 必须通过文件对象关联得到，
//!   因此分发任务内维护一个有界 [`FilePathCache`]；
//! - 进程归因复用 M1 的 `InstanceTracker`（共享同一份实例标识），并显式区分
//!   "存活实例命中 / 近期退出命中 / 未关联 / PID 复用拒绝"。

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use chrono::{DateTime, Utc};

use async_trait::async_trait;
use tokio::sync::mpsc::Receiver;
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};
use aegirn_app_common::{DeviceId, AEGIRNError, AEGIRNResult};
use aegirn_app_core::{HealthStatus, Module, ModuleContext, ModuleHealth};
use aegirn_collector_core::{
    channel, FileAlert, FileCollectorConfig, FileCollectorMetrics, FileEventBridge, FileEventKind,
    FilePathCache, FileSignal, InstanceTracker, PathSource, ProcessAttribution, RawFileEvent,
    ResolvedFileEvent, ResolvedFileEventSink, SubmitOutcome,
};

use crate::constants::{FILE_KEYWORDS_DEFAULT, FILE_KEYWORDS_IO, KERNEL_FILE_PROVIDER};
use crate::etw::{EtwSession, ProviderSpec};
use crate::file_decode::FileCallbackContext;
use crate::session::{probe, ProbeReport};
use crate::{CollectorState, FileCollectorStatus};

// ---- 大文件外发与异常写入聚合 ------------------------------------------------

/// 内存状态机容量上限。超出后按最旧的 `first_write_at` 淘汰，避免长期运行内存泄漏。
const WRITE_TRACKER_CAPACITY: usize = 2000;
/// 聚合窗口（秒）：超过该跨度的累计值重置，防止跨天累计误报。
const WRITE_WINDOW_SECS: i64 = 60;
/// 固定盘写入阈值：50 MB。
const WRITE_THRESHOLD_BYTES: u64 = 50 * 1024 * 1024;
/// 可移动盘（E:\、F:\ 等）写入阈值：10 MB。
const REMOVABLE_WRITE_THRESHOLD_BYTES: u64 = 10 * 1024 * 1024;

/// 聚合键：(进程 ID, 标准化文件路径)。
type WriteKey = (u32, String);

/// 聚合值：(窗口内累计字节数, 首次写入时间)。
#[derive(Debug, Clone, Copy)]
struct WriteAccumulator {
    total_bytes: u64,
    first_write_at: DateTime<Utc>,
}

/// 有界的写入量聚合状态机。非线程安全，由分发任务独占持有。
#[derive(Debug, Default)]
struct WriteTracker {
    entries: HashMap<WriteKey, WriteAccumulator>,
    /// 累计触发的告警数（用于健康状态与诊断）。
    alerts_emitted: u64,
    /// 因容量上限被淘汰的键数。
    entries_evicted: u64,
}

impl WriteTracker {
    fn new() -> Self {
        Self {
            entries: HashMap::with_capacity(WRITE_TRACKER_CAPACITY),
            alerts_emitted: 0,
            entries_evicted: 0,
        }
    }

    /// 可移动盘判定：路径形如 `E:\...` / `F:\...`，盘符大于等于 E 且为本地盘符。
    /// UNC 路径与小写字盘符均归一化后判定。
    fn is_removable_drive(path: &str) -> bool {
        let bytes = path.as_bytes();
        if bytes.len() < 3 || bytes[1] != b':' || (bytes[2] != b'\\' && bytes[2] != b'/') {
            return false;
        }
        let drive = bytes[0].to_ascii_uppercase();
        (b'E'..=b'Z').contains(&drive)
    }

    fn threshold_for(path: &str) -> u64 {
        if Self::is_removable_drive(path) {
            REMOVABLE_WRITE_THRESHOLD_BYTES
        } else {
            WRITE_THRESHOLD_BYTES
        }
    }

    /// 记录一次写入。返回 `Some(alert)` 表示越过阈值：调用方须发送告警，
    /// 本方法已原子地清除该键（无论 sink 投递成功与否都不重复计数）。
    fn observe(
        &mut self,
        key: WriteKey,
        bytes: u64,
        at: DateTime<Utc>,
    ) -> Option<(FileAlert, u64)> {
        if bytes == 0 {
            return None;
        }
        let threshold = Self::threshold_for(&key.1);
        let removable = Self::is_removable_drive(&key.1);
        let window_secs = WRITE_WINDOW_SECS as u64;

        if let Some(accumulator) = self.entries.get_mut(&key) {
            let elapsed = at.signed_duration_since(accumulator.first_write_at).num_seconds();
            // 时间倒退或超出窗口：以本次写入作为新窗口起点。
            if elapsed < 0 || elapsed > WRITE_WINDOW_SECS {
                accumulator.total_bytes = bytes;
                accumulator.first_write_at = at;
            } else {
                accumulator.total_bytes = accumulator.total_bytes.saturating_add(bytes);
            }
            if accumulator.total_bytes > threshold {
                let total = accumulator.total_bytes;
                self.entries.remove(&key);
                self.alerts_emitted = self.alerts_emitted.saturating_add(1);
                let alert = FileAlert {
                    event_time: at,
                    pid: key.0,
                    path: key.1,
                    total_bytes: total,
                    threshold_bytes: threshold,
                    window_secs,
                    removable_drive: removable,
                    process_instance_id: None,
                    correlation_id: None,
                };
                return Some((alert, total));
            }
            return None;
        }

        // 新键：先执行有界淘汰，避免状态无限增长。
        if self.entries.len() >= WRITE_TRACKER_CAPACITY {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, value)| value.first_write_at)
                .map(|(key, _)| key.clone())
            {
                self.entries.remove(&oldest);
                self.entries_evicted = self.entries_evicted.saturating_add(1);
            }
        }
        self.entries.insert(
            key.clone(),
            WriteAccumulator {
                total_bytes: bytes,
                first_write_at: at,
            },
        );

        // 单次写入即越过阈值（例如一次性大文件落盘）。
        if bytes > threshold {
            self.entries.remove(&key);
            self.alerts_emitted = self.alerts_emitted.saturating_add(1);
            let alert = FileAlert {
                event_time: at,
                pid: key.0,
                path: key.1,
                total_bytes: bytes,
                threshold_bytes: threshold,
                window_secs,
                removable_drive: removable,
                process_instance_id: None,
                correlation_id: None,
            };
            return Some((alert, bytes));
        }
        None
    }
}

/// Windows 文件事件采集器。由 `bootstrap` 注册为模块，生命周期与常驻服务一致。
pub struct WindowsFileCollector {
    config: FileCollectorConfig,
    sink: Arc<dyn ResolvedFileEventSink>,
    metrics: Arc<FileCollectorMetrics>,
    cache: Arc<Mutex<FilePathCache>>,
    /// 大文件写入聚合状态机（有界 2000 项）。每次启动重建，避免跨会话复用。
    write_tracker: Arc<Mutex<WriteTracker>>,
    /// M1 的进程实例追踪表（共享句柄）。`None` 表示进程采集器未运行。
    tracker: Option<Arc<Mutex<InstanceTracker>>>,
    session: Option<EtwSession>,
    bridge: Option<FileEventBridge>,
    dispatcher: Option<JoinHandle<()>>,
    device_id: Option<DeviceId>,
    state: CollectorState,
    last_error: Option<String>,
    probe: ProbeReport,
}

impl WindowsFileCollector {
    pub fn new(
        config: FileCollectorConfig,
        sink: Arc<dyn ResolvedFileEventSink>,
        tracker: Option<Arc<Mutex<InstanceTracker>>>,
    ) -> Self {
        let cache = FilePathCache::new(config.path_cache_capacity, config.path_cache_ttl_sec);
        let probe = ProbeReport {
            elevated: false,
            stale_session: false,
            session_name: config.session_name.clone(),
            message: "not probed".to_string(),
        };
        Self {
            config,
            sink,
            metrics: Arc::new(FileCollectorMetrics::default()),
            cache: Arc::new(Mutex::new(cache)),
            write_tracker: Arc::new(Mutex::new(WriteTracker::new())),
            tracker,
            session: None,
            bridge: None,
            dispatcher: None,
            device_id: None,
            state: CollectorState::Stopped,
            last_error: None,
            probe,
        }
    }

    pub fn config(&self) -> &FileCollectorConfig {
        &self.config
    }

    pub fn metrics(&self) -> Arc<FileCollectorMetrics> {
        self.metrics.clone()
    }

    fn cache_snapshot(&self) -> Option<aegirn_collector_core::PathCacheStats> {
        self.cache.try_lock().ok().map(|guard| guard.stats())
    }

    pub fn status(&self) -> FileCollectorStatus {
        FileCollectorStatus {
            state: self.state,
            session_name: self.config.session_name.clone(),
            session_started_at: self.session.as_ref().map(|session| session.started_at()),
            session_active: self.session.as_ref().is_some_and(|session| session.is_running()),
            provider_enabled: self
                .session
                .as_ref()
                .is_some_and(|session| session.provider_enabled()),
            include_read_write: self.config.include_read_write,
            process_tracking: self.tracker.is_some(),
            last_error: self.last_error.clone(),
            metrics: self.metrics.snapshot(self.cache_snapshot()),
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
        // 每次启动都重建缓存：旧关联可能来自上一次会话，不能跨会话复用。
        self.cache = Arc::new(Mutex::new(FilePathCache::new(
            self.config.path_cache_capacity,
            self.config.path_cache_ttl_sec,
        )));
        // 写入聚合状态同样不跨会话复用：旧会话的累计量会造成误报。
        self.write_tracker = Arc::new(Mutex::new(WriteTracker::new()));

        self.probe = probe(&self.config.session_name);
        info!(
            session = %self.config.session_name,
            elevated = self.probe.elevated,
            stale_session = self.probe.stale_session,
            include_read_write = self.config.include_read_write,
            process_tracking = self.tracker.is_some(),
            "ETW file capture capability probed"
        );
        if !self.probe.elevated {
            warn!(
                session = %self.config.session_name,
                "current token is not elevated; ETW Kernel-File provider will likely be denied"
            );
        }

        let (bridge, receiver) = channel::<FileSignal>(self.config.bridge_capacity);
        let callback = Arc::new(FileCallbackContext::new(
            self.metrics.clone(),
            bridge.clone(),
            self.config.include_read_write,
        ));

        let mut keywords = FILE_KEYWORDS_DEFAULT;
        if self.config.include_read_write {
            keywords |= FILE_KEYWORDS_IO;
        }
        let providers = [ProviderSpec::new(
            KERNEL_FILE_PROVIDER,
            "Microsoft-Windows-Kernel-File",
            keywords,
        )];

        let session = match EtwSession::start(&self.config.session_name, &providers, callback) {
            Ok(session) => session,
            Err(error) => {
                self.state = CollectorState::Failed;
                self.last_error = Some(describe(&error));
                error!(
                    code = error.code(),
                    session = %self.config.session_name,
                    "file collector failed to start"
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
                self.cache.clone(),
                self.write_tracker.clone(),
                tracker,
                self.sink.clone(),
                self.metrics.clone(),
                self.config.excluded_paths.clone(),
            )));
        self.state = CollectorState::Running;

        info!(
            session = %self.config.session_name,
            keywords = format_args!("0x{keywords:x}"),
            bridge_capacity = self.config.bridge_capacity,
            path_cache_capacity = self.config.path_cache_capacity,
            "file collector running"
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
                    error!(code = error.code(), "file ETW session stop failed");
                    result = Err(error);
                }
                Err(join_error) => {
                    result = Err(AEGIRNError::Internal(format!(
                        "file ETW session stop task failed: {join_error}"
                    )));
                }
            }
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
                    error!(%join_error, "file collector dispatcher terminated abnormally");
                    result = Err(AEGIRNError::Internal(
                        "file collector dispatcher terminated abnormally".to_string(),
                    ));
                }
                Err(_) => {
                    error!("file collector dispatcher drain timed out");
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
        info!(state = self.state.as_str(), "file collector stopped");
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
        let snapshot = self.metrics.snapshot(self.cache_snapshot());
        let mut message = format!(
            "state={} session={} elevated={} read_write={} process_tracking={} {}",
            self.state.as_str(),
            self.config.session_name,
            self.probe.elevated,
            self.config.include_read_write,
            self.tracker.is_some(),
            snapshot.summary()
        );
        if let Some(cache) = snapshot.path_cache {
            message.push_str(&format!(
                " path_cache_hits={} misses={} evictions={} objects={}",
                cache.hits, cache.misses, cache.evictions, cache.objects
            ));
        }
        if let Some(error) = self.last_error.as_deref() {
            message.push_str(&format!(" last_error={error}"));
        }
        message
    }
}

impl WindowsFileCollector {
    /// 同步健康快照。与 `Module::health` 等价但不含任何 await，
    /// 供 bootstrap 健康刷新任务在不持 tokio 锁跨 await 的前提下取样。
    pub fn health_snapshot(&self) -> ModuleHealth {
        ModuleHealth::new(self.name(), self.health_status()).with_message(self.health_message())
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
        self.health_snapshot()
    }
}

/// 分发循环：按到达顺序完成路径关联与进程归因，再交给下游。
///
/// 顺序性很重要：`Create` 必须先于同句柄的 `Read`/`Write` 被处理，否则路径无法关联。
async fn dispatch_loop(
    mut receiver: Receiver<FileSignal>,
    cache: Arc<Mutex<FilePathCache>>,
    write_tracker: Arc<Mutex<WriteTracker>>,
    tracker: Option<Arc<Mutex<InstanceTracker>>>,
    sink: Arc<dyn ResolvedFileEventSink>,
    metrics: Arc<FileCollectorMetrics>,
    excluded_paths: Vec<String>,
) {
    // 路径黑名单：统一转小写，前缀匹配时忽略大小写。
    let excluded_lower: Vec<String> = excluded_paths.iter().map(|p| p.to_lowercase()).collect();
    // 背压丢弃日志节流：高负载下每个丢弃事件一条 WARN 会在数分钟内写出数百 MB 日志。
    // 首条立即记录，之后每 10 秒汇总一次累计计数，保留可观测性同时避免日志爆炸。
    let mut drop_log_count: u64 = 0;
    let mut last_drop_log = std::time::Instant::now();
    while let Some(signal) = receiver.recv().await {
        let raw = match signal {
            FileSignal::NameObserved {
                file_object,
                file_key,
                path,
                at,
            } => {
                lock(&cache).observe(file_object, file_key, &path, at);
                continue;
            }
            FileSignal::Event(raw) => raw,
        };

        if let Err(reason) = raw.validate() {
            debug!(reason, "invalid file event rejected");
            FileCollectorMetrics::inc(&metrics.invalid);
            continue;
        }

        let resolved = resolve(&cache, &tracker, raw);
        if resolved.path.is_none() {
            FileCollectorMetrics::inc(&metrics.path_unresolved);
        }
        if !resolved.process.is_matched() {
            FileCollectorMetrics::inc(&metrics.process_unmatched);
        }

        // 路径黑名单过滤：命中即丢弃，不进入 pipeline。
        if let Some(path) = resolved.path.as_deref() {
            let path_lower = path.to_lowercase();
            if excluded_lower.iter().any(|prefix| path_lower.starts_with(prefix.as_str())) {
                FileCollectorMetrics::inc(&metrics.path_filtered);
                continue;
            }
        }

        // 大文件外发与异常写入监控：Write 不逐条落库，只在有界内存状态机中聚合。
        // 未关联到路径的 Write 无法形成稳定键，此处直接丢弃（已计入 path_unresolved）。
        if resolved.kind == FileEventKind::Write {
            if let (Some(path), Some(bytes)) = (resolved.path.as_deref(), resolved.raw.io_size) {
                let key = (resolved.raw.pid, path.to_string());
                let generated = {
                    let mut state = lock(&write_tracker);
                    state.observe(key, bytes, resolved.raw.recorded_at)
                };
                if let Some((mut alert, total)) = generated {
                    alert.process_instance_id = resolved.process.instance_id();
                    alert.correlation_id = resolved.process.correlation();
                    warn!(
                        pid = alert.pid,
                        path = %alert.path,
                        total_bytes = total,
                        threshold_bytes = alert.threshold_bytes,
                        window_secs = alert.window_secs,
                        removable_drive = alert.removable_drive,
                        "large file write alert: threshold exceeded"
                    );
                    match sink.submit_alert(alert).await {
                        Ok(SubmitOutcome::Accepted) => FileCollectorMetrics::inc(&metrics.submitted),
                        Ok(SubmitOutcome::Dropped) => {
                            FileCollectorMetrics::inc(&metrics.pipeline_dropped);
                            warn!("large file write alert dropped by pipeline backpressure");
                        }
                        Ok(SubmitOutcome::ProtectionFailed) => {
                            FileCollectorMetrics::inc(&metrics.pipeline_protection_failed);
                        }
                        Ok(SubmitOutcome::Closed) => {
                            FileCollectorMetrics::inc(&metrics.pipeline_closed);
                            warn!("pipeline closed; file dispatcher stops accepting events");
                            break;
                        }
                        Err(error) => {
                            FileCollectorMetrics::inc(&metrics.sink_errors);
                            warn!(code = error.code(), "write alert sink rejected event");
                        }
                    }
                }
            }
            continue;
        }

        match sink.submit(resolved).await {
            Ok(SubmitOutcome::Accepted) => FileCollectorMetrics::inc(&metrics.submitted),
            Ok(SubmitOutcome::Dropped) => {
                FileCollectorMetrics::inc(&metrics.pipeline_dropped);
                drop_log_count = drop_log_count.saturating_add(1);
                if drop_log_count == 1
                    || last_drop_log.elapsed() >= std::time::Duration::from_secs(10)
                {
                    warn!(
                        total_dropped = drop_log_count,
                        "file events dropped by pipeline backpressure (log throttled)"
                    );
                    last_drop_log = std::time::Instant::now();
                }
            }
            Ok(SubmitOutcome::ProtectionFailed) => {
                FileCollectorMetrics::inc(&metrics.pipeline_protection_failed);
                if drop_log_count == 0
                    || last_drop_log.elapsed() >= std::time::Duration::from_secs(10)
                {
                    warn!("file event protection failed: pipeline queue full");
                    last_drop_log = std::time::Instant::now();
                }
            }
            Ok(SubmitOutcome::Closed) => {
                FileCollectorMetrics::inc(&metrics.pipeline_closed);
                warn!("pipeline closed; file dispatcher stops accepting events");
                break;
            }
            Err(error) => {
                FileCollectorMetrics::inc(&metrics.sink_errors);
                warn!(code = error.code(), "file collector sink rejected event");
            }
        }
    }
    debug!("file collector dispatcher drained and exited");
}

/// 补全路径（含重命名前后路径）与进程归因。
fn resolve(
    cache: &Arc<Mutex<FilePathCache>>,
    tracker: &Option<Arc<Mutex<InstanceTracker>>>,
    raw: RawFileEvent,
) -> ResolvedFileEvent {
    let kind = raw.kind;
    let at = raw.event_time();
    let mut guard = lock(cache);
    let mut path = raw.path.clone();
    let mut path_source = path.as_ref().map(|_| PathSource::Event);
    let mut old_path = raw.old_path.clone();

    if kind.is_rename() {
        // 旧路径必须在记录新路径**之前**解析：否则同一文件对象已经指向新路径，
        // 会把新路径误报成旧路径。
        if old_path.is_none() {
            if let Some(resolved) = guard.resolve(raw.file_object, raw.file_key, at) {
                old_path = Some(resolved.path);
            }
        }
        if let Some(new_path) = raw.path.as_deref() {
            guard.observe(raw.file_object, raw.file_key, new_path, at);
        }
    } else {
        if path.is_none() {
            if let Some(resolved) = guard.resolve(raw.file_object, raw.file_key, at) {
                path = Some(resolved.path);
                path_source = Some(resolved.source);
            }
        } else if let Some(observed) = raw.path.as_deref() {
            guard.observe(raw.file_object, raw.file_key, observed, at);
        }
        if kind == FileEventKind::Close {
            // 句柄已关闭：释放映射，降低指针复用时串号的风险。
            guard.release(raw.file_object, raw.file_key);
        }
    }
    drop(guard);

    let process = attribute(tracker, &raw);
    ResolvedFileEvent {
        kind,
        path,
        old_path,
        path_source,
        process,
        raw,
    }
}

/// PID → 进程实例归因。PID 只是属性：必须用实例创建/退出时间校验复用。
fn attribute(
    tracker: &Option<Arc<Mutex<InstanceTracker>>>,
    raw: &RawFileEvent,
) -> ProcessAttribution {
    let Some(tracker) = tracker.as_ref() else {
        return ProcessAttribution::Unmatched;
    };
    let mut guard = lock(tracker);
    let resolution =
        guard.resolve_or_adopt(raw.pid, raw.event_time(), crate::paths::process_identity);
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

/// 取锁并容忍 poisoning：采集器不因一次 panic 永久失去关联能力。
fn lock<T>(mutex: &Arc<Mutex<T>>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn describe(error: &AEGIRNError) -> String {
    let text = format!("{}: {}", error.code(), error);
    text.chars().take(300).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use chrono::Utc;

    fn raw(kind: FileEventKind, object: u64, path: Option<&str>) -> RawFileEvent {
        RawFileEvent {
            kind,
            recorded_at: RawFileEvent::truncate_to_micros(Utc::now()),
            pid: 4242,
            tid: Some(4243),
            file_object: Some(object),
            file_key: Some(object + 1),
            raw_path: path.map(|_| r"\Device\HarddiskVolume3\Temp\a.txt".to_string()),
            raw_old_path: None,
            path: path.map(|value| value.to_string()),
            old_path: None,
            io_size: None,
            create_attributes: None,
            provider_event_id: 12,
            provider_event_version: 1,
            missing: Vec::new(),
        }
    }

    struct CountingSink {
        accepted: Arc<AtomicUsize>,
        paths: Arc<Mutex<Vec<(String, Option<String>)>>>,
    }

    #[async_trait]
    impl ResolvedFileEventSink for CountingSink {
        async fn submit(&self, event: ResolvedFileEvent) -> AEGIRNResult<SubmitOutcome> {
            self.accepted.fetch_add(1, Ordering::SeqCst);
            self.paths
                .lock()
                .unwrap()
                .push((event.path.clone().unwrap_or_default(), event.old_path.clone()));
            Ok(SubmitOutcome::Accepted)
        }

        fn name(&self) -> &'static str {
            "counting-sink"
        }
    }

    /// `Create` → `Write`：写入事件没有路径，必须由文件对象关联得到。
    #[test]
    fn write_event_inherits_the_path_of_its_create() {
        let cache = Arc::new(Mutex::new(FilePathCache::new(64, 120)));
        let created = resolve(&cache, &None, raw(FileEventKind::Create, 10, Some(r"C:\Temp\a.txt")));
        assert_eq!(created.path.as_deref(), Some(r"C:\Temp\a.txt"));
        let written = resolve(&cache, &None, raw(FileEventKind::Write, 10, None));
        assert_eq!(written.path.as_deref(), Some(r"C:\Temp\a.txt"));
        assert_eq!(written.path_source, Some(PathSource::FileObject));
    }

    /// 未观测过的文件对象：保留事件但路径缺失，不构造伪路径。
    #[test]
    fn unknown_object_yields_no_path() {
        let cache = Arc::new(Mutex::new(FilePathCache::new(64, 120)));
        let written = resolve(&cache, &None, raw(FileEventKind::Write, 99, None));
        assert!(written.path.is_none());
        assert!(written.path_source.is_none());
    }

    /// 重命名：新路径来自事件，旧路径来自关联，且不会被新路径覆盖。
    #[test]
    fn rename_reports_both_paths_from_association() {
        let cache = Arc::new(Mutex::new(FilePathCache::new(64, 120)));
        let _ = resolve(&cache, &None, raw(FileEventKind::Create, 10, Some(r"C:\Temp\old.txt")));
        let renamed = resolve(&cache, &None, raw(FileEventKind::Rename, 10, Some(r"C:\Temp\new.txt")));
        assert_eq!(renamed.path.as_deref(), Some(r"C:\Temp\new.txt"));
        assert_eq!(renamed.old_path.as_deref(), Some(r"C:\Temp\old.txt"));
        // 之后的读事件跟随新路径。
        let read = resolve(&cache, &None, raw(FileEventKind::Read, 10, None));
        assert_eq!(read.path.as_deref(), Some(r"C:\Temp\new.txt"));
    }

    /// 关闭后释放对象映射：同一指针复用时不得串到旧路径。
    #[test]
    fn close_releases_the_object_mapping() {
        let cache = Arc::new(Mutex::new(FilePathCache::new(64, 120)));
        let _ = resolve(&cache, &None, raw(FileEventKind::Create, 10, Some(r"C:\Temp\a.txt")));
        let _ = resolve(&cache, &None, raw(FileEventKind::Close, 10, None));
        let later = resolve(&cache, &None, raw(FileEventKind::Read, 10, None));
        assert!(later.path.is_none(), "关闭后不得继续沿用旧路径");
    }

    /// PID 未被追踪：事件保留，进程归因显式标记未关联。
    #[test]
    fn untracked_pid_is_reported_as_unmatched() {
        let cache = Arc::new(Mutex::new(FilePathCache::new(64, 120)));
        let resolved = resolve(&cache, &None, raw(FileEventKind::Read, 10, Some(r"C:\Temp\a.txt")));
        assert_eq!(resolved.process, ProcessAttribution::Unmatched);
    }

    /// 共享追踪表时，文件事件关联到与进程事件相同的实例标识。
    #[tokio::test]
    async fn dispatcher_resolves_process_instances_from_the_shared_tracker() {
        use aegirn_collector_core::{ProcessEventKind, RawProcessEvent};

        let (bridge, receiver) = channel::<FileSignal>(32);
        let cache = Arc::new(Mutex::new(FilePathCache::new(64, 120)));
        let tracker = Arc::new(Mutex::new(InstanceTracker::new(DeviceId::new(), 128)));
        let created = RawProcessEvent::truncate_to_micros(Utc::now() - chrono::Duration::seconds(1));
        {
            let mut guard = tracker.lock().unwrap();
            guard.on_start(&RawProcessEvent {
                    kind: ProcessEventKind::Start,
                    recorded_at: created,
                    pid: 4242,
                    parent_pid: None,
                    image_name: None,
                    image_path: None,
                    command_line: None,
                    user_sid: None,
                    user_name: None,
                    session_id: None,
                    exit_status: None,
                    process_exit_time: None,
                    process_create_time: Some(created),
                    provider_event_id: 1,
                    provider_event_version: 4,
                    missing: Vec::new(),
                });
        }

        let paths = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::new(CountingSink {
            accepted: Arc::new(AtomicUsize::new(0)),
            paths: paths.clone(),
        });
        let metrics = Arc::new(FileCollectorMetrics::default());
        let handle = tokio::spawn(dispatch_loop(
            receiver,
            cache.clone(),
            Arc::new(Mutex::new(WriteTracker::new())),
            Some(tracker),
            sink.clone(),
            metrics.clone(),
            Vec::new(),
        ));

        assert_eq!(
            bridge.try_offer(FileSignal::Event(raw(
                FileEventKind::Create,
                10,
                Some(r"C:\Temp\a.txt")
            ))),
            aegirn_collector_core::BridgeOffer::Accepted
        );
        assert_eq!(
            bridge.try_offer(FileSignal::Event(raw(FileEventKind::Write, 10, None))),
            aegirn_collector_core::BridgeOffer::Accepted
        );
        drop(bridge);
        handle.await.unwrap();

        // Create 逐条提交；Write 进入聚合状态机，不再逐条落库。
        assert_eq!(sink.accepted.load(Ordering::SeqCst), 1);
        let rows = paths.lock().unwrap();
        assert_eq!(rows[0].0, r"C:\Temp\a.txt");
        assert_eq!(metrics.snapshot(None).submitted, 1);
        assert_eq!(metrics.snapshot(None).path_unresolved, 0);
        assert_eq!(metrics.snapshot(None).process_unmatched, 0);
    }

    #[test]
    fn write_tracker_accumulates_within_window_and_resets_after_it() {
        let mut tracker = WriteTracker::new();
        let base = Utc::now();
        let key = (42, r"C:\Temp\a.bin".to_string());
        assert!(tracker.observe(key.clone(), 30 * 1024 * 1024, base).is_none());
        assert!(
            tracker
                .observe(key.clone(), 21 * 1024 * 1024, base + chrono::Duration::seconds(30))
                .is_some()
        );
        assert!(tracker.entries.is_empty(), "触发后必须清空该键");
        assert_eq!(tracker.alerts_emitted, 1);

        // 超过窗口：累计值重置为本次写入，不继承旧值。
        assert!(
            tracker
                .observe(key.clone(), 40 * 1024 * 1024, base + chrono::Duration::seconds(61))
                .is_none()
        );
        assert!(
            tracker
                .observe(key.clone(), 10 * 1024 * 1024, base + chrono::Duration::seconds(70))
                .is_none()
        );
    }

    #[test]
    fn write_tracker_uses_lower_threshold_on_removable_drives() {
        let mut tracker = WriteTracker::new();
        let at = Utc::now();
        let removable = (7, r"E:\backup.tar".to_string());
        let fixed = (7, r"D:\backup.tar".to_string());
        assert_eq!(WriteTracker::threshold_for(&removable.1), REMOVABLE_WRITE_THRESHOLD_BYTES);
        assert_eq!(WriteTracker::threshold_for(&fixed.1), WRITE_THRESHOLD_BYTES);
        assert!(tracker.observe(removable, 11 * 1024 * 1024, at).is_some());
        assert!(tracker.observe(fixed, 11 * 1024 * 1024, at).is_none());
        assert!(tracker.observe((8, r"\\server\share\f.bin".into()), 11 * 1024 * 1024, at).is_none());
    }

    #[test]
    fn write_tracker_is_bounded_at_capacity() {
        let mut tracker = WriteTracker::new();
        let at = Utc::now();
        for index in 0..WRITE_TRACKER_CAPACITY + 5 {
            let key = (100, format!(r"C:\Temp\{index}.bin"));
            assert!(tracker.observe(key, 1, at).is_none());
        }
        assert_eq!(tracker.entries.len(), WRITE_TRACKER_CAPACITY);
        assert_eq!(tracker.entries_evicted, 5);
    }

    /// 名称观测信号只更新关联缓存，不产生事件（避免与 Rename/Delete 重复记账）。
    #[tokio::test]
    async fn name_observations_update_the_cache_without_publishing() {
        let (bridge, receiver) = channel::<FileSignal>(8);
        let cache = Arc::new(Mutex::new(FilePathCache::new(64, 120)));
        let sink = Arc::new(CountingSink {
            accepted: Arc::new(AtomicUsize::new(0)),
            paths: Arc::new(Mutex::new(Vec::new())),
        });
        let metrics = Arc::new(FileCollectorMetrics::default());
        let handle = tokio::spawn(dispatch_loop(
            receiver,
            cache.clone(),
            Arc::new(Mutex::new(WriteTracker::new())),
            None,
            sink.clone(),
            metrics.clone(),
            Vec::new(),
        ));
        let at = RawFileEvent::truncate_to_micros(Utc::now());
        assert_eq!(
            bridge.try_offer(FileSignal::NameObserved {
                file_object: None,
                file_key: Some(7),
                path: r"C:\Temp\b.txt".to_string(),
                at,
            }),
            aegirn_collector_core::BridgeOffer::Accepted
        );
        // 只有文件键可用的读事件（例如句柄对象缺失），应通过文件键命中路径。
        let mut read = raw(FileEventKind::Read, 99, None);
        read.file_key = Some(7);
        assert_eq!(
            bridge.try_offer(FileSignal::Event(read)),
            aegirn_collector_core::BridgeOffer::Accepted
        );
        drop(bridge);
        handle.await.unwrap();
        assert_eq!(sink.accepted.load(Ordering::SeqCst), 1);
        // 通过 FileKey 命中（事件本身没有 FileObject 映射）。
        assert_eq!(metrics.snapshot(None).submitted, 1);
    }
}
