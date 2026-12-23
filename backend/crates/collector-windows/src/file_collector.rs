//! 文件事件采集器编排（阶段 3 / M2-B / M2-E）：会话生命周期、路径关联、
//! 进程归因、下游投递与健康状态。
//!
//! 与进程采集器的关键差别：
//! - 使用独立 ETW 会话（`AEGIRN-FileCollector`），文件洪峰不挤占进程事件队列；
//! - 路径不是事件的固有属性：`Read`/`Write`/`Close` 必须通过文件对象关联得到，
//!   因此分发任务内维护一个有界 [`FilePathCache`]；
//! - 进程归因复用 M1 的 `InstanceTracker`（共享同一份实例标识），并显式区分
//!   "存活实例命中 / 近期退出命中 / 未关联 / PID 复用拒绝"。

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};

use async_trait::async_trait;
use tokio::sync::mpsc::{Receiver, Sender};
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};
use aegirn_app_common::{DeviceId, RuntimePolicy, AEGIRNError, AEGIRNResult};
use aegirn_app_core::{HealthStatus, Module, ModuleContext, ModuleHealth};
use aegirn_collector_core::{
    channel, ExcludedPathMatcher, FileAlert, FileAlertKind, FileCollectorConfig,
    FileCollectorMetrics, FileEventBridge, FileEventKind, FileOpenSummary, FilePathCache,
    FileSignal, InstanceTracker, PathSource, ProcessAttribution, RawFileEvent, ResolvedFileEvent,
    ResolvedFileEventSink, SubmitOutcome, FILE_ATTRIBUTE_REPARSE_POINT,
};

use crate::constants::{FILE_KEYWORDS_DEFAULT, FILE_KEYWORDS_IO, KERNEL_FILE_PROVIDER};
use crate::etw::{EtwSession, ProviderSpec};
use crate::file_decode::FileCallbackContext;
use crate::session::{probe, ProbeReport};
use crate::{CollectorState, FileCollectorStatus};

const OPEN_WINDOW: Duration = Duration::from_secs(60);
const OPEN_THRESHOLD: u64 = 128;
const OPEN_CAPACITY: usize = 4096;

struct OpenWindow {
    event: ResolvedFileEvent,
    summary: FileOpenSummary,
    deadline: tokio::time::Instant,
}

impl OpenWindow {
    fn finish(mut self) -> ResolvedFileEvent {
        self.event.open_summary = Some(self.summary);
        self.event
    }
}

#[derive(Default)]
struct OpenTracker {
    windows: HashMap<(aegirn_app_common::InstanceId, String), OpenWindow>,
}

impl OpenTracker {
    fn observe(&mut self, event: ResolvedFileEvent, now: tokio::time::Instant) -> Option<ResolvedFileEvent> {
        let (Some(instance), Some(path)) = (event.process.instance_id(), event.path.as_deref()) else {
            return Some(event);
        };
        let key = (instance, path.to_lowercase());
        let at = event.raw.event_time();
        if let Some(window) = self.windows.get_mut(&key).filter(|window| now < window.deadline) {
            window.summary.count += 1;
            window.summary.first_at = window.summary.first_at.min(at);
            window.summary.last_at = window.summary.last_at.max(at);
            if window.summary.count < OPEN_THRESHOLD {
                return None;
            }
            return self.windows.remove(&key).map(OpenWindow::finish);
        }
        let mut ready = self.windows.remove(&key).map(OpenWindow::finish);
        if self.windows.len() >= OPEN_CAPACITY {
            let oldest = self.windows.iter().min_by_key(|(_, window)| window.deadline)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                ready = self.windows.remove(&oldest).map(OpenWindow::finish);
            }
        }
        self.windows.insert(key, OpenWindow {
            event,
            summary: FileOpenSummary { count: 1, first_at: at, last_at: at },
            deadline: now + OPEN_WINDOW,
        });
        ready
    }

    fn drain_ready(&mut self, now: Option<tokio::time::Instant>) -> Vec<ResolvedFileEvent> {
        let keys: Vec<_> = self.windows.iter()
            .filter(|(_, window)| now.is_none_or(|now| now >= window.deadline))
            .map(|(key, _)| key.clone())
            .collect();
        keys.into_iter().filter_map(|key| self.windows.remove(&key))
            .map(OpenWindow::finish).collect()
    }
}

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
                    kind: FileAlertKind::LargeFileWrite,
                    event_time: at,
                    pid: key.0,
                    path: key.1,
                    total_bytes: total,
                    threshold_bytes: threshold,
                    window_secs,
                    removable_drive: removable,
                    sha256: None,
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
                kind: FileAlertKind::LargeFileWrite,
                event_time: at,
                pid: key.0,
                path: key.1,
                total_bytes: bytes,
                threshold_bytes: threshold,
                window_secs,
                removable_drive: removable,
                sha256: None,
                process_instance_id: None,
                correlation_id: None,
            };
            return Some((alert, bytes));
        }
        None
    }
}

// ---- 恶意文件落地查杀 --------------------------------------------------------

/// 高危可执行后缀（小写比较）。落地于高危目录的可执行/脚本文件是常见投毒载荷。
const HIGH_RISK_EXTENSIONS: [&str; 6] = [".exe", ".dll", ".scr", ".vbs", ".ps1", ".bat"];

/// 高危落地目录标记（小写包含匹配）。覆盖 `C:\Users\Public`、任意用户的
/// `%TEMP%`（`...\AppData\Local\Temp\`）与浏览器 `Downloads` 目录。
const HIGH_RISK_DIR_MARKERS: [&str; 3] = [
    r"c:\users\public\",
    r"\appdata\local\temp\",
    r"\downloads\",
];

/// 系统目录豁免前缀：Windows 目录（含 System32/SysWOW64）下的可执行文件属于
/// 系统正常行为，不触发落地告警。
const SYSTEM_SAFE_PREFIXES: [&str; 1] = [r"c:\windows\"];

/// 预置测试黑名单：SHA-256 of 空内容（0 字节）。用于验证"创建空文件即命中"的
/// 端到端链路；生产环境通过 [`HashBlacklist::add`] 动态下发情报。
const TEST_MALICIOUS_HASH: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// 本地内存恶意样本 SHA-256 黑名单。
///
/// 读多写少、临界区极短，标准库 `RwLock` 足够；`add` 是动态添加接口，
/// 留给后续管理通道（IOC 情报下发）调用。
#[derive(Debug, Default)]
pub struct HashBlacklist {
    entries: RwLock<HashSet<String>>,
}

impl HashBlacklist {
    /// 预置测试样本的黑名单（含空文件摘要）。
    pub fn with_test_entries() -> Self {
        let blacklist = Self::default();
        blacklist.add(TEST_MALICIOUS_HASH.to_string());
        blacklist
    }

    /// 是否命中黑名单（大小写不敏感）。
    pub fn contains(&self, hash: &str) -> bool {
        self.entries
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(&hash.to_lowercase())
    }

    /// 动态添加样本摘要（自动小写归一化）。非法长度/字符的输入被静默拒绝，
    /// 重复添加无副作用。
    pub fn add(&self, hash: String) {
        let hash = hash.trim().to_lowercase();
        if hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
            self.entries
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(hash);
        }
    }
}

/// 高危落地判定：高危后缀 **且** 位于高危目录 **且** 不在系统目录。
fn is_high_risk_drop_path(path: &str) -> bool {
    let lower = path.to_lowercase();
    if !HIGH_RISK_EXTENSIONS.iter().any(|ext| lower.ends_with(ext)) {
        return false;
    }
    if SYSTEM_SAFE_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return false;
    }
    HIGH_RISK_DIR_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

/// 分块读取文件并计算 SHA-256（小写十六进制，64 字符）。
/// 供独立异步任务调用，绝不阻塞 ETW / 分发线程。
async fn hash_file_sha256(path: &str) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncReadExt;

    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(to_lower_hex(&hasher.finalize()))
}

fn to_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// 后台 Hash 查杀 worker 固定并发数。
///
/// 旧实现为每个高危落地事件 `tokio::spawn` 一个独立任务，既不限制并发也不在
/// 关闭时回收；大文件突发下会无界并发读取，与事件采集 / DB 写入争抢磁盘 IO。
/// 改为固定 worker 池后，同时在跑的 Hash 读取数被钳制在该常量以内。
const HASH_POOL_WORKERS: usize = 4;

/// Hash 任务有界队列容量。队列满时分发循环背压等待，不丢弃 Hash 判决；
/// 可疑落地告警已在分发线程同步发出，Hash 结果仅决定是否升级为恶意落地告警。
const HASH_QUEUE_CAPACITY: usize = 16;

/// 一条后台 Hash 查杀任务所需的全部归因上下文。
struct HashJob {
    path: String,
    pid: u32,
    event_time: DateTime<Utc>,
    instance_id: Option<aegirn_app_common::InstanceId>,
    correlation: Option<aegirn_app_common::CorrelationId>,
}

/// 执行单个 Hash 查杀任务：分块读取取样，命中黑名单则投递恶意落地告警。
/// 与旧独立任务保持完全相同的判定与投递语义。
async fn run_hash_job(
    job: HashJob,
    blacklist: &HashBlacklist,
    sink: &Arc<dyn ResolvedFileEventSink>,
    metrics: &Arc<FileCollectorMetrics>,
    protection: &Arc<RuntimePolicy>,
) {
    match hash_file_sha256(&job.path).await {
        Ok(digest) => {
            if blacklist.contains(&digest) {
                // 运行中切换策略在投递前再核验一次：关闭后不投递恶意落地告警。
                if !protection.malicious_file_drop_enabled() {
                    debug!(
                        path = %job.path,
                        "malicious file drop monitoring disabled by runtime policy; hash verdict alert suppressed"
                    );
                } else {
                    let alert = FileAlert {
                        kind: FileAlertKind::MaliciousFileDrop,
                        event_time: job.event_time,
                        pid: job.pid,
                        path: job.path,
                        total_bytes: 0,
                        threshold_bytes: 0,
                        window_secs: 0,
                        removable_drive: false,
                        sha256: Some(digest),
                        process_instance_id: job.instance_id,
                        correlation_id: job.correlation,
                    };
                    drop_scan_emit(
                        alert,
                        sink,
                        metrics,
                        "malicious file drop: sha256 blacklist hit",
                    )
                    .await;
                }
            }
        }
        // 取样失败通常意味着文件在落地后被立即删除/重命名
        //（恶意载荷的常见形态），可疑落地告警已覆盖，仅记诊断。
        Err(error) => {
            debug!(%error, "drop hash sampling failed before read completed");
        }
    }
}

/// Worker 存活哨兵：任务被 abort 时其局部变量随任务一起析构，
/// `Drop` 计数递减，供关闭路径确认 worker 已真正终止（而非仅被调度取消）。
struct WorkerGuard {
    live: Arc<AtomicUsize>,
}

impl WorkerGuard {
    fn new(live: Arc<AtomicUsize>) -> Self {
        live.fetch_add(1, Ordering::SeqCst);
        Self { live }
    }
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

/// 固定并发的后台 Hash 查杀 worker 池。
///
/// - 任务经有界 mpsc 队列投递，队列满时背压等待，杜绝无界任务生成；
/// - worker 句柄集中登记，关闭时在预算内 join，超时则确定性 abort，
///   并 await 句柄确认任务终止，保证 collector 关闭后没有 detached 任务残留。
struct HashPool {
    tx: Option<Sender<HashJob>>,
    workers: Vec<JoinHandle<()>>,
    /// 存活 worker 计数（关闭回收的可观测性钩子，仅测试读取）。
    #[allow(dead_code)]
    live: Arc<AtomicUsize>,
}

impl HashPool {
    fn new(
        blacklist: Arc<HashBlacklist>,
        sink: Arc<dyn ResolvedFileEventSink>,
        metrics: Arc<FileCollectorMetrics>,
        protection: Arc<RuntimePolicy>,
    ) -> Self {
        let (tx, rx) = tokio::sync::mpsc::channel(HASH_QUEUE_CAPACITY);
        // tokio mpsc 为单消费者：多个 worker 竞争取任务时用互斥锁共享同一个 Receiver。
        let shared_rx = Arc::new(tokio::sync::Mutex::new(rx));
        let live = Arc::new(AtomicUsize::new(0));
        let mut workers = Vec::with_capacity(HASH_POOL_WORKERS);
        for _ in 0..HASH_POOL_WORKERS {
            let worker_rx = shared_rx.clone();
            let pool_blacklist = blacklist.clone();
            let pool_sink = sink.clone();
            let pool_metrics = metrics.clone();
            let pool_protection = protection.clone();
            let worker_live = live.clone();
            workers.push(tokio::spawn(async move {
                let _guard = WorkerGuard::new(worker_live);
                hash_worker(
                    worker_rx,
                    pool_blacklist,
                    pool_sink,
                    pool_metrics,
                    pool_protection,
                )
                .await;
            }));
        }
        Self {
            tx: Some(tx),
            workers,
            live,
        }
    }

    /// 背压投递一条 Hash 任务：队列满时等待，直到有 worker 取走任务。
    async fn submit(&self, job: HashJob) {
        if let Some(tx) = self.tx.as_ref() {
            let _ = tx.send(job).await;
        }
    }

    /// 当前仍在运行的 worker 数量（含尚未退出的任务）。
    #[allow(dead_code)]
    fn live_workers(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }

    /// 关闭队列并在预算内 join 所有 worker；超时则逐个确定性 abort，
    /// 并 await 句柄等待任务局部析构完成，确保返回后既无在跑的残留任务，
    /// 也不会无限等待卡住 shutdown。
    async fn shutdown(&mut self, budget: Duration) {
        if let Some(tx) = self.tx.take() {
            drop(tx);
        }
        let start = tokio::time::Instant::now();
        for mut handle in self.workers.drain(..) {
            let remaining = budget.saturating_sub(start.elapsed());
            match tokio::time::timeout(remaining, &mut handle).await {
                Ok(Ok(())) => {}
                Ok(Err(join_error)) => {
                    error!(%join_error, "hash worker terminated abnormally");
                }
                Err(_) => {
                    handle.abort();
                    warn!("hash worker drain timed out; aborted deterministically");
                    // 等待任务被取消并完成局部析构，确认终止后再返回。
                    let _ = handle.await;
                }
            }
        }
    }
}

async fn hash_worker(
    rx: Arc<tokio::sync::Mutex<Receiver<HashJob>>>,
    blacklist: Arc<HashBlacklist>,
    sink: Arc<dyn ResolvedFileEventSink>,
    metrics: Arc<FileCollectorMetrics>,
    protection: Arc<RuntimePolicy>,
) {
    loop {
        let job = {
            let mut guard = rx.lock().await;
            guard.recv().await
        };
        match job {
            Some(job) => run_hash_job(job, &blacklist, &sink, &metrics, &protection).await,
            None => break,
        }
    }
}

/// 投递落地检测告警并逐结果记账。与写入告警共用同一套背压语义。
async fn drop_scan_emit(
    alert: FileAlert,
    sink: &Arc<dyn ResolvedFileEventSink>,
    metrics: &Arc<FileCollectorMetrics>,
    message: &'static str,
) {
    warn!(
        pid = alert.pid,
        path = %alert.path,
        sha256 = alert.sha256.as_deref().unwrap_or("-"),
        message
    );
    match sink.submit_alert(alert).await {
        Ok(SubmitOutcome::Accepted) => FileCollectorMetrics::inc(&metrics.submitted),
        Ok(SubmitOutcome::Dropped) => {
            FileCollectorMetrics::inc(&metrics.pipeline_dropped);
            warn!("file drop alert dropped by pipeline backpressure");
        }
        Ok(SubmitOutcome::ProtectionFailed) => {
            FileCollectorMetrics::inc(&metrics.pipeline_protection_failed);
        }
        Ok(SubmitOutcome::Closed) => {
            FileCollectorMetrics::inc(&metrics.pipeline_closed);
            warn!("pipeline closed; file drop alert not delivered");
        }
        Err(error) => {
            FileCollectorMetrics::inc(&metrics.sink_errors);
            warn!(code = error.code(), "file drop alert sink rejected event");
        }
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
    /// 恶意样本 SHA-256 黑名单。启动时预置测试样本，运行期可动态添加。
    hash_blacklist: Arc<HashBlacklist>,
    /// M1 的进程实例追踪表（共享句柄）。`None` 表示进程采集器未运行。
    tracker: Option<Arc<Mutex<InstanceTracker>>>,
    session: Option<EtwSession>,
    bridge: Option<FileEventBridge>,
    dispatcher: Option<JoinHandle<()>>,
    device_id: Option<DeviceId>,
    state: CollectorState,
    last_error: Option<String>,
    probe: ProbeReport,
    /// 共享运行时防护策略：门控大文件写入、可疑落地与恶意落地告警的投递。
    protection: Arc<RuntimePolicy>,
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
            hash_blacklist: Arc::new(HashBlacklist::with_test_entries()),
            tracker,
            session: None,
            bridge: None,
            dispatcher: None,
            device_id: None,
            state: CollectorState::Stopped,
            last_error: None,
            probe,
            protection: Arc::new(RuntimePolicy::default()),
        }
    }

    /// 注入共享运行时防护策略（仅服务装配期调用一次）。
    pub fn with_protection(mut self, policy: Arc<RuntimePolicy>) -> Self {
        self.protection = policy;
        self
    }

    pub fn config(&self) -> &FileCollectorConfig {
        &self.config
    }

    pub fn metrics(&self) -> Arc<FileCollectorMetrics> {
        self.metrics.clone()
    }

    /// 恶意样本黑名单句柄：管理通道（IOC 情报下发）可通过
    /// [`HashBlacklist::add`] 在运行期动态添加检测摘要。
    pub fn hash_blacklist(&self) -> Arc<HashBlacklist> {
        self.hash_blacklist.clone()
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
                self.hash_blacklist.clone(),
                tracker,
                self.sink.clone(),
                self.metrics.clone(),
                self.config.excluded_paths.clone(),
                self.config.persist_open_summary_only,
                self.protection.clone(),
                self.config.shutdown_timeout_ms,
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

/// 只有明确的纯 Open 业务输出才允许按路径黑名单抑制；Write/Rename 等
/// 操作及对象→路径关联源必须继续进入下游，避免丢弃证据或破坏后续关联。
///
/// 判定委托给 [`ExcludedPathMatcher`]：按卷根/路径组件边界匹配（非子串包含），
/// 未知命名空间、含 `..`/ADS 的不确定路径与重解析点目标一律保留。
fn should_filter_excluded_path(
    kind: FileEventKind,
    path: Option<&str>,
    matcher: &ExcludedPathMatcher,
    reparse_point: bool,
) -> bool {
    matcher.should_filter(kind, path, reparse_point)
}

/// 分发循环：按到达顺序完成路径关联与进程归因，再交给下游。
///
/// 顺序性很重要：`Create` 必须先于同句柄的 `Read`/`Write` 被处理，否则路径无法关联。
async fn dispatch_loop(
    mut receiver: Receiver<FileSignal>,
    cache: Arc<Mutex<FilePathCache>>,
    write_tracker: Arc<Mutex<WriteTracker>>,
    hash_blacklist: Arc<HashBlacklist>,
    tracker: Option<Arc<Mutex<InstanceTracker>>>,
    sink: Arc<dyn ResolvedFileEventSink>,
    metrics: Arc<FileCollectorMetrics>,
    excluded_paths: Vec<String>,
    persist_open_summary_only: bool,
    protection: Arc<RuntimePolicy>,
    shutdown_timeout_ms: u64,
) {
    // 后台 Hash 查杀固定并发 worker 池：任务经有界队列投递，关闭时随本循环一并回收。
    let mut hash_pool = HashPool::new(
        hash_blacklist,
        sink.clone(),
        metrics.clone(),
        protection.clone(),
    );
    // 路径黑名单：按卷根与完整路径组件解析，仅在纯 Open 时抑制（不再做子串包含）。
    let exclusion = ExcludedPathMatcher::new(&excluded_paths);
    if exclusion.invalid_entries() > 0 {
        warn!(
            invalid_entries = exclusion.invalid_entries(),
            valid_rules = exclusion.rule_count(),
            "ignored malformed excluded_paths entries; matching events are retained"
        );
    }
    // 背压丢弃日志节流：高负载下每个丢弃事件一条 WARN 会在数分钟内写出数百 MB 日志。
    // 首条立即记录，之后每 10 秒汇总一次累计计数，保留可观测性同时避免日志爆炸。
    let mut drop_log_count: u64 = 0;
    let mut last_drop_log = std::time::Instant::now();
    let mut opens = OpenTracker::default();
    let mut flush = tokio::time::interval(Duration::from_secs(1));
    flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    'outer: loop {
        let signal = tokio::select! {
            signal = receiver.recv() => signal,
            _ = flush.tick() => {
                for summary in opens.drain_ready(Some(tokio::time::Instant::now())) {
                    if suppress_single_open(&summary, persist_open_summary_only) {
                        FileCollectorMetrics::inc(&metrics.opens_suppressed);
                        continue;
                    }
                    if !submit_file_event(&sink, &metrics, summary, &mut drop_log_count, &mut last_drop_log).await {
                        break 'outer;
                    }
                }
                continue;
            }
        };
        let Some(signal) = signal else {
            for summary in opens.drain_ready(None) {
                if suppress_single_open(&summary, persist_open_summary_only) {
                    FileCollectorMetrics::inc(&metrics.opens_suppressed);
                    continue;
                }
                if !submit_file_event(&sink, &metrics, summary, &mut drop_log_count, &mut last_drop_log).await {
                    break 'outer;
                }
            }
            break;
        };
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
        // 匹配按卷根与完整路径组件对齐（支持盘符/UNC/`\\?\`/正斜杠，忽略大小写）；
        // 含 `..`/ADS 的不确定路径、未知命名空间以及重解析点对象一律保留。
        let reparse_point = resolved
            .raw
            .create_attributes
            .is_some_and(|attributes| attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0);
        if should_filter_excluded_path(
            resolved.kind,
            resolved.path.as_deref(),
            &exclusion,
            reparse_point,
        ) {
            FileCollectorMetrics::inc(&metrics.path_filtered);
            continue;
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
                if let Some((mut alert, _total)) = generated {
                    // 大文件写入监测受运行时策略门控：关闭时直接丢弃该告警（不投递 sink）。
                    if !protection.large_file_monitoring_enabled() {
                        debug!(
                            pid = alert.pid,
                            path = %alert.path,
                            "large file write monitoring disabled by runtime policy; alert suppressed"
                        );
                    } else {
                        alert.process_instance_id = resolved.process.instance_id();
                        alert.correlation_id = resolved.process.correlation();
                        // 告警事件已通过 sink 进入流水线与前端，日志降为 debug：
                        // 高频写入场景（构建、解压）下每分钟可触发数十次，WARN 会刷屏。
                        debug!(
                            pid = alert.pid,
                            path = %alert.path,
                            total_bytes = alert.total_bytes,
                            threshold_bytes = alert.threshold_bytes,
                            window_secs = alert.window_secs,
                            removable_drive = alert.removable_drive,
                            "large file write alert: threshold exceeded"
                        );
                        match sink.submit_alert(alert).await {
                            Ok(SubmitOutcome::Accepted) => {
                                FileCollectorMetrics::inc(&metrics.submitted)
                            }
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
            }
            continue;
        }

        // 恶意文件落地查杀：高危后缀 + 高危目录 + 非系统目录的 Create 事件触发检测。
        // 受运行时策略 `malicious_file_drop` 门控：关闭时不投递可疑落地告警，
        // 也不启动 SHA-256 查杀任务（文件事件本身仍照常投递）。
        // 中危告警（可疑落地）在分发线程内同步投递；SHA-256 查杀在独立异步任务中
        // 分块读取取样，绝不阻塞 ETW 回调与本分发循环。
        if resolved.kind == FileEventKind::Create && protection.malicious_file_drop_enabled() {
            if let Some(path) = resolved.path.clone() {
                if is_high_risk_drop_path(&path) {
                    let alert = FileAlert {
                        kind: FileAlertKind::SuspiciousFileDrop,
                        event_time: resolved.raw.event_time(),
                        pid: resolved.raw.pid,
                        path: path.clone(),
                        total_bytes: 0,
                        threshold_bytes: 0,
                        window_secs: 0,
                        removable_drive: false,
                        sha256: None,
                        process_instance_id: resolved.process.instance_id(),
                        correlation_id: resolved.process.correlation(),
                    };
                    drop_scan_emit(
                        alert,
                        &sink,
                        &metrics,
                        "suspicious file drop: high-risk extension in high-risk location",
                    )
                    .await;

                    hash_pool
                        .submit(HashJob {
                            path,
                            pid: resolved.raw.pid,
                            event_time: resolved.raw.event_time(),
                            instance_id: resolved.process.instance_id(),
                            correlation: resolved.process.correlation(),
                        })
                        .await;
                }
            }
        }

        let ready = if resolved.kind == FileEventKind::Open {
            opens.observe(resolved, tokio::time::Instant::now())
        } else {
            Some(resolved)
        };
        if let Some(event) = ready {
            // Open 不进任何检测规则，路径关联已在 resolve() 完成。summary_only 模式下，
            // 仅落库确实重复打开过的聚合摘要（count >= 2）；单次孤立 Open 不逐条持久化，
            // 以从源头削减文件访问历史的存储量。设为 false 时每个窗口至少落一条
            // （含单次窗口），仍按窗口聚合。抑制统一计入 opens_suppressed。
            if suppress_single_open(&event, persist_open_summary_only) {
                FileCollectorMetrics::inc(&metrics.opens_suppressed);
                continue;
            }
            if !submit_file_event(&sink, &metrics, event, &mut drop_log_count, &mut last_drop_log).await {
                break;
            }
        }
    }
    // 回收后台 Hash worker：在 shutdown 预算内 join，超时确定性 abort，
    // 保证本分发任务退出后没有 detached 的 Hash 任务残留。
    hash_pool.shutdown(Duration::from_millis(shutdown_timeout_ms)).await;
    debug!("file collector dispatcher drained and exited");
}

/// summary_only 模式下是否抑制该 Open 的落库。
/// Open 不进任何检测规则，路径关联已在 resolve() 完成；仅 suppression 决策在此集中。
fn suppress_single_open(event: &ResolvedFileEvent, summary_only: bool) -> bool {
    if !summary_only || event.kind != FileEventKind::Open {
        return false;
    }
    event.open_summary.map(|s| s.count <= 1).unwrap_or(true)
}

async fn submit_file_event(
    sink: &Arc<dyn ResolvedFileEventSink>,
    metrics: &FileCollectorMetrics,
    resolved: ResolvedFileEvent,
    drop_log_count: &mut u64,
    last_drop_log: &mut std::time::Instant,
) -> bool {
    if let Some(summary) = resolved.open_summary {
        FileCollectorMetrics::inc(&metrics.open_summaries);
        metrics.opens_summarized.fetch_add(summary.count, std::sync::atomic::Ordering::Relaxed);
    }
    match sink.submit(resolved).await {
        Ok(SubmitOutcome::Accepted) => FileCollectorMetrics::inc(&metrics.submitted),
        Ok(SubmitOutcome::Dropped) => {
            FileCollectorMetrics::inc(&metrics.pipeline_dropped);
            *drop_log_count = drop_log_count.saturating_add(1);
            if *drop_log_count == 1
                || last_drop_log.elapsed() >= std::time::Duration::from_secs(10)
            {
                warn!(
                    total_dropped = *drop_log_count,
                    "file events dropped by pipeline backpressure (log throttled)"
                );
                *last_drop_log = std::time::Instant::now();
            }
        }
        Ok(SubmitOutcome::ProtectionFailed) => {
            FileCollectorMetrics::inc(&metrics.pipeline_protection_failed);
            if *drop_log_count == 0
                || last_drop_log.elapsed() >= std::time::Duration::from_secs(10)
            {
                warn!("file event protection failed: pipeline queue full");
                *last_drop_log = std::time::Instant::now();
            }
        }
        Ok(SubmitOutcome::Closed) => {
            FileCollectorMetrics::inc(&metrics.pipeline_closed);
            warn!("pipeline closed; file dispatcher stops accepting events");
            return false;
        }
        Err(error) => {
            FileCollectorMetrics::inc(&metrics.sink_errors);
            warn!(code = error.code(), "file collector sink rejected event");
        }
    }
    true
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
        open_summary: None,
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
    use tokio::sync::Notify;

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

    #[test]
    fn open_windows_flush_on_threshold_or_expiry_and_keep_instances_separate() {
        let now = tokio::time::Instant::now();
        let instance = aegirn_app_common::InstanceId::new();
        let other = aegirn_app_common::InstanceId::new();
        let at = Utc::now();
        let make = |instance_id, path: &str, recorded_at| {
            let mut raw = raw(FileEventKind::Open, 1, Some(path));
            raw.recorded_at = recorded_at;
            ResolvedFileEvent {
                kind: FileEventKind::Open,
                path: Some(path.to_string()),
                old_path: None,
                path_source: Some(PathSource::Event),
                open_summary: None,
                process: ProcessAttribution::Live {
                    instance_id,
                    correlation: aegirn_app_common::CorrelationId::new(),
                },
                raw,
            }
        };
        let mut tracker = OpenTracker::default();
        for _ in 1..OPEN_THRESHOLD {
            assert!(tracker.observe(make(instance, r"C:\Temp\a.txt", at), now).is_none());
        }
        assert!(tracker.observe(make(other, r"C:\Temp\a.txt", at), now).is_none());
        let last = at + chrono::TimeDelta::seconds(1);
        let summary = tracker.observe(make(instance, r"c:\temp\A.TXT", last), now)
            .unwrap().open_summary.unwrap();
        assert_eq!(summary.count, OPEN_THRESHOLD);
        assert_eq!((summary.first_at, summary.last_at), (at, last));
        assert!(tracker.drain_ready(Some(now + Duration::from_secs(59))).is_empty());
        let remaining = tracker.drain_ready(Some(now + OPEN_WINDOW));
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].process.instance_id(), Some(other));
        assert_eq!(remaining[0].open_summary.unwrap().count, 1);
    }

    #[test]
    fn summary_only_suppresses_single_open_but_keeps_aggregated_and_non_open() {
        let at = Utc::now();
        let make_open = |count: u64| ResolvedFileEvent {
            kind: FileEventKind::Open,
            path: Some(r"C:\Temp\a.txt".to_string()),
            old_path: None,
            path_source: Some(PathSource::Event),
            open_summary: Some(FileOpenSummary { count, first_at: at, last_at: at }),
            process: ProcessAttribution::Unmatched,
            raw: raw(FileEventKind::Open, 1, Some(r"C:\Temp\a.txt")),
        };
        // summary_only=true：单次 Open（count=1）被抑制，重复 Open（count>=2）保留。
        assert!(suppress_single_open(&make_open(1), true));
        assert!(!suppress_single_open(&make_open(2), true));
        assert!(!suppress_single_open(&make_open(128), true));
        // 无 summary 的 Open（理论上不应出现）保守抑制。
        let mut bare = make_open(1);
        bare.open_summary = None;
        assert!(suppress_single_open(&bare, true));
        // 关闭 summary_only 后一律保留，恢复逐条落库。
        assert!(!suppress_single_open(&make_open(1), false));
        // 非 Open 事件（如 Create）永不抑制。
        let create = ResolvedFileEvent {
            kind: FileEventKind::Create,
            ..make_open(1)
        };
        assert!(!suppress_single_open(&create, true));
    }

    struct CountingSink {
        accepted: Arc<AtomicUsize>,
        paths: Arc<Mutex<Vec<(String, Option<String>)>>>,
        alerts: Arc<Mutex<Vec<FileAlert>>>,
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

        async fn submit_alert(&self, alert: FileAlert) -> AEGIRNResult<SubmitOutcome> {
            self.alerts.lock().unwrap().push(alert);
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
            alerts: Arc::new(Mutex::new(Vec::new())),
        });
        let metrics = Arc::new(FileCollectorMetrics::default());
        let handle = tokio::spawn(dispatch_loop(
            receiver,
            cache.clone(),
            Arc::new(Mutex::new(WriteTracker::new())),
            Arc::new(HashBlacklist::default()),
            Some(tracker),
            sink.clone(),
            metrics.clone(),
            Vec::new(),
            false,
            Arc::new(RuntimePolicy::default()),
            5_000,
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
            alerts: Arc::new(Mutex::new(Vec::new())),
        });
        let metrics = Arc::new(FileCollectorMetrics::default());
        let handle = tokio::spawn(dispatch_loop(
            receiver,
            cache.clone(),
            Arc::new(Mutex::new(WriteTracker::new())),
            Arc::new(HashBlacklist::default()),
            None,
            sink.clone(),
            metrics.clone(),
            Vec::new(),
            false,
            Arc::new(RuntimePolicy::default()),
            5_000,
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

    /// 高危落地判定：后缀、目录、系统豁免三个条件必须同时成立。
    #[test]
    fn high_risk_drop_path_detection() {
        // 高危后缀 + 高危目录：命中。
        assert!(is_high_risk_drop_path(r"C:\Users\Public\payload.exe"));
        assert!(is_high_risk_drop_path(r"C:\Users\Public\downloader.dll"));
        assert!(is_high_risk_drop_path(
            r"C:\Users\alice\AppData\Local\Temp\run.vbs"
        ));
        assert!(is_high_risk_drop_path(r"C:\Users\alice\Downloads\setup.bat"));
        // 大小写不敏感。
        assert!(is_high_risk_drop_path(r"c:\users\public\OLD.SCR"));

        // 非高危后缀：不命中。
        assert!(!is_high_risk_drop_path(r"C:\Users\Public\report.pdf"));
        // 高危后缀但不在高危目录：不命中。
        assert!(!is_high_risk_drop_path(r"D:\work\tools\build.ps1"));
        // 系统目录豁免：Windows/System32 下的可执行文件是正常行为。
        assert!(!is_high_risk_drop_path(r"C:\Windows\System32\kernel32.dll"));
        assert!(!is_high_risk_drop_path(r"C:\Windows\SysWOW64\legacy.exe"));
    }

    /// 预置测试黑名单必须等于"空内容"的 SHA-256：保证创建空文件即可复现命中。
    #[test]
    fn empty_input_hashes_to_the_builtin_test_entry() {
        use sha2::{Digest, Sha256};
        assert_eq!(to_lower_hex(&Sha256::digest([])), TEST_MALICIOUS_HASH);
    }

    /// 端到端：在一个 `\AppData\Local\Temp\` 形态的高危目录落地一个空的 .exe →
    /// 先触发可疑落地告警（中危），异步 Hash 查杀随后命中黑名单，
    /// 触发恶意落地告警（最高危，携带摘要）。
    #[tokio::test]
    async fn malicious_file_drop_alert_fires_on_blacklist_hit() {
        // 测试进程的 temp_dir 可能被环境重定向（如沙箱托管目录），
        // 因此在 temp_dir 下合成一个带 `\AppData\Local\Temp\` 标记段的路径，
        // 保证判定与环境无关。
        let dir = std::env::temp_dir()
            .join("aegirn_drop_scan")
            .join(r"AppData\Local\Temp");
        std::fs::create_dir_all(&dir).expect("创建合成高危目录");
        let path = dir.join("aegirn_drop_scan_test.exe");
        std::fs::File::create(&path).expect("创建空测试文件");
        assert!(
            is_high_risk_drop_path(path.to_str().expect("temp path")),
            "测试前置：合成路径必须命中高危落地判定"
        );

        let (bridge, receiver) = channel::<FileSignal>(8);
        let cache = Arc::new(Mutex::new(FilePathCache::new(64, 120)));
        let alerts = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::new(CountingSink {
            accepted: Arc::new(AtomicUsize::new(0)),
            paths: Arc::new(Mutex::new(Vec::new())),
            alerts: alerts.clone(),
        });
        let metrics = Arc::new(FileCollectorMetrics::default());
        let handle = tokio::spawn(dispatch_loop(
            receiver,
            cache.clone(),
            Arc::new(Mutex::new(WriteTracker::new())),
            Arc::new(HashBlacklist::with_test_entries()),
            None,
            sink.clone(),
            metrics.clone(),
            Vec::new(),
            false,
            Arc::new(RuntimePolicy::default()),
            5_000,
        ));

        assert_eq!(
            bridge.try_offer(FileSignal::Event(raw(
                FileEventKind::Create,
                77,
                Some(path.to_str().expect("temp path"))
            ))),
            aegirn_collector_core::BridgeOffer::Accepted
        );
        drop(bridge);
        handle.await.unwrap();

        // Hash 查杀在独立任务中执行，轮询等待其落地（上限 2 秒）。
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while alerts.lock().unwrap().len() < 2
            && std::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let emitted = alerts.lock().unwrap().clone();
        assert_eq!(
            emitted.len(),
            2,
            "必须同时产出可疑落地与恶意落地两条告警"
        );
        assert_eq!(
            emitted[0].kind,
            FileAlertKind::SuspiciousFileDrop,
            "第一条为可疑落地（中危检测事实）"
        );
        assert_eq!(emitted[1].kind, FileAlertKind::MaliciousFileDrop);
        assert_eq!(
            emitted[1].sha256.as_deref(),
            Some(TEST_MALICIOUS_HASH),
            "恶意告警必须携带命中的摘要"
        );
        assert_eq!(emitted[0].pid, 4242);
        assert_eq!(emitted[1].pid, 4242);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn excluded_path_filter_only_suppresses_pure_open() {
        let matcher = ExcludedPathMatcher::new(&[r"\target\release\".to_string()]);
        assert!(should_filter_excluded_path(
            FileEventKind::Open,
            Some("D:\\proj\\target\\release\\app.exe"),
            &matcher,
            false
        ));
        // 子串误匹配/路径穿越/大小写与扩展前缀边界。
        assert!(!should_filter_excluded_path(
            FileEventKind::Open,
            Some("D:\\proj\\target\\release-old\\app.exe"),
            &matcher,
            false
        ));
        assert!(!should_filter_excluded_path(
            FileEventKind::Open,
            Some("D:\\proj\\target\\release\\..\\secret\\a.txt"),
            &matcher,
            false
        ));
        assert!(should_filter_excluded_path(
            FileEventKind::Open,
            Some("D:/PROJ/Target/Release/app.exe"),
            &matcher,
            false
        ));
        assert!(should_filter_excluded_path(
            FileEventKind::Open,
            Some("\\\\?\\D:\\proj\\target\\release\\app.exe"),
            &matcher,
            false
        ));
        // 重解析点目标未知：保留。
        assert!(!should_filter_excluded_path(
            FileEventKind::Open,
            Some("D:\\proj\\target\\release\\app.exe"),
            &matcher,
            true
        ));
        assert!(!should_filter_excluded_path(
            FileEventKind::Write,
            Some("D:\\proj\\target\\release\\app.exe"),
            &matcher,
            false
        ));
        assert!(!should_filter_excluded_path(
            FileEventKind::Rename,
            Some("D:\\proj\\target\\release\\app.exe"),
            &matcher,
            false
        ));
        assert!(!should_filter_excluded_path(
            FileEventKind::Create,
            Some("D:\\proj\\target\\release\\app.exe"),
            &matcher,
            false
        ));
        assert!(!should_filter_excluded_path(FileEventKind::Open, None, &matcher, false));
    }

    /// 分发层边界：排除目录下的纯 Open 被抑制，但同目录的 Create/Rename/Delete
    /// 仍进入下游；Open 的路径关联（对象映射）在过滤前完成，不破坏后续事件。
    #[tokio::test]
    async fn dispatcher_filter_keeps_non_open_and_path_association_for_excluded_tree() {
        let (bridge, receiver) = channel::<FileSignal>(32);
        let cache = Arc::new(Mutex::new(FilePathCache::new(64, 120)));
        let paths = Arc::new(Mutex::new(Vec::new()));
        let alerts = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::new(CountingSink {
            accepted: Arc::new(AtomicUsize::new(0)),
            paths: paths.clone(),
            alerts,
        });
        let metrics = Arc::new(FileCollectorMetrics::default());
        let handle = tokio::spawn(dispatch_loop(
            receiver,
            cache.clone(),
            Arc::new(Mutex::new(WriteTracker::new())),
            Arc::new(HashBlacklist::default()),
            None,
            sink.clone(),
            metrics.clone(),
            vec![r"\target\release\".to_string()],
            false,
            Arc::new(RuntimePolicy::default()),
            5_000,
        ));

        // 1) 排除目录内的纯 Open：抑制，且计数 path_filtered。
        assert_eq!(
            bridge.try_offer(FileSignal::Event(raw(
                FileEventKind::Open,
                10,
                Some(r"D:\proj\target\release\app.exe")
            ))),
            aegirn_collector_core::BridgeOffer::Accepted
        );
        // 2) 同一路径字面量但不是完整组件：保留。
        assert_eq!(
            bridge.try_offer(FileSignal::Event(raw(
                FileEventKind::Open,
                11,
                Some(r"D:\proj\target\release-old\app.exe")
            ))),
            aegirn_collector_core::BridgeOffer::Accepted
        );
        // 3) 重解析点（FILE_ATTRIBUTE_REPARSE_POINT）：即使路径命中排除目录也保留。
        let mut reparse = raw(
            FileEventKind::Open,
            12,
            Some(r"D:\proj\target\release\link.exe"),
        );
        reparse.create_attributes = Some(FILE_ATTRIBUTE_REPARSE_POINT | 0x80);
        assert_eq!(
            bridge.try_offer(FileSignal::Event(reparse)),
            aegirn_collector_core::BridgeOffer::Accepted
        );
        // 4) 排除目录内的 Create/Rename/Delete：不抑制，且对象→路径关联保持。
        assert_eq!(
            bridge.try_offer(FileSignal::Event(raw(
                FileEventKind::Create,
                20,
                Some(r"D:\proj\target\release\old.dll")
            ))),
            aegirn_collector_core::BridgeOffer::Accepted
        );
        assert_eq!(
            bridge.try_offer(FileSignal::Event(raw(
                FileEventKind::Rename,
                20,
                Some(r"D:\proj\target\release\new.dll")
            ))),
            aegirn_collector_core::BridgeOffer::Accepted
        );
        assert_eq!(
            bridge.try_offer(FileSignal::Event(raw(
                FileEventKind::Delete,
                20,
                Some(r"D:\proj\target\release\new.dll")
            ))),
            aegirn_collector_core::BridgeOffer::Accepted
        );
        drop(bridge);
        handle.await.unwrap();

        let snapshot = metrics.snapshot(None);
        assert_eq!(snapshot.path_filtered, 1, "仅纯 Open 命中被过滤");
        assert_eq!(snapshot.submitted, 5, "2 个合格 Open + Create + Rename + Delete");
        let rows = paths.lock().unwrap();
        assert_eq!(rows.len(), 5);
        // Rename 的旧路径来自 Create 的对象关联，过滤未破坏关联。
        let rename = rows
            .iter()
            .find(|(path, _)| path == r"D:\proj\target\release\new.dll")
            .expect("rename row");
        assert_eq!(rename.1.as_deref(), Some(r"D:\proj\target\release\old.dll"));
    }

    /// 黑名单动态添加接口：添加后即可命中，且非法输入被拒绝。
    #[test]
    fn hash_blacklist_supports_dynamic_addition() {
        let blacklist = HashBlacklist::default();
        assert!(!blacklist.contains(TEST_MALICIOUS_HASH));
        blacklist.add(TEST_MALICIOUS_HASH.to_string());
        assert!(blacklist.contains(TEST_MALICIOUS_HASH));
        assert!(blacklist.contains(TEST_MALICIOUS_HASH.to_uppercase().as_str()));
        // 重复添加与非法输入均无副作用。
        blacklist.add(TEST_MALICIOUS_HASH.to_string());
        blacklist.add("not-a-hash".to_string());
        assert!(!blacklist.contains("not-a-hash"));
    }

    // ---- R1-1：同一固定输入双跑，量化事件数量与 SQLite 物理字节收益 -------------

    struct CaptureSink {
        events: Arc<Mutex<Vec<ResolvedFileEvent>>>,
    }

    #[async_trait]
    impl ResolvedFileEventSink for CaptureSink {
        async fn submit(&self, event: ResolvedFileEvent) -> AEGIRNResult<SubmitOutcome> {
            self.events.lock().unwrap().push(event);
            Ok(SubmitOutcome::Accepted)
        }

        async fn submit_alert(&self, _alert: FileAlert) -> AEGIRNResult<SubmitOutcome> {
            Ok(SubmitOutcome::Accepted)
        }

        fn name(&self) -> &'static str {
            "capture-sink"
        }
    }

    #[derive(Debug, Clone, Copy)]
    struct OpenFilterRunReport {
        submitted_events: usize,
        persisted_rows: usize,
        logical_event_bytes: usize,
        sqlite_bytes: u64,
        path_filtered: u64,
    }

    fn fixed_raw_event(
        kind: FileEventKind,
        object: u64,
        path: Option<&str>,
        old_path: Option<&str>,
        at: DateTime<Utc>,
    ) -> RawFileEvent {
        RawFileEvent {
            kind,
            recorded_at: RawFileEvent::truncate_to_micros(at),
            pid: 4242,
            tid: Some(4243),
            file_object: Some(object),
            file_key: Some(object + 100_000),
            raw_path: None,
            raw_old_path: None,
            path: path.map(str::to_string),
            old_path: old_path.map(str::to_string),
            io_size: None,
            create_attributes: None,
            provider_event_id: 12,
            provider_event_version: 1,
            missing: Vec::new(),
        }
    }

    async fn run_open_filter_once(
        input: &[RawFileEvent],
        excluded_paths: Vec<String>,
        persist_open_summary_only: bool,
        device: DeviceId,
        process_start: &aegirn_collector_core::RawProcessEvent,
    ) -> OpenFilterRunReport {
        use aegirn_collector_core::FileEventNormalizer;
        use aegirn_storage::{BatchWriter, BatchWriterConfig, Database};

        let tracker = Arc::new(Mutex::new(InstanceTracker::new(device, 128)));
        tracker.lock().unwrap().on_start(process_start);

        let (bridge, receiver) = channel::<FileSignal>(4096);
        let captured = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::new(CaptureSink {
            events: captured.clone(),
        });
        let metrics = Arc::new(FileCollectorMetrics::default());
        let handle = tokio::spawn(dispatch_loop(
            receiver,
            Arc::new(Mutex::new(FilePathCache::new(512, 120))),
            Arc::new(Mutex::new(WriteTracker::new())),
            Arc::new(HashBlacklist::default()),
            Some(tracker),
            sink,
            metrics.clone(),
            excluded_paths,
            persist_open_summary_only,
            Arc::new(RuntimePolicy::default()),
            5_000,
        ));
        for event in input {
            assert_eq!(
                bridge.try_offer(FileSignal::Event(event.clone())),
                aegirn_collector_core::BridgeOffer::Accepted
            );
        }
        drop(bridge);
        handle.await.unwrap();

        let resolved = captured.lock().unwrap().clone();
        let submitted_events = resolved.len();
        let normalizer = FileEventNormalizer::new(device);
        let unified = resolved
            .iter()
            .map(|event| normalizer.build(event).expect("normalize fixed event"))
            .collect::<Vec<_>>();
        let logical_event_bytes: usize = unified
            .iter()
            .map(|event| serde_json::to_vec(event).expect("serialize event").len())
            .sum();

        let dir = tempfile::tempdir().expect("temp dir");
        let db = Database::connect_sqlite(&dir.path().join("events.db"), 5_000)
            .await
            .expect("isolated db");
        aegirn_storage::run_migrations(&db).await.expect("migrations");
        let writer = BatchWriter::new(BatchWriterConfig {
            batch_size: 10_000,
            ..Default::default()
        })
        .expect("writer");
        let mut persisted_rows = 0usize;
        for chunk in unified.chunks(500) {
            let result = writer.write_batch(&db, chunk).await.expect("write batch");
            persisted_rows += result.inserted as usize;
        }
        db.checkpoint_wal().await.expect("checkpoint");
        let sqlite_bytes = db.sqlite_file_bytes().expect("sqlite bytes");
        db.close().await;

        OpenFilterRunReport {
            submitted_events,
            persisted_rows,
            logical_event_bytes,
            sqlite_bytes,
            path_filtered: metrics.snapshot(None).path_filtered,
        }
    }

    /// R1-1：同一固定输入（Open + Create/Rename/Delete）在隔离临时 SQLite 上双跑：
    /// 1) 基线：无路径过滤、逐条 Open 落库；
    /// 2) 仅路径过滤：默认 excluded_paths、逐条 Open 落库；
    /// 3) 当前默认：默认 excluded_paths + persist_open_summary_only。
    /// 量化事件数量、逻辑编码字节与 SQLite 物理字节收益。
    #[tokio::test]
    async fn open_filter_double_run_quantifies_rows_and_database_byte_savings() {
        use aegirn_collector_core::{ProcessEventKind, RawProcessEvent};

        let base = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let instance_start = base - chrono::Duration::seconds(10);
        let tracker_device = DeviceId::new();
        let process_start = RawProcessEvent {
            kind: ProcessEventKind::Start,
            recorded_at: RawProcessEvent::truncate_to_micros(instance_start),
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
            process_create_time: Some(instance_start),
            provider_event_id: 1,
            provider_event_version: 4,
            missing: Vec::new(),
        };

        let mut input = Vec::new();
        let mut tick = 0u64;
        let mut object = 0x1000u64;
        // 900 条被排除目录内的 Open（6 类目录 × 150，含正斜杠与 \\?\ 形态）。
        for i in 0..150 {
            for template in [
                format!(r"D:\proj\target\release\bin\tool{i}.exe"),
                format!(r"C:\Windows\System32\drivers\x{i}.sys"),
                format!(r"D:\app\node_modules\pkg{i}\index.js"),
                format!(r"D:\repo\.git\objects\ab\{i}.obj"),
                format!(r"C:/Users/alice/AppData/Local/Temp/t{i}.tmp"),
                format!(r"\\?\C:\Windows\System32\x{i}.dll"),
            ] {
                let at = base + chrono::Duration::microseconds(tick as i64 * 100);
                tick += 1;
                object += 1;
                input.push(fixed_raw_event(
                    FileEventKind::Open,
                    object,
                    Some(&template),
                    None,
                    at,
                ));
            }
        }
        let excluded_opens = 900usize;
        // 300 条允许目录内的一次性 Open。
        for i in 0..300 {
            let at = base + chrono::Duration::microseconds(tick as i64 * 100);
            tick += 1;
            object += 1;
            input.push(fixed_raw_event(
                FileEventKind::Open,
                object,
                Some(&format!(r"D:\work\docs\report{i}.docx")),
                None,
                at,
            ));
        }
        let allowed_single_opens = 300usize;
        // 20 个路径 × 4 次重复 Open：聚合为 20 条摘要。
        for repeat in 0..4 {
            for i in 0..20 {
                let at = base + chrono::Duration::microseconds(tick as i64 * 100);
                tick += 1;
                object += 1;
                input.push(fixed_raw_event(
                    FileEventKind::Open,
                    object,
                    Some(&format!(r"D:\work\project\src\mod{i}.rs")),
                    None,
                    at + chrono::Duration::seconds(repeat),
                ));
            }
        }
        // 100 条非 Open 事件：其中 60 条位于排除目录（Create/Rename/Delete），
        // 必须全部保留且不破坏对象→路径关联。
        for i in 0..40 {
            let at = base + chrono::Duration::microseconds(tick as i64 * 100);
            tick += 1;
            object += 1;
            input.push(fixed_raw_event(
                FileEventKind::Create,
                object,
                Some(&format!(r"D:\proj\target\release\artifact{i}.dat")),
                None,
                at,
            ));
        }
        for i in 0..20 {
            let at = base + chrono::Duration::microseconds(tick as i64 * 100);
            tick += 1;
            object += 1;
            input.push(fixed_raw_event(
                FileEventKind::Rename,
                object,
                Some(&format!(r"D:\proj\node_modules\pkg\new{i}.js")),
                Some(&format!(r"D:\proj\node_modules\pkg\old{i}.js")),
                at,
            ));
        }
        for i in 0..20 {
            let at = base + chrono::Duration::microseconds(tick as i64 * 100);
            tick += 1;
            object += 1;
            input.push(fixed_raw_event(
                FileEventKind::Delete,
                object,
                Some(&format!(r"D:\proj\target\release\tmp{i}.dat")),
                None,
                at,
            ));
        }
        for i in 0..20 {
            let at = base + chrono::Duration::microseconds(tick as i64 * 100);
            tick += 1;
            object += 1;
            input.push(fixed_raw_event(
                FileEventKind::Create,
                object,
                Some(&format!(r"D:\work\project\out\artifact{i}.dat")),
                None,
                at,
            ));
        }
        let non_open_events = 100usize;
        assert_eq!(input.len(), excluded_opens + allowed_single_opens + 80 + non_open_events);

        let defaults = FileCollectorConfig::default();
        let baseline = run_open_filter_once(
            &input,
            Vec::new(),
            false,
            tracker_device,
            &process_start,
        )
        .await;
        let filtered = run_open_filter_once(
            &input,
            defaults.excluded_paths.clone(),
            false,
            tracker_device,
            &process_start,
        )
        .await;
        let default_mode = run_open_filter_once(
            &input,
            defaults.excluded_paths.clone(),
            true,
            tracker_device,
            &process_start,
        )
        .await;

        let pct = |before: f64, after: f64| -> f64 {
            if before <= 0.0 { 0.0 } else { (before - after) / before * 100.0 }
        };
        println!(
            "[R1-1] input_raw={} baseline(submitted={}, rows={}, logical_bytes={}, sqlite_bytes={})",
            input.len(),
            baseline.submitted_events,
            baseline.persisted_rows,
            baseline.logical_event_bytes,
            baseline.sqlite_bytes
        );
        println!(
            "[R1-1] path_filter_only(filtered_opens={}, submitted={}, rows={}, logical_bytes={}, sqlite_bytes={}) rows_saved={:.2}% logical_saved={:.2}% sqlite_saved={:.2}%",
            filtered.path_filtered,
            filtered.submitted_events,
            filtered.persisted_rows,
            filtered.logical_event_bytes,
            filtered.sqlite_bytes,
            pct(baseline.persisted_rows as f64, filtered.persisted_rows as f64),
            pct(baseline.logical_event_bytes as f64, filtered.logical_event_bytes as f64),
            pct(baseline.sqlite_bytes as f64, filtered.sqlite_bytes as f64),
        );
        println!(
            "[R1-1] default(filter+summary submitted={}, rows={}, logical_bytes={}, sqlite_bytes={}) rows_saved={:.2}% logical_saved={:.2}% sqlite_saved={:.2}%",
            default_mode.submitted_events,
            default_mode.persisted_rows,
            default_mode.logical_event_bytes,
            default_mode.sqlite_bytes,
            pct(baseline.persisted_rows as f64, default_mode.persisted_rows as f64),
            pct(baseline.logical_event_bytes as f64, default_mode.logical_event_bytes as f64),
            pct(baseline.sqlite_bytes as f64, default_mode.sqlite_bytes as f64),
        );

        // 事件数量闭合：基线 = 900 排除 Open + 300 允许单次 Open + 20 重复聚合 + 100 非 Open。
        assert_eq!(baseline.submitted_events, excluded_opens + allowed_single_opens + 20 + non_open_events);
        assert_eq!(baseline.persisted_rows, baseline.submitted_events);
        assert_eq!(baseline.path_filtered, 0);
        // 仅路径过滤：恰好剔除 900 条排除目录 Open，非 Open 一条不少。
        assert_eq!(filtered.path_filtered, excluded_opens as u64);
        assert_eq!(
            filtered.submitted_events,
            baseline.submitted_events - excluded_opens
        );
        assert_eq!(filtered.persisted_rows, filtered.submitted_events);
        assert!(filtered.submitted_events >= non_open_events);
        // 当前默认：再抑制 300 条一次性 Open，只保留 20 条聚合摘要 + 100 条非 Open。
        assert_eq!(default_mode.path_filtered, excluded_opens as u64);
        assert_eq!(default_mode.submitted_events, 20 + non_open_events);
        assert_eq!(default_mode.persisted_rows, default_mode.submitted_events);
        // 逻辑编码字节与物理 SQLite 字节都必须真实下降（同一隔离库口径）。
        assert!(filtered.logical_event_bytes < baseline.logical_event_bytes);
        assert!(default_mode.logical_event_bytes < filtered.logical_event_bytes);
        assert!(filtered.sqlite_bytes < baseline.sqlite_bytes);
        assert!(default_mode.sqlite_bytes < filtered.sqlite_bytes);
    }

    // ---- F2：Open 摘要对账与回放等价 ---------------------------------------------

    /// F2 固定输入跑一遍分发（可选排除目录与 summary_only），返回捕获事件与指标。
    async fn run_f2_dispatch(
        input: &[RawFileEvent],
        excluded_paths: Vec<String>,
        persist_open_summary_only: bool,
        device: DeviceId,
        process_start: &aegirn_collector_core::RawProcessEvent,
    ) -> (Vec<ResolvedFileEvent>, Arc<FileCollectorMetrics>) {
        let tracker = Arc::new(Mutex::new(InstanceTracker::new(device, 128)));
        tracker.lock().unwrap().on_start(process_start);
        let (bridge, receiver) = channel::<FileSignal>(4096);
        let captured = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::new(CaptureSink {
            events: captured.clone(),
        });
        let metrics = Arc::new(FileCollectorMetrics::default());
        let handle = tokio::spawn(dispatch_loop(
            receiver,
            Arc::new(Mutex::new(FilePathCache::new(512, 120))),
            Arc::new(Mutex::new(WriteTracker::new())),
            Arc::new(HashBlacklist::default()),
            Some(tracker),
            sink,
            metrics.clone(),
            excluded_paths,
            persist_open_summary_only,
            Arc::new(RuntimePolicy::default()),
            5_000,
        ));
        for event in input {
            assert_eq!(
                bridge.try_offer(FileSignal::Event(event.clone())),
                aegirn_collector_core::BridgeOffer::Accepted
            );
        }
        drop(bridge);
        handle.await.unwrap();
        let events = captured.lock().unwrap().clone();
        (events, metrics)
    }

    /// F2：过滤（excluded_paths）+ 抑制（summary_only）+ 聚合（OpenTracker）之后，
    /// Open 事件计数必须精确闭合：输入 Open 数 = path_filtered + opens_suppressed
    /// + opens_summarized；open_summaries == 携带摘要的已提交事件数；
    /// 每条摘要保留进程实例关联且 count 与折叠数一致。
    #[tokio::test]
    async fn open_counts_reconcile_after_filter_and_suppression() {
        use aegirn_collector_core::{ProcessEventKind, RawProcessEvent};

        let base = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let created = base - chrono::Duration::seconds(10);
        let process_start = RawProcessEvent {
            kind: ProcessEventKind::Start,
            recorded_at: RawProcessEvent::truncate_to_micros(created),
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
        };

        let mut input = Vec::new();
        let mut object = 0x8000u64;
        // 6 条排除目录内的 Open：分发层过滤，不进入聚合。
        for i in 0..6u32 {
            object += 1;
            input.push(fixed_raw_event(
                FileEventKind::Open,
                object,
                Some(r"D:\proj\target\release\tool.exe"),
                None,
                base + chrono::Duration::milliseconds(i as i64),
            ));
        }
        // 4 条允许目录内的单次 Open（路径互不相同）：关闭时仍为单次窗口，被抑制。
        for i in 0..4u32 {
            object += 1;
            input.push(fixed_raw_event(
                FileEventKind::Open,
                object,
                Some(&format!(r"D:\work\single{i}.doc")),
                None,
                base + chrono::Duration::seconds(1),
            ));
        }
        // 3 个路径 × 4 次重复 Open：聚合为 3 条摘要（count=4）。
        for repeat in 0..4u32 {
            for i in 0..3 {
                object += 1;
                input.push(fixed_raw_event(
                    FileEventKind::Open,
                    object,
                    Some(&format!(r"D:\work\src\mod{i}.rs")),
                    None,
                    base + chrono::Duration::seconds(repeat as i64),
                ));
            }
        }
        let total_opens = input.len() as u64;

        let (resolved, metrics) = run_f2_dispatch(
            &input,
            vec![r"\target\release\".to_string()],
            true,
            DeviceId::new(),
            &process_start,
        )
        .await;
        let snapshot = metrics.snapshot(None);

        assert_eq!(resolved.len(), 3, "只有 3 条重复 Open 摘要被提交");
        for event in &resolved {
            let summary = event.open_summary.expect("重复 Open 必须携带摘要");
            assert_eq!(summary.count, 4);
            assert!(event.process.instance_id().is_some(), "摘要必须保留进程实例关联");
            assert!(event.path.as_deref().unwrap().starts_with(r"D:\work\src\"));
        }
        assert_eq!(snapshot.path_filtered, 6, "排除目录 Open 全部被过滤");
        assert_eq!(snapshot.opens_suppressed, 4, "单次 Open 全部被抑制");
        assert_eq!(snapshot.open_summaries, 3, "提交的摘要事件数");
        assert_eq!(snapshot.opens_summarized, 12, "折叠进摘要的原始 Open 数");
        assert_eq!(snapshot.submitted, 3);
        assert!(
            !snapshot.has_loss(),
            "过滤/抑制均为有意行为，不得计为丢失: {snapshot:?}"
        );
        // 精确闭合：输入 = 过滤 + 抑制 + 折入摘要。
        assert_eq!(
            total_opens,
            snapshot.path_filtered + snapshot.opens_suppressed + snapshot.opens_summarized,
            "Open 计数必须闭合: {snapshot:?}"
        );
    }

    /// F2：摘要回放等价——同一批固定输入重复走两遍分发 + 标准化，产出完全相同的
    /// event_id 集合（存储层幂等吸收重放的基础），且单次运行内无重复事件 ID、
    /// 无摘要丢失；event_id 不依赖随机进程实例标识。
    #[tokio::test]
    async fn open_summary_replay_yields_identical_event_ids() {
        use aegirn_collector_core::{FileEventNormalizer, ProcessEventKind, RawProcessEvent};

        let base = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let created = base - chrono::Duration::seconds(10);
        let process_start = RawProcessEvent {
            kind: ProcessEventKind::Start,
            recorded_at: RawProcessEvent::truncate_to_micros(created),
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
        };
        let device = DeviceId::new();

        let mut input = Vec::new();
        let mut object = 0x9000u64;
        // 2 条单次 Open：summary_only 下被抑制，两遍运行都必须同样抑制（不丢不重）。
        for i in 0..2 {
            object += 1;
            input.push(fixed_raw_event(
                FileEventKind::Open,
                object,
                Some(&format!(r"D:\work\note{i}.txt")),
                None,
                base,
            ));
        }
        // 3 个路径 × 5 次重复 Open：各聚合为 1 条摘要。
        for repeat in 0..5u32 {
            for i in 0..3 {
                object += 1;
                input.push(fixed_raw_event(
                    FileEventKind::Open,
                    object,
                    Some(&format!(r"D:\work\src\lib{i}.rs")),
                    None,
                    base + chrono::Duration::seconds(repeat as i64),
                ));
            }
        }

        let run = || async {
            let (resolved, _) = run_f2_dispatch(&input, Vec::new(), true, device, &process_start)
                .await;
            let normalizer = FileEventNormalizer::new(device);
            let mut ids: Vec<_> = resolved
                .iter()
                .map(|event| normalizer.build(event).expect("normalize").event_id)
                .collect();
            ids.sort();
            ids
        };

        let first = run().await;
        let second = run().await;
        assert_eq!(first.len(), 3, "3 个路径各产 1 条摘要；单次 Open 被抑制");
        let mut deduped = first.clone();
        deduped.dedup();
        assert_eq!(deduped.len(), first.len(), "单次运行内不得出现重复事件 ID");
        assert_eq!(
            first, second,
            "同一批事件重放必须得到完全相同的 event_id 集合"
        );
    }

    // ---- 运行时防护策略门控：告警投递随开关实时变化 -------------------------

    async fn dispatch_single_write(
        policy: Arc<RuntimePolicy>,
        path: &'static str,
        bytes: u64,
    ) -> Vec<FileAlert> {
        let (bridge, receiver) = channel::<FileSignal>(8);
        let alerts = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::new(CountingSink {
            accepted: Arc::new(AtomicUsize::new(0)),
            paths: Arc::new(Mutex::new(Vec::new())),
            alerts: alerts.clone(),
        });
        let metrics = Arc::new(FileCollectorMetrics::default());
        let handle = tokio::spawn(dispatch_loop(
            receiver,
            Arc::new(Mutex::new(FilePathCache::new(64, 120))),
            Arc::new(Mutex::new(WriteTracker::new())),
            Arc::new(HashBlacklist::default()),
            None,
            sink,
            metrics,
            Vec::new(),
            false,
            policy,
            5_000,
        ));
        let mut write = raw(FileEventKind::Write, 0x500, Some(path));
        write.io_size = Some(bytes);
        assert_eq!(
            bridge.try_offer(FileSignal::Event(write)),
            aegirn_collector_core::BridgeOffer::Accepted
        );
        drop(bridge);
        handle.await.unwrap();
        let alerts = alerts.lock().unwrap().clone();
        alerts
    }

    #[tokio::test]
    async fn runtime_policy_gates_large_file_write_alerts() {
        use aegirn_app_common::ProtectionFlags;

        let policy = Arc::new(RuntimePolicy::default());
        let bytes = 60 * 1024 * 1024;
        // 默认启用：大文件写入越过阈值即投递告警。
        let alerts =
            dispatch_single_write(policy.clone(), r"D:\policy-large-enabled.bin", bytes).await;
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, FileAlertKind::LargeFileWrite);

        // 运行期关闭大文件监测：不再投递该类告警。
        policy.replace(ProtectionFlags {
            large_file_monitoring: false,
            ..ProtectionFlags::default()
        });
        let alerts =
            dispatch_single_write(policy.clone(), r"D:\policy-large-disabled.bin", bytes).await;
        assert!(
            alerts.is_empty(),
            "disabled large_file_monitoring must suppress large file write alerts"
        );

        // 恢复后再次生效（同一策略实例运行中切换）。
        policy.replace(ProtectionFlags::default());
        let alerts =
            dispatch_single_write(policy.clone(), r"D:\policy-large-resumed.bin", bytes).await;
        assert_eq!(
            alerts.len(),
            1,
            "large file monitoring must resume after re-enabling"
        );
        assert_eq!(alerts[0].kind, FileAlertKind::LargeFileWrite);
    }

    async fn dispatch_create_with_blacklist(
        policy: Arc<RuntimePolicy>,
        path: &std::path::Path,
        expect_alerts: usize,
    ) -> (usize, Vec<FileAlert>) {
        let (bridge, receiver) = channel::<FileSignal>(8);
        let alerts = Arc::new(Mutex::new(Vec::new()));
        let accepted = Arc::new(AtomicUsize::new(0));
        let sink = Arc::new(CountingSink {
            accepted: accepted.clone(),
            paths: Arc::new(Mutex::new(Vec::new())),
            alerts: alerts.clone(),
        });
        let metrics = Arc::new(FileCollectorMetrics::default());
        let handle = tokio::spawn(dispatch_loop(
            receiver,
            Arc::new(Mutex::new(FilePathCache::new(64, 120))),
            Arc::new(Mutex::new(WriteTracker::new())),
            Arc::new(HashBlacklist::with_test_entries()),
            None,
            sink,
            metrics,
            Vec::new(),
            false,
            policy,
            5_000,
        ));
        assert_eq!(
            bridge.try_offer(FileSignal::Event(raw(
                FileEventKind::Create,
                0x900,
                Some(path.to_str().expect("temp path"))
            ))),
            aegirn_collector_core::BridgeOffer::Accepted
        );
        drop(bridge);
        handle.await.unwrap();
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "file event itself must still be delivered to the sink"
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while alerts.lock().unwrap().len() < expect_alerts && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let alerts = alerts.lock().unwrap().clone();
        (accepted.load(Ordering::SeqCst), alerts)
    }

    #[tokio::test]
    async fn runtime_policy_gates_malicious_file_drop_alerts() {
        use aegirn_app_common::ProtectionFlags;

        let dir = std::env::temp_dir()
            .join("aegirn_drop_scan_policy")
            .join(r"AppData\Local\Temp");
        std::fs::create_dir_all(&dir).expect("create synthetic high-risk dir");
        let path = dir.join("aegirn_policy_test.exe");
        assert!(
            is_high_risk_drop_path(path.to_str().expect("temp path")),
            "test precondition: synthetic path must be classified as high-risk drop"
        );

        // 关闭恶意文件落地监测：可疑落地与恶意落地告警都不投递，但文件事件照常投递。
        let policy = Arc::new(RuntimePolicy::default());
        policy.replace(ProtectionFlags {
            malicious_file_drop: false,
            ..ProtectionFlags::default()
        });
        std::fs::File::create(&path).expect("create empty test file");
        let (accepted, alerts) = dispatch_create_with_blacklist(policy.clone(), &path, 0).await;
        assert_eq!(accepted, 1);
        assert!(
            alerts.is_empty(),
            "disabled malicious_file_drop must suppress suspicious and malicious drop alerts"
        );

        // 运行期恢复：可疑落地 + 恶意落地（SHA-256 黑名单命中）两条告警都投递。
        policy.replace(ProtectionFlags::default());
        let (accepted, alerts) = dispatch_create_with_blacklist(policy.clone(), &path, 2).await;
        assert_eq!(accepted, 1);
        let kinds: Vec<FileAlertKind> = alerts.iter().map(|alert| alert.kind).collect();
        assert!(
            kinds.contains(&FileAlertKind::SuspiciousFileDrop),
            "suspicious drop alert expected: {kinds:?}"
        );
        assert!(
            kinds.contains(&FileAlertKind::MaliciousFileDrop),
            "malicious drop alert expected: {kinds:?}"
        );

        let _ = std::fs::remove_file(&path);
    }

    // ---- 后台 Hash 查杀并发边界与关闭回收 -----------------------------------------

    /// 门控 sink：在投递段阻塞，便于观测同时在跑的 Hash worker 数量。
    struct GateSink {
        active: Arc<AtomicUsize>,
        max_active: Arc<Mutex<usize>>,
        completed: Arc<AtomicUsize>,
        gate: Arc<Notify>,
    }

    #[async_trait]
    impl ResolvedFileEventSink for GateSink {
        async fn submit(&self, _event: ResolvedFileEvent) -> AEGIRNResult<SubmitOutcome> {
            Ok(SubmitOutcome::Accepted)
        }

        async fn submit_alert(&self, _alert: FileAlert) -> AEGIRNResult<SubmitOutcome> {
            let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            {
                let mut max = self.max_active.lock().unwrap();
                *max = (*max).max(active);
            }
            // 阻塞直到测试主线程放行，模拟一次长读取 / 长投递。
            self.gate.notified().await;
            self.active.fetch_sub(1, Ordering::SeqCst);
            self.completed.fetch_add(1, Ordering::SeqCst);
            Ok(SubmitOutcome::Accepted)
        }

        fn name(&self) -> &'static str {
            "gate-sink"
        }
    }

    #[tokio::test]
    async fn hash_pool_bounds_concurrency_and_shutdown_joins_workers() {
        let dir = tempfile::tempdir().expect("temp dir");
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(Mutex::new(0));
        let completed = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Notify::new());
        let sink = Arc::new(GateSink {
            active: active.clone(),
            max_active: max_active.clone(),
            completed: completed.clone(),
            gate: gate.clone(),
        });

        let mut pool = HashPool::new(
            Arc::new(HashBlacklist::with_test_entries()),
            sink,
            Arc::new(FileCollectorMetrics::default()),
            Arc::new(RuntimePolicy::default()),
        );

        // 突发投递一整队列的高危落地任务。
        for index in 0..HASH_QUEUE_CAPACITY {
            let path = dir.path().join(format!("drop{index}.exe"));
            std::fs::File::create(&path).expect("empty sample file");
            pool.submit(HashJob {
                path: path.to_string_lossy().to_string(),
                pid: 1,
                event_time: RawFileEvent::truncate_to_micros(Utc::now()),
                instance_id: None,
                correlation: None,
            })
            .await;
        }

        // 等待所有 worker 进入被门控的投递段（上限 2 秒，避免时序抖动）。
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while active.load(Ordering::SeqCst) < HASH_POOL_WORKERS
            && std::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let max = *max_active.lock().unwrap();
        assert!(
            max <= HASH_POOL_WORKERS,
            "并发 Hash worker 越界：{max} > {HASH_POOL_WORKERS}"
        );
        assert_eq!(active.load(Ordering::SeqCst), HASH_POOL_WORKERS);

        // 放行并等待全部任务完成。
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while completed.load(Ordering::SeqCst) < HASH_QUEUE_CAPACITY
            && std::time::Instant::now() < deadline
        {
            gate.notify_waiters();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(completed.load(Ordering::SeqCst), HASH_QUEUE_CAPACITY);
        assert_eq!(active.load(Ordering::SeqCst), 0);

        // 关闭池：必须 join 所有 worker，无残留句柄。
        pool.shutdown(Duration::from_secs(2)).await;
        assert!(pool.workers.is_empty(), "shutdown 后不得残留 worker 句柄");
        assert_eq!(pool.live_workers(), 0, "shutdown 后不得仍有在跑的 worker 任务");
    }

    /// 卡住的 Hash worker 在 shutdown 预算内被确定性 abort，不留 detached 任务。
    #[tokio::test]
    async fn hash_pool_shutdown_aborts_stuck_workers_within_budget() {
        struct StuckSink {
            active: Arc<AtomicUsize>,
        }

        #[async_trait]
        impl ResolvedFileEventSink for StuckSink {
            async fn submit(&self, _event: ResolvedFileEvent) -> AEGIRNResult<SubmitOutcome> {
                Ok(SubmitOutcome::Accepted)
            }

            async fn submit_alert(&self, _alert: FileAlert) -> AEGIRNResult<SubmitOutcome> {
                self.active.fetch_add(1, Ordering::SeqCst);
                // 永不返回：模拟一次挂死的文件读取 / 下游投递。
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(SubmitOutcome::Accepted)
            }

            fn name(&self) -> &'static str {
                "stuck-sink"
            }
        }

        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("stuck.exe");
        std::fs::File::create(&path).expect("empty sample file");
        let active = Arc::new(AtomicUsize::new(0));
        let sink = Arc::new(StuckSink { active: active.clone() });

        let mut pool = HashPool::new(
            Arc::new(HashBlacklist::with_test_entries()),
            sink,
            Arc::new(FileCollectorMetrics::default()),
            Arc::new(RuntimePolicy::default()),
        );
        pool.submit(HashJob {
            path: path.to_string_lossy().to_string(),
            pid: 1,
            event_time: RawFileEvent::truncate_to_micros(Utc::now()),
            instance_id: None,
            correlation: None,
        })
        .await;

        // 等待 worker 进入卡住段（上限 2 秒）。
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while active.load(Ordering::SeqCst) < 1 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(active.load(Ordering::SeqCst), 1);

        // 极小预算：必须走 abort 路径，worker 句柄被清空，且所有 worker 局部已析构。
        pool.shutdown(Duration::from_millis(100)).await;
        assert!(pool.workers.is_empty(), "abort 后不得残留 worker 句柄");
        assert_eq!(
            pool.live_workers(),
            0,
            "shutdown 返回后不得仍有在跑的 worker 任务"
        );
    }

    /// dispatch_loop 返回前已 join 后台 Hash worker：恶意落地告警必须在关闭前投递。
    #[tokio::test]
    async fn dispatch_loop_shutdown_waits_for_inflight_hash_verdict() {
        let dir = std::env::temp_dir()
            .join("aegirn_drop_scan_shutdown")
            .join(r"AppData\Local\Temp");
        std::fs::create_dir_all(&dir).expect("create synthetic high-risk dir");
        let path = dir.join("aegirn_shutdown_test.exe");
        std::fs::File::create(&path).expect("empty sample file");

        let (bridge, receiver) = channel::<FileSignal>(8);
        let cache = Arc::new(Mutex::new(FilePathCache::new(64, 120)));
        let alerts = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::new(CountingSink {
            accepted: Arc::new(AtomicUsize::new(0)),
            paths: Arc::new(Mutex::new(Vec::new())),
            alerts: alerts.clone(),
        });
        let metrics = Arc::new(FileCollectorMetrics::default());
        let handle = tokio::spawn(dispatch_loop(
            receiver,
            cache.clone(),
            Arc::new(Mutex::new(WriteTracker::new())),
            Arc::new(HashBlacklist::with_test_entries()),
            None,
            sink.clone(),
            metrics.clone(),
            Vec::new(),
            false,
            Arc::new(RuntimePolicy::default()),
            5_000,
        ));

        assert_eq!(
            bridge.try_offer(FileSignal::Event(raw(
                FileEventKind::Create,
                77,
                Some(path.to_str().expect("temp path"))
            ))),
            aegirn_collector_core::BridgeOffer::Accepted
        );
        drop(bridge);
        // dispatch_loop 返回前已 join 后台 Hash worker，恶意落地告警必须已落地。
        handle.await.expect("dispatcher joins cleanly");

        let emitted = alerts.lock().unwrap().clone();
        assert_eq!(
            emitted.len(),
            2,
            "可疑落地与恶意落地两条告警都必须在关闭前投递"
        );
        assert!(
            emitted.iter().any(|alert| alert.kind == FileAlertKind::MaliciousFileDrop)
        );

        let _ = std::fs::remove_file(&path);
    }
}
