//! 文件事件 → 反勒索检测器（`RansomDetector`）实时桥接。
//!
//! 真实链路：
//! `ETW Kernel-File → WindowsFileCollector → ResolvedFileEventSink`
//! → [`RansomTapSink`]（仅做类型映射与 `try_send`，不做任何 I/O）
//! → 有界 `tokio::mpsc` 队列（容量 [`RANSOM_EVENT_QUEUE_CAPACITY`]，满则丢弃并计数）
//! → 后台消费任务：进程路径补全（带 TTL 缓存）+ 有界熵采样 → `RansomDetector::observe`
//! → 命中写入统一 `threat_event`（幂等键与在线 API 一致）→ 由自动响应 worker 消费。
//!
//! 约束：
//! - 采集回调线程只执行内存映射与 `try_send`，绝不读取文件、不做扫描、不阻塞；
//! - 文件读取（元数据/熵采样）全部在后台消费任务中完成，并限制文件大小（≤ 8 MiB）
//!   与采样长度（≤ 256 KiB）；
//! - 队列有界、进程缓存有界、检测器窗口有界（`RansomConfig::max_window_events`）。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use tokio::sync::mpsc;

use aegirn_app_api::defense::{insert_threat_event, DefenseState};
use aegirn_app_common::AEGIRNResult;
use aegirn_collector_core::file_event::FileEventKind;
use aegirn_collector_core::file_normalize::ResolvedFileEvent;
use aegirn_collector_core::file_sink::{FileAlert, ResolvedFileEventSink};
use aegirn_collector_core::sink::SubmitOutcome;
use aegirn_defense::model::{ProcessIdentity, Severity, SourceModule, ThreatEvent};
use aegirn_defense::ransomware::{FileActivity, FileOp};

/// 桥接队列容量（有界，防止高频写入导致内存持续增长）。
pub const RANSOM_EVENT_QUEUE_CAPACITY: usize = 2048;
/// 进程路径缓存容量与 TTL（仅用于补全进程名/路径，避免频繁 OpenProcess）。
/// TTL 取较短值以降低 PID 复用窗口内把旧进程路径套到新进程上的风险。
const PROCESS_CACHE_CAPACITY: usize = 512;
const PROCESS_CACHE_TTL: Duration = Duration::from_secs(2);
/// 熵采样上限：仅对不大于 64 MiB 的文件读取前 256 KiB 计算熵。
const MAX_ENTROPY_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ENTROPY_SAMPLE_BYTES: u64 = 256 * 1024;
/// 反勒索检测器空闲进程窗口清理周期（防止已退出 PID 的窗口长期占用内存）。
const RANSOM_PRUNE_INTERVAL: Duration = Duration::from_secs(30);
/// 路径 → 上次写入后熵的基线表容量上限（有界，防止内存增长）。
const ENTROPY_BASELINE_CAPACITY: usize = 4096;

#[derive(Debug, Default)]
struct Counters {
    queued: AtomicU64,
    dropped: AtomicU64,
    observed: AtomicU64,
    malicious: AtomicU64,
    persisted: AtomicU64,
    errors: AtomicU64,
}

/// 桥接运行指标快照。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RansomBridgeSnapshot {
    pub queued: u64,
    pub dropped: u64,
    pub observed: u64,
    pub malicious: u64,
    pub persisted: u64,
    pub errors: u64,
}

/// 桥接指标句柄（可克隆，供 sink 与消费任务共享）。
#[derive(Debug, Clone, Default)]
pub struct RansomBridgeMetrics {
    counters: Arc<Counters>,
}

impl RansomBridgeMetrics {
    pub fn snapshot(&self) -> RansomBridgeSnapshot {
        RansomBridgeSnapshot {
            queued: self.counters.queued.load(Ordering::Relaxed),
            dropped: self.counters.dropped.load(Ordering::Relaxed),
            observed: self.counters.observed.load(Ordering::Relaxed),
            malicious: self.counters.malicious.load(Ordering::Relaxed),
            persisted: self.counters.persisted.load(Ordering::Relaxed),
            errors: self.counters.errors.load(Ordering::Relaxed),
        }
    }
}

/// 文件事件 sink 包装：先旁路投递反勒索队列，再原样转发到既有流水线 sink。
pub struct RansomTapSink {
    inner: Arc<dyn ResolvedFileEventSink>,
    sender: mpsc::Sender<FileActivity>,
    metrics: RansomBridgeMetrics,
}

impl RansomTapSink {
    pub fn new(
        inner: Arc<dyn ResolvedFileEventSink>,
        sender: mpsc::Sender<FileActivity>,
        metrics: RansomBridgeMetrics,
    ) -> Self {
        Self {
            inner,
            sender,
            metrics,
        }
    }
}

#[async_trait]
impl ResolvedFileEventSink for RansomTapSink {
    async fn submit(&self, event: ResolvedFileEvent) -> AEGIRNResult<SubmitOutcome> {
        if let Some(activity) = file_activity_from_event(&event) {
            match self.sender.try_send(activity) {
                Ok(()) => {
                    self.metrics.counters.queued.fetch_add(1, Ordering::Relaxed);
                }
                Err(mpsc::error::TrySendError::Full(_))
                | Err(mpsc::error::TrySendError::Closed(_)) => {
                    let dropped = self.metrics.counters.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                    // 有界速率告警：首次与每 256 次丢失记录一次，避免高频日志拖慢采集回调。
                    if dropped == 1 || dropped % 256 == 0 {
                        tracing::warn!(
                            action = "ransom.bridge_queue_full",
                            dropped,
                            "ransomware bridge queue full/closed; file activities dropped from detection (V1 pipeline unaffected)"
                        );
                    }
                }
            }
        }
        self.inner.submit(event).await
    }

    async fn submit_alert(&self, alert: FileAlert) -> AEGIRNResult<SubmitOutcome> {
        self.inner.submit_alert(alert).await
    }

    fn name(&self) -> &'static str {
        self.inner.name()
    }
}

/// 把已解析文件事件映射为反勒索 `FileActivity`。
///
/// 只关注 Create/Write/Rename/Delete；路径缺失、读/打开/关闭事件返回 `None`
/// （不猜测路径，不进入反勒索检测）。
pub fn file_activity_from_event(event: &ResolvedFileEvent) -> Option<FileActivity> {
    let op = match event.kind {
        FileEventKind::Create => FileOp::Create,
        FileEventKind::Write => FileOp::Write,
        FileEventKind::Rename => FileOp::Rename,
        FileEventKind::Delete => FileOp::Delete,
        _ => return None,
    };
    let path = event
        .path
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())?;
    Some(FileActivity {
        timestamp: event.raw.recorded_at,
        pid: event.raw.pid,
        // 进程名/路径由消费任务按 PID 补全（带缓存），采集回调中不查进程。
        process_name: String::new(),
        process_path: None,
        path: path.to_string(),
        op,
        entropy: None,
        previous_entropy: None,
        bytes: event.raw.io_size.unwrap_or(0),
    })
}

/// 启动反勒索后台消费任务，返回投递端、指标句柄与任务句柄。
pub fn spawn_ransom_bridge(
    defense: Arc<DefenseState>,
) -> (
    mpsc::Sender<FileActivity>,
    RansomBridgeMetrics,
    tokio::task::JoinHandle<()>,
) {
    let (sender, mut receiver) = mpsc::channel::<FileActivity>(RANSOM_EVENT_QUEUE_CAPACITY);
    let metrics = RansomBridgeMetrics::default();
    let task_metrics = metrics.clone();
    let task = tokio::spawn(async move {
        let mut process_cache = ProcessPathCache::default();
        let mut entropy_baseline: HashMap<String, f64> = HashMap::new();
        let mut last_prune = Instant::now();
        while let Some(mut activity) = receiver.recv().await {
            enrich_process(&mut activity, &mut process_cache).await;
            enrich_entropy(&mut activity, &mut entropy_baseline).await;
            handle_activity(&defense, activity, &task_metrics).await;
            if last_prune.elapsed() >= RANSOM_PRUNE_INTERVAL {
                last_prune = Instant::now();
                {
                    let mut detector = defense.ransom.lock().unwrap_or_else(|p| p.into_inner());
                    detector.prune(Utc::now());
                }
                let snapshot = task_metrics.snapshot();
                if snapshot.dropped > 0 || snapshot.malicious > 0 || snapshot.errors > 0 {
                    tracing::info!(
                        action = "ransom.bridge_stats",
                        queued = snapshot.queued,
                        dropped = snapshot.dropped,
                        observed = snapshot.observed,
                        malicious = snapshot.malicious,
                        persisted = snapshot.persisted,
                        errors = snapshot.errors,
                        "ransomware bridge metrics"
                    );
                }
            }
        }
    });
    (sender, metrics, task)
}

#[derive(Default)]
struct ProcessPathCache {
    entries: HashMap<u32, (Option<String>, Instant)>,
}

impl ProcessPathCache {
    fn get(&mut self, pid: u32) -> Option<Option<String>> {
        let (path, at) = self.entries.get(&pid)?;
        if at.elapsed() > PROCESS_CACHE_TTL {
            self.entries.remove(&pid);
            return None;
        }
        Some(path.clone())
    }

    fn insert(&mut self, pid: u32, path: Option<String>) {
        if self.entries.len() >= PROCESS_CACHE_CAPACITY {
            self.entries.clear();
        }
        self.entries.insert(pid, (path, Instant::now()));
    }
}

#[cfg(windows)]
async fn resolve_process_path(pid: u32) -> Option<String> {
    if pid == 0 || pid == 4 || pid == u32::MAX {
        return None;
    }
    tokio::task::spawn_blocking(move || aegirn_collector_windows::resolve_image_path(pid, None))
        .await
        .ok()
        .flatten()
}

#[cfg(not(windows))]
async fn resolve_process_path(_pid: u32) -> Option<String> {
    None
}

async fn enrich_process(activity: &mut FileActivity, cache: &mut ProcessPathCache) {
    if activity.process_path.is_some() && !activity.process_name.trim().is_empty() {
        return;
    }
    let resolved = match cache.get(activity.pid) {
        Some(cached) => cached,
        None => {
            let resolved = resolve_process_path(activity.pid).await;
            // 解析失败（进程已退出/无权限）不缓存，避免 PID 复用后在 TTL 内持续错误归因。
            if resolved.is_some() {
                cache.insert(activity.pid, resolved.clone());
            }
            resolved
        }
    };
    if let Some(path) = resolved {
        if activity.process_name.trim().is_empty() {
            activity.process_name = path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(path.as_str())
                .to_string();
        }
        if activity.process_path.is_none() {
            activity.process_path = Some(path);
        }
    }
}

async fn enrich_entropy(activity: &mut FileActivity, baseline: &mut HashMap<String, f64>) {
    if !matches!(activity.op, FileOp::Write | FileOp::Create) || activity.entropy.is_some() {
        return;
    }
    // 上一次观测到的写入后熵作为基线，使 RansomDetector 的 entropy_jumps 信号真正参与评分。
    if let Some(previous) = baseline.get(&activity.path) {
        activity.previous_entropy = Some(*previous);
    }
    let path = PathBuf::from(&activity.path);
    let Ok(meta) = tokio::fs::metadata(&path).await else {
        return;
    };
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_ENTROPY_FILE_BYTES {
        return;
    }
    activity.bytes = meta.len();
    let entropy = tokio::task::spawn_blocking(move || {
        aegirn_defense::ransomware::file_entropy(&path, MAX_ENTROPY_SAMPLE_BYTES)
    })
    .await;
    if let Ok(Ok(value)) = entropy {
        activity.entropy = Some(value);
        if baseline.len() >= ENTROPY_BASELINE_CAPACITY {
            baseline.clear();
        }
        baseline.insert(activity.path.clone(), value);
    }
}

async fn handle_activity(
    defense: &Arc<DefenseState>,
    mut activity: FileActivity,
    metrics: &RansomBridgeMetrics,
) {
    if activity.process_name.trim().is_empty() {
        activity.process_name = format!("pid-{}", activity.pid);
    }
    let verdict = {
        let mut detector = defense.ransom.lock().unwrap_or_else(|p| p.into_inner());
        detector.observe(activity.clone())
    };
    metrics.counters.observed.fetch_add(1, Ordering::Relaxed);
    if !verdict.malicious {
        return;
    }
    metrics.counters.malicious.fetch_add(1, Ordering::Relaxed);
    let Some(pool) = defense
        .database
        .as_ref()
        .and_then(|db| db.sqlite_pool())
    else {
        metrics.counters.errors.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let process = ProcessIdentity {
        pid: activity.pid,
        name: activity.process_name.clone(),
        path: activity.process_path.clone(),
        command_line: None,
        parent_pid: None,
        parent_path: None,
        user: None,
    };
    // 与在线 API `/api/v1/ransomware/observe` 使用同一幂等键口径（30 秒桶），
    // 避免同一进程的同一波加密行为重复告警、重复触发响应。
    let bucket = activity.timestamp.timestamp() / 30;
    let threat = ThreatEvent::new(
        SourceModule::Ransomware,
        "ransomware_behavior",
        Severity::Critical,
        verdict.score,
        format!(
            "ransomware behavior suspected for {} (score {}): {}",
            activity.process_name,
            verdict.score,
            verdict
                .signals
                .iter()
                .map(|signal| signal.kind.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    )
    .with_rule("ransomware.behavior")
    .with_mitre(verdict.mitre_attack.clone())
    .with_process(process)
    .with_dedup_key(format!(
        "ransomware:{}:{}:{}",
        activity.pid, activity.process_name, bucket
    ))
    .with_evidence(format!("file_activity:{}", activity.path));
    match insert_threat_event(pool, &threat).await {
        Ok(id) => {
            metrics.counters.persisted.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                threat_event_id = %id,
                pid = activity.pid,
                process = %activity.process_name,
                score = verdict.score,
                path = %activity.path,
                "ransomware behavior detected from real-time file events"
            );
        }
        Err(error) => {
            metrics.counters.errors.fetch_add(1, Ordering::Relaxed);
            tracing::error!(%error, pid = activity.pid, "failed to persist ransomware threat event");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegirn_collector_core::file_event::RawFileEvent;
    use aegirn_collector_core::file_normalize::ProcessAttribution;
    use aegirn_collector_core::file_resolver::PathSource;
    use chrono::TimeZone;

    fn resolved(kind: FileEventKind, path: Option<&str>) -> ResolvedFileEvent {
        let at = Utc.with_ymd_and_hms(2026, 12, 24, 12, 0, 0).unwrap();
        ResolvedFileEvent {
            kind,
            path: path.map(|p| p.to_string()),
            old_path: None,
            path_source: Some(PathSource::FileObject),
            open_summary: None,
            process: ProcessAttribution::Unmatched,
            raw: RawFileEvent {
                kind,
                recorded_at: at,
                pid: 4242,
                tid: Some(4243),
                file_object: Some(0x1234),
                file_key: None,
                raw_path: None,
                raw_old_path: None,
                path: path.map(|p| p.to_string()),
                old_path: None,
                io_size: Some(4096),
                create_attributes: None,
                provider_event_id: 16,
                provider_event_version: 1,
                missing: Vec::new(),
            },
        }
    }

    #[test]
    fn maps_only_mutating_file_events_with_paths() {
        let write = file_activity_from_event(&resolved(
            FileEventKind::Write,
            Some(r"C:\docs\a.docx"),
        ))
        .expect("write must map");
        assert_eq!(write.op, FileOp::Write);
        assert_eq!(write.path, r"C:\docs\a.docx");
        assert_eq!(write.pid, 4242);
        assert_eq!(write.bytes, 4096);

        assert_eq!(
            file_activity_from_event(&resolved(FileEventKind::Create, Some(r"C:\docs\b.docx")))
                .unwrap()
                .op,
            FileOp::Create
        );
        assert_eq!(
            file_activity_from_event(&resolved(FileEventKind::Rename, Some(r"C:\docs\c.docx")))
                .unwrap()
                .op,
            FileOp::Rename
        );
        assert_eq!(
            file_activity_from_event(&resolved(FileEventKind::Delete, Some(r"C:\docs\d.docx")))
                .unwrap()
                .op,
            FileOp::Delete
        );
        for kind in [
            FileEventKind::Read,
            FileEventKind::Open,
            FileEventKind::Close,
        ] {
            assert!(file_activity_from_event(&resolved(kind, Some(r"C:\docs\x.txt"))).is_none());
        }
        assert!(file_activity_from_event(&resolved(FileEventKind::Write, None)).is_none());
        assert!(file_activity_from_event(&resolved(FileEventKind::Write, Some("   "))).is_none());
    }

    struct CountingSink;

    #[async_trait]
    impl ResolvedFileEventSink for CountingSink {
        async fn submit(&self, _event: ResolvedFileEvent) -> AEGIRNResult<SubmitOutcome> {
            Ok(SubmitOutcome::Accepted)
        }

        fn name(&self) -> &'static str {
            "counting"
        }
    }

    #[tokio::test]
    async fn tap_forwards_events_and_drops_when_queue_is_full() {
        let (sender, mut receiver) = mpsc::channel::<FileActivity>(1);
        let metrics = RansomBridgeMetrics::default();
        let sink = RansomTapSink::new(Arc::new(CountingSink), sender, metrics.clone());

        let first = sink
            .submit(resolved(FileEventKind::Write, Some(r"C:\docs\a.txt")))
            .await
            .unwrap();
        assert_eq!(first, SubmitOutcome::Accepted);
        assert_eq!(metrics.snapshot().queued, 1);
        assert!(receiver.recv().await.is_some());

        // 队列未消费时再次投递：丢弃但必须继续转发既有流水线。
        assert_eq!(
            sink.submit(resolved(FileEventKind::Write, Some(r"C:\docs\b.txt")))
                .await
                .unwrap(),
            SubmitOutcome::Accepted
        );
        assert_eq!(
            sink.submit(resolved(FileEventKind::Write, Some(r"C:\docs\c.txt")))
                .await
                .unwrap(),
            SubmitOutcome::Accepted
        );
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.dropped, 1, "full queue must drop without blocking");
        assert_eq!(snapshot.queued, 2);
    }
}
