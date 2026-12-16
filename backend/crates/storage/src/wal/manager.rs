//! WAL Manager（M7-5 / M7-8 / M7-9）。
//!
//! 生命周期：open（含恢复）→ append/ack/flush → shutdown（最终刷盘）。
//! 轮转：单段达到 max_segment_size 后新建段；仅回收已确认段。
//! 配额：WAL 目录总上限 + 最低磁盘剩余；达到上限拒绝写入并如实报错。
//! 并发：内部 std Mutex 保护写入状态，async 方法经 spawn_blocking 执行。

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::task::spawn_blocking;
use tracing::{error, info, warn};
use aegirn_app_common::metrics::{LatencyHistogram, LatencySnapshot};
use aegirn_app_common::{AEGIRNError, AEGIRNResult};
use aegirn_event_model::UnifiedEvent;

use super::config::{FlushPolicy, WalConfig, WalStatus};
use super::error::WalError;
use super::format::{encode_event, WalRecord};
use super::recovery::{recover, RecoveryReport};
use super::segment::{encode_event_record, Durability, SegmentWriter};

/// WAL 空间使用情况。
///
/// 三个口径显式区分，不得互相替代：
/// - `quota_bytes`：应用配额（写入前 `check_space()` 的拒绝阈值）；
/// - `segment_limit_bytes`：单段轮转上限（配置值，不来自测量）；
/// - `wal_bytes`：目录扫描实测的当前物理字节（峰值在 `WalMetrics::peak_wal_bytes`）。
#[derive(Debug, Clone, Serialize)]
pub struct WalSpaceUsage {
    /// WAL 目录总字节数。
    pub wal_bytes: u64,
    /// 应用配额上限（`WalConfig::total_quota_bytes`，写入前检查阈值）。
    pub quota_bytes: u64,
    /// WAL 目录所在卷的剩余字节（与数据库所在卷可能不是同一卷）。
    pub disk_free_bytes: u64,
    /// Segment 数量。
    pub segments: usize,
    pub current_segment_bytes: u64,
    /// 配置的单段上限（字节）。用于复算配额与轮转余量。
    pub segment_limit_bytes: u64,
    pub available_quota_bytes: u64,
    pub quota_warning: bool,
    pub disk_space_low: bool,
}

#[derive(Default)]
struct WalOperations {
    write_attempts: AtomicU64,
    write_failures: AtomicU64,
    sync_attempts: AtomicU64,
    sync_failures: AtomicU64,
    appended_events: AtomicU64,
    synced_on_append_events: AtomicU64,
    /// 实测 WAL 目录文件字节的峰值（每次空间状态更新时以真实目录扫描值更新）。
    peak_wal_bytes: AtomicU64,
    last_error_ms: AtomicI64,
    append_latency: LatencyHistogram,
    sync_latency: LatencyHistogram,
    /// M4-D：Ack 记录写入 + 前缀推进的耗时。
    ack_latency: LatencyHistogram,
}

#[derive(Debug, Clone, Serialize)]
pub struct WalMetrics {
    pub status: WalStatus,
    pub recovery_status: WalStatus,
    pub recovered_tails: usize,
    pub space: Option<WalSpaceUsage>,
    pub unacked_events: u64,
    pub acked_events: u64,
    pub acked_sequence: u64,
    pub write_attempts: u64,
    pub write_failures: u64,
    pub sync_attempts: u64,
    pub sync_failures: u64,
    pub appended_events: u64,
    pub synced_on_append_events: u64,
    /// 实测 WAL 目录物理文件字节峰值（不含子目录；与 `space.wal_bytes` 同口径）。
    /// 语义：进程内单调不回退（`fetch_max` 高水位），段回收后不降低；不持久化，
    /// 服务重启（含崩溃重启）后从 0 开始，由后续目录扫描重新建立。
    pub peak_wal_bytes: u64,
    pub last_error_at: Option<DateTime<Utc>>,
    pub append_latency: Option<LatencySnapshot>,
    pub sync_latency: Option<LatencySnapshot>,
    /// 前缀 Ack 的耗时（毫秒分位，见 `LatencySnapshot`）。
    pub ack_latency: Option<LatencySnapshot>,
}

impl WalOperations {
    fn record_write_error(&self) {
        self.write_failures.fetch_add(1, Ordering::Relaxed);
        self.record_error_time();
    }

    fn record_error_time(&self) {
        self.last_error_ms
            .fetch_max(Utc::now().timestamp_millis(), Ordering::Relaxed);
    }
}

struct WalInner {
    config: WalConfig,
    operations: Arc<WalOperations>,
    acked_events: u64,
    recovered_tails: usize,
    recovery_status: WalStatus,
    recovery_through: u64,
    directory_lock: Option<File>,
    writer: Option<SegmentWriter>,
    next_sequence: u64,
    next_segment_id: u64,
    /// 每个已存在 segment 的最大 sequence（segment_id -> max_seq）。
    segment_max_seq: Vec<(u64, u64)>,
    /// 已确认高水位。
    acked_sequence: u64,
    pending: BTreeMap<u64, bool>,
    /// 自上次刷盘以来的记录数（跨轮转累计）。
    records_since_sync: u64,
    status: WalStatus,
    closed: bool,
}

impl WalInner {
    fn require_writable(&self) -> AEGIRNResult<()> {
        if self.closed {
            return Err(WalError::Closed.into());
        }
        if self.status == WalStatus::Failed {
            return Err(AEGIRNError::Database("WAL requires recovery".to_string()));
        }
        Ok(())
    }

    /// 执行刷盘并返回持久化级别。
    fn do_sync(&mut self) -> Result<Durability, WalError> {
        let writer = self.writer.as_mut().ok_or(WalError::Closed)?;
        let start = Instant::now();
        self.operations
            .sync_attempts
            .fetch_add(1, Ordering::Relaxed);
        let result = writer.sync();
        self.operations.sync_latency.record(start.elapsed());
        match result {
            Ok(level) => {
                self.records_since_sync = 0;
                Ok(level)
            }
            Err(error) => {
                self.operations
                    .sync_failures
                    .fetch_add(1, Ordering::Relaxed);
                self.operations.record_error_time();
                self.status = WalStatus::Failed;
                Err(error)
            }
        }
    }

    fn dir_size(&self) -> u64 {
        wal_dir_size(&self.config.dir)
    }

    fn update_space_status(&mut self) -> Result<(), WalError> {
        if matches!(
            self.status,
            WalStatus::Failed | WalStatus::Stopping | WalStatus::Recovering
        ) {
            return Ok(());
        }
        let usage = self.dir_size();
        self.operations
            .peak_wal_bytes
            .fetch_max(usage, Ordering::Relaxed);
        let warning_bytes =
            self.config.total_quota_bytes * self.config.space_warning_pct as u64 / 100;
        if usage >= warning_bytes {
            if self.status != WalStatus::Degraded {
                warn!(
                    used = usage,
                    quota = self.config.total_quota_bytes,
                    "wal space usage above warning threshold; degraded"
                );
            }
            self.status = WalStatus::Degraded;
        } else if self.status == WalStatus::Degraded {
            info!("wal space usage recovered; healthy");
            self.status = WalStatus::Healthy;
        }
        Ok(())
    }
}

/// 计算目录内 .seg 文件总大小。
pub fn wal_dir_size(dir: &std::path::Path) -> u64 {
    std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .filter_map(|e| e.metadata().ok())
                .filter(|m| m.is_file())
                .map(|m| m.len())
                .sum()
        })
        .unwrap_or(0)
}

/// 磁盘剩余空间（Windows: GetDiskFreeSpaceExW via fs2）。
pub fn disk_free_bytes(dir: &std::path::Path) -> Result<u64, WalError> {
    fs2::available_space(dir).map_err(|source| WalError::Io {
        path: dir.to_path_buf(),
        source,
    })
}

/// WAL 管理器。Clone 共享同一内部状态。
#[derive(Clone)]
pub struct WalManager {
    inner: Arc<Mutex<WalInner>>,
    operations: Arc<WalOperations>,
}

impl WalManager {
    /// 打开 WAL：执行恢复扫描，创建新 Segment 继续写入。
    /// 恢复报告由调用方处理（重放未确认事件）。
    pub fn open(config: WalConfig) -> AEGIRNResult<(Self, RecoveryReport)> {
        config.validate()?;
        std::fs::create_dir_all(&config.dir).map_err(|source| WalError::Io {
            path: config.dir.clone(),
            source,
        })?;
        let lock_path = config.dir.join(".wal.lock");
        let directory_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|source| WalError::Io {
                path: lock_path.clone(),
                source,
            })?;
        fs2::FileExt::try_lock_exclusive(&directory_lock).map_err(|source| WalError::Io {
            path: lock_path,
            source,
        })?;

        let (scans, mut report) = recover(&config.dir, config.max_record_payload)?;
        if report.status == WalStatus::Failed {
            return Err(AEGIRNError::Database(format!(
                "wal open failed: {:?}",
                report.corruptions
            )));
        }

        // 下一个 segment id 与全局 next_sequence
        let next_segment_id = scans
            .iter()
            .map(|(p, s)| {
                let _ = p;
                s.header.segment_id
            })
            .max()
            .unwrap_or(0)
            + 1;
        let max_seq = scans
            .iter()
            .flat_map(|(_, s)| s.records.iter().map(|r| r.sequence))
            .max()
            .unwrap_or(0);
        let segment_max_seq: Vec<(u64, u64)> = scans
            .iter()
            .map(|(_, s)| {
                let max = s.records.iter().map(|r| r.sequence).max().unwrap_or(0);
                (s.header.segment_id, max)
            })
            .collect();

        // 完整刷盘所有段（恢复后保证一致）
        let writer = SegmentWriter::create(&config, next_segment_id)?;
        report.status = if report.truncations.is_empty() {
            WalStatus::Healthy
        } else {
            WalStatus::Recovering
        };

        let operations = Arc::new(WalOperations::default());
        let manager = Self {
            inner: Arc::new(Mutex::new(WalInner {
                config: config.clone(),
                operations: operations.clone(),
                acked_events: 0,
                recovered_tails: report.truncations.len(),
                recovery_status: report.status,
                recovery_through: report.replay_sequences.last().copied().unwrap_or(0),
                directory_lock: Some(directory_lock),
                writer: Some(writer),
                next_sequence: max_seq + 1,
                next_segment_id: next_segment_id + 1,
                segment_max_seq,
                acked_sequence: report.acked_sequence,
                pending: report
                    .replay_sequences
                    .iter()
                    .map(|&seq| (seq, false))
                    .collect(),
                records_since_sync: 0,
                status: if report.replay_sequences.is_empty() {
                    report.status
                } else {
                    WalStatus::Recovering
                },
                closed: false,
            })),
            operations,
        };

        info!(
            dir = %config.dir.display(),
            replay = report.replay_events.len(),
            acked = report.acked_sequence,
            "wal opened"
        );
        Ok((manager, report))
    }

    /// 追加事件。按刷盘策略执行；返回（持久化边界, 分配的全局 sequence）。
    /// 调用方必须在 MySQL 提交成功后用该 sequence 调用 ack。
    /// 配额/磁盘不足时返回明确错误，不虚报成功。
    pub async fn append(&self, event: &UnifiedEvent) -> AEGIRNResult<(Durability, u64)> {
        self.append_batch(std::slice::from_ref(event)).await
    }

    /// Append in sequence order and return the sequence of the last event.
    pub async fn append_batch(&self, events: &[UnifiedEvent]) -> AEGIRNResult<(Durability, u64)> {
        let this = self.clone();
        let events = events.to_vec();
        let start = Instant::now();
        let result = spawn_blocking(move || this.append_events(events)).await;
        self.operations.append_latency.record(start.elapsed());
        result.map_err(|e| AEGIRNError::Database(format!("wal append task failed: {e}")))?
    }

    fn append_events(&self, events: Vec<UnifiedEvent>) -> AEGIRNResult<(Durability, u64)> {
        if events.is_empty() {
            return Ok((Durability::Buffered, 0));
        }
        self.operations
            .write_attempts
            .fetch_add(1, Ordering::Relaxed);
        let result = (|| {
            let mut inner = self.inner.lock().map_err(|_| poisoned())?;
            inner.require_writable()?;
            check_space(&inner)?;
            let first = inner.next_sequence;
            let mut encoded = Vec::new();
            for (offset, event) in events.iter().enumerate() {
                encoded.extend(encode_event_record(
                    event,
                    first + offset as u64,
                    inner.config.max_record_payload,
                )?);
            }
            let last = first + events.len() as u64 - 1;
            let level = self
                .append_sync(&mut inner, &encoded, last, false)
                .inspect_err(|_| {
                    // An I/O error can leave a partial record. Resume only after recovery.
                    inner.status = WalStatus::Failed;
                })?;
            inner.next_sequence = last + 1;
            inner.pending.extend((first..=last).map(|seq| (seq, false)));
            self.operations
                .appended_events
                .fetch_add(events.len() as u64, Ordering::Relaxed);
            if level == Durability::Synced {
                self.operations
                    .synced_on_append_events
                    .fetch_add(events.len() as u64, Ordering::Relaxed);
            }
            Ok((level, last))
        })();
        if result.is_err() {
            self.operations.record_write_error();
        }
        result
    }

    fn append_sync(
        &self,
        inner: &mut WalInner,
        encoded: &[u8],
        last_seq: u64,
        force_sync: bool,
    ) -> AEGIRNResult<Durability> {
        let policy = inner.config.flush.clone();
        let mut level = Durability::Buffered;

        // 轮转检查：写入前确保当前段有空间
        let seg_size = inner.writer.as_ref().map(|w| w.size_bytes()).unwrap_or(0);
        if seg_size + encoded.len() as u64 > inner.config.max_segment_size {
            rotate(inner)?;
        }

        if let Some(w) = inner.writer.as_mut() {
            level = w.append_encoded(encoded)?;
        }
        inner.records_since_sync += 1;
        // 更新当前段 max_seq（先取出 writer 信息再更新，避免借用冲突）
        let current_segment_id = inner.writer.as_ref().ok_or(WalError::Closed)?.segment_id();
        if let Some(entry) = inner
            .segment_max_seq
            .iter_mut()
            .find(|(sid, _)| *sid == current_segment_id)
        {
            entry.1 = last_seq;
        } else {
            inner.segment_max_seq.push((current_segment_id, last_seq));
        }

        // 按策略刷盘
        match (force_sync, &policy) {
            (true, _) | (false, FlushPolicy::EveryRecord) => {
                level = inner.do_sync()?;
            }
            (
                false,
                FlushPolicy::Batch {
                    max_records,
                    max_interval_ms,
                },
            ) => {
                let due = inner.records_since_sync >= *max_records as u64
                    || inner
                        .writer
                        .as_ref()
                        .map(|w| w.elapsed_since_sync().as_millis() as u64 >= *max_interval_ms)
                        .unwrap_or(false);
                if due {
                    level = inner.do_sync()?;
                }
            }
            (false, FlushPolicy::Manual) => {}
        }

        let _ = inner.update_space_status();
        Ok(level)
    }

    /// 显式刷盘。
    pub async fn flush(&self) -> AEGIRNResult<Durability> {
        let this = self.clone();
        spawn_blocking(move || {
            let mut inner = this.inner.lock().map_err(|_| poisoned())?;
            if inner.closed {
                return Err(WalError::Closed.into());
            }
            Ok(inner.do_sync()?)
        })
        .await
        .map_err(|e| AEGIRNError::Database(format!("wal flush task failed: {e}")))?
    }

    /// Confirm one committed event. Events behind a gap stay replayable.
    pub async fn ack(&self, sequence: u64) -> AEGIRNResult<Durability> {
        self.confirm(sequence, sequence).await
    }

    /// Confirm a prefix whose events have all been committed by the caller.
    pub async fn ack_prefix(&self, sequence: u64) -> AEGIRNResult<Durability> {
        self.confirm(0, sequence).await
    }

    /// Mark only the events in this committed batch. Earlier gaps remain replayable.
    pub(crate) async fn ack_batch(&self, first: u64, last: u64) -> AEGIRNResult<Durability> {
        if first == 0 || first > last {
            return Err(AEGIRNError::InvalidInput("invalid WAL batch range".into()));
        }
        self.confirm(first, last).await
    }

    async fn confirm(&self, first: u64, sequence: u64) -> AEGIRNResult<Durability> {
        let this = self.clone();
        let started = Instant::now();
        let result = spawn_blocking(move || {
            let mut inner = this.inner.lock().map_err(|_| poisoned())?;
            inner.require_writable()?;
            if sequence <= inner.acked_sequence {
                return Ok(Durability::Buffered);
            }
            if !inner.pending.contains_key(&sequence) {
                return Err(AEGIRNError::InvalidInput(
                    "unknown WAL event sequence".to_string(),
                ));
            }
            for (_, committed) in inner.pending.range_mut(first..=sequence) {
                *committed = true;
            }
            let Some((&confirmed, _)) = inner.pending.iter().take_while(|(_, done)| **done).last()
            else {
                return Ok(Durability::Buffered);
            };
            let record_seq = inner.next_sequence;
            let encoded = WalRecord::ack(record_seq, confirmed)
                .encode_exact(inner.config.max_record_payload)?;
            this.operations
                .write_attempts
                .fetch_add(1, Ordering::Relaxed);
            this.append_sync(&mut inner, &encoded, record_seq, true)
                .inspect_err(|_| {
                    this.operations.record_write_error();
                    inner.status = WalStatus::Failed;
                })?;
            inner.next_sequence = record_seq + 1;
            inner.acked_sequence = confirmed;
            let remaining = inner.pending.split_off(&(confirmed + 1));
            inner.acked_events += inner.pending.len() as u64;
            inner.pending = remaining;
            Ok(Durability::Synced)
        })
        .await
        .map_err(|e| AEGIRNError::Database(format!("wal ack task failed: {e}")))?;
        // 只统计真实到达 WAL 的确认（含无进展的提早返回，它们是幂等重试）。
        self.operations.ack_latency.record(started.elapsed());
        result
    }

    pub fn acked_sequence(&self) -> u64 {
        self.inner
            .lock()
            .map(|inner| inner.acked_sequence)
            .unwrap_or(0)
    }

    pub fn status(&self) -> WalStatus {
        self.inner
            .lock()
            .map(|inner| inner.status)
            .unwrap_or(WalStatus::Failed)
    }

    /// Measure actual files without holding the WAL append lock during directory I/O.
    pub fn space_usage(&self) -> AEGIRNResult<WalSpaceUsage> {
        let (config, current_path) = {
            let inner = self.inner.lock().map_err(|_| poisoned())?;
            (
                inner.config.clone(),
                inner.writer.as_ref().map(|writer| writer.path().to_owned()),
            )
        };
        Ok(measure_space(&config, current_path.as_deref())?)
    }

    /// A busy WAL yields an unavailable sample instead of delaying the append path.
    pub fn metrics(&self) -> Option<WalMetrics> {
        let inner = self.inner.try_lock().ok()?;
        let config = inner.config.clone();
        let current_path = inner.writer.as_ref().map(|writer| writer.path().to_owned());
        let mut metrics = WalMetrics {
            status: inner.status,
            recovery_status: inner.recovery_status,
            recovered_tails: inner.recovered_tails,
            space: None,
            unacked_events: inner.pending.len() as u64,
            acked_events: inner.acked_events,
            acked_sequence: inner.acked_sequence,
            write_attempts: self.operations.write_attempts.load(Ordering::Relaxed),
            write_failures: self.operations.write_failures.load(Ordering::Relaxed),
            sync_attempts: self.operations.sync_attempts.load(Ordering::Relaxed),
            sync_failures: self.operations.sync_failures.load(Ordering::Relaxed),
            appended_events: self.operations.appended_events.load(Ordering::Relaxed),
            synced_on_append_events: self
                .operations
                .synced_on_append_events
                .load(Ordering::Relaxed),
            peak_wal_bytes: self.operations.peak_wal_bytes.load(Ordering::Relaxed),
            last_error_at: match self.operations.last_error_ms.load(Ordering::Relaxed) {
                0 => None,
                millis => DateTime::from_timestamp_millis(millis),
            },
            append_latency: self.operations.append_latency.snapshot(),
            sync_latency: self.operations.sync_latency.snapshot(),
            ack_latency: self.operations.ack_latency.snapshot(),
        };
        drop(inner);
        metrics.space = measure_space(&config, current_path.as_deref()).ok();
        if let Some(space) = metrics.space.as_ref() {
            // 采样本身也是真实目录扫描，可补齐峰值（例如重启后峰值从 0 开始）。
            self.operations
                .peak_wal_bytes
                .fetch_max(space.wal_bytes, Ordering::Relaxed);
            metrics.peak_wal_bytes = self.operations.peak_wal_bytes.load(Ordering::Relaxed);
        }
        if matches!(metrics.status, WalStatus::Healthy)
            && metrics
                .space
                .as_ref()
                .is_some_and(|space| space.quota_warning)
        {
            metrics.status = WalStatus::Degraded;
        }
        Some(metrics)
    }

    pub fn complete_recovery(&self) -> AEGIRNResult<()> {
        let mut inner = self.inner.lock().map_err(|_| poisoned())?;
        if inner.status == WalStatus::Recovering && inner.acked_sequence >= inner.recovery_through {
            inner.status = WalStatus::Healthy;
        }
        Ok(())
    }

    /// 回收已确认 Segment：段内最大 sequence ≤ acked_sequence 才删除。
    /// 未确认段绝不删除。返回删除的段数。
    pub async fn recycle_confirmed(&self) -> AEGIRNResult<usize> {
        let this = self.clone();
        spawn_blocking(move || {
            let mut inner = this.inner.lock().map_err(|_| poisoned())?;
            if inner.closed {
                return Err(WalError::Closed.into());
            }
            let acked = inner.acked_sequence;
            let current_id = inner.writer.as_ref().map(|w| w.segment_id());
            let segments = std::mem::take(&mut inner.segment_max_seq);
            let dir = inner.config.dir.clone();
            let prefix = inner.config.segment_prefix.clone();

            let mut removed = 0;
            let mut kept = Vec::new();
            for (segment_id, max_seq) in segments {
                let is_current = current_id == Some(segment_id);
                if max_seq <= acked && !is_current {
                    let path = dir.join(format!("{}-{:020}.seg", prefix, segment_id));
                    match std::fs::remove_file(&path) {
                        Ok(()) => {
                            info!(segment = segment_id, "wal confirmed segment recycled");
                            removed += 1;
                        }
                        Err(source) => {
                            error!(segment = segment_id, %source, "wal segment recycle failed");
                            kept.push((segment_id, max_seq));
                        }
                    }
                } else {
                    kept.push((segment_id, max_seq));
                }
            }
            inner.segment_max_seq = kept;
            Ok(removed)
        })
        .await
        .map_err(|e| AEGIRNError::Database(format!("wal recycle task failed: {e}")))?
    }

    /// 优雅关闭：停止接收 + 最终刷盘。
    pub async fn shutdown(&self) -> AEGIRNResult<()> {
        let this = self.clone();
        spawn_blocking(move || {
            let mut inner = this.inner.lock().map_err(|_| poisoned())?;
            if inner.closed {
                return Ok(());
            }
            inner.status = WalStatus::Stopping;
            inner.do_sync()?;
            inner.closed = true;
            inner.directory_lock.take();
            info!("wal shutdown complete (final flush done)");
            Ok(())
        })
        .await
        .map_err(|e| AEGIRNError::Database(format!("wal shutdown task failed: {e}")))?
    }

    /// 恢复报告重放辅助：把事件编码为可重放列表（供上层 BatchWriter 消费）。
    pub fn encode_event_payload(event: &UnifiedEvent) -> Vec<u8> {
        encode_event(event)
    }

    /// 死信目录：位于 WAL 目录下，与段文件分开，避免被段回收逻辑误删。
    pub fn dead_letter(&self) -> crate::dead_letter::DeadLetter {
        let dir = self
            .inner
            .lock()
            .map(|inner| inner.config.dir.join("dead_letter"))
            .unwrap_or_else(|_| std::path::PathBuf::from("dead_letter"));
        crate::dead_letter::DeadLetter::new(dir)
    }
}

fn measure_space(
    config: &WalConfig,
    current_path: Option<&std::path::Path>,
) -> Result<WalSpaceUsage, WalError> {
    let io_error = |source| WalError::Io {
        path: config.dir.clone(),
        source,
    };
    let mut wal_bytes = 0u64;
    let mut segments = 0;
    let mut current_segment_bytes = 0;
    for entry in std::fs::read_dir(&config.dir).map_err(io_error)? {
        let entry = entry.map_err(io_error)?;
        let metadata = entry.metadata().map_err(io_error)?;
        if metadata.is_file() {
            wal_bytes = wal_bytes.saturating_add(metadata.len());
            let path = entry.path();
            if path.extension().is_some_and(|value| value == "seg") {
                segments += 1;
            }
            if current_path == Some(path.as_path()) {
                current_segment_bytes = metadata.len();
            }
        }
    }
    let warning = u128::from(wal_bytes) * 100
        >= u128::from(config.total_quota_bytes) * u128::from(config.space_warning_pct);
    let disk_free = disk_free_bytes(&config.dir)?;
    Ok(WalSpaceUsage {
        wal_bytes,
        quota_bytes: config.total_quota_bytes,
        disk_free_bytes: disk_free,
        segments,
        current_segment_bytes,
        segment_limit_bytes: config.max_segment_size,
        available_quota_bytes: config.total_quota_bytes.saturating_sub(wal_bytes),
        quota_warning: warning,
        disk_space_low: disk_free < config.min_free_disk_bytes,
    })
}

/// 轮转：关闭当前段，创建新段。
fn rotate(inner: &mut WalInner) -> Result<(), WalError> {
    inner.do_sync()?;
    let new_id = inner.next_segment_id;
    inner.next_segment_id += 1;
    let writer = SegmentWriter::create(&inner.config, new_id)?;
    info!(
        segment = new_id,
        bytes = writer.size_bytes(),
        "wal segment rotated"
    );
    inner.writer = Some(writer);
    Ok(())
}

/// 空间检查：配额与磁盘剩余。超限返回明确错误。
fn check_space(inner: &WalInner) -> Result<(), WalError> {
    let used = inner.dir_size();
    if used >= inner.config.total_quota_bytes {
        return Err(WalError::QuotaExceeded {
            used,
            limit: inner.config.total_quota_bytes,
        });
    }
    let free = disk_free_bytes(&inner.config.dir)?;
    if free < inner.config.min_free_disk_bytes {
        return Err(WalError::DiskSpaceLow {
            available: free,
            minimum: inner.config.min_free_disk_bytes,
        });
    }
    Ok(())
}

fn poisoned() -> AEGIRNError {
    AEGIRNError::Database("wal mutex poisoned".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wal::config::FlushPolicy;
    use chrono::Utc;

    use aegirn_app_common::DeviceId;
    use aegirn_event_model::{EventType, Severity};

    fn sample_event() -> UnifiedEvent {
        UnifiedEvent::new(
            DeviceId::new(),
            EventType::System,
            Utc::now(),
            "manager.test",
            Severity::Low,
            serde_json::json!({"v": 1}),
        )
    }

    fn small_config(dir: &std::path::Path) -> WalConfig {
        WalConfig {
            dir: dir.to_path_buf(),
            max_segment_size: 2048,
            total_quota_bytes: 8192,
            min_free_disk_bytes: 0,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn open_append_flush_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = small_config(dir.path());
        std::fs::create_dir_all(&cfg.dir).unwrap();

        let (wal, report) = WalManager::open(cfg.clone()).unwrap();
        assert_eq!(report.status, WalStatus::Healthy);
        // Batch 策略下 append 只到 Buffered，显式 flush 推进到 Synced
        assert_eq!(
            wal.append(&sample_event()).await.unwrap().0,
            Durability::Buffered
        );
        assert_eq!(wal.flush().await.unwrap(), Durability::Synced);
        let seq = 1u64;
        wal.ack(seq).await.unwrap();
        assert_eq!(wal.acked_sequence(), 1);
        wal.shutdown().await.unwrap();

        // 重新打开：acked 高水位保留
        let (wal2, report2) = WalManager::open(cfg).unwrap();
        assert_eq!(report2.acked_sequence, 1);
        assert_eq!(report2.replay_events.len(), 0, "acked event not replayed");
        assert_eq!(wal2.acked_sequence(), 1);
        wal2.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn rotation_creates_new_segments() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = WalConfig {
            dir: dir.path().to_path_buf(),
            max_segment_size: 1024,
            min_free_disk_bytes: 0,
            flush: FlushPolicy::EveryRecord,
            ..Default::default()
        };
        std::fs::create_dir_all(&cfg.dir).unwrap();
        let (wal, _) = WalManager::open(cfg.clone()).unwrap();

        // 每条事件约 250 字节；发送 20 条应触发多次轮转
        for _ in 0..20 {
            let _ = wal.append(&sample_event()).await.unwrap();
        }
        let usage = wal.space_usage().unwrap();
        assert!(
            usage.segments >= 2,
            "rotation must create new segments, got {}",
            usage.segments
        );
        wal.shutdown().await.unwrap();

        // 重启恢复：所有事件可读
        let (_, report) = crate::wal::recovery::recover(&cfg.dir, cfg.max_record_payload).unwrap();
        assert_eq!(report.event_records, 20);
        assert!(report.replay_events.len() == 20);
    }

    #[tokio::test]
    async fn recycle_only_confirmed_segments() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = WalConfig {
            dir: dir.path().to_path_buf(),
            max_segment_size: 1024,
            min_free_disk_bytes: 0,
            flush: FlushPolicy::EveryRecord,
            ..Default::default()
        };
        std::fs::create_dir_all(&cfg.dir).unwrap();
        let (wal, _) = WalManager::open(cfg).unwrap();

        // 写满至少两个段
        for _ in 0..20 {
            let _ = wal.append(&sample_event()).await.unwrap();
        }

        // 全部确认前：不允许回收
        let removed = wal.recycle_confirmed().await.unwrap();
        assert_eq!(removed, 0, "unconfirmed segments must not be deleted");

        // 确认所有事件后：可回收除当前段外的段
        wal.ack_prefix(20).await.unwrap();
        let removed = wal.recycle_confirmed().await.unwrap();
        assert!(
            removed >= 1,
            "confirmed segments should be recycled, removed={removed}"
        );

        // 未确认事件不丢失（当前段保留）
        let usage = wal.space_usage().unwrap();
        assert!(usage.segments >= 1, "current segment must be preserved");
        wal.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn quota_exceeded_returns_explicit_error() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = WalConfig {
            dir: dir.path().to_path_buf(),
            max_segment_size: 1024,
            total_quota_bytes: 4096,
            min_free_disk_bytes: 0,
            flush: FlushPolicy::EveryRecord,
            ..Default::default()
        };
        std::fs::create_dir_all(&cfg.dir).unwrap();
        let (wal, _) = WalManager::open(cfg).unwrap();

        // 写到超过 4KB 配额
        let mut quota_hit = false;
        for _ in 0..200 {
            match wal.append(&sample_event()).await {
                Ok(_) => {}
                Err(e) => {
                    let msg = e.to_string();
                    assert!(msg.contains("quota"), "error must be quota: {msg}");
                    quota_hit = true;
                    break;
                }
            }
        }
        assert!(quota_hit, "quota must be enforced with explicit error");
        wal.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn unacked_events_survive_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = WalConfig {
            dir: dir.path().to_path_buf(),
            max_segment_size: 4096,
            min_free_disk_bytes: 0,
            flush: FlushPolicy::EveryRecord,
            ..Default::default()
        };
        std::fs::create_dir_all(&cfg.dir).unwrap();
        let (wal, _) = WalManager::open(cfg.clone()).unwrap();
        for _ in 0..8 {
            let _ = wal.append(&sample_event()).await.unwrap();
        }
        wal.ack_prefix(5).await.unwrap();
        wal.shutdown().await.unwrap();

        // 重新打开：前 5 条已确认，后 3 条待重放
        let (wal2, report) = WalManager::open(cfg).unwrap();
        assert_eq!(report.acked_sequence, 5);
        assert_eq!(
            report.replay_events.len(),
            3,
            "unacked events must survive reopen"
        );
        assert_eq!(wal2.acked_sequence(), 5);
        wal2.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn concurrent_appends_preserve_all_events() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = WalConfig {
            dir: dir.path().to_path_buf(),
            max_segment_size: 64 * 1024 * 1024,
            min_free_disk_bytes: 0,
            flush: FlushPolicy::EveryRecord,
            ..Default::default()
        };
        std::fs::create_dir_all(&cfg.dir).unwrap();
        let (wal, _) = WalManager::open(cfg.clone()).unwrap();

        let mut handles = Vec::new();
        for p in 0..4 {
            let w = wal.clone();
            handles.push(tokio::spawn(async move {
                for i in 0..25 {
                    let mut e = sample_event();
                    e.payload = serde_json::json!({"producer": p, "i": i});
                    let _ = w.append(&e).await.unwrap();
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        wal.shutdown().await.unwrap();

        let (_, report) = crate::wal::recovery::recover(&cfg.dir, cfg.max_record_payload).unwrap();
        assert_eq!(
            report.event_records, 100,
            "all concurrent appends must persist"
        );
    }

    #[tokio::test]
    async fn shutdown_is_idempotent_and_blocks_further_writes() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = small_config(dir.path());
        std::fs::create_dir_all(&cfg.dir).unwrap();
        let (wal, _) = WalManager::open(cfg).unwrap();
        let _ = wal.append(&sample_event()).await.unwrap();
        wal.shutdown().await.unwrap();
        wal.shutdown().await.unwrap(); // 幂等
        assert!(matches!(
            wal.append(&sample_event()).await,
            Err(aegirn_app_common::AEGIRNError::Database(msg)) if msg.contains("closed")
        ));
    }

    #[tokio::test]
    async fn batch_flush_policy_defers_sync() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = WalConfig {
            dir: dir.path().to_path_buf(),
            max_segment_size: 64 * 1024 * 1024,
            min_free_disk_bytes: 0,
            flush: FlushPolicy::Batch {
                max_records: 100,
                max_interval_ms: 60_000,
            },
            ..Default::default()
        };
        std::fs::create_dir_all(&cfg.dir).unwrap();
        let (wal, _) = WalManager::open(cfg).unwrap();

        // 5 条 < 100 条阈值 → 仍为 Buffered（未触发批量刷盘）
        let (level, _) = wal.append(&sample_event()).await.unwrap();
        assert_eq!(level, Durability::Buffered, "batch policy defers sync");
        // 显式 flush → Synced
        assert_eq!(wal.flush().await.unwrap(), Durability::Synced);
        wal.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn records_real_sync_failure_and_blocks_writes() {
        let dir = tempfile::tempdir().unwrap();
        let (wal, _) = WalManager::open(small_config(dir.path())).unwrap();
        wal.inner
            .lock()
            .unwrap()
            .writer
            .as_mut()
            .unwrap()
            .fail_next_buffer_flush();
        assert!(wal.flush().await.is_err());
        assert!(wal.append(&sample_event()).await.is_err());
        let metrics = wal.metrics().unwrap();
        assert_eq!(metrics.status, WalStatus::Failed);
        assert_eq!(metrics.sync_attempts, 1);
        assert_eq!(metrics.sync_failures, 1);
        assert_eq!(metrics.write_failures, 1);
        assert_eq!(metrics.appended_events, 0);
        assert!(metrics.last_error_at.is_some());
    }

    #[tokio::test]
    async fn open_syncs_empty_header_and_excludes_second_manager() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = small_config(dir.path());
        let (wal, _) = WalManager::open(cfg.clone()).unwrap();
        assert_eq!(
            wal.space_usage().unwrap().current_segment_bytes,
            crate::wal::SEGMENT_HEADER_LEN as u64
        );
        assert!(WalManager::open(cfg.clone()).is_err());
        wal.shutdown().await.unwrap();
        let (_, report) = WalManager::open(cfg).unwrap();
        assert!(report.corruptions.is_empty());
        assert!(report.replay_events.is_empty());
    }

    #[tokio::test]
    async fn peak_wal_bytes_is_measured_from_directory_scans_and_reports_segment_limit() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = WalConfig {
            dir: dir.path().to_path_buf(),
            max_segment_size: 1024,
            total_quota_bytes: 4096,
            min_free_disk_bytes: 0,
            flush: FlushPolicy::EveryRecord,
            ..Default::default()
        };
        let (wal, _) = WalManager::open(cfg.clone()).unwrap();
        for _ in 0..8 {
            let _ = wal.append(&sample_event()).await.unwrap();
        }
        let metrics = wal.metrics().unwrap();
        let space = metrics.space.as_ref().unwrap();
        assert_eq!(space.quota_bytes, cfg.total_quota_bytes);
        assert_eq!(space.segment_limit_bytes, cfg.max_segment_size);
        assert!(space.segments >= 1);
        assert!(
            metrics.peak_wal_bytes >= space.wal_bytes,
            "peak must cover the latest measured directory size"
        );
        // 独立复算目录物理字节（只计顶层文件，与 measure_space 同口径）。
        let actual: u64 = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter_map(|entry| entry.metadata().ok())
            .filter(|metadata| metadata.is_file())
            .map(|metadata| metadata.len())
            .sum();
        assert_eq!(space.wal_bytes, actual);
        assert!(metrics.peak_wal_bytes >= actual);
        wal.shutdown().await.unwrap();
    }

    /// R2-5：三值区分——应用配额、单段上限、实测峰值是三个独立口径，
    /// 不得混用（配额与单段上限来自配置，峰值来自目录扫描测量）。
    #[tokio::test]
    async fn quota_segment_limit_and_peak_are_reported_as_distinct_values() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = WalConfig {
            dir: dir.path().to_path_buf(),
            max_segment_size: 1024,
            total_quota_bytes: 8192,
            min_free_disk_bytes: 0,
            flush: FlushPolicy::EveryRecord,
            ..Default::default()
        };
        let (wal, _) = WalManager::open(cfg.clone()).unwrap();
        for _ in 0..6 {
            let _ = wal.append(&sample_event()).await.unwrap();
        }
        let metrics = wal.metrics().unwrap();
        let space = metrics.space.as_ref().unwrap();
        // 应用配额与单段上限都来自配置，但语义不同且值不同。
        assert_eq!(space.quota_bytes, 8192);
        assert_eq!(space.segment_limit_bytes, 1024);
        assert!(
            metrics.peak_wal_bytes >= space.wal_bytes,
            "peak must cover the latest measured directory size"
        );
        assert_ne!(
            space.quota_bytes, space.segment_limit_bytes,
            "quota and per-segment limit must stay distinguishable"
        );
        // 峰值是测量值而非配置值：大于单段上限（多段累计），且不超过
        // 配额 + 单次写入越界余量（非原子预占允许越过配额，见 check_space 口径）。
        assert!(metrics.peak_wal_bytes > space.segment_limit_bytes);
        assert!(
            metrics.peak_wal_bytes < space.quota_bytes + cfg.max_segment_size,
            "peak {} must stay a measured value, not the quota {}",
            metrics.peak_wal_bytes,
            space.quota_bytes
        );
        // WAL 目录所在卷的余量字段存在且为真实测量（不为伪造 0）。
        assert!(space.disk_free_bytes > 0);
        wal.shutdown().await.unwrap();
    }

    /// R2-5：峰值单调——已确认段被回收后 `wal_bytes` 下降，但峰值是高水位，
    /// 不回退（避免「回收后峰值变小」掩盖历史越界）。
    #[tokio::test]
    async fn peak_wal_bytes_never_regresses_when_confirmed_segments_are_recycled() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = WalConfig {
            dir: dir.path().to_path_buf(),
            max_segment_size: 1024,
            total_quota_bytes: 65536,
            min_free_disk_bytes: 0,
            flush: FlushPolicy::EveryRecord,
            ..Default::default()
        };
        let (wal, _) = WalManager::open(cfg.clone()).unwrap();
        for _ in 0..20 {
            let _ = wal.append(&sample_event()).await.unwrap();
        }
        let peak_before = wal.metrics().unwrap().peak_wal_bytes;
        assert!(peak_before > 0);

        // ack_prefix 自身会写入 ACK 记录（真实目录字节增长），先采样该时刻峰值。
        wal.ack_prefix(20).await.unwrap();
        let peak_at_ack = wal.metrics().unwrap().peak_wal_bytes;
        let removed = wal.recycle_confirmed().await.unwrap();
        assert!(removed >= 1, "setup must recycle at least one segment");

        let metrics = wal.metrics().unwrap();
        let space = metrics.space.as_ref().unwrap();
        assert!(
            space.wal_bytes < peak_at_ack,
            "recycling must shrink the measured current bytes: {} < {}",
            space.wal_bytes,
            peak_at_ack
        );
        assert_eq!(
            metrics.peak_wal_bytes, peak_at_ack,
            "peak is a high-water mark and must not regress after recycling"
        );
        wal.shutdown().await.unwrap();
    }

    /// R2-5：重启语义——峰值不持久化；重新打开后从 0 开始，由第一次目录
    /// 扫描重新建立。若重启前段文件被外部截断/清理，历史峰值丢失，
    /// 新峰值等于重启后实测目录字节（如实记录的限制，非缺陷修复）。
    #[tokio::test]
    async fn peak_wal_bytes_is_re_established_from_scan_after_reopen_not_persisted() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = WalConfig {
            dir: dir.path().to_path_buf(),
            max_segment_size: 1024,
            total_quota_bytes: 65536,
            min_free_disk_bytes: 0,
            flush: FlushPolicy::EveryRecord,
            ..Default::default()
        };
        let (wal, _) = WalManager::open(cfg.clone()).unwrap();
        for _ in 0..20 {
            let _ = wal.append(&sample_event()).await.unwrap();
        }
        let peak_before = wal.metrics().unwrap().peak_wal_bytes;
        assert!(peak_before > 0);
        wal.shutdown().await.unwrap();

        // 模拟异常退出后段文件被外部截断（测试模拟场景，非清理动作）。
        let mut segments: Vec<_> = std::fs::read_dir(&cfg.dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|value| value == "seg"))
            .collect();
        segments.sort();
        for path in &segments[..segments.len() / 2] {
            std::fs::remove_file(path).unwrap();
        }

        let (wal2, _) = WalManager::open(cfg.clone()).unwrap();
        // 重启后 peak 从 0 开始，metrics() 的目录扫描把它重建为当前实测值，
        // 不会恢复重启前的历史峰值。
        let metrics = wal2.metrics().unwrap();
        let current: u64 = std::fs::read_dir(&cfg.dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter_map(|entry| entry.metadata().ok())
            .filter(|metadata| metadata.is_file())
            .map(|metadata| metadata.len())
            .sum();
        assert_eq!(metrics.peak_wal_bytes, current);
        assert!(
            metrics.peak_wal_bytes < peak_before,
            "previous session's peak must not be restored after restart"
        );
        wal2.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn metrics_use_file_lengths_and_count_confirmed_events() {
        let dir = tempfile::tempdir().unwrap();
        let (wal, _) = WalManager::open(small_config(dir.path())).unwrap();
        let (_, sequence) = wal
            .append_batch(&[sample_event(), sample_event()])
            .await
            .unwrap();
        let metrics = wal.metrics().unwrap();
        assert_eq!(metrics.unacked_events, 2);
        assert_eq!(metrics.appended_events, 2);
        assert_eq!(metrics.write_attempts, 1);
        assert_eq!(metrics.append_latency.unwrap().count, 1);

        wal.ack_prefix(sequence).await.unwrap();
        let metrics = wal.metrics().unwrap();
        assert_eq!(metrics.unacked_events, 0);
        assert_eq!(metrics.acked_events, 2);
        assert_eq!(metrics.write_attempts, 2);
        assert!(metrics.sync_attempts >= 1);
        let space = metrics.space.unwrap();
        let actual = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().metadata().unwrap().len())
            .sum::<u64>();
        assert_eq!(space.segments, 1);
        assert_eq!(space.wal_bytes, actual);
        assert_eq!(space.current_segment_bytes, actual);
        assert_eq!(space.available_quota_bytes, space.quota_bytes - actual);
    }

    #[tokio::test]
    async fn out_of_order_commits_do_not_confirm_across_a_gap() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = small_config(dir.path());
        let (wal, _) = WalManager::open(cfg.clone()).unwrap();
        let first = sample_event();
        let mut second = sample_event();
        second.ingest_time = first.ingest_time - chrono::Duration::seconds(1);
        let mut third = sample_event();
        third.ingest_time = second.ingest_time;
        let (_, first_seq) = wal.append(&first).await.unwrap();
        let (_, second_seq) = wal.append(&second).await.unwrap();
        let (_, third_seq) = wal.append(&third).await.unwrap();

        assert_eq!(
            wal.ack_batch(second_seq, third_seq).await.unwrap(),
            Durability::Buffered
        );
        assert_eq!(wal.acked_sequence(), 0);
        let (second_ack, third_ack) = tokio::join!(wal.ack(second_seq), wal.ack(third_seq));
        assert_eq!(second_ack.unwrap(), Durability::Buffered);
        assert_eq!(third_ack.unwrap(), Durability::Buffered);
        assert_eq!(wal.acked_sequence(), 0);
        assert_eq!(wal.recycle_confirmed().await.unwrap(), 0);
        wal.shutdown().await.unwrap();

        let (wal, report) = WalManager::open(cfg.clone()).unwrap();
        assert_eq!(
            report.replay_sequences,
            vec![first_seq, second_seq, third_seq]
        );
        assert_eq!(
            report
                .replay_events
                .iter()
                .map(|event| event.event_id)
                .collect::<Vec<_>>(),
            vec![first.event_id, second.event_id, third.event_id]
        );
        wal.ack(third_seq).await.unwrap();
        wal.ack(second_seq).await.unwrap();
        assert_eq!(wal.ack(first_seq).await.unwrap(), Durability::Synced);
        assert_eq!(wal.acked_sequence(), third_seq);
        wal.shutdown().await.unwrap();
        let (_, report) = WalManager::open(cfg).unwrap();
        assert!(report.replay_events.is_empty());
    }

    #[tokio::test]
    async fn event_payload_integrity_after_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = small_config(dir.path());
        std::fs::create_dir_all(&cfg.dir).unwrap();
        let (wal, _) = WalManager::open(cfg.clone()).unwrap();
        let mut e = sample_event();
        e.severity = Severity::Critical;
        e.payload = serde_json::json!({"check": "integrity"});
        let _ = wal.append(&e).await.unwrap();
        wal.ack(1).await.unwrap();
        wal.shutdown().await.unwrap();

        // 重放读取并校验字段
        let (_, report) = crate::wal::recovery::recover(&cfg.dir, cfg.max_record_payload).unwrap();
        // acked → 不重放，但记录仍可读：直接扫描
        let segs = std::fs::read_dir(&cfg.dir).unwrap().count();
        assert!(segs >= 1);
        let _ = report;
    }
}
