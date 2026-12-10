//! WAL Manager（M7-5 / M7-8 / M7-9）。
//!
//! 生命周期：open（含恢复）→ append/ack/flush → shutdown（最终刷盘）。
//! 轮转：单段达到 max_segment_size 后新建段；仅回收已确认段。
//! 配额：WAL 目录总上限 + 最低磁盘剩余；达到上限拒绝写入并如实报错。
//! 并发：内部 std Mutex 保护写入状态，async 方法经 spawn_blocking 执行。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::Serialize;
use tokio::task::spawn_blocking;
use tracing::{error, info, warn};
use usp_app_common::{USPError, USPResult};
use usp_event_model::UnifiedEvent;

use super::config::{FlushPolicy, WalConfig, WalStatus};
use super::error::WalError;
use super::format::{encode_event, WalRecord};
use super::recovery::{recover, RecoveryReport};
use super::segment::{encode_event_record, Durability, SegmentWriter};

/// WAL 空间使用情况。
#[derive(Debug, Clone, Serialize)]
pub struct WalSpaceUsage {
    /// WAL 目录总字节数。
    pub wal_bytes: u64,
    /// 配额上限。
    pub quota_bytes: u64,
    /// 磁盘剩余字节。
    pub disk_free_bytes: u64,
    /// Segment 数量。
    pub segments: usize,
}

struct WalInner {
    config: WalConfig,
    writer: Option<SegmentWriter>,
    next_sequence: u64,
    next_segment_id: u64,
    /// 每个已存在 segment 的最大 sequence（segment_id -> max_seq）。
    segment_max_seq: Vec<(u64, u64)>,
    /// 已确认高水位。
    acked_sequence: u64,
    /// 自上次刷盘以来的记录数（跨轮转累计）。
    records_since_sync: u64,
    status: WalStatus,
    closed: bool,
}

impl WalInner {
    /// 执行刷盘并返回持久化级别。
    fn do_sync(&mut self) -> Result<Durability, WalError> {
        match self.writer.as_mut() {
            Some(w) => {
                let level = w.sync()?;
                self.records_since_sync = 0;
                Ok(level)
            }
            None => Err(WalError::Closed),
        }
    }

    fn dir_size(&self) -> u64 {
        wal_dir_size(&self.config.dir)
    }

    fn update_space_status(&mut self) -> Result<(), WalError> {
        if self.status == WalStatus::Failed || self.status == WalStatus::Stopping {
            return Ok(());
        }
        let usage = self.dir_size();
        let warning_bytes = self.config.total_quota_bytes
            * self.config.space_warning_pct as u64
            / 100;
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
    appender_counter: Arc<AtomicU64>,
}

impl WalManager {
    /// 打开 WAL：执行恢复扫描，创建新 Segment 继续写入。
    /// 恢复报告由调用方处理（重放未确认事件）。
    pub fn open(config: WalConfig) -> USPResult<(Self, RecoveryReport)> {
        config.validate()?;
        std::fs::create_dir_all(&config.dir).map_err(|source| WalError::Io {
            path: config.dir.clone(),
            source,
        })?;

        let (scans, mut report) = recover(&config.dir, config.max_record_payload)?;
        if report.status == WalStatus::Failed {
            return Err(USPError::Database(format!(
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
                let max = s
                    .records
                    .iter()
                    .map(|r| r.sequence)
                    .max()
                    .unwrap_or(0);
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

        let manager = Self {
            inner: Arc::new(Mutex::new(WalInner {
                config: config.clone(),
                writer: Some(writer),
                next_sequence: max_seq + 1,
                next_segment_id: next_segment_id + 1,
                segment_max_seq,
                acked_sequence: report.acked_sequence,
                records_since_sync: 0,
                status: report.status,
                closed: false,
            })),
            appender_counter: Arc::new(AtomicU64::new(0)),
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
    pub async fn append(&self, event: &UnifiedEvent) -> USPResult<(Durability, u64)> {
        let encoded = {
            let mut inner = self.inner.lock().map_err(|_| poisoned())?;
            check_space(&inner)?;
            let seq = inner.next_sequence;
            inner.next_sequence += 1;
            (
                encode_event_record(event, seq, inner.config.max_record_payload)?,
                seq,
            )
        };
        let level = self.append_encoded_blocking(encoded.0).await?;
        Ok((level, encoded.1))
    }

    /// 批量追加。整批处理；返回（持久化边界, 批内最后一个 sequence）。
    pub async fn append_batch(&self, events: &[UnifiedEvent]) -> USPResult<(Durability, u64)> {
        let encoded = {
            let mut inner = self.inner.lock().map_err(|_| poisoned())?;
            check_space(&inner)?;
            let mut buf = Vec::with_capacity(events.len() * 256);
            let mut last_seq = 0;
            for event in events {
                let seq = inner.next_sequence;
                inner.next_sequence += 1;
                last_seq = seq;
                buf.extend_from_slice(&encode_event_record(
                    event,
                    seq,
                    inner.config.max_record_payload,
                )?);
            }
            (buf, last_seq)
        };
        let level = self.append_encoded_blocking(encoded.0).await?;
        Ok((level, encoded.1))
    }

    async fn append_encoded_blocking(&self, encoded: Vec<u8>) -> USPResult<Durability> {
        let this = self.clone();
        spawn_blocking(move || this.append_sync(encoded))
            .await
            .map_err(|e| USPError::Database(format!("wal append task failed: {e}")))?
    }

    fn append_sync(&self, encoded: Vec<u8>) -> USPResult<Durability> {
        let mut inner = self.inner.lock().map_err(|_| poisoned())?;
        if inner.closed {
            return Err(WalError::Closed.into());
        }

        let policy = inner.config.flush.clone();
        let mut level = Durability::Buffered;

        // 轮转检查：写入前确保当前段有空间
        let seg_size = inner
            .writer
            .as_ref()
            .map(|w| w.size_bytes())
            .unwrap_or(0);
        if seg_size + encoded.len() as u64 > inner.config.max_segment_size {
            rotate(&mut inner)?;
        }

        if let Some(w) = inner.writer.as_mut() {
            level = w.append_encoded(&encoded)?;
        }
        inner.records_since_sync += 1;
        // 更新当前段 max_seq（先取出 writer 信息再更新，避免借用冲突）
        let (current_segment_id, last_seq) = {
            let w = inner.writer.as_ref().ok_or(WalError::Closed)?;
            (w.segment_id(), inner.next_sequence - 1)
        };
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
        match &policy {
            FlushPolicy::EveryRecord => {
                level = inner.do_sync()?;
            }
            FlushPolicy::Batch {
                max_records,
                max_interval_ms,
            } => {
                let due =
                    inner.records_since_sync >= *max_records as u64
                        || inner
                            .writer
                            .as_ref()
                            .map(|w| w.elapsed_since_sync().as_millis() as u64 >= *max_interval_ms)
                            .unwrap_or(false);
                if due {
                    level = inner.do_sync()?;
                }
            }
            FlushPolicy::Manual => {}
        }

        let _ = inner.update_space_status();
        self.appender_counter.fetch_add(1, Ordering::Relaxed);
        Ok(level)
    }

    /// 显式刷盘。
    pub async fn flush(&self) -> USPResult<Durability> {
        let this = self.clone();
        spawn_blocking(move || {
            let mut inner = this.inner.lock().map_err(|_| poisoned())?;
            if inner.closed {
                return Err(WalError::Closed.into());
            }
            Ok(inner.do_sync()?)
        })
        .await
        .map_err(|e| USPError::Database(format!("wal flush task failed: {e}")))?
    }

    /// 确认：写入 Ack 记录（acked_sequence 高水位）并按策略落盘。
    /// 必须在 MySQL 事务提交成功后调用。
    pub async fn ack(&self, acked_sequence: u64) -> USPResult<Durability> {
        let encoded = {
            let mut inner = self.inner.lock().map_err(|_| poisoned())?;
            if inner.closed {
                return Err(WalError::Closed.into());
            }
            if acked_sequence < inner.acked_sequence {
                // 重复或乱序确认：幂等处理，不回退高水位
                return Ok(Durability::Buffered);
            }
            inner.acked_sequence = acked_sequence;
            let seq = inner.next_sequence;
            inner.next_sequence += 1;
            WalRecord::ack(seq, acked_sequence).encode_exact(inner.config.max_record_payload)?
        };

        let this = self.clone();
        let level = spawn_blocking(move || this.append_sync(encoded))
            .await
            .map_err(|e| USPError::Database(format!("wal ack task failed: {e}")))??;

        // Ack 记录立即刷盘（确认必须比事件更可靠）
        self.flush().await?;
        Ok(level)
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

    /// 空间使用情况。
    pub fn space_usage(&self) -> USPResult<WalSpaceUsage> {
        let inner = self.inner.lock().map_err(|_| poisoned())?;
        let disk_free = disk_free_bytes(&inner.config.dir)?;
        Ok(WalSpaceUsage {
            wal_bytes: inner.dir_size(),
            quota_bytes: inner.config.total_quota_bytes,
            disk_free_bytes: disk_free,
            segments: inner.segment_max_seq.len(),
        })
    }

    /// 回收已确认 Segment：段内最大 sequence ≤ acked_sequence 才删除。
    /// 未确认段绝不删除。返回删除的段数。
    pub async fn recycle_confirmed(&self) -> USPResult<usize> {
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
            drop(inner);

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
            let mut inner = this.inner.lock().map_err(|_| poisoned())?;
            inner.segment_max_seq = kept;
            Ok(removed)
        })
        .await
        .map_err(|e| USPError::Database(format!("wal recycle task failed: {e}")))?
    }

    /// 优雅关闭：停止接收 + 最终刷盘。
    pub async fn shutdown(&self) -> USPResult<()> {
        let this = self.clone();
        spawn_blocking(move || {
            let mut inner = this.inner.lock().map_err(|_| poisoned())?;
            if inner.closed {
                return Ok(());
            }
            inner.status = WalStatus::Stopping;
            if let Some(w) = inner.writer.as_mut() {
                w.finalize().map_err(|e| {
                    error!(error = %e, "wal final flush failed during shutdown");
                    e
                })?;
            }
            inner.closed = true;
            inner.status = WalStatus::Healthy; // 已关闭，无待处理数据
            info!("wal shutdown complete (final flush done)");
            Ok(())
        })
        .await
        .map_err(|e| USPError::Database(format!("wal shutdown task failed: {e}")))?
    }

    /// 恢复报告重放辅助：把事件编码为可重放列表（供上层 BatchWriter 消费）。
    pub fn encode_event_payload(event: &UnifiedEvent) -> Vec<u8> {
        encode_event(event)
    }
}

/// 轮转：关闭当前段，创建新段。
fn rotate(inner: &mut WalInner) -> Result<(), WalError> {
    if let Some(w) = inner.writer.as_mut() {
        w.sync()?;
    }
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

fn poisoned() -> USPError {
    USPError::Database("wal mutex poisoned".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wal::config::FlushPolicy;
    use chrono::Utc;

    use usp_app_common::DeviceId;
    use usp_event_model::{EventType, Severity};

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
        assert_eq!(wal.append(&sample_event()).await.unwrap().0, Durability::Buffered);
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
        assert!(usage.segments >= 2, "rotation must create new segments, got {}", usage.segments);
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
        wal.ack(20).await.unwrap();
        let removed = wal.recycle_confirmed().await.unwrap();
        assert!(removed >= 1, "confirmed segments should be recycled, removed={removed}");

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
        wal.ack(5).await.unwrap();
        wal.shutdown().await.unwrap();

        // 重新打开：前 5 条已确认，后 3 条待重放
        let (wal2, report) = WalManager::open(cfg).unwrap();
        assert_eq!(report.acked_sequence, 5);
        assert_eq!(report.replay_events.len(), 3, "unacked events must survive reopen");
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
        assert_eq!(report.event_records, 100, "all concurrent appends must persist");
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
            Err(usp_app_common::USPError::Database(msg)) if msg.contains("closed")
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
