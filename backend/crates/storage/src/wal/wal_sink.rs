//! WAL 与事件流水线集成（M7-9 / M7-10）。
//!
//! 事件处理链：WalSink（先落 WAL）→ BatchSink（MySQL 提交）→ wal.ack(真实 sequence)。
//! 协议保证：MySQL 事务提交成功后才写 Ack 记录；提交失败/断开时不确认，
//! 事件保留在 WAL，重启后重放（数据库级幂等，由 M5 INSERT IGNORE 保证）。
//!
//! Each commit confirms its own sequence. WalManager advances only the committed prefix.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use serde::Serialize;
use tracing::{error, info};
use usp_app_common::metrics::{LatencyHistogram, LatencySnapshot};
use usp_app_common::{USPError, USPResult};
use usp_event_model::{ConsumeOutcome, EventSink, UnifiedEvent};

use crate::batch_writer::BatchWriter;
use crate::database::Database;
use crate::wal::manager::WalManager;
use crate::wal::recovery::RecoveryReport;

/// 事件处理链中的 WAL 环节：先落 WAL，再交给下游（BatchSink）。
pub struct WalSink {
    wal: Arc<WalManager>,
    /// Most recently published append sequence for diagnostics.
    last_seq: Arc<AtomicU64>,
    next: Option<Arc<BatchSink>>,
}

impl WalSink {
    pub fn new(wal: Arc<WalManager>) -> Self {
        Self {
            wal,
            last_seq: Arc::new(AtomicU64::new(0)),
            next: None,
        }
    }

    pub fn with_next(wal: Arc<WalManager>, last_seq: Arc<AtomicU64>, next: Arc<BatchSink>) -> Self {
        Self {
            wal,
            last_seq,
            next: Some(next),
        }
    }

    pub fn wal(&self) -> Arc<WalManager> {
        self.wal.clone()
    }

    pub fn last_seq_handle(&self) -> Arc<AtomicU64> {
        self.last_seq.clone()
    }
}

#[async_trait]
impl EventSink for WalSink {
    async fn consume(&self, event: UnifiedEvent) -> USPResult<ConsumeOutcome> {
        self.consume_received(event, Instant::now()).await
    }

    async fn consume_received(
        &self,
        event: UnifiedEvent,
        received_at: Instant,
    ) -> USPResult<ConsumeOutcome> {
        // 1. WAL 持久化（按策略刷盘）；失败时如实返回错误，不得当作成功
        let (_, seq) = self
            .wal
            .append(&event)
            .await
            .map_err(|e| USPError::Database(format!("wal append failed: {e}")))?;
        self.last_seq.store(seq, Ordering::Relaxed);

        // 2. 交给下游（BatchSink → MySQL）
        if let Some(next) = &self.next {
            return next.commit_received(event, seq, received_at).await;
        }
        Ok(ConsumeOutcome::Success)
    }

    fn name(&self) -> &'static str {
        "wal-sink"
    }
}

/// MySQL writer that confirms the sequence supplied with the committed event.
pub struct BatchSink {
    db: Arc<Database>,
    writer: Arc<BatchWriter>,
    wal: Arc<WalManager>,
    event_replay: AtomicU64,
    event_replay_failed: AtomicU64,
    processing_latency: LatencyHistogram,
}

#[derive(Debug, Clone, Serialize)]
pub struct PersistenceMetrics {
    pub event_replay: u64,
    pub event_replay_failed: u64,
    pub event_processing_latency: Option<LatencySnapshot>,
}

impl BatchSink {
    pub fn new(db: Arc<Database>, writer: Arc<BatchWriter>, wal: Arc<WalManager>) -> Self {
        Self {
            db,
            writer,
            wal,
            event_replay: AtomicU64::new(0),
            event_replay_failed: AtomicU64::new(0),
            processing_latency: LatencyHistogram::default(),
        }
    }

    pub fn confirmed(&self) -> u64 {
        self.wal.acked_sequence()
    }

    pub async fn commit(&self, event: UnifiedEvent, sequence: u64) -> USPResult<ConsumeOutcome> {
        self.commit_received(event, sequence, Instant::now()).await
    }

    async fn commit_received(
        &self,
        event: UnifiedEvent,
        sequence: u64,
        received_at: Instant,
    ) -> USPResult<ConsumeOutcome> {
        let result = self.writer.write_batch(&self.db, &[event]).await?;
        self.processing_latency.record(received_at.elapsed());
        if let Err(e) = self.wal.ack(sequence).await {
            error!(error = %e, "wal ack failed after mysql commit; replay will dedupe");
        }

        info!(
            inserted = result.inserted,
            duplicates = result.duplicates,
            "batch sink committed"
        );
        Ok(ConsumeOutcome::Success)
    }

    pub fn metrics(&self) -> PersistenceMetrics {
        PersistenceMetrics {
            event_replay: self.event_replay.load(Ordering::Relaxed),
            event_replay_failed: self.event_replay_failed.load(Ordering::Relaxed),
            event_processing_latency: self.processing_latency.snapshot(),
        }
    }

    /// Replay in WAL order before opening live ingestion. Commit each batch before its Ack.
    pub async fn replay(&self, report: &RecoveryReport) -> USPResult<()> {
        if report.replay_events.len() != report.replay_sequences.len() {
            return Err(USPError::InvalidInput(
                "incomplete WAL replay sequence".into(),
            ));
        }
        let confirmed = self.wal.acked_sequence();
        let offset = report
            .replay_sequences
            .partition_point(|sequence| *sequence <= confirmed);
        let batches = report.replay_events[offset..].chunks(self.writer.batch_size());
        let sequences = report.replay_sequences[offset..].chunks(self.writer.batch_size());
        for (events, sequences) in batches.zip(sequences) {
            let result = async {
                self.writer.write_batch(&self.db, events).await?;
                self.wal.ack_prefix(sequences[sequences.len() - 1]).await?;
                Ok(())
            }
            .await;
            if result.is_err() {
                self.event_replay_failed
                    .fetch_add(events.len() as u64, Ordering::Relaxed);
                return result;
            }
            self.event_replay
                .fetch_add(events.len() as u64, Ordering::Relaxed);
        }
        self.wal.complete_recovery()
    }
}

/// 构建标准事件处理链：WAL → MySQL 批量写入 → WAL 确认。
/// 返回 (sink, last_seq 句柄)。
pub fn build_pipeline_sink(
    db: Arc<Database>,
    writer: Arc<BatchWriter>,
    wal: Arc<WalManager>,
) -> (Arc<dyn EventSink>, Arc<AtomicU64>) {
    let last_seq = Arc::new(AtomicU64::new(0));
    let batch = Arc::new(BatchSink::new(db, writer, wal.clone()));
    let sink = Arc::new(WalSink::with_next(wal, last_seq.clone(), batch));
    (sink, last_seq)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::batch_writer::BatchWriterConfig;
    use crate::wal::config::{FlushPolicy, WalConfig};
    use chrono::Utc;
    use usp_app_common::DeviceId;
    use usp_event_model::{EventType, Severity};

    fn sample_event(i: u64) -> UnifiedEvent {
        UnifiedEvent::new(
            DeviceId::new(),
            EventType::System,
            Utc::now(),
            "pipe.test",
            Severity::Low,
            serde_json::json!({"i": i}),
        )
    }

    fn wal_config(dir: &std::path::Path) -> WalConfig {
        WalConfig {
            dir: dir.to_path_buf(),
            max_segment_size: 4096,
            min_free_disk_bytes: 0,
            flush: FlushPolicy::EveryRecord,
            ..Default::default()
        }
    }

    fn open(cfg: &WalConfig) -> (Arc<WalManager>, crate::wal::recovery::RecoveryReport) {
        let (m, r) = WalManager::open(cfg.clone()).unwrap();
        (Arc::new(m), r)
    }

    #[tokio::test]
    async fn wal_sink_persists_without_db() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = wal_config(dir.path());
        let (wal, _) = open(&cfg);
        let sink = WalSink::new(wal.clone());

        for i in 0..3 {
            sink.consume(sample_event(i)).await.unwrap();
        }
        assert_eq!(wal.acked_sequence(), 0, "no downstream commit → no ack");
        wal.shutdown().await.unwrap();

        // 重启：3 条未确认事件待重放
        let (wal2, report) = open(&cfg);
        assert_eq!(
            report.replay_events.len(),
            3,
            "no db commit → no ack → replay"
        );
        wal2.shutdown().await.unwrap();
    }

    /// 数据库集成测试：WAL → MySQL → ack → 重启无重放；重复重放幂等。
    /// 未设置 USP_DATABASE_URL 时跳过。
    #[tokio::test]
    async fn full_chain_mysql_commit_then_ack_then_replay_idempotent() {
        let Ok(url) = std::env::var("USP_DATABASE_URL") else {
            eprintln!("SKIP: USP_DATABASE_URL not set");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let cfg = wal_config(dir.path());
        let db = Arc::new(crate::test_support::connect(&url, 5).await);
        let (wal, _) = open(&cfg);
        let writer = Arc::new(BatchWriter::new(BatchWriterConfig::default()).unwrap());
        let (sink, last_seq) = build_pipeline_sink(db.clone(), writer, wal.clone());

        // 第一轮：3 条事件 → WAL → MySQL → ack（真实 sequence）
        let round1: Vec<UnifiedEvent> = (0..3).map(sample_event).collect();
        for e in &round1 {
            sink.consume(e.clone()).await.unwrap();
        }
        // Ack 记录本身消耗 sequence，因此确认高水位 = 最后一条事件的真实 sequence
        assert_eq!(
            wal.acked_sequence(),
            last_seq.load(Ordering::Relaxed),
            "acked after mysql commit"
        );
        let expected_acked = wal.acked_sequence();
        wal.shutdown().await.unwrap();
        db.close().await;

        // 第二轮（模拟重启）：确认高水位保留，无重放
        let db2 = Arc::new(crate::test_support::connect(&url, 5).await);
        let (wal2, report) = open(&cfg);
        assert_eq!(report.acked_sequence, expected_acked);
        assert_eq!(report.replay_events.len(), 0, "acked events not replayed");

        // 模拟"MySQL 已提交但 WAL 确认丢失"的崩溃窗口：
        // 相同 event_id 再次写入 → INSERT IGNORE 幂等去重，不产生重复业务记录
        let writer2 = Arc::new(BatchWriter::new(BatchWriterConfig::default()).unwrap());
        let result = writer2.write_batch(&db2, &round1).await.unwrap();
        assert_eq!(
            result.inserted, 0,
            "replay must not duplicate business rows"
        );
        assert_eq!(result.duplicates, 3);

        wal2.shutdown().await.unwrap();
        db2.close().await;
    }

    /// 数据库不可用：WalSink 单独使用时事件保留 WAL、无确认。
    #[tokio::test]
    async fn recovery_replay_counts_real_commits_and_live_end_to_end() {
        let Ok(url) = std::env::var("USP_DATABASE_URL") else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let cfg = wal_config(dir.path());
        let (wal, _) = open(&cfg);
        wal.append_batch(&[sample_event(0), sample_event(1)])
            .await
            .unwrap();
        wal.shutdown().await.unwrap();
        let (wal, report) = open(&cfg);
        let db = Arc::new(crate::test_support::connect(&url, 2).await);
        let writer = Arc::new(BatchWriter::new(BatchWriterConfig::default()).unwrap());
        let batch = Arc::new(BatchSink::new(db.clone(), writer.clone(), wal.clone()));
        batch.replay(&report).await.unwrap();
        assert_eq!(batch.metrics().event_replay, 2);
        assert_eq!(batch.metrics().event_replay_failed, 0);
        batch.replay(&report).await.unwrap();
        assert_eq!(batch.metrics().event_replay, 2);
        assert_eq!(wal.metrics().unwrap().unacked_events, 0);
        assert_eq!(writer.metrics().event_persisted, 2);
        assert!(batch.metrics().event_processing_latency.is_none());

        let sink = WalSink::with_next(wal.clone(), Arc::new(AtomicU64::new(0)), batch.clone());
        sink.consume(sample_event(2)).await.unwrap();
        assert_eq!(batch.metrics().event_processing_latency.unwrap().count, 1);
        assert_eq!(writer.metrics().event_persisted, 3);
        wal.shutdown().await.unwrap();
        db.close().await;
    }

    #[tokio::test]
    async fn db_unavailable_keeps_events_in_wal() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = wal_config(dir.path());
        let (wal, _) = open(&cfg);
        let sink = WalSink::new(wal.clone());

        for i in 0..2 {
            sink.consume(sample_event(i)).await.unwrap();
        }
        assert_eq!(wal.acked_sequence(), 0, "no db commit → no ack");
        assert_eq!(wal.status(), crate::wal::config::WalStatus::Healthy);
        wal.shutdown().await.unwrap();

        let (_, report) = open(&cfg);
        assert_eq!(report.replay_events.len(), 2, "events preserved for replay");
    }
}
