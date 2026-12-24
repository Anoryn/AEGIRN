//! WAL 与事件流水线集成（M7-9 / M7-10）。
//!
//! 事件处理链：WalSink（先落 WAL）→ BatchSink（SQLite 提交）→ wal.ack(真实 sequence)。
//! 协议保证：SQLite 事务提交成功后才写 Ack 记录；提交失败/断开时不确认，
//! 事件保留在 WAL，重启后重放（数据库级幂等，由 M5 INSERT IGNORE 保证）。
//! 不可重试的字段级错误不会无限阻塞：事件先写入死信目录再确认序号。
//!
//! Each commit confirms its own sequence. WalManager advances only the committed prefix.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use serde::Serialize;
use tracing::{error, info, warn};
use aegirn_app_common::metrics::{LatencyHistogram, LatencySnapshot};
use aegirn_app_common::{AEGIRNError, AEGIRNResult};
use aegirn_event_model::{
    BatchEventSink, BatchPersistOutcome, ConsumeOutcome, EventSink, StagedBatch, UnifiedEvent,
};

use crate::batch_writer::BatchWriter;
use crate::database::Database;
use crate::dead_letter::DeadLetter;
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
    async fn consume(&self, event: UnifiedEvent) -> AEGIRNResult<ConsumeOutcome> {
        self.consume_received(event, Instant::now()).await
    }

    async fn consume_received(
        &self,
        event: UnifiedEvent,
        received_at: Instant,
    ) -> AEGIRNResult<ConsumeOutcome> {
        // 1. WAL 持久化（按策略刷盘）；失败时如实返回错误，不得当作成功
        let (_, seq) = self
            .wal
            .append(&event)
            .await
            .map_err(|e| AEGIRNError::Database(format!("wal append failed: {e}")))?;
        self.last_seq.store(seq, Ordering::Relaxed);

        // 2. 交给下游（BatchSink → SQLite）
        if let Some(next) = &self.next {
            return next.commit_received(event, seq, received_at).await;
        }
        Ok(ConsumeOutcome::Success)
    }

    fn name(&self) -> &'static str {
        "wal-sink"
    }
}

/// SQLite writer that confirms the sequence supplied with the committed event.
pub struct BatchSink {
    db: Arc<Database>,
    writer: Arc<BatchWriter>,
    wal: Arc<WalManager>,
    dead_letter: DeadLetter,
    event_replay: AtomicU64,
    event_replay_failed: AtomicU64,
    event_quarantined: AtomicU64,
    processing_latency: LatencyHistogram,
}

#[derive(Debug, Clone, Serialize)]
pub struct PersistenceMetrics {
    pub event_replay: u64,
    pub event_replay_failed: u64,
    /// 因不可重试错误被隔离到死信的事件数（已确认序号，不再重放）。
    pub event_quarantined: u64,
    pub event_processing_latency: Option<LatencySnapshot>,
}

impl BatchSink {
    pub fn new(db: Arc<Database>, writer: Arc<BatchWriter>, wal: Arc<WalManager>) -> Self {
        let dead_letter = wal.dead_letter();
        Self {
            db,
            writer,
            wal,
            dead_letter,
            event_replay: AtomicU64::new(0),
            event_replay_failed: AtomicU64::new(0),
            event_quarantined: AtomicU64::new(0),
            processing_latency: LatencyHistogram::default(),
        }
    }

    pub fn confirmed(&self) -> u64 {
        self.wal.acked_sequence()
    }

    pub async fn commit(&self, event: UnifiedEvent, sequence: u64) -> AEGIRNResult<ConsumeOutcome> {
        self.commit_received(event, sequence, Instant::now()).await
    }

    async fn commit_received(
        &self,
        event: UnifiedEvent,
        sequence: u64,
        received_at: Instant,
    ) -> AEGIRNResult<ConsumeOutcome> {
        let result = match self
            .writer
            .write_batch(&self.db, std::slice::from_ref(&event))
            .await
        {
            Ok(result) => result,
            // 不可重试（字段越界、载荷非法）：隔离事件并确认序号，
            // 否则该序号会永久阻塞确认前缀，重放也会反复失败。
            Err(error) if !error.is_retryable() => {
                self.quarantine(&event, sequence, &error).await?;
                return Ok(ConsumeOutcome::Failure);
            }
            Err(error) => return Err(error),
        };
        self.processing_latency.record(received_at.elapsed());
        if let Err(e) = self.wal.ack(sequence).await {
            error!(error = %e, "wal ack failed after sqlite commit; replay will dedupe");
        }

        info!(
            inserted = result.inserted,
            duplicates = result.duplicates,
            "batch sink committed"
        );
        Ok(ConsumeOutcome::Success)
    }

    /// 把不可写入的事件落盘到死信并确认其序号。
    ///
    /// 死信写入失败时返回错误且**不确认**，让事件保留在 WAL 中，避免静默丢数据。
    async fn quarantine(
        &self,
        event: &UnifiedEvent,
        sequence: u64,
        error: &AEGIRNError,
    ) -> AEGIRNResult<()> {
        let path =
            self.dead_letter
                .append(event, Some(sequence), error.code(), &error.to_string())?;
        self.event_quarantined.fetch_add(1, Ordering::Relaxed);
        warn!(
            event_id = %event.event_id,
            sequence,
            code = error.code(),
            path = %path.display(),
            "event quarantined to dead letter and confirmed"
        );
        if let Err(ack_error) = self.wal.ack(sequence).await {
            error!(error = %ack_error, "wal ack failed after quarantine");
        }
        Ok(())
    }

    pub fn metrics(&self) -> PersistenceMetrics {
        PersistenceMetrics {
            event_replay: self.event_replay.load(Ordering::Relaxed),
            event_replay_failed: self.event_replay_failed.load(Ordering::Relaxed),
            event_quarantined: self.event_quarantined.load(Ordering::Relaxed),
            event_processing_latency: self.processing_latency.snapshot(),
        }
    }

    /// Replay in WAL order before opening live ingestion. Commit each batch before its Ack.
    pub async fn replay(&self, report: &RecoveryReport) -> AEGIRNResult<()> {
        if report.replay_events.len() != report.replay_sequences.len() {
            return Err(AEGIRNError::InvalidInput(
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
            let last_sequence = sequences[sequences.len() - 1];
            match self.writer.write_batch(&self.db, events).await {
                Ok(_) => {
                    self.wal.ack_prefix(last_sequence).await?;
                    self.event_replay
                        .fetch_add(events.len() as u64, Ordering::Relaxed);
                }
                Err(error) if !error.is_retryable() => {
                    // 批次内含永久非法事件：逐条提交，隔离失败项后仍推进前缀，
                    // 避免同一批被无限重试。
                    let mut quarantined = 0u64;
                    for (event, sequence) in events.iter().zip(sequences.iter()) {
                        match self
                            .writer
                            .write_batch(&self.db, std::slice::from_ref(event))
                            .await
                        {
                            Ok(_) => {}
                            Err(batch_error) if !batch_error.is_retryable() => {
                                self.quarantine(event, *sequence, &batch_error).await?;
                                quarantined += 1;
                            }
                            Err(batch_error) => return Err(batch_error),
                        }
                    }
                    self.wal.ack_prefix(last_sequence).await?;
                    self.event_replay
                        .fetch_add(events.len() as u64 - quarantined, Ordering::Relaxed);
                }
                Err(error) => {
                    self.event_replay_failed
                        .fetch_add(events.len() as u64, Ordering::Relaxed);
                    return Err(error);
                }
            }
        }
        self.wal.complete_recovery()
    }
}

/// 构建标准事件处理链：WAL → SQLite 批量写入 → WAL 确认。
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

/// 批量持久化适配器的统计（M4-C）。
///
/// 只统计"落盘侧"的事实，与 `PersistenceMetrics`（单事件路径）分开，
/// 避免两条链路的计数器互相污染。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct BatchSinkMetrics {
    /// 实际写入 SQLite 的新行数。
    pub persisted: u64,
    /// 因幂等（重复 event_id）被忽略的行数。
    pub duplicates: u64,
    /// 因不可重试错误被隔离到死信的事件数。
    pub quarantined: u64,
    /// 返回 `Err` 的提交/确认次数（含可重试错误）。
    pub failures: u64,
}

#[derive(Default)]
struct BatchCounters {
    persisted: AtomicU64,
    duplicates: AtomicU64,
    quarantined: AtomicU64,
    failures: AtomicU64,
}

impl BatchCounters {
    fn record(&self, outcome: &BatchPersistOutcome) {
        self.persisted
            .fetch_add(outcome.persisted, Ordering::Relaxed);
        self.duplicates
            .fetch_add(outcome.duplicates, Ordering::Relaxed);
        self.quarantined
            .fetch_add(outcome.quarantined, Ordering::Relaxed);
    }

    fn fail(&self) {
        self.failures.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> BatchSinkMetrics {
        BatchSinkMetrics {
            persisted: self.persisted.load(Ordering::Relaxed),
            duplicates: self.duplicates.load(Ordering::Relaxed),
            quarantined: self.quarantined.load(Ordering::Relaxed),
            failures: self.failures.load(Ordering::Relaxed),
        }
    }
}

/// 一次 `append_batch` + 序号区间推算。stage 失败必须原样上抛：
/// 事件未进入 WAL 就是未持久化，任何吞错都会让调度器误以为可以提交。
async fn stage_batch(wal: &WalManager, events: &[UnifiedEvent]) -> AEGIRNResult<StagedBatch> {
    if events.is_empty() {
        return Err(AEGIRNError::InvalidInput(
            "cannot stage an empty batch".to_string(),
        ));
    }
    let (_, last_sequence) = wal.append_batch(events).await?;
    Ok(StagedBatch {
        // `append_batch` 在写锁内按序分配，因此区间必定连续。
        first_sequence: last_sequence + 1 - events.len() as u64,
        last_sequence,
        events: events.len(),
    })
}

/// `commit` 前的批次自校验：重试路径可能传入与 stage 不一致的事件切片，
/// 一旦数量不符就必须拒绝，否则 ack 会越过未写入的事件。
fn check_staged(staged: &StagedBatch, events: &[UnifiedEvent]) -> AEGIRNResult<()> {
    if events.is_empty() || staged.events != events.len() {
        return Err(AEGIRNError::InvalidInput(format!(
            "staged batch holds {} events, commit received {}",
            staged.events,
            events.len()
        )));
    }
    Ok(())
}

/// 有数据库的批量持久化适配器（M4-C）。
///
/// `stage` 只写 WAL（一次 append），`commit` 只做 SQLite 事务 + 前缀 Ack。
/// `commit` 绝不重新 append：重试路径会重复调用它，重复 append 会污染 WAL sequence。
pub struct WalBatchSink {
    wal: Arc<WalManager>,
    db: Arc<Database>,
    writer: Arc<BatchWriter>,
    dead_letter: DeadLetter,
    counters: BatchCounters,
}

impl WalBatchSink {
    pub fn new(db: Arc<Database>, writer: Arc<BatchWriter>, wal: Arc<WalManager>) -> Self {
        let dead_letter = wal.dead_letter();
        Self {
            wal,
            db,
            writer,
            dead_letter,
            counters: BatchCounters::default(),
        }
    }

    pub fn metrics(&self) -> BatchSinkMetrics {
        self.counters.snapshot()
    }

    /// 把不可写入的事件落盘到死信。这里**不**逐条确认序号：
    /// 前缀 Ack 在整批处理完后统一推进，逐条确认会掩盖后面的失败。
    async fn quarantine_event(
        &self,
        event: &UnifiedEvent,
        sequence: u64,
        error: &AEGIRNError,
    ) -> AEGIRNResult<()> {
        let path =
            self.dead_letter
                .append(event, Some(sequence), error.code(), &error.to_string())?;
        self.counters.quarantined.fetch_add(1, Ordering::Relaxed);
        warn!(
            event_id = %event.event_id,
            sequence,
            code = error.code(),
            path = %path.display(),
            "event quarantined to dead letter before batch ack"
        );
        Ok(())
    }

    /// 前缀 Ack。失败时事件已入 WAL（可重放），但事务已提交——
    /// 不能当作成功返回，否则调度器会丢掉"未确认"这一事实。
    async fn ack_batch(&self, staged: &StagedBatch) -> AEGIRNResult<()> {
        match self
            .wal
            .ack_batch(staged.first_sequence, staged.last_sequence)
            .await
        {
            Ok(_) => Ok(()),
            Err(error) => {
                self.counters.fail();
                error!(
                    code = error.code(),
                    last_sequence = staged.last_sequence,
                    "wal batch acknowledgement failed after sqlite commit; events remain replayable"
                );
                Err(error)
            }
        }
    }
}

#[async_trait]
impl BatchEventSink for WalBatchSink {
    async fn stage(&self, events: &[UnifiedEvent]) -> AEGIRNResult<StagedBatch> {
        stage_batch(&self.wal, events).await
    }

    async fn commit(
        &self,
        staged: &StagedBatch,
        events: &[UnifiedEvent],
    ) -> AEGIRNResult<BatchPersistOutcome> {
        check_staged(staged, events)?;

        let outcome = match self.writer.write_batch(&self.db, events).await {
            Ok(result) => BatchPersistOutcome {
                persisted: result.inserted,
                duplicates: result.duplicates,
                quarantined: 0,
            },
            // 不可重试：批次内含永久非法事件。逐条降级，只隔离真正写不进去的那几条，
            // 其余照常落库，最后统一推进前缀（否则该序号会永久阻塞确认前缀）。
            Err(error) if !error.is_retryable() => {
                let mut persisted = 0u64;
                let mut duplicates = 0u64;
                let mut quarantined = 0u64;
                for (index, event) in events.iter().enumerate() {
                    match self
                        .writer
                        .write_batch(&self.db, std::slice::from_ref(event))
                        .await
                    {
                        Ok(result) => {
                            persisted += result.inserted;
                            duplicates += result.duplicates;
                        }
                        Err(single) if !single.is_retryable() => {
                            let sequence = staged.first_sequence + index as u64;
                            self.quarantine_event(event, sequence, &single).await?;
                            quarantined += 1;
                        }
                        // 降级过程中遇到可重试错误：整批不确认，事件仍在 WAL。
                        Err(single) => {
                            self.counters.fail();
                            return Err(single);
                        }
                    }
                }
                BatchPersistOutcome {
                    persisted,
                    duplicates,
                    quarantined,
                }
            }
            // 可重试：存储不可用。不 ack，事件留在 WAL 等重试/重放。
            Err(error) => {
                self.counters.fail();
                return Err(error);
            }
        };

        self.ack_batch(staged).await?;
        self.counters.record(&outcome);
        info!(
            events = events.len(),
            persisted = outcome.persisted,
            duplicates = outcome.duplicates,
            quarantined = outcome.quarantined,
            first_sequence = staged.first_sequence,
            last_sequence = staged.last_sequence,
            "batch committed"
        );
        Ok(outcome)
    }

    fn take_write_lock_wait(&self) -> Option<std::time::Duration> {
        self.writer.last_write_lock_wait()
    }

    fn name(&self) -> &'static str {
        "wal-batch-sink"
    }

    async fn record_drop(
        &self,
        source: &str,
        reason: &str,
        count: u64,
        detail: &str,
    ) -> AEGIRNResult<()> {
        crate::batch_writer::record_drop(&self.db, source, reason, count, detail).await
    }
}

/// 无数据库的降级模式：只写 WAL，从不确认。
///
/// 语义与 `WalSink::new(wal)` 一致：事件留在 WAL，重启后重放。
/// 用于数据库不可用时的"先保证不丢事件"，`persisted` 恒为 0。
pub struct WalOnlyBatchSink {
    wal: Arc<WalManager>,
    counters: BatchCounters,
}

impl WalOnlyBatchSink {
    pub fn new(wal: Arc<WalManager>) -> Self {
        Self {
            wal,
            counters: BatchCounters::default(),
        }
    }

    pub fn metrics(&self) -> BatchSinkMetrics {
        self.counters.snapshot()
    }
}

#[async_trait]
impl BatchEventSink for WalOnlyBatchSink {
    async fn stage(&self, events: &[UnifiedEvent]) -> AEGIRNResult<StagedBatch> {
        stage_batch(&self.wal, events).await
    }

    async fn commit(
        &self,
        staged: &StagedBatch,
        events: &[UnifiedEvent],
    ) -> AEGIRNResult<BatchPersistOutcome> {
        check_staged(staged, events)?;
        // 不 ack：没有数据库提交，就没有可确认的事实。
        self.counters.record(&BatchPersistOutcome::default());
        Ok(BatchPersistOutcome::default())
    }

    fn name(&self) -> &'static str {
        "wal-only-batch-sink"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::batch_writer::BatchWriterConfig;
    use crate::wal::config::{FlushPolicy, WalConfig};
    use chrono::Utc;
    use aegirn_app_common::DeviceId;
    use aegirn_event_model::{EventType, Severity};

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

    /// 数据库集成测试：WAL → SQLite → ack → 重启无重放；重复重放幂等。
    #[tokio::test]
    async fn full_chain_sqlite_commit_then_ack_then_replay_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = wal_config(dir.path());
        let db = Arc::new(crate::test_support::connect_sqlite(&dir.path().join("events.db")).await);
        let (wal, _) = open(&cfg);
        let writer = Arc::new(BatchWriter::new(BatchWriterConfig::default()).unwrap());
        let (sink, last_seq) = build_pipeline_sink(db.clone(), writer, wal.clone());

        // 第一轮：3 条事件 → WAL → SQLite → ack（真实 sequence）
        let round1: Vec<UnifiedEvent> = (0..3).map(sample_event).collect();
        for e in &round1 {
            sink.consume(e.clone()).await.unwrap();
        }
        // Ack 记录本身消耗 sequence，因此确认高水位 = 最后一条事件的真实 sequence
        assert_eq!(
            wal.acked_sequence(),
            last_seq.load(Ordering::Relaxed),
            "acked after sqlite commit"
        );
        let expected_acked = wal.acked_sequence();
        wal.shutdown().await.unwrap();
        db.close().await;

        // 第二轮（模拟重启）：确认高水位保留，无重放
        let db2 = Arc::new(crate::test_support::connect_sqlite(&dir.path().join("events.db")).await);
        let (wal2, report) = open(&cfg);
        assert_eq!(report.acked_sequence, expected_acked);
        assert_eq!(report.replay_events.len(), 0, "acked events not replayed");

        // 模拟"SQLite 已提交但 WAL 确认丢失"的崩溃窗口：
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
        let dir = tempfile::tempdir().unwrap();
        let cfg = wal_config(dir.path());
        let (wal, _) = open(&cfg);
        wal.append_batch(&[sample_event(0), sample_event(1)])
            .await
            .unwrap();
        wal.shutdown().await.unwrap();
        let (wal, report) = open(&cfg);
        let db = Arc::new(crate::test_support::connect_sqlite(&dir.path().join("events.db")).await);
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

    /// 字段越界的事件无法写入 SQLite，但必须被隔离并确认，不能阻塞确认前缀。
    #[tokio::test]
    async fn poison_event_is_quarantined_and_prefix_advances() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = wal_config(dir.path());
        let (wal, _) = open(&cfg);
        let db = Arc::new(crate::test_support::connect_sqlite(&dir.path().join("events.db")).await);
        let writer = Arc::new(BatchWriter::new(BatchWriterConfig::default()).unwrap());
        let batch = Arc::new(BatchSink::new(db.clone(), writer.clone(), wal.clone()));
        let sink = WalSink::with_next(wal.clone(), Arc::new(AtomicU64::new(0)), batch.clone());

        let mut poison = sample_event(0);
        poison.source = "s".repeat(65);
        let outcome = sink.consume(poison.clone()).await.unwrap();
        assert!(
            matches!(outcome, ConsumeOutcome::Failure),
            "quarantined event must not report success: {outcome:?}"
        );

        sink.consume(sample_event(1)).await.unwrap();

        assert_eq!(batch.metrics().event_quarantined, 1);
        assert_eq!(wal.metrics().unwrap().unacked_events, 0, "prefix advanced");
        assert_eq!(
            writer.metrics().event_persisted,
            1,
            "only the valid event landed"
        );

        let dead_dir = dir.path().join("dead_letter");
        let record = std::fs::read_to_string(dead_dir.join("events.jsonl")).unwrap();
        let line: serde_json::Value = serde_json::from_str(record.trim()).unwrap();
        assert_eq!(line["event_id"], poison.event_id.to_string());
        assert_eq!(line["code"], "E_INVALID_INPUT");
        assert!(line["sequence"].as_u64().is_some());

        wal.shutdown().await.unwrap();
        db.close().await;
    }

    /// 重放遇到永久非法事件时逐条降级，隔离后仍推进前缀，不得无限重试同一批。
    #[tokio::test]
    async fn replay_quarantines_unwritable_events() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = wal_config(dir.path());
        let (wal, _) = open(&cfg);
        let mut poison = sample_event(0);
        poison.source = "s".repeat(65);
        wal.append_batch(&[poison.clone(), sample_event(1)])
            .await
            .unwrap();
        wal.shutdown().await.unwrap();

        let (wal, report) = open(&cfg);
        assert_eq!(report.replay_events.len(), 2);
        let db = Arc::new(crate::test_support::connect_sqlite(&dir.path().join("events.db")).await);
        let writer = Arc::new(BatchWriter::new(BatchWriterConfig::default()).unwrap());
        let batch = Arc::new(BatchSink::new(db.clone(), writer.clone(), wal.clone()));

        batch.replay(&report).await.unwrap();
        assert_eq!(batch.metrics().event_quarantined, 1);
        assert_eq!(batch.metrics().event_replay, 1);
        assert_eq!(wal.metrics().unwrap().unacked_events, 0);
        assert_eq!(writer.metrics().event_persisted, 1);

        // 再次重放必须是空操作，不能重复隔离或重复提交。
        batch.replay(&report).await.unwrap();
        assert_eq!(batch.metrics().event_quarantined, 1);
        assert_eq!(batch.metrics().event_replay, 1);
        let dead = std::fs::read_to_string(dir.path().join("dead_letter/events.jsonl")).unwrap();
        assert_eq!(dead.lines().count(), 1);

        wal.shutdown().await.unwrap();
        db.close().await;
    }

    /// M4-C：stage 只 append 一次，返回连续序号区间；相邻批次首尾相接。
    #[tokio::test]
    async fn batch_stage_assigns_contiguous_sequences() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = wal_config(dir.path());
        let (wal, _) = open(&cfg);
        let sink = WalOnlyBatchSink::new(wal.clone());
        assert_eq!(sink.name(), "wal-only-batch-sink");

        let first_batch: Vec<UnifiedEvent> = (0..5u64).map(sample_event).collect();
        let staged = sink.stage(&first_batch).await.unwrap();
        assert_eq!(staged.events, 5);
        assert_eq!(
            staged.last_sequence - staged.first_sequence,
            4,
            "5 consecutive events must occupy 5 sequences"
        );

        let second_batch: Vec<UnifiedEvent> = (5..8u64).map(sample_event).collect();
        let next = sink.stage(&second_batch).await.unwrap();
        assert_eq!(
            next.first_sequence,
            staged.last_sequence + 1,
            "next batch must start right after the previous one"
        );
        assert_eq!(next.events, 3);

        // 无数据库模式：从不确认，事件留给重启重放。
        assert_eq!(wal.acked_sequence(), 0);
        let outcome = sink.commit(&next, &second_batch).await.unwrap();
        assert_eq!(outcome, BatchPersistOutcome::default());
        assert_eq!(outcome.persisted, 0);
        assert_eq!(wal.acked_sequence(), 0, "wal-only sink never acks");
        assert_eq!(wal.metrics().unwrap().unacked_events, 8);

        // 空批次不可 stage（否则会推出非法序号区间）。
        assert!(sink.stage(&[]).await.is_err());

        wal.shutdown().await.unwrap();
    }

    /// M4-C：stage 不确认；commit 提交后推进前缀；重试 commit 不得再次 append。
    #[tokio::test]
    async fn wal_batch_sink_commits_then_acks_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = wal_config(dir.path());
        let db = Arc::new(crate::test_support::connect_sqlite(&dir.path().join("events.db")).await);
        let (wal, _) = open(&cfg);
        let writer = Arc::new(BatchWriter::new(BatchWriterConfig::default()).unwrap());
        let sink = WalBatchSink::new(db.clone(), writer.clone(), wal.clone());

        let events: Vec<UnifiedEvent> = (0..3u64).map(sample_event).collect();
        let staged = sink.stage(&events).await.unwrap();
        assert_eq!(wal.acked_sequence(), 0, "stage must not ack");

        let outcome = sink.commit(&staged, &events).await.unwrap();
        assert_eq!(outcome.persisted, 3);
        assert_eq!(outcome.duplicates, 0);
        assert_eq!(outcome.quarantined, 0);
        assert_eq!(
            wal.acked_sequence(),
            staged.last_sequence,
            "prefix ack advances to the last committed sequence"
        );
        let appended = wal.metrics().unwrap().appended_events;

        // 模拟重试：同一 StagedBatch + 同一批事件再提交一次。
        let retry = sink.commit(&staged, &events).await.unwrap();
        assert_eq!(retry.persisted, 0, "retry must dedupe, not re-insert");
        assert_eq!(retry.duplicates, 3);
        assert_eq!(
            wal.metrics().unwrap().appended_events,
            appended,
            "commit must never append to the WAL again"
        );
        assert_eq!(wal.acked_sequence(), staged.last_sequence);

        let metrics = sink.metrics();
        assert_eq!(metrics.persisted, 3);
        assert_eq!(metrics.duplicates, 3);
        assert_eq!(metrics.quarantined, 0);
        assert_eq!(metrics.failures, 0);

        wal.shutdown().await.unwrap();
        db.close().await;
    }

    /// M4-C：stage 4 条却用 3 条 commit 必须拒绝，且不得推进确认前缀。
    #[tokio::test]
    async fn batch_commit_rejects_mismatched_event_count() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = wal_config(dir.path());
        let (wal, _) = open(&cfg);
        let four: Vec<UnifiedEvent> = (0..4u64).map(sample_event).collect();
        let three: Vec<UnifiedEvent> = (4..7u64).map(sample_event).collect();

        let wal_only = WalOnlyBatchSink::new(wal.clone());
        let staged = wal_only.stage(&four).await.unwrap();
        assert!(wal_only.commit(&staged, &three).await.is_err());
        assert_eq!(wal.acked_sequence(), 0);

        let db = Arc::new(crate::test_support::connect_sqlite(&dir.path().join("events.db")).await);
        let writer = Arc::new(BatchWriter::new(BatchWriterConfig::default()).unwrap());
        let sink = WalBatchSink::new(db.clone(), writer, wal.clone());
        let staged = sink.stage(&four).await.unwrap();
        let appended = wal.metrics().unwrap().appended_events;
        assert!(sink.commit(&staged, &three).await.is_err());
        assert_eq!(wal.acked_sequence(), 0, "rejected batch must not ack");
        assert_eq!(
            wal.metrics().unwrap().appended_events,
            appended,
            "rejected batch must not append"
        );
        db.close().await;


        wal.shutdown().await.unwrap();
    }

    /// 先固定失败 N 次、随后委托内层 sink 的装饰器：模拟 SQLite 临时不可用后自愈。
    struct FlakyBatchSink {
        inner: Arc<WalBatchSink>,
        failures_left: AtomicU64,
    }

    impl FlakyBatchSink {
        fn new(inner: Arc<WalBatchSink>, failures: u64) -> Self {
            Self {
                inner,
                failures_left: AtomicU64::new(failures),
            }
        }
    }

    #[async_trait]
    impl BatchEventSink for FlakyBatchSink {
        async fn stage(&self, events: &[UnifiedEvent]) -> AEGIRNResult<StagedBatch> {
            self.inner.stage(events).await
        }

        async fn commit(
            &self,
            staged: &StagedBatch,
            events: &[UnifiedEvent],
        ) -> AEGIRNResult<BatchPersistOutcome> {
            if self.failures_left.load(Ordering::Relaxed) > 0 {
                self.failures_left.fetch_sub(1, Ordering::Relaxed);
                return Err(AEGIRNError::Database("sqlite unavailable (flaky)".to_string()));
            }
            self.inner.commit(staged, events).await
        }

        fn name(&self) -> &'static str {
            "flaky-batch-sink"
        }
    }

    /// 回归（Finding 1）：commit 失败超过单次尝试上限后批次仍留在 WAL；存储恢复后
    /// 无需重启即可补提交，ack 前缀推进、未确认清零，已确认段可回收。
    #[tokio::test]
    async fn recovered_commit_advances_wal_prefix_and_reclaim() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = wal_config(dir.path());
        let (wal, _) = open(&cfg);
        let db = Arc::new(crate::test_support::connect_sqlite(&dir.path().join("events.db")).await);
        let writer = Arc::new(BatchWriter::new(BatchWriterConfig::default()).unwrap());
        let inner = Arc::new(WalBatchSink::new(db.clone(), writer.clone(), wal.clone()));
        let sink = Arc::new(FlakyBatchSink::new(inner, 10));

        let events: Vec<UnifiedEvent> = (0..6u64).map(sample_event).collect();
        let staged = sink.stage(&events).await.unwrap();

        // 前 10 次 commit 失败（> MAX_COMMIT_ATTEMPTS=8）：前缀不动，事件保留在 WAL。
        for _ in 0..10 {
            assert!(sink.commit(&staged, &events).await.is_err());
        }
        assert_eq!(wal.acked_sequence(), 0, "failed commits must not advance the prefix");
        assert_eq!(wal.metrics().unwrap().unacked_events, 6);

        // 恢复后补提交：前缀推进到批次末尾。
        let outcome = sink.commit(&staged, &events).await.unwrap();
        assert_eq!(outcome.persisted, 6);
        assert_eq!(wal.acked_sequence(), staged.last_sequence);
        assert_eq!(wal.metrics().unwrap().unacked_events, 0);

        // 已确认段可回收（当前段保留；调用不报错即通过）。
        let _ = wal.recycle_confirmed().await.unwrap();

        wal.shutdown().await.unwrap();
        db.close().await;
    }
}
