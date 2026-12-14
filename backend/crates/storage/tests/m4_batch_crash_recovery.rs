//! M4-F 测试四：批量持久化链路的 WAL 崩溃恢复。
//!
//! 验证目标（对应任务书的 WAL 约束）：
//! 1. `stage` 之后崩溃（未 commit、未 ack）→ 重启后**全部重放**，序号连续无缺口；
//! 2. 已 ack 的连续前缀**不重放**，其后的批次照常重放；
//! 3. Ack 不得越过已 stage 的区间（`ack_prefix` 对未知序号必须报错）；
//! 4. 恢复后新的 stage 从全局最大序号继续，不复用已被重放的序号。
//!
//! "崩溃"用 `drop` 模拟：不调用 `shutdown()`，不执行任何优雅收尾，
//! 由操作系统关闭句柄。刷盘策略为 `EveryRecord`，因此已 append 的记录必须可恢复。
//!
//! MySQL 侧的幂等（重启后重复写入不产生重复行）由
//! `wal_sink::tests::full_chain_mysql_commit_then_ack_then_replay_idempotent` 覆盖，
//! 该用例需要 `AEGIRN_DATABASE_URL`，此处不重复。

use std::sync::Arc;

use chrono::Utc;
use aegirn_app_common::DeviceId;
use aegirn_event_model::{BatchEventSink, EventType, Severity, UnifiedEvent};
use aegirn_storage::wal::config::{FlushPolicy, WalConfig};
use aegirn_storage::wal::manager::WalManager;
use aegirn_storage::wal::recovery::RecoveryReport;
use aegirn_storage::wal::wal_sink::WalOnlyBatchSink;

fn wal_config(dir: &std::path::Path) -> WalConfig {
    WalConfig {
        dir: dir.to_path_buf(),
        max_segment_size: 16 * 1024,
        min_free_disk_bytes: 0,
        flush: FlushPolicy::EveryRecord,
        ..Default::default()
    }
}

fn event(marker: u64) -> UnifiedEvent {
    let mut event = UnifiedEvent::new(
        DeviceId::new(),
        EventType::File,
        Utc::now(),
        "m4.crash",
        Severity::Info,
        serde_json::json!({ "marker": marker }),
    );
    event.dedup_key = Some(format!("crash:{marker}"));
    event
}

fn batch(start: u64, len: u64) -> Vec<UnifiedEvent> {
    (start..start + len).map(event).collect()
}

fn open(cfg: &WalConfig) -> (Arc<WalManager>, RecoveryReport) {
    let (manager, report) = WalManager::open(cfg.clone()).expect("wal open");
    (Arc::new(manager), report)
}

fn markers(events: &[UnifiedEvent]) -> Vec<u64> {
    events
        .iter()
        .map(|event| {
            event.payload["marker"]
                .as_u64()
                .expect("marker must be present")
        })
        .collect()
}

/// 场景一：三个批次 stage 后直接崩溃，重启后 15 条事件全部重放、序号连续。
#[tokio::test]
async fn staged_batches_survive_an_abrupt_stop_with_contiguous_sequences() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = wal_config(dir.path());

    let (wal, report) = open(&cfg);
    assert!(report.replay_events.is_empty());
    let sink = WalOnlyBatchSink::new(wal.clone());

    let sizes = [5u64, 7, 3];
    let mut staged = Vec::new();
    let mut next = 0u64;
    for size in sizes {
        let events = batch(next, size);
        staged.push(sink.stage(&events).await.expect("stage batch"));
        next += size;
    }
    // 相邻批次首尾相接：不存在"批量 append 造成序号跳跃"。
    for pair in staged.windows(2) {
        assert_eq!(pair[1].first_sequence, pair[0].last_sequence + 1);
    }
    assert_eq!(wal.acked_sequence(), 0, "wal-only sink never acks");

    // 崩溃：不 shutdown、不 flush，直接丢弃全部句柄。
    drop(sink);
    drop(wal);

    let (wal, report) = open(&cfg);
    assert_eq!(report.acked_sequence, 0, "nothing was confirmed");
    assert_eq!(report.replay_events.len(), 15, "every staged event replays");
    assert_eq!(report.replay_sequences.len(), 15);
    assert!(
        report.truncations.is_empty(),
        "clean crash must not truncate: {:?}",
        report.truncations
    );
    // 全局序号单调 +1：批量写入没有留下缺口。
    for pair in report.replay_sequences.windows(2) {
        assert_eq!(pair[1], pair[0] + 1, "sequence gap after recovery");
    }
    // 重放顺序与 stage 顺序一致（同一 lane 的顺序语义不被批量化打乱）。
    let replayed: Vec<u64> = markers(&report.replay_events);
    assert_eq!(replayed, (0..15).collect::<Vec<_>>());

    wal.shutdown().await.unwrap();
}

/// 场景二：前缀已 ack 的批次不重放，其后的批次重放。
#[tokio::test]
async fn acknowledged_prefix_is_not_replayed_but_later_batches_are() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = wal_config(dir.path());

    let (wal, _) = open(&cfg);
    let sink = WalOnlyBatchSink::new(wal.clone());

    // 第一批：stage 后立刻 ack（等价于"MySQL 已提交、确认已落盘"）。
    let first = batch(0, 4);
    let staged_first = sink.stage(&first).await.unwrap();
    wal.ack_prefix(staged_first.last_sequence).await.unwrap();
    assert_eq!(wal.acked_sequence(), staged_first.last_sequence);

    // 第二批：stage 后崩溃，未 commit。
    let second = batch(4, 6);
    let staged_second = sink.stage(&second).await.unwrap();

    drop(sink);
    drop(wal);

    let (wal, report) = open(&cfg);
    assert_eq!(report.acked_sequence, staged_first.last_sequence);
    assert_eq!(report.replay_events.len(), 6, "only the uncommitted batch");
    assert_eq!(
        markers(&report.replay_events),
        (4..10).collect::<Vec<_>>(),
        "replay must resume exactly after the confirmed prefix"
    );
    assert_eq!(
        report.replay_sequences.first().copied(),
        Some(staged_second.first_sequence)
    );

    // 恢复后继续 stage：新的批次从全局最大序号之后继续，绝不复用已重放序号。
    let sink = WalOnlyBatchSink::new(wal.clone());
    let third = sink.stage(&batch(10, 2)).await.unwrap();
    assert_eq!(third.first_sequence, staged_second.last_sequence + 1);

    wal.shutdown().await.unwrap();
}

/// 场景三：Ack 不得越过未 stage 的序号（否则确认前缀会掩盖丢事件）。
#[tokio::test]
async fn ack_beyond_the_staged_range_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = wal_config(dir.path());

    let (wal, _) = open(&cfg);
    let sink = WalOnlyBatchSink::new(wal.clone());
    let staged = sink.stage(&batch(0, 3)).await.unwrap();

    // 越过批次末尾：没有对应记录，必须报错且不推进确认前缀。
    let error = wal
        .ack_prefix(staged.last_sequence + 10)
        .await
        .expect_err("ack past the staged range must fail");
    assert!(
        error.to_string().contains("unknown WAL event sequence"),
        "unexpected error: {error}"
    );
    assert_eq!(wal.acked_sequence(), 0, "failed ack must not advance prefix");

    // 范围内确认仍然可用。
    wal.ack_prefix(staged.last_sequence).await.unwrap();
    assert_eq!(wal.acked_sequence(), staged.last_sequence);

    wal.shutdown().await.unwrap();
}

/// 场景四：跨多次崩溃，序号只增不减，重放内容不重叠。
#[tokio::test]
async fn repeated_crashes_never_reuse_sequences_or_lose_events() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = wal_config(dir.path());

    let mut expected = Vec::new();
    let mut offset = 0u64;
    for round in 0..3 {
        let (wal, report) = open(&cfg);
        // 每次重启都重放上一轮未确认的事件，且与已记录的集合完全一致。
        let replayed = markers(&report.replay_events);
        assert_eq!(
            replayed, expected,
            "round {round}: replay must match the unconfirmed set exactly"
        );

        let sink = WalOnlyBatchSink::new(wal.clone());
        let events = batch(offset, 4);
        let staged = sink.stage(&events).await.unwrap();
        if round == 0 {
            // 第一轮确认一部分，制造"已确认 + 未确认"混合状态。
            wal.ack_prefix(staged.first_sequence).await.unwrap();
            expected.extend([1u64, 2, 3]);
        } else {
            expected.extend(offset..offset + 4);
        }
        offset += 4;

        drop(sink);
        drop(wal);
    }

    let (wal, report) = open(&cfg);
    assert_eq!(markers(&report.replay_events), expected);
    assert_eq!(report.replay_events.len(), expected.len());
    assert_eq!(
        report.replay_sequences.len(),
        expected.len(),
        "one sequence per unconfirmed event"
    );
    wal.shutdown().await.unwrap();
}
