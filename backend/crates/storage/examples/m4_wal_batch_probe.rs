//! M4-A 审计取证程序：量化「每事件一次 WAL append + 每事件一次 MySQL 事务」的代价。
//!
//! 现状（M2/M3 已验收链路）：`WalSink` 逐条 `append`，`BatchSink` 逐条 `write_batch(1)`。
//! 本程序只测 WAL 侧（不连数据库），在**隔离的临时目录**内分别测量：
//!   1. 逐条 append（`FlushPolicy::EveryRecord`，与生产配置一致）；
//!   2. 500 条一批 append。
//!
//! 运行：`cargo run -p aegirn-storage --example m4_wal_batch_probe`
//!
//! 测试产物：临时目录由 `tempfile` 创建，退出时自动删除；不触碰 `var/wal` 与业务数据。

use std::time::Instant;

use chrono::Utc;
use aegirn_app_common::{DeviceId, AEGIRNResult};
use aegirn_event_model::{EventType, Severity, UnifiedEvent};
use aegirn_storage::wal::{FlushPolicy, WalConfig, WalManager};

fn event(seq: u64) -> UnifiedEvent {
    let mut event = UnifiedEvent::new(
        DeviceId::new(),
        EventType::File,
        Utc::now(),
        "probe.file",
        Severity::Info,
        serde_json::json!({ "seq": seq, "path": "C:\\Windows\\System32\\probe.tmp" }),
    );
    event.dedup_key = Some(format!("probe:{seq}"));
    event
}

fn config(dir: std::path::PathBuf) -> WalConfig {
    WalConfig {
        dir,
        min_free_disk_bytes: 0,
        flush: FlushPolicy::EveryRecord,
        ..Default::default()
    }
}

#[tokio::main]
async fn main() -> AEGIRNResult<()> {
    const TOTAL: u64 = 4_000;
    const BATCH: usize = 500;

    // 1) 逐条 append
    let dir = tempfile::tempdir().expect("tempdir");
    let (wal, _) = WalManager::open(config(dir.path().to_path_buf()))?;
    let started = Instant::now();
    let mut last_seq = 0;
    for seq in 0..TOTAL {
        let (_, assigned) = wal.append(&event(seq)).await?;
        last_seq = assigned;
    }
    let per_event = started.elapsed();
    let metrics = wal.metrics().unwrap();
    println!("per-event append (EveryRecord)");
    println!(
        "  events={TOTAL} elapsed_ms={} throughput={:.0} ev/s last_seq={last_seq} appended={} syncs={}",
        per_event.as_millis(),
        TOTAL as f64 / per_event.as_secs_f64(),
        metrics.appended_events,
        metrics.sync_attempts
    );
    wal.shutdown().await?;
    drop(dir);

    // 2) 分批 append
    let dir = tempfile::tempdir().expect("tempdir");
    let (wal, _) = WalManager::open(config(dir.path().to_path_buf()))?;
    let batch: Vec<UnifiedEvent> = (0..BATCH as u64).map(event).collect();
    let started = Instant::now();
    let mut batches = 0u64;
    for _ in 0..(TOTAL / BATCH as u64) {
        wal.append_batch(&batch).await?;
        batches += 1;
    }
    let batched = started.elapsed();
    let metrics = wal.metrics().unwrap();
    println!("\nbatched append (EveryRecord, batch={BATCH})");
    println!(
        "  events={TOTAL} batches={batches} elapsed_ms={} throughput={:.0} ev/s appended={} syncs={}",
        batched.as_millis(),
        TOTAL as f64 / batched.as_secs_f64(),
        metrics.appended_events,
        metrics.sync_attempts
    );
    wal.shutdown().await?;
    drop(dir);

    println!(
        "\nspeedup = {:.1}x  (per-event {:.0} ms vs batched {:.0} ms)",
        per_event.as_secs_f64() / batched.as_secs_f64().max(f64::EPSILON),
        per_event.as_secs_f64() * 1000.0,
        batched.as_secs_f64() * 1000.0
    );
    Ok(())
}
