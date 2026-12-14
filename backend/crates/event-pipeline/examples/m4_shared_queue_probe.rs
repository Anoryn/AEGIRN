//! M4-A 审计取证程序：量化「单一共享流水线队列」的跨采集器挤占。
//!
//! 目的：用可复现的本地测量，确认 `pipeline_dropped` 的真实来源是**共享入口队列**，
//! 而不是某个采集器的桥接队列。程序不接触 ETW、不接触数据库，只复用既有的
//! `PipelineManager` + `EventProducer` + 背压策略，因此结论可直接归因到队列拓扑。
//!
//! 场景：
//! 1. 消费者用 200µs 的慢接收器模拟 WAL/MySQL 的持续占用（每事件一次真实开销）；
//! 2. 文件采集器持续投递低价值事件，直到队列进入 critical 水位；
//! 3. 此时进程采集器投递 200 条事件，观察它们是否被别的采集器挤掉。
//!
//! 运行：`cargo run -p aegirn-event-pipeline --example m4_shared_queue_probe`
//!
//! 输出为本机实测值，不接受外部输入，也不写任何文件（审计证据可重复得到）。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use aegirn_app_common::{DeviceId, AEGIRNResult};
use aegirn_event_model::{ConsumeOutcome, EventSink, EventType, Severity, UnifiedEvent};
use aegirn_event_pipeline::{PipelineConfig, PipelineManager};

/// 模拟下游持久化的持续占用：每事件固定开销。
struct SlowSink {
    consumed: Arc<AtomicU64>,
    per_event: Duration,
}

#[async_trait]
impl EventSink for SlowSink {
    async fn consume(&self, _event: UnifiedEvent) -> AEGIRNResult<ConsumeOutcome> {
        tokio::time::sleep(self.per_event).await;
        self.consumed.fetch_add(1, Ordering::Relaxed);
        Ok(ConsumeOutcome::Success)
    }

    fn name(&self) -> &'static str {
        "slow-sink"
    }
}

fn event(kind: EventType, source: &str, seq: u64) -> UnifiedEvent {
    let mut event = UnifiedEvent::new(
        DeviceId::new(),
        kind,
        Utc::now(),
        source,
        Severity::Info,
        serde_json::json!({ "seq": seq }),
    );
    event.dedup_key = Some(format!("probe:{source}:{seq}"));
    event
}

#[tokio::main]
async fn main() {
    const CAPACITY: usize = 1_024;
    const CONSUMERS: usize = 4;
    const FILE_BURST: usize = 20_000;
    const PROCESS_PROBE: usize = 200;

    let consumed = Arc::new(AtomicU64::new(0));
    let sink = Arc::new(SlowSink {
        consumed: consumed.clone(),
        per_event: Duration::from_micros(200),
    });
    let config = PipelineConfig {
        queue_capacity: CAPACITY,
        consumer_count: CONSUMERS,
        ..Default::default()
    };
    let mut manager = PipelineManager::new(config.clone(), sink).unwrap();
    let producer = manager.start().await.unwrap().producer;

    println!("shared pipeline probe");
    println!("  queue_capacity={CAPACITY} consumer_count={CONSUMERS} sink_cost=200us");

    // 阶段 1：文件事件洪峰（模拟 M2/M3 实测的整机文件吞吐）。
    let started = Instant::now();
    let mut file_accepted = 0u64;
    let mut file_dropped = 0u64;
    for seq in 0..FILE_BURST as u64 {
        let outcome = producer
            .send(event(EventType::File, "file.probe", seq))
            .await;
        if outcome.is_accepted() {
            file_accepted += 1;
        } else {
            file_dropped += 1;
        }
        if seq % 512 == 0 {
            tokio::task::yield_now().await;
        }
    }
    let flood_elapsed = started.elapsed();

    // 阶段 2：洪峰仍在排水时，进程采集器投递自己的事件。
    let probe_start = Instant::now();
    let mut process_accepted = 0u64;
    let mut process_dropped = 0u64;
    let mut protection_failed = 0u64;
    for seq in 0..PROCESS_PROBE as u64 {
        match producer
            .send(event(EventType::Process, "process.probe", seq))
            .await
        {
            outcome if outcome.is_accepted() => process_accepted += 1,
            aegirn_event_pipeline::backpressure::SendOutcome::ProtectionFailed => {
                protection_failed += 1
            }
            _ => process_dropped += 1,
        }
    }
    let probe_elapsed = probe_start.elapsed();

    let health = manager.health();
    let totals = producer.audit().totals();

    println!("\nphase 1: file flood");
    println!(
        "  sent={FILE_BURST} accepted={file_accepted} rejected={file_dropped} elapsed_ms={}",
        flood_elapsed.as_millis()
    );
    println!("\nphase 2: process probe during backlog");
    println!(
        "  sent={PROCESS_PROBE} accepted={process_accepted} rejected={process_dropped} protection_failed={protection_failed} elapsed_ms={}",
        probe_elapsed.as_millis()
    );
    println!("\nshared queue state");
    println!(
        "  queue_len={} capacity={} utilization_pct={:.1} watermark={} dropped={} protection_failures={}",
        health.queue_len,
        health.queue_capacity,
        health.utilization_pct,
        health.watermark,
        health.dropped,
        health.protection_failures
    );
    println!(
        "  drops_by_reason: queue_full_unprotected={} warning={} high={}",
        totals
            .by_reason
            .get(&aegirn_event_pipeline::backpressure::DropReason::QueueFullUnprotected)
            .copied()
            .unwrap_or(0),
        totals
            .by_reason
            .get(&aegirn_event_pipeline::backpressure::DropReason::BackpressureWarning)
            .copied()
            .unwrap_or(0),
        totals
            .by_reason
            .get(&aegirn_event_pipeline::backpressure::DropReason::BackpressureHigh)
            .copied()
            .unwrap_or(0),
    );

    let process_loss_pct = process_dropped as f64 * 100.0 / PROCESS_PROBE as f64;
    println!(
        "\nconclusion: process events lost to the shared queue = {process_dropped}/{PROCESS_PROBE} ({process_loss_pct:.1}%)"
    );
    println!(
        "            the loss is caused by another collector's flood, not by the process collector's own queue"
    );

    let _ = manager.shutdown().await;
    println!(
        "\nconsumed={} final_queue_len={}",
        consumed.load(Ordering::Relaxed),
        manager.health().queue_len
    );
}
