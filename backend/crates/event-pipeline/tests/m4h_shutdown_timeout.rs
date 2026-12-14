//! M4-H-F 回归测试：调度器 shutdown 超时后必须取消后台任务。
//!
//! 缺陷 D1（由 M4-H-B/M4-H-C 审计独立发现）：
//! 修复前 `PersistenceHandle::shutdown` 把 `JoinHandle` 按所有权交给
//! `tokio::time::timeout`，超时丢弃句柄时 Tokio 的语义是 **detach**，
//! 调度任务继续持有 lane 接收端与在途批次；与此同时 `running` 被置为
//! false，导致“监控显示已关闭、后台仍在写入”的状态不一致。
//!
//! 本测试用一个在 `commit` 中可阻塞的 sink 稳定制造该路径：
//! 1) 投递事件使调度任务进入被阻塞的 commit；
//! 2) 用很短的 `shutdown_timeout_ms` 调用 shutdown，断言返回超时错误；
//! 3) 释放 sink 阻塞后，断言任务已被 abort —— 不会完成被阻塞的那次 commit
//!    （`completed_commits` 保持为 0），从而证明不存在“关闭后仍在写”的残留任务。

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use tokio::sync::Notify;
use aegirn_app_common::{DeviceId, AEGIRNResult};
use aegirn_event_model::{
    BatchEventSink, BatchPersistOutcome, EventType, Severity, StagedBatch, UnifiedEvent,
};
use aegirn_event_pipeline::backpressure::BackpressureConfig;
use aegirn_event_pipeline::{
    CollectorLane, EventPreprocessor, IsolatedPipeline, IsolationConfig, LaneConfig,
    SchedulerConfig,
};

/// commit 可阻塞的 sink：进入 commit 时通知测试，随后等待 gate。
struct BlockingSink {
    entered: Arc<Notify>,
    gate: Arc<Notify>,
    completed_commits: Arc<AtomicU64>,
    /// 进程存活标记：commit 被 abort 时不会走到末尾自增。
    finished: Arc<AtomicBool>,
}

#[async_trait]
impl BatchEventSink for BlockingSink {
    async fn stage(&self, events: &[UnifiedEvent]) -> AEGIRNResult<StagedBatch> {
        Ok(StagedBatch {
            first_sequence: 1,
            last_sequence: events.len() as u64,
            events: events.len(),
        })
    }

    async fn commit(
        &self,
        staged: &StagedBatch,
        _events: &[UnifiedEvent],
    ) -> AEGIRNResult<BatchPersistOutcome> {
        self.entered.notify_waiters();
        // 等待测试放行；若任务被 abort，此 future 被取消，下面代码不会执行。
        self.gate.notified().await;
        self.completed_commits.fetch_add(1, Ordering::SeqCst);
        self.finished.store(true, Ordering::SeqCst);
        Ok(BatchPersistOutcome {
            persisted: staged.events as u64,
            ..Default::default()
        })
    }

    fn name(&self) -> &'static str {
        "m4h-blocking-sink"
    }
}

struct PassThrough;

#[async_trait]
impl EventPreprocessor for PassThrough {
    async fn prepare(&self, event: UnifiedEvent) -> AEGIRNResult<Option<UnifiedEvent>> {
        Ok(Some(event))
    }
    fn name(&self) -> &'static str {
        "pass-through"
    }
}

fn short_timeout_config() -> IsolationConfig {
    IsolationConfig {
        process: LaneConfig {
            capacity: 64,
            weight: 1,
        },
        file: LaneConfig {
            capacity: 64,
            weight: 1,
        },
        network: LaneConfig {
            capacity: 64,
            weight: 1,
        },
        dns: LaneConfig {
            capacity: 64,
            weight: 1,
        },
        scheduler: SchedulerConfig {
            batch_size: 8,
            max_wait_ms: 10,
            quantum: 4,
            retry_backoff_ms: 10,
            max_retry_backoff_ms: 20,
            shutdown_timeout_ms: 150,
        },
        // M4 调度语义测试：关闭检测，保持批次/序号断言与既有口径一致。
        detection: aegirn_event_pipeline::isolation::DetectionConfig {
            enabled: false,
            ..Default::default()
        },
        behavior: Default::default(),
    }
}

fn event(seq: u64) -> UnifiedEvent {
    UnifiedEvent::new(
        DeviceId::new(),
        EventType::Process,
        Utc::now(),
        "m4h-f",
        Severity::Info,
        serde_json::json!({"seq": seq}),
    )
}

/// 等调度任务真正进入 commit，避免测试时序抖动。
async fn wait_for_commit_entry(entered: &Arc<Notify>, timeout: Duration) -> bool {
    tokio::time::timeout(timeout, entered.notified())
        .await
        .is_ok()
}

#[tokio::test]
async fn shutdown_timeout_aborts_blocked_scheduler_task() {
    let entered = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());
    let completed = Arc::new(AtomicU64::new(0));
    let finished = Arc::new(AtomicBool::new(false));

    let sink = Arc::new(BlockingSink {
        entered: entered.clone(),
        gate: gate.clone(),
        completed_commits: completed.clone(),
        finished: finished.clone(),
    });

    let mut pipeline = IsolatedPipeline::with_backpressure(
        short_timeout_config(),
        BackpressureConfig::default(),
        Arc::new(PassThrough),
        sink,
    )
    .expect("pipeline must build");
    pipeline.start().expect("scheduler must start");
    assert!(pipeline.is_running());

    // 投递事件：调度任务取走后会进入 commit 并在 gate 上阻塞。
    let producer = pipeline.producer(CollectorLane::Process);
    assert!(
        producer.send(event(1)).await.is_accepted(),
        "event must enqueue"
    );

    assert!(
        wait_for_commit_entry(&entered, Duration::from_secs(3)).await,
        "scheduler must enter the blocked commit"
    );

    // shutdown 应在 150ms 后超时并返回错误；修复前任务仍 detached 继续运行。
    let result = pipeline.shutdown().await;
    assert!(result.is_err(), "shutdown on a blocked sink must time out");
    assert!(
        !pipeline.is_running(),
        "pipeline must report stopped after shutdown"
    );

    // 放行 gate：若任务已被 abort，被取消的 commit 不会继续执行。
    gate.notify_waiters();
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert_eq!(
        completed.load(Ordering::SeqCst),
        0,
        "aborted scheduler must not complete the blocked commit after shutdown timeout"
    );
    assert!(
        !finished.load(Ordering::SeqCst),
        "no post-shutdown write may occur once the scheduler is aborted"
    );
}
