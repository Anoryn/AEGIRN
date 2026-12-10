use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

/// 流水线运行时计数器（原子，供多生产者/消费者共享）。
#[derive(Debug, Default)]
pub struct PipelineState {
    pub received: AtomicU64,
    pub enqueued: AtomicU64,
    pub queue_full: AtomicU64,
    pub consumed: AtomicU64,
    pub consumer_errors: AtomicU64,
    pub consumer_restarts: AtomicU64,
    /// 当前队列长度（入队 - 出队），用于监控积压。
    pub queue_len: AtomicU64,
}

impl PipelineState {
    pub fn snapshot(&self, capacity: usize) -> PipelineHealth {
        let current_len = self.queue_len.load(Ordering::Relaxed) as usize;
        PipelineHealth {
            received: self.received.load(Ordering::Relaxed),
            enqueued: self.enqueued.load(Ordering::Relaxed),
            queue_full: self.queue_full.load(Ordering::Relaxed),
            consumed: self.consumed.load(Ordering::Relaxed),
            consumer_errors: self.consumer_errors.load(Ordering::Relaxed),
            consumer_restarts: self.consumer_restarts.load(Ordering::Relaxed),
            queue_len: current_len,
            queue_capacity: capacity,
            utilization_pct: if capacity == 0 {
                0.0
            } else {
                current_len as f64 * 100.0 / capacity as f64
            },
        }
    }
}

/// 流水线健康快照。阶段 2 M8 会在此基础上扩展更多指标。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineHealth {
    pub received: u64,
    pub enqueued: u64,
    pub queue_full: u64,
    pub consumed: u64,
    pub consumer_errors: u64,
    pub consumer_restarts: u64,
    pub queue_len: usize,
    pub queue_capacity: usize,
    pub utilization_pct: f64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering::SeqCst;
    use std::sync::Arc;

    #[test]
    fn snapshot_computes_utilization() {
        let state = Arc::new(PipelineState::default());
        state.received.store(100, SeqCst);
        state.enqueued.store(90, SeqCst);
        state.queue_len.store(25, SeqCst);
        let health = state.snapshot(100);
        assert_eq!(health.received, 100);
        assert_eq!(health.enqueued, 90);
        assert_eq!(health.utilization_pct, 25.0);
    }

    #[test]
    fn zero_capacity_is_safe() {
        let state = PipelineState::default();
        let health = state.snapshot(0);
        assert_eq!(health.utilization_pct, 0.0);
    }
}
