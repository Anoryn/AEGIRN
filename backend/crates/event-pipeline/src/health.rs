use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use aegirn_app_common::metrics::{LatencyHistogram, LatencySnapshot};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::backpressure::{BackpressureConfig, WatermarkMetrics, WatermarkState};

/// 流水线运行时计数器（原子，供多生产者/消费者共享）。
#[derive(Debug, Default)]
pub struct PipelineState {
    pub received: AtomicU64,
    pub enqueued: AtomicU64,
    pub queue_full: AtomicU64,
    pub consumed: AtomicU64,
    pub consumer_errors: AtomicU64,
    pub consumer_restarts: AtomicU64,
    pub(crate) consumers_configured: AtomicU64,
    pub(crate) consumers_alive: AtomicU64,
    pub(crate) consumers_busy: AtomicU64,
    pub(crate) consumers_backing_off: AtomicU64,
    /// 当前队列长度（入队 - 出队），用于监控积压。
    pub queue_len: AtomicU64,
    /// 累计成功出队事件数（调度器消费计数）。
    pub dequeued: AtomicU64,
    /// 进程启动以来队列深度峰值（入队时更新）。
    pub peak_depth: AtomicU64,
    /// 当前非空队列最早一批入队的 Unix 毫秒时间戳（0 = 队列为空/无样本）。
    /// 队列从空变为非空时记录，出队至空时清零；非空期间为最早在队事件年龄上界。
    pub oldest_enqueued_ms: AtomicI64,
    /// 背压丢弃的事件数（M6）。
    pub dropped: AtomicU64,
    /// 高危事件保护失败次数（M6：满载时受保护事件也无法入队）。
    pub protection_failures: AtomicU64,
    /// 带滞回的水位状态（M6）。
    pub watermark: WatermarkState,
    pub(crate) ingress_latency: LatencyHistogram,
    last_error_ms: AtomicI64,
}

impl PipelineState {
    pub(crate) fn record_error(&self) {
        self.last_error_ms
            .fetch_max(Utc::now().timestamp_millis(), Ordering::Relaxed);
    }

    pub fn utilization(&self, capacity: usize) -> f64 {
        if capacity == 0 {
            return 0.0;
        }
        self.queue_len.load(Ordering::Relaxed) as f64 * 100.0 / capacity as f64
    }

    pub fn snapshot(&self, capacity: usize, _cfg: &BackpressureConfig) -> PipelineHealth {
        let current_len = self.queue_len.load(Ordering::Relaxed) as usize;
        let utilization = if capacity == 0 {
            0.0
        } else {
            current_len as f64 * 100.0 / capacity as f64
        };
        let watermark = self.watermark.current();
        PipelineHealth {
            received: self.received.load(Ordering::Relaxed),
            enqueued: self.enqueued.load(Ordering::Relaxed),
            queue_full: self.queue_full.load(Ordering::Relaxed),
            consumed: self.consumed.load(Ordering::Relaxed),
            consumer_errors: self.consumer_errors.load(Ordering::Relaxed),
            consumer_restarts: self.consumer_restarts.load(Ordering::Relaxed),
            consumers: ConsumerSnapshot {
                configured: self.consumers_configured.load(Ordering::Relaxed),
                alive: self.consumers_alive.load(Ordering::Relaxed),
                busy: self.consumers_busy.load(Ordering::Relaxed),
                backing_off: self.consumers_backing_off.load(Ordering::Relaxed),
            },
            dropped: self.dropped.load(Ordering::Relaxed),
            protection_failures: self.protection_failures.load(Ordering::Relaxed),
            queue_len: current_len,
            queue_capacity: capacity,
            utilization_pct: utilization,
            watermark: watermark.as_str().to_string(),
            backpressure: self.watermark.metrics(),
            ingress_latency: self.ingress_latency.snapshot(),
            last_error_at: match self.last_error_ms.load(Ordering::Relaxed) {
                0 => None,
                millis => DateTime::from_timestamp_millis(millis),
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
    #[serde(default)]
    pub consumers: ConsumerSnapshot,
    /// 背压丢弃数量。
    pub dropped: u64,
    /// 高危保护失败数量（明确失败，非成功）。
    pub protection_failures: u64,
    pub queue_len: usize,
    pub queue_capacity: usize,
    pub utilization_pct: f64,
    /// 当前水位：normal / warning / high / critical。
    pub watermark: String,
    #[serde(default)]
    pub backpressure: WatermarkMetrics,
    #[serde(default)]
    pub ingress_latency: Option<LatencySnapshot>,
    #[serde(default)]
    pub last_error_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ConsumerSnapshot {
    pub configured: u64,
    pub alive: u64,
    pub busy: u64,
    pub backing_off: u64,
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
        let health = state.snapshot(100, &BackpressureConfig::default());
        assert_eq!(health.received, 100);
        assert_eq!(health.enqueued, 90);
        assert_eq!(health.utilization_pct, 25.0);
        assert_eq!(health.watermark, "normal");
    }

    #[test]
    fn zero_capacity_is_safe() {
        let state = PipelineState::default();
        let health = state.snapshot(0, &BackpressureConfig::default());
        assert_eq!(health.utilization_pct, 0.0);
    }

    #[test]
    fn snapshot_reflects_watermark() {
        let state = PipelineState::default();
        state.queue_len.store(96, SeqCst);
        state.watermark.update(96.0, &BackpressureConfig::default());
        let health = state.snapshot(100, &BackpressureConfig::default());
        assert_eq!(health.watermark, "critical");
    }
}
