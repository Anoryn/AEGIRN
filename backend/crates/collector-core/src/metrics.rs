//! 采集器指标。所有计数均为单调递增原子量，快照用于健康检查与 API 展示。

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use serde::Serialize;

use crate::instance::TrackerStatsSnapshot;

/// 采集器运行计数器。
#[derive(Debug, Default)]
pub struct CollectorMetrics {
    /// 从 ETW 收到并通过解码的原始事件数。
    pub decoded: AtomicU64,
    /// 解码失败（字段缺失/布局异常）事件数。
    pub decode_failures: AtomicU64,
    /// ETW 报告的真实丢缓冲事件数（提供程序侧丢失）。
    pub etw_events_lost: AtomicU64,
    /// 有界桥接队列满而丢弃的事件数。
    pub bridge_dropped: AtomicU64,
    /// 校验失败被拒绝的事件数。
    pub invalid: AtomicU64,
    /// 成功交给下游（进入流水线队列）的事件数。
    pub submitted: AtomicU64,
    /// 流水线背压丢弃的事件数。
    pub pipeline_dropped: AtomicU64,
    /// 高危保护失败事件数。
    pub pipeline_protection_failed: AtomicU64,
    /// 下游已关闭时未能投递的事件数。
    pub pipeline_closed: AtomicU64,
    /// 下游返回错误的事件数。
    pub sink_errors: AtomicU64,
}

impl CollectorMetrics {
    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Relaxed);
    }

    /// 记录 ETW 报告的最大丢失数（该值由提供程序累计，取最大值避免回退）。
    pub fn observe_events_lost(&self, lost: u32) {
        let lost = lost as u64;
        self.etw_events_lost.fetch_max(lost, Relaxed);
    }
}

/// 采集器指标快照。
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct CollectorMetricsSnapshot {
    pub decoded: u64,
    pub decode_failures: u64,
    pub etw_events_lost: u64,
    pub bridge_dropped: u64,
    pub invalid: u64,
    pub submitted: u64,
    pub pipeline_dropped: u64,
    pub pipeline_protection_failed: u64,
    pub pipeline_closed: u64,
    pub sink_errors: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tracker: Option<TrackerStatsSnapshot>,
}

impl CollectorMetrics {
    pub fn snapshot(&self, tracker: Option<TrackerStatsSnapshot>) -> CollectorMetricsSnapshot {
        CollectorMetricsSnapshot {
            decoded: self.decoded.load(Relaxed),
            decode_failures: self.decode_failures.load(Relaxed),
            etw_events_lost: self.etw_events_lost.load(Relaxed),
            bridge_dropped: self.bridge_dropped.load(Relaxed),
            invalid: self.invalid.load(Relaxed),
            submitted: self.submitted.load(Relaxed),
            pipeline_dropped: self.pipeline_dropped.load(Relaxed),
            pipeline_protection_failed: self.pipeline_protection_failed.load(Relaxed),
            pipeline_closed: self.pipeline_closed.load(Relaxed),
            sink_errors: self.sink_errors.load(Relaxed),
            tracker,
        }
    }
}

impl CollectorMetricsSnapshot {
    /// 是否存在可观测的丢失。
    pub fn has_loss(&self) -> bool {
        self.etw_events_lost > 0
            || self.bridge_dropped > 0
            || self.pipeline_dropped > 0
            || self.pipeline_protection_failed > 0
            || self.decode_failures > 0
            || self.invalid > 0
            || self.sink_errors > 0
    }

    /// 供健康消息使用的紧凑描述（不含敏感内容）。
    pub fn summary(&self) -> String {
        format!(
            "decoded={} submitted={} etw_lost={} bridge_dropped={} pipeline_dropped={} invalid={} decode_failed={}",
            self.decoded,
            self.submitted,
            self.etw_events_lost,
            self.bridge_dropped,
            self.pipeline_dropped,
            self.invalid,
            self.decode_failures
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_reflects_counters_and_loss() {
        let metrics = CollectorMetrics::default();
        CollectorMetrics::inc(&metrics.decoded);
        CollectorMetrics::inc(&metrics.submitted);
        metrics.observe_events_lost(3);
        metrics.observe_events_lost(2);
        let snapshot = metrics.snapshot(None);
        assert_eq!(snapshot.decoded, 1);
        assert_eq!(snapshot.etw_events_lost, 3, "lost counters must not regress");
        assert!(snapshot.has_loss());
        assert!(snapshot.summary().contains("etw_lost=3"));
    }
}
