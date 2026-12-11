//! DNS 采集器指标。全部为单调递增原子量，快照用于健康检查与诊断。
//!
//! 与文件采集器的差别：DNS 需要单独观测**配对超时**（`pair_timeout_miss`）。
//! 配对超时不是"丢事件"——超时仍会产出一条 `timeout` 事件；但它说明结束事件没有到达，
//! 是结果不可知的信号，必须与丢失分开计数。

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use serde::Serialize;

/// DNS 采集器运行计数器。
#[derive(Debug, Default)]
pub struct DnsCollectorMetrics {
    /// 从 ETW 收到并成功解码、进入桥接队列的原始事件数。
    pub decoded: AtomicU64,
    /// 成功交给下游（进入流水线队列）的标准化查询事件数。
    pub submitted: AtomicU64,
    /// 有界桥接队列满而丢弃的原始事件数。
    pub bridge_dropped: AtomicU64,
    /// 流水线背压丢弃的查询事件数。
    pub pipeline_dropped: AtomicU64,
    /// 配对超时的查询数（**仍产出** `timeout` 事件，不计为丢失）。
    pub pair_timeout_miss: AtomicU64,
    /// 解码/校验失败（schema 不可用之外的字段异常）事件数。
    pub malformed: AtomicU64,
    /// 进程实例未关联（含 PID 复用拒绝）的查询数（事件仍保留）。
    pub unattributed: AtomicU64,
    /// ETW 报告的真实丢缓冲事件数（提供程序侧丢失）。
    pub events_lost: AtomicU64,
    /// 事件属性表不可用（`TdhGetEventInformation` 失败）的事件数。
    pub schema_miss: AtomicU64,
    /// 下游返回错误的事件数。
    pub sink_errors: AtomicU64,
}

impl DnsCollectorMetrics {
    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Relaxed);
    }

    /// 记录 ETW 报告的最大丢失数（该值由提供程序累计，取最大值避免回退）。
    pub fn observe_events_lost(&self, lost: u32) {
        self.events_lost.fetch_max(u64::from(lost), Relaxed);
    }

    pub fn snapshot(&self) -> DnsMetricsSnapshot {
        DnsMetricsSnapshot {
            decoded: self.decoded.load(Relaxed),
            submitted: self.submitted.load(Relaxed),
            bridge_dropped: self.bridge_dropped.load(Relaxed),
            pipeline_dropped: self.pipeline_dropped.load(Relaxed),
            pair_timeout_miss: self.pair_timeout_miss.load(Relaxed),
            malformed: self.malformed.load(Relaxed),
            unattributed: self.unattributed.load(Relaxed),
            events_lost: self.events_lost.load(Relaxed),
            schema_miss: self.schema_miss.load(Relaxed),
            sink_errors: self.sink_errors.load(Relaxed),
        }
    }
}

/// DNS 采集器指标快照。
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct DnsMetricsSnapshot {
    pub decoded: u64,
    pub submitted: u64,
    pub bridge_dropped: u64,
    pub pipeline_dropped: u64,
    pub pair_timeout_miss: u64,
    pub malformed: u64,
    pub unattributed: u64,
    pub events_lost: u64,
    pub schema_miss: u64,
    pub sink_errors: u64,
}

impl DnsMetricsSnapshot {
    /// 是否存在可观测的丢失或解码异常。配对超时与未归因**不计入**（事件已保留）。
    pub fn has_loss(&self) -> bool {
        self.events_lost > 0
            || self.bridge_dropped > 0
            || self.pipeline_dropped > 0
            || self.malformed > 0
            || self.schema_miss > 0
            || self.sink_errors > 0
    }

    /// 供健康消息使用的紧凑描述（不含查询名等敏感内容）。
    pub fn summary(&self) -> String {
        format!(
            "decoded={} submitted={} bridge_dropped={} pipeline_dropped={} pair_timeout_miss={} malformed={} unattributed={} events_lost={} schema_miss={} sink_errors={}",
            self.decoded,
            self.submitted,
            self.bridge_dropped,
            self.pipeline_dropped,
            self.pair_timeout_miss,
            self.malformed,
            self.unattributed,
            self.events_lost,
            self.schema_miss,
            self.sink_errors
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pair_timeouts_and_unattributed_are_not_loss() {
        let metrics = DnsCollectorMetrics::default();
        DnsCollectorMetrics::inc(&metrics.pair_timeout_miss);
        DnsCollectorMetrics::inc(&metrics.unattributed);
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.pair_timeout_miss, 1);
        assert!(!snapshot.has_loss(), "超时与未归因的事件仍然被保留");
        assert!(snapshot.summary().contains("pair_timeout_miss=1"));
    }

    #[test]
    fn lost_count_never_regresses_and_flags_loss() {
        let metrics = DnsCollectorMetrics::default();
        metrics.observe_events_lost(6);
        metrics.observe_events_lost(2);
        assert_eq!(metrics.snapshot().events_lost, 6);
        assert!(metrics.snapshot().has_loss());
        assert!(metrics.snapshot().summary().contains("events_lost=6"));
    }
}
