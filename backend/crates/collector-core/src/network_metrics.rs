//! 网络采集器指标。全部为单调递增原子量。

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use serde::Serialize;

#[derive(Debug, Default)]
pub struct NetworkCollectorMetrics {
    pub decoded: AtomicU64,
    pub submitted: AtomicU64,
    pub bridge_dropped: AtomicU64,
    pub pipeline_dropped: AtomicU64,
    pub send_recv_skipped: AtomicU64,
    pub malformed: AtomicU64,
    pub unattributed: AtomicU64,
    pub events_lost: AtomicU64,
    pub schema_miss: AtomicU64,
    pub sink_errors: AtomicU64,
}

impl NetworkCollectorMetrics {
    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Relaxed);
    }

    pub fn observe_events_lost(&self, lost: u32) {
        self.events_lost.fetch_max(u64::from(lost), Relaxed);
    }

    pub fn snapshot(&self) -> NetworkMetricsSnapshot {
        NetworkMetricsSnapshot {
            decoded: self.decoded.load(Relaxed),
            submitted: self.submitted.load(Relaxed),
            bridge_dropped: self.bridge_dropped.load(Relaxed),
            pipeline_dropped: self.pipeline_dropped.load(Relaxed),
            send_recv_skipped: self.send_recv_skipped.load(Relaxed),
            malformed: self.malformed.load(Relaxed),
            unattributed: self.unattributed.load(Relaxed),
            events_lost: self.events_lost.load(Relaxed),
            schema_miss: self.schema_miss.load(Relaxed),
            sink_errors: self.sink_errors.load(Relaxed),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct NetworkMetricsSnapshot {
    pub decoded: u64,
    pub submitted: u64,
    pub bridge_dropped: u64,
    pub pipeline_dropped: u64,
    pub send_recv_skipped: u64,
    pub malformed: u64,
    pub unattributed: u64,
    pub events_lost: u64,
    pub schema_miss: u64,
    pub sink_errors: u64,
}

impl NetworkMetricsSnapshot {
    pub fn has_loss(&self) -> bool {
        self.bridge_dropped > 0
            || self.pipeline_dropped > 0
            || self.malformed > 0
            || self.events_lost > 0
            || self.schema_miss > 0
            || self.sink_errors > 0
    }

    pub fn summary(&self) -> String {
        format!(
            "decoded={} submitted={} bridge_dropped={} pipeline_dropped={} send_recv_skipped={} malformed={} unattributed={} events_lost={} schema_miss={} sink_errors={}",
            self.decoded, self.submitted, self.bridge_dropped, self.pipeline_dropped,
            self.send_recv_skipped, self.malformed, self.unattributed, self.events_lost,
            self.schema_miss, self.sink_errors
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intentional_suppression_is_not_loss() {
        let metrics = NetworkCollectorMetrics::default();
        NetworkCollectorMetrics::inc(&metrics.send_recv_skipped);
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.send_recv_skipped, 1);
        assert!(!snapshot.has_loss());
        assert!(snapshot.summary().contains("send_recv_skipped=1"));
    }

    #[test]
    fn lost_count_never_regresses() {
        let metrics = NetworkCollectorMetrics::default();
        metrics.observe_events_lost(8);
        metrics.observe_events_lost(2);
        assert_eq!(metrics.snapshot().events_lost, 8);
        assert!(metrics.snapshot().has_loss());
    }
}
