use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::watch;
use usp_event_pipeline::backpressure::DropTotals;
use usp_event_pipeline::processing::ProcessingMetrics;
use usp_event_pipeline::{IsolationHealth, PipelineHealth, SchedulerMetrics};
use usp_storage::wal::{BatchSinkMetrics, PersistenceMetrics, WalMetrics, WalStatus};
use usp_storage::{BatchMetrics, DatabaseMetrics};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeStatus {
    Healthy,
    Degraded,
    Failed,
    Recovering,
    Stopping,
}

#[derive(Clone, Debug, Serialize)]
pub struct PipelineMetrics {
    pub sampled_at: DateTime<Utc>,
    pub event_received_per_second: Option<f64>,
    /// 四条采集器 lane 的聚合视图（向后兼容：旧客户端只读这个字段）。
    pub queue: Option<PipelineHealth>,
    /// 每条采集器 lane 的独立快照（M4-D）。聚合值不得替代它做单点故障判定。
    #[serde(default)]
    pub isolation: Option<IsolationHealth>,
    /// 持久化调度器计数器（批次、等待、失败）。
    #[serde(default)]
    pub scheduler: Option<SchedulerMetrics>,
    /// 批量持久化适配器计数器（写入/重复/死信/失败）。
    #[serde(default)]
    pub batch: Option<BatchSinkMetrics>,
    pub drops: Option<DropTotals>,
    pub processing: Option<ProcessingMetrics>,
    pub wal: Option<WalMetrics>,
    pub database: DatabaseMetrics,
    pub batch_writer: Option<BatchMetrics>,
    pub persistence: Option<PersistenceMetrics>,
}

/// 单个采集器的健康状态：与持久化健康分开呈现，避免"总队列正常"掩盖单点问题。
#[derive(Clone, Debug, Serialize)]
pub struct CollectorHealth {
    /// process / file / network / dns
    pub lane: String,
    pub status: RuntimeStatus,
    pub depth: usize,
    pub capacity: usize,
    pub utilization_pct: f64,
    pub watermark: String,
    pub dropped: u64,
    pub protection_failures: u64,
    /// 该采集器涉及的提交失败次数（0 表示落盘侧无异常）。
    pub persist_failures: u64,
    /// 该采集器"入队 → 落盘"延迟的 p99（毫秒）。
    pub persist_p99_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PipelineHealthSnapshot {
    pub status: RuntimeStatus,
    pub sampled_at: DateTime<Utc>,
    pub queue: Option<RuntimeStatus>,
    /// 每个采集器的独立状态（M4-D）。空表示流水线未启用隔离队列。
    #[serde(default)]
    pub collectors: Vec<CollectorHealth>,
    /// 调度器健康：未启动 / 正常 / 有失败。
    #[serde(default)]
    pub scheduler: Option<RuntimeStatus>,
    pub backpressure: Option<RuntimeStatus>,
    pub wal: Option<RuntimeStatus>,
    pub mysql: Option<RuntimeStatus>,
    pub batch_writer: Option<RuntimeStatus>,
    pub last_persisted_at: Option<DateTime<Utc>>,
    pub last_error_at: Option<DateTime<Utc>>,
    pub degradation_reasons: Vec<&'static str>,
    pub critical_faults: Vec<&'static str>,
}

impl PipelineHealthSnapshot {
    pub fn evaluate(
        metrics: &PipelineMetrics,
        wal_open_failed: bool,
        recovering: bool,
        stopping: bool,
        pipeline_unavailable: bool,
    ) -> Self {
        use RuntimeStatus::*;
        let mut reasons = Vec::new();
        let mut faults = Vec::new();
        let queue = metrics.queue.as_ref().map(|queue| {
            if queue.protection_failures > 0 {
                faults.push("event_protection_failed");
                Failed
            } else if queue.watermark != "normal" {
                Degraded
            } else {
                Healthy
            }
        });
        let backpressure = metrics.queue.as_ref().map(|queue| {
            if queue.watermark == "normal" {
                Healthy
            } else {
                reasons.push("queue_backpressure");
                Degraded
            }
        });
        if pipeline_unavailable && !stopping && !recovering {
            faults.push("pipeline_unavailable");
        }

        // 逐采集器健康（M4-D）：与持久化健康分开，聚合水位正常也不掩盖单条 lane 的问题。
        let mut collectors: Vec<CollectorHealth> = Vec::new();
        if let Some(isolation) = metrics.isolation.as_ref() {
            for lane in &isolation.lanes {
                let lane_persist = metrics
                    .scheduler
                    .as_ref()
                    .and_then(|scheduler| {
                        scheduler.lanes.iter().find(|entry| entry.lane == lane.lane)
                    });
                let persist_failures = lane_persist.map(|entry| entry.persist_failures).unwrap_or(0);
                let persist_p99_ms = lane_persist
                    .and_then(|entry| entry.persist_latency.as_ref())
                    .map(|latency| latency.p99_us / 1_000);
                let status = if lane.protection_failures > 0 {
                    faults.push("collector_protection_failed");
                    Failed
                } else if lane.has_loss() || persist_failures > 0 {
                    reasons.push("collector_event_loss");
                    Degraded
                } else if lane.watermark != "normal" {
                    reasons.push("collector_backpressure");
                    Degraded
                } else {
                    Healthy
                };
                collectors.push(CollectorHealth {
                    lane: lane.lane.clone(),
                    status,
                    depth: lane.depth,
                    capacity: lane.capacity,
                    utilization_pct: lane.utilization_pct,
                    watermark: lane.watermark.clone(),
                    dropped: lane.dropped,
                    protection_failures: lane.protection_failures,
                    persist_failures,
                    persist_p99_ms,
                });
            }
        }
        let scheduler = metrics.scheduler.as_ref().map(|scheduler| {
            if scheduler.persist_failures > 0 || scheduler.pending_batches > 0 {
                reasons.push("persistence_scheduler_failures");
                Degraded
            } else if !scheduler.running {
                reasons.push("persistence_scheduler_stopped");
                Degraded
            } else {
                Healthy
            }
        });
        let wal = if wal_open_failed {
            faults.push("wal_open_failed");
            Some(Failed)
        } else {
            match metrics.wal.as_ref() {
                Some(wal) if wal.space.as_ref().is_some_and(|space| space.disk_space_low) => {
                    faults.push("wal_disk_space_low");
                    Some(Failed)
                }
                Some(wal)
                    if wal.status == WalStatus::Failed
                        || wal.write_failures > 0
                        || wal.sync_failures > 0 =>
                {
                    faults.push("wal_io_failure");
                    Some(Failed)
                }
                Some(wal) if wal.status == WalStatus::Degraded => {
                    reasons.push("wal_space_warning");
                    Some(Degraded)
                }
                Some(wal) if wal.status == WalStatus::Recovering => Some(Recovering),
                Some(wal) if wal.status == WalStatus::Stopping => Some(Stopping),
                Some(wal) if wal.space.is_none() => {
                    reasons.push("wal_space_unavailable");
                    Some(Degraded)
                }
                Some(_) => Some(Healthy),
                None => {
                    reasons.push("wal_sample_unavailable");
                    None
                }
            }
        };
        let mysql = match metrics.database.connected {
            Some(true) => Some(Healthy),
            Some(false) => {
                reasons.push("mysql_unavailable");
                Some(Degraded)
            }
            None => {
                reasons.push("mysql_status_unavailable");
                None
            }
        };
        let batch_writer = metrics.batch_writer.as_ref().map(|batch| {
            if batch.last_error_at.is_some() && batch.last_error_at >= batch.last_success_at {
                reasons.push("batch_persistence_failed");
                Degraded
            } else {
                Healthy
            }
        });
        if metrics
            .wal
            .as_ref()
            .is_some_and(|wal| wal.unacked_events > 0)
            && metrics
                .batch_writer
                .as_ref()
                .is_some_and(|batch| batch.event_persist_failed > 0)
        {
            reasons.push("wal_pending_after_persistence_failure");
        }
        if metrics
            .persistence
            .as_ref()
            .is_some_and(|persistence| persistence.event_replay_failed > 0)
            && wal == Some(Recovering)
        {
            reasons.push("wal_replay_failed");
        }
        let status = if stopping {
            Stopping
        } else if !faults.is_empty() {
            Failed
        } else if recovering || wal == Some(Recovering) {
            Recovering
        } else if reasons.is_empty() {
            Healthy
        } else {
            Degraded
        };
        Self {
            status,
            sampled_at: metrics.sampled_at,
            queue,
            collectors,
            scheduler,
            backpressure,
            wal,
            mysql,
            batch_writer,
            last_persisted_at: metrics
                .batch_writer
                .as_ref()
                .and_then(|batch| batch.last_success_at),
            last_error_at: [
                metrics
                    .batch_writer
                    .as_ref()
                    .and_then(|batch| batch.last_error_at),
                metrics.wal.as_ref().and_then(|wal| wal.last_error_at),
                metrics.queue.as_ref().and_then(|queue| queue.last_error_at),
                (metrics.database.connected == Some(false)).then_some(metrics.sampled_at),
            ]
            .into_iter()
            .flatten()
            .max(),
            degradation_reasons: reasons,
            critical_faults: faults,
        }
    }

    pub fn stale(&mut self) {
        if self.status == RuntimeStatus::Healthy {
            self.status = RuntimeStatus::Degraded;
        }
        self.degradation_reasons.push("monitor_sample_stale");
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct MetricHistoryPoint {
    pub sampled_at: DateTime<Utc>,
    pub event_received_per_second: Option<f64>,
    pub queue_length: Option<usize>,
    pub wal_bytes_used: Option<u64>,
    pub event_persisted: Option<u64>,
}

impl From<&PipelineMetrics> for MetricHistoryPoint {
    fn from(metrics: &PipelineMetrics) -> Self {
        Self {
            sampled_at: metrics.sampled_at,
            event_received_per_second: metrics.event_received_per_second,
            queue_length: metrics.queue.as_ref().map(|queue| queue.queue_len),
            wal_bytes_used: metrics
                .wal
                .as_ref()
                .and_then(|wal| wal.space.as_ref())
                .map(|space| space.wal_bytes),
            event_persisted: metrics
                .batch_writer
                .as_ref()
                .map(|batch| batch.event_persisted),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct MonitoringSnapshot {
    pub health: PipelineHealthSnapshot,
    pub metrics: PipelineMetrics,
    pub history: Vec<MetricHistoryPoint>,
    #[serde(skip)]
    pub expires_at: Instant,
}

impl MonitoringSnapshot {
    pub fn health_now(&self) -> PipelineHealthSnapshot {
        let mut health = self.health.clone();
        if self.expired() {
            health.stale();
            health.mysql = None;
        }
        health
    }

    pub fn expired(&self) -> bool {
        Instant::now().saturating_duration_since(self.expires_at) > Duration::ZERO
    }
}

pub type MonitoringReceiver = watch::Receiver<Option<Arc<MonitoringSnapshot>>>;

#[cfg(test)]
mod tests {
    use super::*;

    use usp_event_pipeline::backpressure::WatermarkMetrics;
    use usp_event_pipeline::{IsolationHealth, LaneHealth};

    fn lane(name: &str, depth: usize, capacity: usize, watermark: &str, dropped: u64) -> LaneHealth {
        LaneHealth {
            lane: name.to_string(),
            depth,
            capacity,
            weight: 2,
            utilization_pct: depth as f64 * 100.0 / capacity as f64,
            watermark: watermark.to_string(),
            received: depth as u64 + dropped,
            enqueued: depth as u64,
            dropped,
            protection_failures: 0,
            backpressure: WatermarkMetrics::default(),
        }
    }

    fn isolation(lanes: Vec<LaneHealth>) -> IsolationHealth {
        IsolationHealth {
            total_depth: lanes.iter().map(|lane| lane.depth).sum(),
            total_capacity: lanes.iter().map(|lane| lane.capacity).sum(),
            lanes,
        }
    }

    fn metrics_with(isolation: Option<IsolationHealth>) -> PipelineMetrics {
        PipelineMetrics {
            sampled_at: Utc::now(),
            isolation,
            scheduler: None,
            batch: None,
            event_received_per_second: None,
            queue: None,
            drops: None,
            processing: None,
            wal: None,
            database: DatabaseMetrics::unavailable(),
            batch_writer: None,
            persistence: None,
        }
    }

    #[test]
    fn each_collector_has_its_own_health_entry() {
        // 文件 lane 打满、其余 lane 空闲：聚合利用率看似正常，但逐 lane 必须暴露出来。
        let metrics = metrics_with(Some(isolation(vec![
            lane("process", 0, 16_384, "normal", 0),
            lane("file", 32_000, 32_768, "critical", 120),
            lane("network", 10, 16_384, "normal", 0),
            lane("dns", 0, 8_192, "normal", 0),
        ])));
        let health = PipelineHealthSnapshot::evaluate(&metrics, false, false, false, false);
        assert_eq!(health.collectors.len(), 4);
        let file = health
            .collectors
            .iter()
            .find(|entry| entry.lane == "file")
            .unwrap();
        let process = health
            .collectors
            .iter()
            .find(|entry| entry.lane == "process")
            .unwrap();
        assert_eq!(process.status, RuntimeStatus::Healthy);
        assert_ne!(file.status, RuntimeStatus::Healthy);
        assert!(file.dropped > 0);
        assert!(health
            .degradation_reasons
            .contains(&"collector_event_loss"));
    }

    #[test]
    fn missing_isolation_data_keeps_the_legacy_shape() {
        let metrics = metrics_with(None);
        let health = PipelineHealthSnapshot::evaluate(&metrics, false, false, false, false);
        assert!(health.collectors.is_empty());
        assert_eq!(health.scheduler, None);
    }

    #[test]
    fn collector_protection_failure_is_a_critical_fault() {
        let mut file = lane("file", 32_768, 32_768, "critical", 0);
        file.protection_failures = 3;
        let metrics = metrics_with(Some(isolation(vec![file])));
        let health = PipelineHealthSnapshot::evaluate(&metrics, false, false, false, false);
        assert_eq!(health.status, RuntimeStatus::Failed);
        assert!(health
            .critical_faults
            .contains(&"collector_protection_failed"));
        assert_eq!(health.collectors[0].status, RuntimeStatus::Failed);
    }

    #[test]
    fn scheduler_failures_degrade_but_do_not_mask_collectors() {
        use usp_event_pipeline::SchedulerMetrics;
        let mut metrics = metrics_with(Some(isolation(vec![lane("file", 0, 32_768, "normal", 0)])));
        metrics.scheduler = Some(SchedulerMetrics {
            running: true,
            batches: 10,
            events_picked: 5_000,
            events_staged: 5_000,
            events_persisted: 4_990,
            events_filtered: 0,
            events_quarantined: 0,
            persist_failures: 2,
            last_batch_size: 500,
            average_batch_size: Some(499.0),
            last_wait_ms: 3,
            batch_wait: None,
            persist_latency: None,
            pending_batches: 0,
            lanes: Vec::new(),
        });
        let health = PipelineHealthSnapshot::evaluate(&metrics, false, false, false, false);
        assert_eq!(health.scheduler, Some(RuntimeStatus::Degraded));
        assert!(health
            .degradation_reasons
            .contains(&"persistence_scheduler_failures"));
        assert_eq!(health.collectors.len(), 1, "collector view survives");
    }

    #[test]
    fn health_precedence_and_unavailable_fields() {
        let mut metrics = PipelineMetrics {
            sampled_at: Utc::now(),
            isolation: None,
            scheduler: None,
            batch: None,
            event_received_per_second: None,
            queue: None,
            drops: None,
            processing: None,
            wal: None,
            database: DatabaseMetrics::unavailable(),
            batch_writer: None,
            persistence: None,
        };
        let health = PipelineHealthSnapshot::evaluate(&metrics, false, false, false, false);
        assert_eq!(health.status, RuntimeStatus::Degraded);
        assert_eq!(health.mysql, None);
        let health = PipelineHealthSnapshot::evaluate(&metrics, false, true, false, true);
        assert_eq!(health.status, RuntimeStatus::Recovering);
        let health = PipelineHealthSnapshot::evaluate(&metrics, true, true, false, true);
        assert_eq!(health.status, RuntimeStatus::Failed);
        assert_eq!(health.critical_faults, ["wal_open_failed"]);
        let health = PipelineHealthSnapshot::evaluate(&metrics, true, false, true, true);
        assert_eq!(health.status, RuntimeStatus::Stopping);

        metrics.database.connected = Some(false);
        let health = PipelineHealthSnapshot::evaluate(&metrics, false, false, false, false);
        assert_eq!(health.mysql, Some(RuntimeStatus::Degraded));
        assert!(health.degradation_reasons.contains(&"mysql_unavailable"));
    }
}
