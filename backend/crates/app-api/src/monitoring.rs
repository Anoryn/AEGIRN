use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::watch;
use usp_event_pipeline::backpressure::DropTotals;
use usp_event_pipeline::processing::ProcessingMetrics;
use usp_event_pipeline::PipelineHealth;
use usp_storage::wal::{PersistenceMetrics, WalMetrics, WalStatus};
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
    pub queue: Option<PipelineHealth>,
    pub drops: Option<DropTotals>,
    pub processing: Option<ProcessingMetrics>,
    pub wal: Option<WalMetrics>,
    pub database: DatabaseMetrics,
    pub batch_writer: Option<BatchMetrics>,
    pub persistence: Option<PersistenceMetrics>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PipelineHealthSnapshot {
    pub status: RuntimeStatus,
    pub sampled_at: DateTime<Utc>,
    pub queue: Option<RuntimeStatus>,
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

    #[test]
    fn health_precedence_and_unavailable_fields() {
        let mut metrics = PipelineMetrics {
            sampled_at: Utc::now(),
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
