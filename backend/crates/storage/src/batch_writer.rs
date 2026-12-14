//! 批量持久化写入器（阶段 2 / M5）。
//!
//! 只有本模块（storage crate）执行数据库写入。提供事务、幂等插入、
//! 指数退避重试与连接池健康检查。

use std::borrow::Cow;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Datelike, Timelike, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{MySql, Sqlite, Transaction};
use tracing::{debug, warn};
use aegirn_app_common::metrics::{LatencyHistogram, LatencySnapshot};
use aegirn_app_common::{AEGIRNError, AEGIRNResult};
use aegirn_event_model::{EventType, ProcessPayload, UnifiedEvent};

use crate::database::Database;
use crate::evidence_pins::EvidencePinSet;
use crate::repositories::ProcessRepository;
use crate::retention::{CapacityGuard, CapacityState};

/// 批量写入配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BatchWriterConfig {
    /// 单批次最大事件数。
    pub batch_size: usize,
    /// 最大等待时间（毫秒）——由上层批处理器使用。
    pub max_wait_ms: u64,
    /// 写入失败最大重试次数。
    pub max_retries: u32,
    /// 重试基础退避（毫秒）。
    pub retry_base_ms: u64,
}

impl Default for BatchWriterConfig {
    fn default() -> Self {
        Self {
            batch_size: 500,
            max_wait_ms: 200,
            max_retries: 3,
            retry_base_ms: 100,
        }
    }
}

impl BatchWriterConfig {
    pub fn validate(&self) -> AEGIRNResult<()> {
        if self.batch_size == 0 || self.batch_size > 10_000 {
            return Err(AEGIRNError::Config("batch_size must be 1..=10000".to_string()));
        }
        if self.max_wait_ms < 10 {
            return Err(AEGIRNError::Config("max_wait_ms must be >= 10".to_string()));
        }
        if self.max_retries > 10 {
            return Err(AEGIRNError::Config("max_retries must be <= 10".to_string()));
        }
        if self.retry_base_ms < 10 {
            return Err(AEGIRNError::Config("retry_base_ms must be >= 10".to_string()));
        }
        Ok(())
    }
}

/// 批量写入结果。
#[derive(Debug, Clone, Default)]
pub struct BatchWriteResult {
    /// 实际新插入的行数。
    pub inserted: u64,
    /// 因幂等（重复 event_id）被忽略的行数。
    pub duplicates: u64,
    /// 重试次数。
    pub retries: u32,
    /// 容量保护丢弃的普通事件数。
    pub dropped_by_capacity: u64,
    /// 命中信任名单被抑制的告警数。
    pub suppressed_by_trust: u64,
}

/// 批量写入器。
pub struct BatchWriter {
    config: BatchWriterConfig,
    operations: BatchOperations,
    capacity_guard: Option<Arc<CapacityGuard>>,
    /// 告警证据固定集合：Protect 态下豁免被引用的证据事件。
    evidence_pins: Option<Arc<EvidencePinSet>>,
    /// Protect 态容量告警限流状态：持续保护下每 [`CAPACITY_LOG_INTERVAL`]
    /// 最多一条 WARN，聚合期间累计丢弃量，避免逐批刷屏。
    capacity_log: Mutex<CapacityLogState>,
}

/// 容量保护 WARN 的最小间隔。
const CAPACITY_LOG_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Default)]
struct CapacityLogState {
    last_log_at: Option<Instant>,
    dropped_since_log: u64,
    batches_since_log: u64,
}

/// 将进程事件投影到 `process_instance`：启动写入、退出按 instance_id 幂等更新。
///
/// 仅在 `security_event` 批次提交成功后执行；它是派生数据，任何失败都不能
/// 回滚或阻塞主事件写入。事件级去重 + upsert 主键 + exit_time 条件更新
/// 共同保证重复/迟到事件不会制造重复实例或错误覆盖退出状态。
async fn persist_process_lifecycle(db: &Database, events: &[UnifiedEvent]) {
    for event in events
        .iter()
        .filter(|event| event.event_type == EventType::Process)
    {
        let Some(instance_id) = event.process_instance_id else {
            continue;
        };
        let payload: ProcessPayload = match serde_json::from_value(event.payload.clone()) {
            Ok(payload) => payload,
            Err(error) => {
                warn!(%error, "process payload decode failed; lifecycle projection skipped");
                continue;
            }
        };
        let outcome = match payload.action {
            aegirn_event_model::ProcessAction::Start => {
                let name = payload
                    .process_name
                    .clone()
                    .or_else(|| {
                        payload
                            .image_path
                            .rsplit(['\\', '/'])
                            .next()
                            .map(str::to_string)
                    })
                    .unwrap_or_default();
                ProcessRepository::upsert(
                    db,
                    instance_id,
                    event.device_id.as_uuid(),
                    payload.pid,
                    event.parent_instance_id,
                    payload.parent_pid,
                    &name,
                    (!payload.image_path.is_empty()).then_some(payload.image_path.as_str()),
                    event.event_time,
                )
                .await
            }
            aegirn_event_model::ProcessAction::Exit => {
                ProcessRepository::mark_exit(db, instance_id, event.event_time)
                    .await
                    .map(|_| ())
            }
        };
        if let Err(error) = outcome {
            warn!(%error, "process lifecycle projection failed");
        }
    }
}

#[derive(Default)]
struct BatchOperations {
    submitted: AtomicU64,
    successes: AtomicU64,
    failures: AtomicU64,
    submitted_events: AtomicU64,
    persisted: AtomicU64,
    duplicates: AtomicU64,
    failed_events: AtomicU64,
    retries: AtomicU64,
    dropped_by_capacity: AtomicU64,
    last_success: AtomicI64,
    last_failure: AtomicI64,
    write_latency: LatencyHistogram,
}

#[derive(Debug, Clone, Serialize)]
pub struct BatchMetrics {
    pub event_persisted: u64,
    pub event_persist_failed: u64,
    pub event_retry: u64,
    pub duplicate_rows: u64,
    /// 容量保护丢弃的普通事件数。
    pub dropped_by_capacity: u64,
    pub batches_submitted: u64,
    pub batches_succeeded: u64,
    pub batches_failed: u64,
    pub events_submitted: u64,
    pub average_batch_size: Option<f64>,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_error_at: Option<DateTime<Utc>>,
    pub write_latency: Option<LatencySnapshot>,
}

impl BatchWriter {
    pub fn new(config: BatchWriterConfig) -> AEGIRNResult<Self> {
        config.validate()?;
        Ok(Self {
            config,
            operations: BatchOperations::default(),
            capacity_guard: None,
            evidence_pins: None,
            capacity_log: Mutex::new(CapacityLogState::default()),
        })
    }

    /// 挂接容量写入保护（Protect 态下批量写入只保留重要安全数据行）。
    pub fn with_capacity_guard(mut self, guard: Arc<CapacityGuard>) -> Self {
        self.capacity_guard = Some(guard);
        self
    }

    /// 挂接告警证据固定集合（Protect 态下告警引用的证据事件豁免丢弃）。
    pub fn with_evidence_pins(mut self, pins: Arc<EvidencePinSet>) -> Self {
        self.evidence_pins = Some(pins);
        self
    }

    /// 连接池健康检查。
    pub async fn health_check(db: &Database) -> AEGIRNResult<()> {
        db.health_check().await
    }

    /// 写入前准入：固定告警证据，并在 Protect 态下按优先级过滤。
    ///
    /// 返回（保留事件, 被容量保护丢弃数）。非 Protect 态零拷贝直接借用原切片。
    fn screen<'a>(&self, events: &'a [UnifiedEvent]) -> (Cow<'a, [UnifiedEvent]>, usize) {
        if let Some(pins) = self.evidence_pins.as_deref() {
            crate::evidence_pins::pin_alert_evidence(events, pins);
        }
        let Some(guard) = self.capacity_guard.as_deref() else {
            return (Cow::Borrowed(events), 0);
        };
        if guard.state() != CapacityState::Protect {
            // 状态退出保护即复位限流窗口：下一轮 Protect 从首条告警开始。
            if let Ok(mut state) = self.capacity_log.lock() {
                *state = CapacityLogState::default();
            }
            return (Cow::Borrowed(events), 0);
        }
        let (keep, dropped) = guard.admit(events.to_vec(), self.evidence_pins.as_deref());
        if dropped > 0 {
            self.log_capacity_drop(dropped, keep.len(), guard);
        }
        (Cow::Owned(keep), dropped)
    }

    /// Protect 态丢批告警，按 [`CAPACITY_LOG_INTERVAL`] 限流并聚合累计值。
    /// 丢弃事实本身逐批计入 metrics（`dropped_by_capacity`），日志只做人类可读摘要。
    fn log_capacity_drop(&self, dropped: usize, kept: usize, guard: &CapacityGuard) {
        let Ok(mut state) = self.capacity_log.lock() else {
            return;
        };
        state.dropped_since_log += dropped as u64;
        state.batches_since_log += 1;
        let should_log = state
            .last_log_at
            .map(|at| at.elapsed() >= CAPACITY_LOG_INTERVAL)
            .unwrap_or(true);
        if should_log {
            warn!(
                dropped = state.dropped_since_log,
                batches = state.batches_since_log,
                kept_last_batch = kept,
                used_bytes = guard.used_bytes(),
                capacity_bytes = guard.capacity_bytes(),
                percent = guard.percent_used(),
                throttle_secs = CAPACITY_LOG_INTERVAL.as_secs(),
                "capacity protection active; ordinary events dropped (evidence pinned, log throttled)"
            );
            state.last_log_at = Some(Instant::now());
            state.dropped_since_log = 0;
            state.batches_since_log = 0;
        }
    }

    pub fn batch_size(&self) -> usize {
        self.config.batch_size
    }

    pub fn metrics(&self) -> BatchMetrics {
        let ops = &self.operations;
        let succeeded = ops.successes.load(Relaxed);
        let failed = ops.failures.load(Relaxed);
        let submitted = ops.submitted.load(Relaxed);
        let events = ops.submitted_events.load(Relaxed);
        let timestamp = |value: &AtomicI64| {
            let millis = value.load(Relaxed);
            (millis != 0)
                .then(|| DateTime::from_timestamp_millis(millis))
                .flatten()
        };
        BatchMetrics {
            event_persisted: ops.persisted.load(Relaxed),
            event_persist_failed: ops.failed_events.load(Relaxed),
            event_retry: ops.retries.load(Relaxed),
            duplicate_rows: ops.duplicates.load(Relaxed),
            dropped_by_capacity: ops.dropped_by_capacity.load(Relaxed),
            batches_submitted: submitted,
            batches_succeeded: succeeded,
            batches_failed: failed,
            events_submitted: events,
            average_batch_size: (submitted > 0).then(|| events as f64 / submitted as f64),
            last_success_at: timestamp(&ops.last_success),
            last_error_at: timestamp(&ops.last_failure),
            write_latency: ops.write_latency.snapshot(),
        }
    }

    /// 幂等批量写入。
    ///
    /// 使用 `INSERT IGNORE`，以 (event_id, event_time) 为主键实现幂等。
    /// 返回 inserted/duplicates 计数，用于区分真实写入与重复重放。
    /// 失败时指数退避重试；事务失败整体回滚，批次由调用方决定是否重投（幂等保证安全）。
    pub async fn write_batch(
        &self,
        db: &Database,
        events: &[UnifiedEvent],
    ) -> AEGIRNResult<BatchWriteResult> {
        if events.is_empty() {
            return Ok(BatchWriteResult::default());
        }
        if events.len() > self.config.batch_size {
            return Err(AEGIRNError::InvalidInput(format!(
                "batch too large: {} > {}",
                events.len(),
                self.config.batch_size
            )));
        }

        // 信任名单抑制：只对告警生效，发生在落库之前 —— 历史告警不受影响，
        // 删除信任项后新告警立即恢复。读取失败时保守放行（宁可多报，不静默丢告警）。
        // 只有批次内含告警时才读信任表，避免普通事件批承担额外查询。
        let (trusted_filtered, suppressed_by_trust) = if events
            .iter()
            .any(|event| event.event_type == EventType::Alert)
        {
            match crate::repositories::TrustRepository::list(db).await {
                Ok(entries) => crate::trust::filter_trusted_alerts(events, &entries),
                Err(error) => {
                    warn!(%error, "trust list unavailable; alerts pass through");
                    (events.to_vec(), 0)
                }
            }
        } else {
            (events.to_vec(), 0)
        };
        let events = trusted_filtered.as_slice();

        // 证据固定与容量准入：告警引用的原始事件先登记，再进入准入 —— 否则同批到达的
        // 证据会被 Protect 先丢掉，形成「告警留下了、证据不见了」的悬空引用。
        let (events, capacity_dropped) = self.screen(events);
        let events = events.as_ref();
        if events.is_empty() {
            // 整批被保护丢弃：不视为失败，采集聚合会记为已处理。
            if capacity_dropped > 0 {
                self.operations
                    .dropped_by_capacity
                    .fetch_add(capacity_dropped as u64, Relaxed);
            }
            return Ok(BatchWriteResult {
                dropped_by_capacity: capacity_dropped as u64,
                suppressed_by_trust,
                ..BatchWriteResult::default()
            });
        }

        let mut result = BatchWriteResult::default();
        result.dropped_by_capacity = capacity_dropped as u64;
        result.suppressed_by_trust = suppressed_by_trust;
        if capacity_dropped > 0 {
            self.operations
                .dropped_by_capacity
                .fetch_add(capacity_dropped as u64, Relaxed);
        }
        let mut attempt = 0u32;
        let ops = &self.operations;
        let start = Instant::now();
        ops.submitted.fetch_add(1, Relaxed);
        ops.submitted_events.fetch_add(events.len() as u64, Relaxed);

        // Validate against the table schema before INSERT IGNORE can coerce values.
        if let Err(error) = validate_event_columns(events) {
            ops.record_failure(events.len(), start);
            return Err(error);
        }

        loop {
            match self.write_once(db, events).await {
                Ok((inserted, duplicates)) => {
                    result.inserted = inserted;
                    result.duplicates = duplicates;
                    result.retries = attempt;
                    ops.persisted.fetch_add(inserted, Relaxed);
                    ops.duplicates.fetch_add(duplicates, Relaxed);
                    ops.last_success
                        .fetch_max(Utc::now().timestamp_millis(), Relaxed);
                    ops.write_latency.record(start.elapsed());
                    ops.successes.fetch_add(1, Relaxed);
                    // 进程实例投影：事件已提交后写入，失败只告警，不影响安全事件主链路。
                    persist_process_lifecycle(db, events).await;
                    return Ok(result);
                }
                Err(err) => {
                    if !err.is_retryable() || attempt >= self.config.max_retries {
                        ops.record_failure(events.len(), start);
                        warn!(attempt = attempt, error = %err, "batch write failed permanently");
                        return Err(err);
                    }
                    attempt += 1;
                    let backoff = self.config.retry_base_ms * (1u64 << (attempt - 1));
                    warn!(
                        attempt = attempt,
                        backoff_ms = backoff,
                        "batch write retrying"
                    );
                    tokio::time::sleep(Duration::from_millis(backoff)).await;
                    ops.retries.fetch_add(1, Relaxed);
                }
            }
        }
    }

    async fn write_once(&self, db: &Database, events: &[UnifiedEvent]) -> AEGIRNResult<(u64, u64)>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => Self::write_once__impl_mysql(self, db, pool, crate::dialect::Dialect::MYSQL, events).await,
            crate::dialect::DbInner::Sqlite(pool) => Self::write_once__impl_sqlite(self, db, pool, crate::dialect::Dialect::SQLITE, events).await,
        }
    }

    async fn write_once__impl_mysql(
        &self,
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        events: &[UnifiedEvent],
    ) -> AEGIRNResult<(u64, u64)>
    
    {
        let mut tx: Transaction<'_, MySql> = db.begin_mysql().await?;

        // INSERT IGNORE：主键冲突时跳过（幂等），rows_affected 精确等于新增行数。
        let mut builder: crate::dialect::DialectQueryBuilder<MySql> = crate::dialect::DialectQueryBuilder::<MySql>::new(dialect, 
            "INSERT IGNORE INTO security_event (event_id, device_id, event_type, event_time, ingest_time, source, process_instance_id, severity, correlation_id, schema_version, payload, dedup_key) ",
        );
        builder.push_values(events, |mut b, event| {
            b.push_bind(event.event_id.to_string())
                .push_bind(event.device_id.to_string())
                .push_bind(event.event_type.as_str())
                .push_bind(event.event_time)
                .push_bind(event.ingest_time)
                .push_bind(event.source.clone())
                .push_bind(event.process_instance_id.map(|v| v.to_string()))
                .push_bind(event.severity as i8)
                .push_bind(event.correlation_id.map(|v| v.to_string()))
                .push_bind(event.schema_version as i16)
                .push_bind(event.payload.clone())
                .push_bind(event.dedup_key.clone());
        });
        let query = builder.build_query();
        let affected = query
            .execute(&mut *tx)
            .await
            .map_err(|e| AEGIRNError::Database(format!("batch insert failed: {}", e)))?
            .rows_affected();

        tx.commit()
            .await
            .map_err(|e| AEGIRNError::Database(format!("commit failed: {}", e)))?;

        // INSERT IGNORE 下 rows_affected = 实际插入行数；
        // 差值即为被幂等跳过的重复事件数。
        let duplicates = events.len() as u64 - affected;
        debug!(
            inserted = affected,
            duplicates = duplicates,
            "batch committed"
        );
        Ok((affected, duplicates))
    }

    async fn write_once__impl_sqlite(
        &self,
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        events: &[UnifiedEvent],
    ) -> AEGIRNResult<(u64, u64)>
    
    {
        let mut tx: Transaction<'_, Sqlite> = db.begin_sqlite().await?;

        // INSERT IGNORE：主键冲突时跳过（幂等），rows_affected 精确等于新增行数。
        let mut builder: crate::dialect::DialectQueryBuilder<Sqlite> = crate::dialect::DialectQueryBuilder::<Sqlite>::new(dialect, 
            "INSERT IGNORE INTO security_event (event_id, device_id, event_type, event_time, ingest_time, source, process_instance_id, severity, correlation_id, schema_version, payload, dedup_key) ",
        );
        builder.push_values(events, |mut b, event| {
            b.push_bind(event.event_id.to_string())
                .push_bind(event.device_id.to_string())
                .push_bind(event.event_type.as_str())
                .push_bind(event.event_time)
                .push_bind(event.ingest_time)
                .push_bind(event.source.clone())
                .push_bind(event.process_instance_id.map(|v| v.to_string()))
                .push_bind(event.severity as i8)
                .push_bind(event.correlation_id.map(|v| v.to_string()))
                .push_bind(event.schema_version as i16)
                .push_bind(event.payload.clone())
                .push_bind(event.dedup_key.clone());
        });
        let query = builder.build_query();
        let affected = query
            .execute(&mut *tx)
            .await
            .map_err(|e| AEGIRNError::Database(format!("batch insert failed: {}", e)))?
            .rows_affected();

        tx.commit()
            .await
            .map_err(|e| AEGIRNError::Database(format!("commit failed: {}", e)))?;

        // INSERT IGNORE 下 rows_affected = 实际插入行数；
        // 差值即为被幂等跳过的重复事件数。
        let duplicates = events.len() as u64 - affected;
        debug!(
            inserted = affected,
            duplicates = duplicates,
            "batch committed"
        );
        Ok((affected, duplicates))
    }
}

impl BatchOperations {
    fn record_failure(&self, events: usize, start: Instant) {
        self.failed_events.fetch_add(events as u64, Relaxed);
        self.last_failure
            .fetch_max(Utc::now().timestamp_millis(), Relaxed);
        self.write_latency.record(start.elapsed());
        self.failures.fetch_add(1, Relaxed);
    }
}

fn validate_event_columns(events: &[UnifiedEvent]) -> AEGIRNResult<()> {
    let valid_datetime = |time: DateTime<Utc>| {
        (1000..=9999).contains(&time.year()) && time.nanosecond() < 1_000_000_000
    };
    for event in events {
        if event.source.chars().count() > 64
            || event
                .dedup_key
                .as_ref()
                .is_some_and(|key| key.len() > 128 || !key.is_ascii())
            || event.schema_version > i16::MAX as u16
            || !valid_datetime(event.event_time)
            || !valid_datetime(event.ingest_time)
        {
            return Err(AEGIRNError::InvalidInput(
                "event exceeds storage column constraints".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn committed_identifier_columns_match_the_event() {
        use aegirn_app_common::{CorrelationId, DeviceId, InstanceId};
        use aegirn_event_model::{EventType, Severity};

        let Ok(url) = std::env::var("AEGIRN_DATABASE_URL") else {
            return;
        };
        let db = crate::test_support::connect(&url, 1).await;
        let writer = BatchWriter::new(BatchWriterConfig::default()).unwrap();
        let mut event = UnifiedEvent::new(
            DeviceId::new(),
            EventType::System,
            Utc::now(),
            "column-test",
            Severity::Info,
            serde_json::json!({}),
        );
        let instance = InstanceId::new();
        let correlation = CorrelationId::new();
        event.process_instance_id = Some(instance);
        event.correlation_id = Some(correlation);
        writer.write_batch(&db, &[event.clone()]).await.unwrap();
        let stored: (String, String, String) = sqlx::query_as(
            "SELECT device_id, process_instance_id, correlation_id FROM security_event WHERE event_id = ?",
        ).bind(event.event_id.to_string()).fetch_one(db.pool()).await.unwrap();
        assert_eq!(
            stored,
            (
                event.device_id.to_string(),
                instance.to_string(),
                correlation.to_string()
            )
        );
        event.source = "a".repeat(65);
        assert!(writer.write_batch(&db, &[event]).await.is_err());
        let metrics = writer.metrics();
        assert_eq!(metrics.batches_submitted, 2);
        assert_eq!(metrics.event_persisted, 1);
        assert_eq!(metrics.event_persist_failed, 1);
        assert_eq!(metrics.event_retry, 0);
        db.close().await;
    }

    #[test]
    fn config_validation() {
        let cfg = BatchWriterConfig::default();
        cfg.validate().unwrap();
        let mut bad = cfg;
        bad.batch_size = 0;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn writer_creation_validates_config() {
        assert!(BatchWriter::new(BatchWriterConfig::default()).is_ok());
        let bad = BatchWriterConfig {
            max_retries: 99,
            ..Default::default()
        };
        assert!(BatchWriter::new(bad).is_err());
    }

    #[test]
    fn retry_config_defaults() {
        let cfg = BatchWriterConfig::default();
        assert_eq!(cfg.max_retries, 3);
        assert_eq!(cfg.batch_size, 500);
    }

    /// Protect 态准入：重要数据与告警证据保留，普通事件按类型计数丢弃。
    /// 该用例不触达数据库（`screen` 为纯内存判定）。
    #[test]
    fn screen_keeps_protected_and_pinned_only_in_protect() {
        use crate::evidence_pins::pin_alert_evidence;
        use aegirn_app_common::DeviceId;
        use aegirn_event_model::{EventType, Severity};

        let guard = Arc::new(CapacityGuard::new(1000, 80));
        let pins = Arc::new(EvidencePinSet::default());
        let writer = BatchWriter::new(BatchWriterConfig::default())
            .unwrap()
            .with_capacity_guard(guard.clone())
            .with_evidence_pins(pins.clone());

        let plain = |ty: EventType, sev: Severity| {
            UnifiedEvent::new(
                DeviceId::new(),
                ty,
                Utc::now(),
                "screen-test",
                sev,
                serde_json::json!({}),
            )
        };
        let evidence = plain(EventType::File, Severity::Low);
        let ordinary = plain(EventType::Network, Severity::Low);
        let mut alert = plain(EventType::Alert, Severity::Medium);
        alert.payload = serde_json::json!({
            "rule_id": "beh.file_then_connect.v1",
            "source_event_ids": [evidence.event_id.to_string()],
        });
        let batch = vec![evidence.clone(), ordinary.clone(), alert.clone()];

        // Normal 态：零过滤。
        let (kept, dropped) = writer.screen(&batch);
        assert_eq!(dropped, 0);
        assert_eq!(kept.len(), 3);
        assert!(pins.contains(&evidence.event_id), "告警证据应被固定");

        // Protect 态：告警 + 被告警引用的证据保留，普通事件丢弃。
        guard.observe(1000);
        assert_eq!(guard.state(), CapacityState::Protect);
        let (kept, dropped) = writer.screen(&batch);
        assert_eq!(dropped, 1, "未被告警引用的普通事件被丢弃");
        assert_eq!(kept.len(), 2);
        assert!(kept.iter().any(|e| e.event_id == evidence.event_id));
        assert!(kept.iter().any(|e| e.event_type == EventType::Alert));
        assert_eq!(guard.dropped_of("network"), 1);

        // Recovery 态：恢复全量写入。
        guard.observe(850);
        assert_eq!(guard.state(), CapacityState::Recovery);
        let (kept, dropped) = writer.screen(&batch);
        assert_eq!(dropped, 0);
        assert_eq!(kept.len(), 3);
        let _ = pin_alert_evidence(&batch, &pins);
    }

    /// M4-A 审计取证（非回归、默认忽略）：单事件事务 vs 批量事务的真实吞吐。
    ///
    /// 现场链路 `BatchSink::commit_received` 每事件一次 `write_batch(&[event])`，
    /// 即每事件一个 MySQL 事务。本探针在同一库上测两种写法的实际耗时，
    /// 为 M4-C「统一持久化调度」提供可复现的量化依据。
    ///
    /// 运行：`cargo test -p aegirn-storage --lib -- --ignored m4_a_probe --nocapture`
    ///
    /// 测试数据：全部探针行 `source = 'm4.probe'`，结束前删除并复核归零。
    #[tokio::test]
    #[ignore = "measurement probe; run explicitly with --ignored --nocapture"]
    async fn m4_a_probe_single_row_vs_batch_transaction_throughput() {
        use aegirn_app_common::DeviceId;
        use aegirn_event_model::{EventType, Severity};

        const MARKER: &str = "m4.probe";
        const TOTAL: u64 = 1_000;
        const BATCH: usize = 500;

        let Ok(url) = std::env::var("AEGIRN_DATABASE_URL") else {
            eprintln!("SKIP: AEGIRN_DATABASE_URL not set");
            return;
        };
        let db = crate::test_support::connect(&url, 4).await;
        let writer = BatchWriter::new(BatchWriterConfig::default()).unwrap();
        let probe = |seq: u64| {
            let mut event = UnifiedEvent::new(
                DeviceId::new(),
                EventType::File,
                Utc::now(),
                MARKER,
                Severity::Info,
                serde_json::json!({ "seq": seq }),
            );
            event.dedup_key = Some(format!("m4probe:{seq}"));
            event
        };
        let cleanup = || async {
            let _ = sqlx::query("DELETE FROM security_event WHERE source = ?")
                .bind(MARKER)
                .execute(db.pool())
                .await;
            let (left,): (i64,) =
                sqlx::query_as("SELECT COUNT(*) FROM security_event WHERE source = ?")
                    .bind(MARKER)
                    .fetch_one(db.pool())
                    .await
                    .unwrap();
            left
        };
        assert_eq!(cleanup().await, 0, "probe marker must start clean");

        let started = Instant::now();
        for seq in 0..TOTAL {
            writer.write_batch(&db, &[probe(seq)]).await.unwrap();
        }
        let per_event = started.elapsed();

        let batch: Vec<UnifiedEvent> = (TOTAL..TOTAL * 2).map(probe).collect();
        let started = Instant::now();
        for chunk in batch.chunks(BATCH) {
            writer.write_batch(&db, chunk).await.unwrap();
        }
        let batched = started.elapsed();

        eprintln!(
            "M4-A mysql probe: per_event {} ms ({:.0} ev/s), batch {} ms ({:.0} ev/s), speedup {:.1}x",
            per_event.as_millis(),
            TOTAL as f64 / per_event.as_secs_f64(),
            batched.as_millis(),
            TOTAL as f64 / batched.as_secs_f64(),
            per_event.as_secs_f64() / batched.as_secs_f64().max(f64::EPSILON)
        );

        assert_eq!(cleanup().await, 0, "probe rows must be removed");
        db.close().await;
    }
}
