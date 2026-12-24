//! 批量持久化写入器（阶段 2 / M5）。
//!
//! 只有本模块（storage crate）执行数据库写入。提供事务、幂等插入、
//! 指数退避重试与连接池健康检查。

#![allow(non_snake_case)]

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Datelike, Timelike, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Sqlite, Transaction};
use tracing::{debug, warn};
use aegirn_app_common::metrics::{LatencyHistogram, LatencySnapshot};
use aegirn_app_common::{AEGIRNError, AEGIRNResult};
use aegirn_event_model::{EventType, ProcessPayload, Severity, UnifiedEvent};

use crate::alert_evidence_store::{persist_alert_references, AlertReferenceBatch};
use crate::database::Database;
use crate::evidence_pins::EvidencePinSet;
use crate::repositories::ProcessRepository;
use crate::retention::CapacityGuard;

/// 为指数退避加入抖动（jitter），避免多个写线程 / 并发任务在同一时刻同时醒来再次撞锁。
///
/// `attempt` 从 1 开始；无状态随机源（纳秒时间 + 进程内计数 + 线程 id 混合）足以打散
/// 同一毫秒内的重试尖峰，不引入新依赖。抖动范围 [0, backoff/2]，退避不会低于基础值，
/// 不会高于 1.5 倍，保持最坏等待有界。
pub(crate) fn backoff_with_jitter(backoff_ms: u64, attempt: u32) -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static JITTER_SEQ: AtomicU64 = AtomicU64::new(0);
    if backoff_ms == 0 {
        return 0;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let seq = JITTER_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut mixed = nanos
        ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ u64::from(attempt).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    // splitmix64 收尾，避免时间低位的规律性。
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    mixed ^= mixed >> 31;
    let span = (backoff_ms / 2).max(1);
    backoff_ms.saturating_add(mixed % span)
}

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
    /// 加压（CapacityGuard >= Pressure 级）时停止低价值聚合摘要的逐条持久化。
    /// 由应用配置 `maintenance.suppress_low_value_on_pressure` 管道注入；默认 false
    /// （缺省行为与既有部署完全一致）。
    pub suppress_low_value_on_pressure: bool,
}

impl Default for BatchWriterConfig {
    fn default() -> Self {
        Self {
            batch_size: 500,
            max_wait_ms: 200,
            max_retries: 3,
            retry_base_ms: 100,
            suppress_low_value_on_pressure: false,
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
    /// 持久化层冷却抑制的低/中危重复告警数。
    pub suppressed_by_alert_cooldown: u64,
    /// 因旧版本/已删除墓碑被抑制的告警数。
    pub suppressed_stale: u64,
    /// 同版本不同内容被隔离并记录的告警数。
    pub version_conflicts: u64,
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
    /// 低/中危告警的持久化冷却状态（规则 + 主体）。
    alert_cooldown: Mutex<AlertCooldownState>,
}

/// 容量保护 WARN 的最小间隔。
const CAPACITY_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// 新写入告警在 `source_event_ids` 中保留的引用上限。
///
/// 依据：证据完整性核对本身以 64 条为上限（`MAX_REFS_PER_ALERT`），
/// 聚合器默认上限为 32。超过该值的引用仍完整写入字典化引用存储，
/// 仅压缩告警载荷中的副本，并在载荷中显式记录原始总数与截断事实。
pub const MAX_PERSISTED_ALERT_REFERENCES: usize = 64;

/// 将超限的告警证据引用压缩到有界载荷，并返回需要完整持久化的引用集合。
///
/// 该函数只影响**新写入**的事件；历史数据不会被重写。完整引用写入
/// `alert_evidence_store`，载荷保留前 `MAX_PERSISTED_ALERT_REFERENCES` 条并显式
/// 标注总数与截断状态，避免「告警留下、证据被丢弃」或把截断伪装成完整。
fn compact_alert_payloads(
    events: &[UnifiedEvent],
) -> (Cow<'_, [UnifiedEvent]>, Vec<AlertReferenceBatch>) {
    let mut compacted: Option<Vec<UnifiedEvent>> = None;
    let mut reference_batches = Vec::new();

    for (index, event) in events.iter().enumerate() {
        if event.event_type != EventType::Alert {
            continue;
        }
        let Some(ids) = event
            .payload
            .get("source_event_ids")
            .and_then(|value| value.as_array())
        else {
            continue;
        };
        if event.payload.as_object().is_none() {
            continue;
        }

        let mut unique = Vec::with_capacity(ids.len());
        let mut seen = HashSet::with_capacity(ids.len());
        for value in ids {
            let Some(text) = value.as_str() else { continue };
            let id = text.trim().to_ascii_lowercase();
            if id.is_empty() || !seen.insert(id.clone()) {
                continue;
            }
            unique.push(id);
        }
        if unique.len() <= MAX_PERSISTED_ALERT_REFERENCES {
            // 未超限的载荷保持原样，但引用仍需进入字典与反向索引，
            // 否则保留期清理无法识别被告警保护的证据。
            reference_batches.push(AlertReferenceBatch {
                alert_id: event.event_id.to_string(),
                alert_time: event.event_time,
                evidence_ids: unique,
            });
            continue;
        }

        let mut replaced = event.clone();
        let object = replaced
            .payload
            .as_object_mut()
            .expect("alert payload object checked above");
        object.insert(
            "source_event_ids".to_string(),
            serde_json::Value::Array(
                unique
                    .iter()
                    .take(MAX_PERSISTED_ALERT_REFERENCES)
                    .cloned()
                    .map(serde_json::Value::String)
                    .collect(),
            ),
        );
        object.insert(
            "source_event_ids_total".to_string(),
            serde_json::Value::from(unique.len()),
        );
        object.insert(
            "source_event_ids_truncated".to_string(),
            serde_json::Value::Bool(true),
        );

        if compacted.is_none() {
            compacted = Some(events.to_vec());
        }
        compacted.as_mut().expect("compacted vector initialized")[index] = replaced;
        reference_batches.push(AlertReferenceBatch {
            alert_id: event.event_id.to_string(),
            alert_time: event.event_time,
            evidence_ids: unique,
        });
    }

    let events = match compacted {
        Some(owned) => Cow::Owned(owned),
        None => Cow::Borrowed(events),
    };
    (events, reference_batches)
}

/// 85% 加压削减的低价值判定（持久化层视角，检测语义不变）：
/// - **单触发摘要**：聚合器仅为一个触发输出的摘要（`aggregation.triggers <= 1`）；
/// - **重复摘要**：同一 episode 的后续聚合摘要（`aggregation.digest_seq >= 1`）。
///
/// 高严重度（>= High）、非聚合首报告警与普通事件不受影响；检测、关联与证据固定
/// 仍在内存实时侧完整运行，本判定只决定该事件是否逐条落库。
fn is_low_value_summary(event: &UnifiedEvent) -> bool {
    if event.event_type != EventType::Alert || event.severity >= Severity::High {
        return false;
    }
    let Some(agg) = event.payload.get("aggregation") else {
        return false;
    };
    let digest_seq = agg
        .get("digest_seq")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0);
    let triggers = agg
        .get("triggers")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0);
    digest_seq >= 1 || triggers <= 1
}

/// 剔除低价值聚合摘要，返回（保留事件副本, 抑制数）。
fn drop_low_value_summaries(events: &[UnifiedEvent]) -> (Vec<UnifiedEvent>, usize) {
    let mut kept = Vec::with_capacity(events.len());
    let mut dropped = 0usize;
    for event in events {
        if is_low_value_summary(event) {
            dropped += 1;
        } else {
            kept.push(event.clone());
        }
    }
    (kept, dropped)
}

#[derive(Default)]
struct CapacityLogState {
    last_log_at: Option<Instant>,
    dropped_since_log: u64,
    batches_since_log: u64,
}

/// 持久化层告警冷却间隔。检测仍逐条运行，只抑制低/中危重复告警的落库。
const ALERT_PERSIST_COOLDOWN_SECS: i64 = 180;
/// 冷却键硬上限；达到后整表清空，避免无界增长。
const MAX_ALERT_COOLDOWN_KEYS: usize = 4096;

#[derive(Default)]
struct AlertCooldownState {
    last_seen: HashMap<String, (DateTime<Utc>, uuid::Uuid)>,
}

/// 通过冷却准入、但尚未确认落库的告警候选。
///
/// 冷却位只能在整批提交成功、且该告警确被版本门禁接受后登记；
/// 写失败、被容量保护丢弃或被版本门禁拒绝时都不得占位。
#[derive(Clone)]
struct AlertCooldownCandidate {
    key: String,
    event_id: uuid::Uuid,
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
    alert_cooldown_suppressed: AtomicU64,
    pressure_suppressed: AtomicU64,
    last_success: AtomicI64,
    last_failure: AtomicI64,
    write_latency: LatencyHistogram,
    /// 单批等待 SQLite 写锁（含实时写闸门与 BEGIN IMMEDIATE）耗时。
    write_lock_wait: LatencyHistogram,
    last_write_lock_wait_us: AtomicU64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BatchMetrics {
    pub event_persisted: u64,
    pub event_persist_failed: u64,
    pub event_retry: u64,
    pub duplicate_rows: u64,
    /// 容量保护丢弃的普通事件数。
    pub dropped_by_capacity: u64,
    /// 加压削减抑制的低价值聚合摘要数（仅 `suppress_low_value_on_pressure` 开启时非零）。
    pub pressure_low_value_suppressed: u64,
    /// 持久化层冷却抑制的低/中危重复告警数。
    pub alert_cooldown_suppressed: u64,
    pub batches_submitted: u64,
    pub batches_succeeded: u64,
    pub batches_failed: u64,
    pub events_submitted: u64,
    pub average_batch_size: Option<f64>,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_error_at: Option<DateTime<Utc>>,
    pub write_latency: Option<LatencySnapshot>,
    /// 批量提交等待 SQLite 写锁耗时分布（含实时写闸门等待）。
    pub write_lock_wait: Option<LatencySnapshot>,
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
            alert_cooldown: Mutex::new(AlertCooldownState::default()),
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

    /// 持久化层告警冷却准入：只抑制低/中危、非聚合摘要的重复告警。
    ///
    /// 检测、关联、证据固定均在调用本函数之前完成，因此该冷却不降低检测能力；
    /// 高危与聚合器产出的摘要告警一律保留，避免丢掉升级信号。
    ///
    /// 本函数**只读取**冷却状态并返回待登记候选，不在此写 `last_seen`：
    /// 写失败、整批被容量保护丢弃或版本门禁拒绝时，冷却位必须保持空闲，
    /// 否则同一 rule+subject 的告警会在 180s 内被误抑制（而库中并没有该告警）。
    fn apply_alert_cooldown(
        &self,
        events: Vec<UnifiedEvent>,
    ) -> (Vec<UnifiedEvent>, u64, Vec<AlertCooldownCandidate>) {
        let mut state = self.alert_cooldown.lock().expect("alert cooldown lock");
        let now = Utc::now();
        let window = chrono::Duration::seconds(ALERT_PERSIST_COOLDOWN_SECS);
        state.last_seen.retain(|_, (seen, _)| now - *seen < window);
        if state.last_seen.len() >= MAX_ALERT_COOLDOWN_KEYS {
            state.last_seen.clear();
        }

        let mut kept = Vec::with_capacity(events.len());
        let mut candidates = Vec::new();
        // 登记推迟到提交后，但同一批内的重复仍需当场抑制，保持原有同批语义。
        let mut pending: HashMap<String, uuid::Uuid> = HashMap::new();
        let mut suppressed = 0u64;
        for event in events {
            let should_check = event.event_type == EventType::Alert
                && event.severity < Severity::High
                && event.payload.get("aggregation").is_none();
            if should_check {
                if let Some(rule_id) = event.payload.get("rule_id").and_then(|value| value.as_str()) {
                    let subject = event
                        .process_instance_id
                        .map(|id| id.to_string())
                        .unwrap_or_else(|| event.device_id.to_string());
                    let key = format!("{rule_id}|{subject}");
                    if let Some((seen, seen_id)) = state.last_seen.get(&key) {
                        if now - *seen < window && *seen_id != event.event_id {
                            suppressed += 1;
                            continue;
                        }
                    }
                    if let Some(pending_id) = pending.get(&key) {
                        if *pending_id != event.event_id {
                            suppressed += 1;
                            continue;
                        }
                    }
                    pending.insert(key.clone(), event.event_id);
                    candidates.push(AlertCooldownCandidate {
                        key,
                        event_id: event.event_id,
                    });
                }
            }
            kept.push(event);
        }
        (kept, suppressed, candidates)
    }

    /// 仅在持久化成功且候选告警确被写入后登记冷却。
    ///
    /// 调用方负责先把候选与版本门禁接受的 event_id 求交，再调用本函数，
    /// 保证失败/丢弃/被拒绝的告警不占用 180s 冷却窗。
    fn register_alert_cooldown(&self, candidates: &[AlertCooldownCandidate]) {
        if candidates.is_empty() {
            return;
        }
        let mut state = self.alert_cooldown.lock().expect("alert cooldown lock");
        let now = Utc::now();
        let window = chrono::Duration::seconds(ALERT_PERSIST_COOLDOWN_SECS);
        state.last_seen.retain(|_, (seen, _)| now - *seen < window);
        for candidate in candidates {
            if state.last_seen.len() >= MAX_ALERT_COOLDOWN_KEYS {
                state.last_seen.clear();
            }
            state
                .last_seen
                .insert(candidate.key.clone(), (now, candidate.event_id));
        }
    }

    /// 写入前准入：固定告警证据，并在限制水位下按优先级过滤。
    ///
    /// 返回（保留事件, 被容量保护丢弃数）。非限制态零拷贝直接借用原切片。
    fn screen<'a>(&self, events: &'a [UnifiedEvent]) -> (Cow<'a, [UnifiedEvent]>, usize) {
        if let Some(pins) = self.evidence_pins.as_deref() {
            crate::evidence_pins::pin_alert_evidence(events, pins);
        }
        let Some(guard) = self.capacity_guard.as_deref() else {
            return (Cow::Borrowed(events), 0);
        };
        // 85% 加压写削减：低价值聚合摘要（单触发/重复摘要）停止逐条持久化。
        // 只影响落库；检测、关联与内存实时侧不受影响。开关默认关闭。
        let suppress_low_value =
            self.config.suppress_low_value_on_pressure && guard.at_pressure();
        // 写入限制判定与 CapacityGuard::restricting 同口径：Strict 级、硬保护
        // （逻辑预算 100% / 物理磁盘保护线 / binlog 超线）或普通事件已越过
        // 高危预留线（capacity * (1 - reserve)）。
        if !guard.restricting() && !suppress_low_value {
            // 状态退出限制即复位限流窗口：下一轮保护从首条告警开始。
            if let Ok(mut state) = self.capacity_log.lock() {
                *state = CapacityLogState::default();
            }
            return (Cow::Borrowed(events), 0);
        }
        let mut working: Option<Vec<UnifiedEvent>> = None;
        if suppress_low_value {
            let (rest, suppressed) = drop_low_value_summaries(events);
            if suppressed > 0 {
                self.operations
                    .pressure_suppressed
                    .fetch_add(suppressed as u64, Relaxed);
                working = Some(rest);
            }
        }
        let input = working.unwrap_or_else(|| events.to_vec());
        let (keep, dropped) = guard.admit(input, self.evidence_pins.as_deref());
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
            pressure_low_value_suppressed: ops.pressure_suppressed.load(Relaxed),
            alert_cooldown_suppressed: ops.alert_cooldown_suppressed.load(Relaxed),
            batches_submitted: submitted,
            batches_succeeded: succeeded,
            batches_failed: failed,
            events_submitted: events,
            average_batch_size: (submitted > 0).then(|| events as f64 / submitted as f64),
            last_success_at: timestamp(&ops.last_success),
            last_error_at: timestamp(&ops.last_failure),
            write_latency: ops.write_latency.snapshot(),
            write_lock_wait: ops.write_lock_wait.snapshot(),
        }
    }

    /// 最近一次 `write_once` 等待 SQLite 写锁的耗时（供调度器按 lane 记账）。
    pub fn last_write_lock_wait(&self) -> Option<Duration> {
        let micros = self.operations.last_write_lock_wait_us.load(Relaxed);
        Some(Duration::from_micros(micros))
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
        // 持久化冷却：检测已完成，这里只减少重复低/中危告警的落库量。
        // 候选仅先记账；真正登记推迟到持久化成功之后（失败/丢弃不得占位）。
        let (cooldown_filtered, suppressed_by_alert_cooldown, cooldown_candidates) =
            self.apply_alert_cooldown(trusted_filtered);
        if suppressed_by_alert_cooldown > 0 {
            self.operations
                .alert_cooldown_suppressed
                .fetch_add(suppressed_by_alert_cooldown, Relaxed);
        }
        let events = cooldown_filtered.as_slice();

        // 证据固定与容量准入：告警引用的原始事件先登记，再进入准入 —— 否则同批到达的
        // 证据会被 Protect 先丢掉，形成「告警留下了、证据不见了」的悬空引用。
        let (screened, capacity_dropped) = self.screen(events);
        let screened = screened.as_ref();
        if screened.is_empty() {
            // 整批被保护丢弃：丢弃事实必须先耐久记录，记录失败则明确返回错误，
            // 不得以 Ok 静默丢弃。
            if capacity_dropped > 0 {
                record_drop_durable(
                    db,
                    "batch_writer.protect",
                    "capacity_protect",
                    capacity_dropped as u64,
                    "entire batch dropped by capacity protection",
                )
                .await?;
                self.operations
                    .dropped_by_capacity
                    .fetch_add(capacity_dropped as u64, Relaxed);
            }
            return Ok(BatchWriteResult {
                dropped_by_capacity: capacity_dropped as u64,
                suppressed_by_trust,
                suppressed_by_alert_cooldown,
                ..BatchWriteResult::default()
            });
        }

        // 告警载荷压缩只影响新写入：超限的完整证据 ID 仍逐条写入 alert_evidence_ref，
        // 载荷仅保留前 64 条并显式记录总数/截断标志。检测在落库前已完成，
        // 因此该压缩不参与、也不改变任何检测判定。
        let (compacted, alert_refs) = compact_alert_payloads(screened);
        let events = compacted.as_ref();

        let mut result = BatchWriteResult::default();
        result.dropped_by_capacity = capacity_dropped as u64;
        result.suppressed_by_trust = suppressed_by_trust;
        result.suppressed_by_alert_cooldown = suppressed_by_alert_cooldown;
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
            match self
                .write_once(db, events, &alert_refs, capacity_dropped as u64)
                .await
            {
                Ok((inserted, duplicates, stale, conflicts, accepted_ids)) => {
                    result.inserted = inserted;
                    result.duplicates = duplicates;
                    result.suppressed_stale = stale;
                    result.version_conflicts = conflicts;
                    result.retries = attempt;
                    ops.persisted.fetch_add(inserted, Relaxed);
                    ops.duplicates.fetch_add(duplicates, Relaxed);
                    ops.last_success
                        .fetch_max(Utc::now().timestamp_millis(), Relaxed);
                    ops.write_latency.record(start.elapsed());
                    ops.successes.fetch_add(1, Relaxed);
                    // 冷却登记必须在提交成功之后；只登记版本门禁实际接受的告警，
                    // 被容量丢弃/旧版本/冲突的告警不得占用 180s 冷却位。
                    let persisted: Vec<AlertCooldownCandidate> = cooldown_candidates
                        .iter()
                        .filter(|candidate| accepted_ids.contains(&candidate.event_id))
                        .cloned()
                        .collect();
                    self.register_alert_cooldown(&persisted);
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
                    let backoff = crate::batch_writer::backoff_with_jitter(
                        self.config.retry_base_ms * (1u64 << (attempt - 1)),
                        attempt,
                    );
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

    async fn write_once(
        &self,
        db: &Database,
        events: &[UnifiedEvent],
        alert_refs: &[AlertReferenceBatch],
        capacity_dropped: u64,
    ) -> AEGIRNResult<(u64, u64, u64, u64, HashSet<uuid::Uuid>)> {
        match db.inner() {
            crate::dialect::DbInner::Sqlite(pool) => Self::write_once__impl_sqlite(self, db, pool, crate::dialect::Dialect::SQLITE, events, alert_refs, capacity_dropped).await,
        }
    }

    async fn write_once__impl_sqlite(
        &self,
        db: &Database,
        _pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        events: &[UnifiedEvent],
        alert_refs: &[AlertReferenceBatch],
        capacity_dropped: u64,
    ) -> AEGIRNResult<(u64, u64, u64, u64, HashSet<uuid::Uuid>)>
    
    {
        // 实时写优先闸门持有到本事务提交完成：清理任务等待期间不插队，
        // 实时写本身只承受单个有界清理事务（≤ MAX_DELETE_TX_ROWS 行）的等待。
        let lock_started = Instant::now();
        let _write_gate = db.realtime_write_guard().await;
        let begin_result = db.begin_immediate_sqlite().await;
        let lock_wait = lock_started.elapsed();
        self.operations.record_write_lock_wait(lock_wait);
        let mut tx: Transaction<'_, Sqlite> = begin_result?;

        // 告警业务版本门：旧版本、删除墓碑与同版本异内容不得覆盖当前状态。
        let screen = crate::alert_version::screen_alert_versions(&mut tx, events, alert_refs).await?;
        let accepted = screen.events.as_slice();

        let affected = if accepted.is_empty() {
            0
        } else {
            // INSERT IGNORE：主键冲突时跳过（幂等），rows_affected 精确等于新增行数。
            let mut builder: crate::dialect::DialectQueryBuilder<Sqlite> = crate::dialect::DialectQueryBuilder::<Sqlite>::new(dialect, 
                "INSERT IGNORE INTO security_event (event_id, device_id, event_type, event_time, ingest_time, source, process_instance_id, severity, correlation_id, schema_version, payload, dedup_key) ",
            );
            builder.push_values(accepted, |mut b, event| {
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
            query
                .execute(&mut *tx)
                .await
                .map_err(|e| AEGIRNError::Database(format!("batch insert failed: {}", e)))?
                .rows_affected()
        };

        // 告警快照升级：同 `event_id/event_time` 冻结行不会被 INSERT IGNORE 覆盖；
        // 只有版本门接受的更高版本才允许显式更新快照内容（旧版本/同版本重放不进入）。
        for upgraded in &screen.upgraded_alerts {
            let result = sqlx::query(
                "UPDATE security_event SET \
                   device_id = ?, source = ?, process_instance_id = ?, severity = ?, \
                   correlation_id = ?, schema_version = ?, payload = ?, dedup_key = ? \
                 WHERE event_id = ? AND event_time = ? AND event_type = 'alert'",
            )
            .bind(upgraded.device_id.to_string())
            .bind(upgraded.source.clone())
            .bind(upgraded.process_instance_id.map(|v| v.to_string()))
            .bind(upgraded.severity as i8)
            .bind(upgraded.correlation_id.map(|v| v.to_string()))
            .bind(upgraded.schema_version as i16)
            .bind(upgraded.payload.clone())
            .bind(upgraded.dedup_key.clone())
            .bind(upgraded.event_id.to_string())
            .bind(upgraded.event_time)
            .execute(&mut *tx)
            .await
            .map_err(|e| AEGIRNError::Database(format!("alert snapshot upgrade failed: {}", e)))?;
            if result.rows_affected() != 1 {
                return Err(AEGIRNError::Database(format!(
                    "alert snapshot upgrade affected {} rows, expected 1",
                    result.rows_affected()
                )));
            }
        }

        // 载荷中的 ID 已被压缩，完整证据集在此写入字典化引用存储；
        // 与主事件同事务提交，避免「载荷截断后引用丢失」。
        if !screen.references.is_empty() {
            persist_alert_references(&mut tx, &screen.references).await?;
        }
        if capacity_dropped > 0 {
            record_drop_tx(
                &mut tx,
                "batch_writer.protect",
                "capacity_protect",
                capacity_dropped,
                "partial batch dropped by capacity protection",
            )
            .await?;
        }

        tx.commit()
            .await
            .map_err(|e| AEGIRNError::Database(format!("commit failed: {}", e)))?;

        // INSERT IGNORE 下 rows_affected = 实际插入行数；
        // 差值即为被幂等跳过的重复事件数。
        let duplicates = accepted.len() as u64 - affected + screen.duplicates;
        // 版本门禁实际接受的事件（含幂等重复的 event_id），供上层只对这些告警登记冷却。
        let accepted_ids: HashSet<uuid::Uuid> =
            screen.events.iter().map(|event| event.event_id).collect();
        debug!(
            inserted = affected,
            duplicates = duplicates,
            stale = screen.stale_suppressed,
            conflicts = screen.conflicts,
            "batch committed"
        );
        Ok((
            affected,
            duplicates,
            screen.stale_suppressed,
            screen.conflicts,
            accepted_ids,
        ))
    }
}

async fn record_drop_tx(
    tx: &mut Transaction<'_, Sqlite>,
    source: &str,
    reason: &str,
    count: u64,
    detail: &str,
) -> AEGIRNResult<()> {
    let now = crate::alert_version::now_text();
    sqlx::query(
        "INSERT INTO drop_record(recorded_at, source, reason, count, detail) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(now)
    .bind(source)
    .bind(reason)
    .bind(count as i64)
    .bind(detail)
    .execute(&mut **tx)
    .await
    .map(|_| ())
    .map_err(|e| AEGIRNError::Database(format!("drop record write failed: {e}")))
}

/// 写入耐久丢弃记录（供流水线队列丢弃等路径使用）。
pub async fn record_drop(
    db: &Database,
    source: &str,
    reason: &str,
    count: u64,
    detail: &str,
) -> AEGIRNResult<()> {
    record_drop_durable(db, source, reason, count, detail).await
}

async fn record_drop_durable(
    db: &Database,
    source: &str,
    reason: &str,
    count: u64,
    detail: &str,
) -> AEGIRNResult<()> {
    let mut tx = db.begin_immediate_sqlite().await?;
    record_drop_tx(&mut tx, source, reason, count, detail).await?;
    tx.commit()
        .await
        .map_err(|e| AEGIRNError::Database(format!("drop record commit failed: {e}")))
}

impl BatchOperations {
    fn record_write_lock_wait(&self, wait: Duration) {
        let micros = wait.as_micros().min(u64::MAX as u128) as u64;
        self.last_write_lock_wait_us.store(micros, Relaxed);
        self.write_lock_wait.record(wait);
    }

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
    use crate::retention::CapacityState;

    #[test]
    fn backoff_jitter_stays_within_bounded_window() {
        // 0 不放大抖动，直接返回 0。
        assert_eq!(backoff_with_jitter(0, 1), 0);
        for base in [1u64, 2, 100, 400, 1_600, 5_000] {
            let upper = base + (base / 2).max(1);
            for attempt in 1..=4 {
                let value = backoff_with_jitter(base, attempt);
                assert!(
                    value >= base && value <= upper,
                    "base={base} attempt={attempt} value={value} upper={upper}"
                );
            }
        }
    }

    #[test]
    fn backoff_jitter_spreads_retries_within_the_same_millisecond() {
        let base = 400u64;
        let samples: std::collections::HashSet<u64> =
            (0..32).map(|_| backoff_with_jitter(base, 1)).collect();
        assert!(
            samples.len() > 1,
            "抖动应让同一毫秒内的并发重试分散，实际样本={samples:?}"
        );
        assert!(samples.iter().all(|v| (base..=base + base / 2).contains(v)));
    }

    #[tokio::test]
    async fn committed_identifier_columns_match_the_event() {
        use aegirn_app_common::{CorrelationId, DeviceId, InstanceId};
        use aegirn_event_model::{EventType, Severity};

        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("events.db")).await;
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
        )
        .bind(event.event_id.to_string())
        .fetch_one(db.sqlite_pool().unwrap())
        .await
        .unwrap();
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

    /// 85% 加压削减：开关开启时，低价值聚合摘要（单触发/重复摘要）停止逐条落库；
    /// 高严重度、非聚合首报与普通事件不受影响；开关关闭（默认）时 Pressure 态
    /// 零削减，行为与既有部署一致。
    #[test]
    fn pressure_suppresses_low_value_summaries_only_when_enabled() {
        use aegirn_app_common::DeviceId;
        let make = |ty: EventType, sev: Severity, payload: serde_json::Value| {
            UnifiedEvent::new(
                DeviceId::new(),
                ty,
                Utc::now(),
                "pressure-screen",
                sev,
                payload,
            )
        };
        let repeat_summary = make(
            EventType::Alert,
            Severity::Medium,
            serde_json::json!({"rule_id": "r1", "aggregation": {"digest_seq": 1, "triggers": 10}}),
        );
        let single_summary = make(
            EventType::Alert,
            Severity::Low,
            serde_json::json!({"rule_id": "r2", "aggregation": {"digest_seq": 0, "triggers": 1}}),
        );
        let first_report = make(EventType::Alert, Severity::Medium, serde_json::json!({"rule_id": "r3"}));
        let high = make(
            EventType::Alert,
            Severity::High,
            serde_json::json!({"rule_id": "r4", "aggregation": {"digest_seq": 2, "triggers": 99}}),
        );
        let ordinary = make(EventType::File, Severity::Low, serde_json::json!({}));
        let batch = vec![
            repeat_summary,
            single_summary,
            first_report,
            high,
            ordinary,
        ];

        // 默认关闭：Pressure 态零削减。
        let guard = Arc::new(CapacityGuard::new(1000, 80));
        guard.observe(900); // Pressure（>= 85%）
        assert_eq!(guard.state(), CapacityState::Pressure);
        let writer = BatchWriter::new(BatchWriterConfig::default())
            .unwrap()
            .with_capacity_guard(guard);
        let (kept, dropped) = writer.screen(&batch);
        assert_eq!((kept.len(), dropped), (5, 0), "默认关闭时不做任何削减");
        assert_eq!(writer.metrics().pressure_low_value_suppressed, 0);

        // 开启：两条低价值摘要被抑制；首报/高危/普通事件保留，计数如实入账。
        let guard2 = Arc::new(CapacityGuard::new(1000, 80));
        guard2.observe(900);
        let writer2 = BatchWriter::new(BatchWriterConfig {
            suppress_low_value_on_pressure: true,
            ..Default::default()
        })
        .unwrap()
        .with_capacity_guard(guard2);
        let (kept, dropped) = writer2.screen(&batch);
        assert_eq!((kept.len(), dropped), (3, 0), "首报/高危/普通事件不受削减影响");
        assert!(
            kept.iter().any(|e| e.severity >= Severity::High),
            "高严重度摘要必须保留"
        );
        assert!(
            kept.iter().any(|e| e.payload.get("aggregation").is_none()),
            "非聚合首报告警必须保留"
        );
        assert_eq!(writer2.metrics().pressure_low_value_suppressed, 2);
    }

    #[tokio::test]
    async fn oversized_alert_payload_keeps_full_references_in_index() {
        use aegirn_app_common::DeviceId;
        use aegirn_event_model::{EventType, Severity};

        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("events.db")).await;
        let writer = BatchWriter::new(BatchWriterConfig::default()).unwrap();
        let ids: Vec<String> = (0..70).map(|_| uuid::Uuid::new_v4().to_string()).collect();
        let alert = UnifiedEvent::new(
            DeviceId::new(),
            EventType::Alert,
            Utc::now(),
            "compact-test",
            Severity::Medium,
            serde_json::json!({
                "rule_id": "net.high_conn_rate",
                "source_event_ids": ids,
            }),
        );
        let expected_refs = alert.payload["source_event_ids"].as_array().unwrap().len();
        let alert_id = alert.event_id.to_string();
        writer.write_batch(&db, &[alert.clone()]).await.unwrap();

        let stored: serde_json::Value = sqlx::query_scalar(
            "SELECT payload FROM security_event WHERE event_id = ?",
        )
        .bind(&alert_id)
        .fetch_one(db.sqlite_pool().unwrap())
        .await
        .unwrap();
        assert_eq!(
            stored["source_event_ids"].as_array().unwrap().len(),
            MAX_PERSISTED_ALERT_REFERENCES
        );
        assert_eq!(stored["source_event_ids_total"], expected_refs);
        assert_eq!(stored["source_event_ids_truncated"], true);

        let refs = crate::alert_evidence_store::alert_evidence_ids(&db, &alert_id)
            .await
            .unwrap();
        assert_eq!(refs.len(), expected_refs, "完整证据引用不得因载荷压缩丢失");
        let reverse = crate::alert_evidence_store::alerts_for_evidence(&db, &refs[0])
            .await
            .unwrap();
        assert_eq!(reverse, vec![alert_id.clone()]);

        // 重放同一事件必须幂等：字典化引用不产生重复行。
        writer.write_batch(&db, &[alert]).await.unwrap();
        let refs_after_replay = crate::alert_evidence_store::alert_evidence_ids(&db, &alert_id)
            .await
            .unwrap();
        assert_eq!(refs_after_replay, refs);
        db.close().await;
    }

    fn versioned_alert(
        alert_id: uuid::Uuid,
        at: DateTime<Utc>,
        version: i64,
        evidence: &str,
        reason: &str,
    ) -> UnifiedEvent {
        use aegirn_app_common::DeviceId;
        use aegirn_event_model::{EventType, Severity};
        let mut event = UnifiedEvent::new(
            DeviceId::new(),
            EventType::Alert,
            at,
            "version-test",
            Severity::High,
            serde_json::json!({
                "rule_id": "net.high_conn_rate.v1",
                "rule_version": "1.0.0",
                "alert_version": version,
                "reason": reason,
                "source_event_ids": [evidence],
            }),
        );
        event.event_id = alert_id;
        event.event_time = at;
        event
    }

    #[tokio::test]
    async fn alert_versions_reject_stale_replay_and_isolate_same_version_conflict() {
        use chrono::TimeDelta;
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("versions.db")).await;
        let writer = BatchWriter::new(BatchWriterConfig::default()).unwrap();
        let alert_id = uuid::Uuid::new_v4();
        let base = Utc::now() - TimeDelta::seconds(60);
        let e1 = uuid::Uuid::new_v4().to_string();
        let e2 = uuid::Uuid::new_v4().to_string();
        let e3 = uuid::Uuid::new_v4().to_string();

        let v1 = versioned_alert(alert_id, base, 1, &e1, "v1");
        let first = writer.write_batch(&db, &[v1.clone()]).await.unwrap();
        assert_eq!(first.inserted, 1);
        let refs = crate::alert_evidence_store::alert_evidence_ids(&db, &alert_id.to_string())
            .await
            .unwrap();
        assert_eq!(refs, vec![e1.clone()]);

        // v2 先到：接受并替换证据引用。
        let v2 = versioned_alert(alert_id, base + TimeDelta::seconds(1), 2, &e2, "v2");
        let second = writer.write_batch(&db, &[v2.clone()]).await.unwrap();
        assert_eq!(second.inserted, 1);
        let refs = crate::alert_evidence_store::alert_evidence_ids(&db, &alert_id.to_string())
            .await
            .unwrap();
        assert_eq!(refs, vec![e2.clone()], "新版本证据必须生效");

        // 旧版本重放（不同事件时间也不能穿过主键幂等）：不得覆盖 v2 状态或引用。
        let replay = versioned_alert(alert_id, base + TimeDelta::seconds(2), 1, &e1, "v1");
        let third = writer.write_batch(&db, &[replay]).await.unwrap();
        assert_eq!(third.inserted, 0);
        assert_eq!(third.suppressed_stale, 1);
        let refs = crate::alert_evidence_store::alert_evidence_ids(&db, &alert_id.to_string())
            .await
            .unwrap();
        assert_eq!(refs, vec![e2.clone()], "旧版本重放不得覆盖新引用");
        let rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM security_event WHERE event_id = ?",
        )
        .bind(alert_id.to_string())
        .fetch_one(db.sqlite_pool().unwrap())
        .await
        .unwrap();
        assert_eq!(rows, 2, "旧版本重放不得新增告警行");

        // 同版本不同内容：隔离记录，不覆盖。
        let conflict = versioned_alert(
            alert_id,
            base + TimeDelta::seconds(3),
            2,
            &e3,
            "v2-tampered",
        );
        let fourth = writer.write_batch(&db, &[conflict]).await.unwrap();
        assert_eq!(fourth.inserted, 0);
        assert_eq!(fourth.version_conflicts, 1);
        let conflicts: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM alert_version_conflict WHERE alert_id = ?",
        )
        .bind(alert_id.to_string())
        .fetch_one(db.sqlite_pool().unwrap())
        .await
        .unwrap();
        assert_eq!(conflicts, 1);
        let refs = crate::alert_evidence_store::alert_evidence_ids(&db, &alert_id.to_string())
            .await
            .unwrap();
        assert_eq!(refs, vec![e2.clone()], "冲突内容不得覆盖已接受引用");

        // 删除墓碑：删除后重放 v1/v2 都不得复活告警。
        sqlx::query("DELETE FROM security_event WHERE event_id = ?")
            .bind(alert_id.to_string())
            .execute(db.sqlite_pool().unwrap())
            .await
            .unwrap();
        crate::alert_version::tombstone_alert(&db, &alert_id.to_string())
            .await
            .unwrap();
        let after_delete = versioned_alert(alert_id, base + TimeDelta::seconds(4), 1, &e1, "v1");
        let fifth = writer.write_batch(&db, &[after_delete]).await.unwrap();
        assert_eq!(fifth.inserted, 0);
        assert_eq!(fifth.suppressed_stale, 1);
        let rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM security_event WHERE event_id = ?",
        )
        .bind(alert_id.to_string())
        .fetch_one(db.sqlite_pool().unwrap())
        .await
        .unwrap();
        assert_eq!(rows, 0, "删除后旧版本重放不得复活告警");
        db.close().await;
    }

    #[tokio::test]
    async fn protect_drop_is_durably_recorded() {
        use aegirn_app_common::DeviceId;
        use aegirn_event_model::{EventType, Severity};
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("drop.db")).await;
        let guard = Arc::new(CapacityGuard::new(1000, 80));
        guard.observe(1000);
        assert_eq!(guard.state(), CapacityState::Protect);
        let writer = BatchWriter::new(BatchWriterConfig::default())
            .unwrap()
            .with_capacity_guard(guard);
        let make = |severity: Severity| {
            UnifiedEvent::new(
                DeviceId::new(),
                EventType::File,
                Utc::now(),
                "drop-test",
                severity,
                serde_json::json!({}),
            )
        };
        let ordinary = make(Severity::Low);
        let protected = make(Severity::High);

        // 部分丢弃：写入成功且耐久记录 1 条。
        let partial = writer
            .write_batch(&db, &[ordinary.clone(), protected])
            .await
            .unwrap();
        assert_eq!(partial.dropped_by_capacity, 1);
        // 整批丢弃：仍返回 Ok，但必须先写耐久记录。
        let full = writer.write_batch(&db, &[ordinary]).await.unwrap();
        assert_eq!(full.dropped_by_capacity, 1);
        let records: Vec<(i64, String)> = sqlx::query_as(
            "SELECT count, source FROM drop_record ORDER BY id",
        )
        .fetch_all(db.sqlite_pool().unwrap())
        .await
        .unwrap();
        assert_eq!(records.len(), 2, "部分丢弃与整批丢弃都必须耐久记录");
        assert_eq!(records[0].0, 1);
        assert!(records.iter().all(|(_, source)| source == "batch_writer.protect"));
        db.close().await;
    }

    #[tokio::test]
    async fn protect_drop_record_failure_returns_error_and_rolls_back_batch() {
        use aegirn_app_common::DeviceId;
        use aegirn_event_model::{EventType, Severity};
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("drop_fail.db")).await;
        let pool = db.sqlite_pool().unwrap();
        sqlx::query(
            "CREATE TRIGGER fail_drop_record BEFORE INSERT ON drop_record \
             BEGIN SELECT RAISE(ABORT, 'forced drop_record failure'); END",
        )
        .execute(pool)
        .await
        .unwrap();
        let guard = Arc::new(CapacityGuard::new(1000, 80));
        guard.observe(1000);
        let writer = BatchWriter::new(BatchWriterConfig {
            max_retries: 0,
            ..Default::default()
        })
        .unwrap()
        .with_capacity_guard(guard);
        let make = |severity: Severity| {
            UnifiedEvent::new(
                DeviceId::new(),
                EventType::File,
                Utc::now(),
                "drop-fail",
                severity,
                serde_json::json!({}),
            )
        };
        // 部分丢弃批次：drop_record 失败必须整体回滚并返回错误。
        let result = writer
            .write_batch(&db, &[make(Severity::Low), make(Severity::High)])
            .await;
        assert!(result.is_err(), "丢弃记录失败不得返回成功");
        let events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_event")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(events, 0, "drop_record 失败时主事件不得提交");
        // 整批丢弃：同样不得伪装成功。
        let full = writer.write_batch(&db, &[make(Severity::Low)]).await;
        assert!(full.is_err());
        db.close().await;
    }

    #[tokio::test]
    async fn disk_pressure_triggers_batch_writer_protection_of_ordinary_events() {
        use aegirn_app_common::DeviceId;
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("disk-pressure.db")).await;
        let guard = Arc::new(CapacityGuard::new(0, 80));
        // 逻辑预算不启用；仅物理磁盘压力为真。
        guard.observe_disk(1024, 2048);
        assert!(guard.protecting());
        assert_eq!(guard.state(), CapacityState::Normal);
        let writer = BatchWriter::new(BatchWriterConfig::default())
            .unwrap()
            .with_capacity_guard(guard);
        let ordinary = UnifiedEvent::new(
            DeviceId::new(),
            EventType::File,
            Utc::now(),
            "disk-pressure-test",
            Severity::Low,
            serde_json::json!({}),
        );
        let alert = UnifiedEvent::new(
            DeviceId::new(),
            EventType::Alert,
            Utc::now(),
            "disk-pressure-test",
            Severity::High,
            serde_json::json!({"rule_id": "r"}),
        );
        let result = writer.write_batch(&db, &[ordinary, alert]).await.unwrap();
        assert_eq!(result.dropped_by_capacity, 1, "ordinary event dropped under disk pressure");
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_event")
            .fetch_one(db.sqlite_pool().unwrap())
            .await
            .unwrap();
        assert_eq!(rows, 1, "only the protected alert row is persisted");
        let drop: (String, i64) = sqlx::query_as("SELECT reason, count FROM drop_record")
            .fetch_one(db.sqlite_pool().unwrap())
            .await
            .unwrap();
        assert_eq!(drop.0, "capacity_protect");
        assert_eq!(drop.1, 1);
        db.close().await;
    }

    #[tokio::test]
    async fn alert_reference_boundaries_duplicates_and_replay_keep_full_references() {
        use aegirn_app_common::DeviceId;
        use aegirn_event_model::{EventType, Severity};
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("f6-boundary.db")).await;
        let writer = BatchWriter::new(BatchWriterConfig::default()).unwrap();
        let pool = db.sqlite_pool().unwrap();

        let make_alert = |ids: Vec<String>, rule: &str| {
            UnifiedEvent::new(
                DeviceId::new(),
                EventType::Alert,
                Utc::now(),
                "f6-boundary",
                Severity::Medium,
                serde_json::json!({"rule_id": rule, "source_event_ids": ids}),
            )
        };

        // 1) 恰好 64 条唯一引用：不得标记截断。
        let ids64: Vec<String> = (0..64).map(|_| uuid::Uuid::new_v4().to_string()).collect();
        let alert64 = make_alert(ids64.clone(), "f6.exact64");
        writer.write_batch(&db, &[alert64.clone()]).await.unwrap();
        let stored64: serde_json::Value =
            sqlx::query_scalar("SELECT payload FROM security_event WHERE event_id = ?")
                .bind(alert64.event_id.to_string())
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(stored64["source_event_ids"].as_array().unwrap().len(), 64);
        assert!(stored64.get("source_event_ids_truncated").is_none());
        let refs64 = crate::alert_evidence_store::alert_evidence_ids(&db, &alert64.event_id.to_string())
            .await
            .unwrap();
        assert_eq!(refs64, ids64);

        // 2) 65 条唯一引用：载荷截断为 64，完整引用保留 65。
        let ids65: Vec<String> = (0..65).map(|_| uuid::Uuid::new_v4().to_string()).collect();
        let alert65 = make_alert(ids65.clone(), "f6.exact65");
        writer.write_batch(&db, &[alert65.clone()]).await.unwrap();
        let stored65: serde_json::Value =
            sqlx::query_scalar("SELECT payload FROM security_event WHERE event_id = ?")
                .bind(alert65.event_id.to_string())
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(stored65["source_event_ids"].as_array().unwrap().len(), 64);
        assert_eq!(stored65["source_event_ids_total"], 65);
        assert_eq!(stored65["source_event_ids_truncated"], true);
        let refs65 = crate::alert_evidence_store::alert_evidence_ids(&db, &alert65.event_id.to_string())
            .await
            .unwrap();
        assert_eq!(refs65, ids65, "all 65 unique references kept in dictionary/index");
        let index65: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM alert_evidence_index WHERE alert_id = ?")
                .bind(alert65.event_id.to_string())
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(index65, 65);
        let count_mismatch: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM evidence_pin_state s JOIN alert_evidence_index i ON i.pin_id = s.pin_id              WHERE i.alert_id = ? AND s.ref_count != 1",
        )
        .bind(alert65.event_id.to_string())
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(count_mismatch, 0, "each referenced pin has ref_count=1");

        // 3) 重复/大小写/空白引用：按规范化去重后统计，不因重复条目误判超限。
        let uniq: Vec<String> = (0..40).map(|_| uuid::Uuid::new_v4().to_string()).collect();
        let mut duplicated = Vec::new();
        for id in &uniq {
            duplicated.push(format!("  {}  ", id.to_uppercase()));
            duplicated.push(id.clone());
        }
        assert_eq!(duplicated.len(), 80);
        let alert_dup = make_alert(duplicated, "f6.duplicates");
        writer.write_batch(&db, &[alert_dup.clone()]).await.unwrap();
        let stored_dup: serde_json::Value =
            sqlx::query_scalar("SELECT payload FROM security_event WHERE event_id = ?")
                .bind(alert_dup.event_id.to_string())
                .fetch_one(pool)
                .await
                .unwrap();
        assert!(
            stored_dup.get("source_event_ids_truncated").is_none(),
            "duplicates must be deduplicated before truncation decision"
        );
        let refs_dup = crate::alert_evidence_store::alert_evidence_ids(&db, &alert_dup.event_id.to_string())
            .await
            .unwrap();
        assert_eq!(refs_dup.len(), 40);
        assert_eq!(refs_dup, uniq, "first-occurrence order preserved, normalized lowercase");
        let reverse = crate::alert_evidence_store::alerts_for_evidence(&db, &format!("  {}  ", uniq[0].to_uppercase()))
            .await
            .unwrap();
        assert_eq!(reverse, vec![alert_dup.event_id.to_string()]);

        // 4) 重放同一批：字典/引用束/反向索引/计数均不重复增加。
        let replay = writer.write_batch(&db, &[alert_dup.clone(), alert65.clone()]).await.unwrap();
        assert_eq!(replay.inserted, 0);
        assert!(replay.duplicates >= 2);
        let refs_dup_after = crate::alert_evidence_store::alert_evidence_ids(&db, &alert_dup.event_id.to_string())
            .await
            .unwrap();
        assert_eq!(refs_dup_after, refs_dup);
        let dup_index: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM alert_evidence_index WHERE alert_id = ?")
                .bind(alert_dup.event_id.to_string())
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(dup_index, 40, "replay must not duplicate reverse index rows");
        let bad_counts: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM evidence_pin_state s WHERE s.pin_id IN              (SELECT pin_id FROM alert_evidence_index WHERE alert_id = ?) AND s.ref_count != 1",
        )
        .bind(alert_dup.event_id.to_string())
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(bad_counts, 0);
        // 完整引用核对：所有 pin 都在字典中有映射且源引用可反查。
        let orphan_pins: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM alert_evidence_index i LEFT JOIN evidence_id_map m ON m.pin_id = i.pin_id              WHERE i.alert_id = ? AND m.pin_id IS NULL",
        )
        .bind(alert65.event_id.to_string())
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(orphan_pins, 0);
        db.close().await;
    }

    #[tokio::test]
    async fn alert_snapshot_freeze_version_upgrade_and_replay_are_bound() {
        use aegirn_app_common::DeviceId;
        use aegirn_event_model::{EventType, Severity};
        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("f7-snapshot.db")).await;
        let writer = BatchWriter::new(BatchWriterConfig::default()).unwrap();
        let pool = db.sqlite_pool().unwrap();
        let e1 = uuid::Uuid::new_v4().to_string();
        let e2 = uuid::Uuid::new_v4().to_string();
        let now = Utc::now();
        let mut alert_v1 = UnifiedEvent::new(
            DeviceId::new(),
            EventType::Alert,
            now,
            "f7-snapshot",
            Severity::High,
            serde_json::json!({
                "rule_id": "f7.snapshot",
                "rule_version": "1.0.0",
                "alert_version": 1,
                "reason": "v1",
                "source_event_ids": [e1]
            }),
        );
        alert_v1.dedup_key = Some("f7:v1".to_string());
        let alert_id = alert_v1.event_id.to_string();
        writer.write_batch(&db, &[alert_v1.clone()]).await.unwrap();

        let blob_v1: Vec<u8> = sqlx::query_scalar(
            "SELECT evidence_ids FROM alert_evidence_ref_v2 WHERE alert_id = ?",
        )
        .bind(&alert_id)
        .fetch_one(pool)
        .await
        .unwrap();
        let payload_v1: serde_json::Value =
            sqlx::query_scalar("SELECT payload FROM security_event WHERE event_id = ?")
                .bind(&alert_id)
                .fetch_one(pool)
                .await
                .unwrap();

        // 同版本重放：快照与引用冻结不变，不得重复写入。
        let replay_same = writer.write_batch(&db, &[alert_v1.clone()]).await.unwrap();
        assert_eq!(replay_same.inserted, 0);
        assert!(replay_same.duplicates >= 1);
        let blob_after_replay: Vec<u8> = sqlx::query_scalar(
            "SELECT evidence_ids FROM alert_evidence_ref_v2 WHERE alert_id = ?",
        )
        .bind(&alert_id)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(blob_after_replay, blob_v1);
        let payload_after_replay: serde_json::Value =
            sqlx::query_scalar("SELECT payload FROM security_event WHERE event_id = ?")
                .bind(&alert_id)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(payload_after_replay, payload_v1);

        // 更高版本：快照显式升级到 v2；旧证据引用被剪除，新引用建立。
        let mut alert_v2 = alert_v1.clone();
        alert_v2.payload["alert_version"] = serde_json::json!(2);
        alert_v2.payload["reason"] = serde_json::json!("v2");
        alert_v2.payload["source_event_ids"] = serde_json::json!([e2]);
        alert_v2.dedup_key = Some("f7:v2".to_string());
        writer.write_batch(&db, &[alert_v2.clone()]).await.unwrap();
        let stored: serde_json::Value =
            sqlx::query_scalar("SELECT payload FROM security_event WHERE event_id = ?")
                .bind(&alert_id)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(stored["reason"], "v2", "higher version must upgrade the frozen snapshot");
        let version_state: i64 = sqlx::query_scalar(
            "SELECT accepted_version FROM alert_version_state WHERE alert_id = ?",
        )
        .bind(&alert_id)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(version_state, 2);
        let refs = crate::alert_evidence_store::alert_evidence_ids(&db, &alert_id)
            .await
            .unwrap();
        assert_eq!(refs, vec![e2.clone()], "snapshot upgrade rebinds evidence to v2");
        let shared_count: i64 = sqlx::query_scalar(
            "SELECT s.ref_count FROM evidence_pin_state s JOIN evidence_id_map m ON m.pin_id = s.pin_id WHERE m.evidence_id = ?",
        )
        .bind(&e1)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(shared_count, 0, "old snapshot evidence reference must be reconciled");

        // 旧版本重放：墓碑/版本门拒绝，不得覆盖 v2 快照或引用。
        let stale = writer.write_batch(&db, &[alert_v1]).await.unwrap();
        assert_eq!(stale.inserted, 0);
        assert!(stale.suppressed_stale >= 1);
        let stored_after_stale: serde_json::Value =
            sqlx::query_scalar("SELECT payload FROM security_event WHERE event_id = ?")
                .bind(&alert_id)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(stored_after_stale["reason"], "v2");
        let refs_after_stale = crate::alert_evidence_store::alert_evidence_ids(&db, &alert_id)
            .await
            .unwrap();
        assert_eq!(refs_after_stale, vec![e2]);
        // 快照边界一致：引用束 alert_time 必须绑定当前告警行 event_time。
        let mismatch: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM alert_evidence_ref_v2 r              WHERE r.alert_id = ? AND NOT EXISTS (SELECT 1 FROM security_event e                WHERE e.event_id = r.alert_id AND e.event_type = 'alert' AND e.event_time = r.alert_time)",
        )
        .bind(&alert_id)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(mismatch, 0);
        db.close().await;
    }

    /// 冷却只在持久化成功后登记：成功的同 rule+subject 告警仍被抑制（既有语义保持）。
    #[tokio::test]
    async fn alert_cooldown_registers_after_successful_persistence() {
        use aegirn_app_common::DeviceId;
        use aegirn_event_model::{EventType, Severity};

        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("cooldown-ok.db")).await;
        let writer = BatchWriter::new(BatchWriterConfig::default()).unwrap();
        let device = DeviceId::new();
        let make = |source: &str| {
            UnifiedEvent::new(
                device,
                EventType::Alert,
                Utc::now(),
                source,
                Severity::Medium,
                serde_json::json!({"rule_id": "cooldown.registry"}),
            )
        };

        let first = writer.write_batch(&db, &[make("cooldown-first")]).await.unwrap();
        assert_eq!(first.inserted, 1);
        assert_eq!(first.suppressed_by_alert_cooldown, 0);

        let second = writer.write_batch(&db, &[make("cooldown-second")]).await.unwrap();
        assert_eq!(second.inserted, 0);
        assert_eq!(second.suppressed_by_alert_cooldown, 1, "写成功后冷却必须生效");
        assert_eq!(writer.metrics().alert_cooldown_suppressed, 1);
        db.close().await;
    }

    /// 同批内相同 rule+subject 的重复告警仍当场抑制（登记推迟不改变批内语义）。
    #[tokio::test]
    async fn alert_cooldown_suppresses_same_rule_subject_within_one_batch() {
        use aegirn_app_common::DeviceId;
        use aegirn_event_model::{EventType, Severity};

        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("cooldown-batch.db")).await;
        let writer = BatchWriter::new(BatchWriterConfig::default()).unwrap();
        let device = DeviceId::new();
        let make = |source: &str| {
            UnifiedEvent::new(
                device,
                EventType::Alert,
                Utc::now(),
                source,
                Severity::Medium,
                serde_json::json!({"rule_id": "cooldown.inbatch"}),
            )
        };
        let result = writer
            .write_batch(&db, &[make("batch-a"), make("batch-b")])
            .await
            .unwrap();
        assert_eq!(result.inserted, 1);
        assert_eq!(result.suppressed_by_alert_cooldown, 1);
        db.close().await;
    }

    /// 写失败不得提前占用冷却位：失败后同一 rule+subject 的新告警必须能正常落库。
    #[tokio::test]
    async fn failed_write_does_not_occupy_alert_cooldown() {
        use aegirn_app_common::DeviceId;
        use aegirn_event_model::{EventType, Severity};

        let dir = tempfile::tempdir().unwrap();
        let db = crate::test_support::connect_sqlite(&dir.path().join("cooldown-fail.db")).await;
        let pool = db.sqlite_pool().unwrap();
        sqlx::query(
            "CREATE TRIGGER fail_cooldown_alert BEFORE INSERT ON security_event \
             WHEN NEW.source = 'cooldown-fail' \
             BEGIN SELECT RAISE(ABORT, 'forced cooldown write failure'); END",
        )
        .execute(pool)
        .await
        .unwrap();
        let writer = BatchWriter::new(BatchWriterConfig {
            max_retries: 0,
            ..Default::default()
        })
        .unwrap();
        let device = DeviceId::new();
        let make = |source: &str| {
            UnifiedEvent::new(
                device,
                EventType::Alert,
                Utc::now(),
                source,
                Severity::Medium,
                serde_json::json!({"rule_id": "cooldown.registry"}),
            )
        };

        assert!(writer.write_batch(&db, &[make("cooldown-fail")]).await.is_err());
        sqlx::query("DROP TRIGGER fail_cooldown_alert")
            .execute(pool)
            .await
            .unwrap();

        let retry = writer.write_batch(&db, &[make("cooldown-retry")]).await.unwrap();
        assert_eq!(retry.inserted, 1, "写失败未落库的告警不得占用冷却位");
        assert_eq!(retry.suppressed_by_alert_cooldown, 0);
        assert_eq!(writer.metrics().alert_cooldown_suppressed, 0);
        db.close().await;
    }
}
