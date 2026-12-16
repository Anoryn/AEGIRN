//! 告警聚合与冷却（P3）：把「同一规则 × 同一主体 × 同一时间窗」的重复触发
//! 收敛为一条可追溯的告警，同时保留原始事件引用与真实触发次数。
//!
//! 背景（P2 真实运行暴露）：`net.high_conn_rate` 单分钟产生 1,048 条告警、
//! `alerts_dropped` 累计超过 30,000。根因不是阈值，而是**身份**：
//! 检测阶段的 `dedup_key` 由「规则 + 完整证据集 + 时间桶」散列得到，阈值类规则每次
//! 评估的证据集都不同（滑动窗口多了一条连接），因此每次评估都被视为全新告警。
//! 该键只能抑制「完全相同的重放」，无法识别「同一主体在窗口内持续越限」。
//!
//! 本模块补上一层与证据集无关的**聚合身份**：`(rule_id, rule_version, subject)`，
//! 再叠加一个**确定性时间网格**（tumbling cycle）得到真正的告警身份。
//!
//! 幂等模型（P3.2，根治「重放多出告警」）：
//! - 周期边界由**事件时间**的 Unix 时间戳对齐切分：`cycle = floor(event_time / cycle_secs)`，
//!   与首条到达顺序、批次划分、进程重启全部无关；
//! - 同一 `(身份, 周期)` 只可能存在一条聚合告警：`event_id = UUIDv5(身份|周期)`，
//!   `event_time = 周期起点`，两者都是确定性的，因此数据库主键 `(event_id, event_time)`
//!   的 `INSERT IGNORE` 就是可靠的持久化幂等约束，不依赖进程内状态；
//! - 单次触发（周期内只有一条命中）保持原始确定性 `event_id`，与 P2 完全一致；
//!   例外：迟到的历史周期（周期终点早于当前处理时刻）即使只有一次命中，也必须以
//!   聚合身份输出，否则原始 `event_id` 逐条不同、`emitted_ids` 无法收敛，同一
//!   `rule × subject` 的历史告警会被反复写出；
//! - 周期内生命周期两段：**首次输出段**（首个命中立即落地，不引入检测时延）与
//!   **累积段**（后续命中只累积计数与证据，周期结束时输出一条汇总）。
//!
//! 因此同一主体同一规则的告警速率上界为 `2 / cycle_secs`，真实触发次数、证据引用、
//! 时间范围全部保留在载荷中，不做任何隐藏。
//!
//! 有界性：活跃周期表有硬上限，满载时强制冲出最早期周期（先写出，不丢弃）；
//! 证据引用有上限，超出后截断并显式标记 `evidence_truncated`，绝不伪造引用。

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use chrono::{DateTime, TimeDelta, Utc};
use serde::Serialize;
use aegirn_event_model::{Severity, UnifiedEvent};
use uuid::Uuid;

/// 聚合身份命名空间。变更即代表聚合告警幂等语义变化，需评估历史数据。
const AGG_NAMESPACE: Uuid = Uuid::from_u128(0xa9d3_5f28_4c71_4e60_9b18_2d7a_c5e3_1064);

/// 写入载荷的算法版本，用于判定一条告警是否经过 P3 聚合。
///
/// `p3.1` → `p3.2`：聚合周期由「首条到达时刻起算」改为「事件时间的确定性网格」，
/// 聚合告警的 `event_id`/`event_time` 语义随之改变。历史告警不受影响（只读），
/// 新旧身份不会碰撞（v5 输入中周期编号的语义已不同）。
pub const AGGREGATION_VERSION: &str = "p3.2";

/// 聚合策略配置。所有字段均有默认值，`validate` 保证不会出现无界配置。
#[derive(Debug, Clone, Serialize)]
pub struct AlertAggregationConfig {
    /// 是否启用聚合。关闭后行为与 P2 完全一致（每次命中一条告警）。
    pub enabled: bool,
    /// 高风险（High/Critical）累积段秒数。`0` = 不延迟，周期开启即输出。
    pub high_bucket_secs: u64,
    /// 中风险累积段秒数。
    pub medium_bucket_secs: u64,
    /// 低风险累积段秒数。
    pub low_bucket_secs: u64,
    /// 高风险输出后的冷却秒数。
    pub high_cooldown_secs: u64,
    /// 中风险输出后的冷却秒数。
    pub medium_cooldown_secs: u64,
    /// 低风险输出后的冷却秒数。
    pub low_cooldown_secs: u64,
    /// 同时打开的聚合周期上限（硬上限）。
    pub max_open_buckets: usize,
    /// 单条告警保留的原始事件引用上限。
    pub max_evidence_ids: usize,
    /// 已完成周期身份的保留上限（用于抑制重复输出）。
    pub max_emitted_ids: usize,
}

impl Default for AlertAggregationConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            // 依据：P3 的首要目标是**不引入检测时延退化**。首次触发一律立即输出，
            // 重复抑制完全由冷却段承担；延迟聚合窗口保留为可选的运维手段（设为 >0 生效）。
            high_bucket_secs: 0,
            medium_bucket_secs: 0,
            low_bucket_secs: 0,
            // 冷却用于根治风暴：同一主体同一规则在冷却期内只保留一条告警。
            // 依据：`net.high_conn_rate` 这类持续性状态在数十秒到数分钟内重复提示无新增信息。
            high_cooldown_secs: 60,
            medium_cooldown_secs: 180,
            low_cooldown_secs: 300,
            // 依据：默认检测主体上限为 4096；1024 个并发聚合周期已远超个人终端实际。
            max_open_buckets: 1024,
            max_evidence_ids: 32,
            max_emitted_ids: 2048,
        }
    }
}

impl AlertAggregationConfig {
    /// 校验配置边界。false 表示非法，调用方应退回默认值。
    pub fn validate(&self) -> bool {
        let buckets = [
            self.high_bucket_secs,
            self.medium_bucket_secs,
            self.low_bucket_secs,
        ];
        let cooldowns = [
            self.high_cooldown_secs,
            self.medium_cooldown_secs,
            self.low_cooldown_secs,
        ];
        buckets.iter().all(|v| *v <= 3600)
            && cooldowns.iter().all(|v| *v <= 86_400)
            && (1..=65_536).contains(&self.max_open_buckets)
            && (1..=256).contains(&self.max_evidence_ids)
            && (1..=65_536).contains(&self.max_emitted_ids)
    }

    fn window_for(&self, severity: Severity) -> (u64, u64) {
        match severity {
            Severity::Critical | Severity::High => (self.high_bucket_secs, self.high_cooldown_secs),
            Severity::Medium => (self.medium_bucket_secs, self.medium_cooldown_secs),
            Severity::Low | Severity::Info => (self.low_bucket_secs, self.low_cooldown_secs),
        }
    }

    /// 聚合周期长度（秒）：确定性的时间网格宽度。
    ///
    /// 取值规则：显式开启的延迟窗口（`bucket_secs > 0`）优先，否则取冷却期；最小 1 秒。
    /// 依据：延迟窗口模式本来就以窗口为输出节奏；默认（窗口 = 0，立即输出）以冷却期
    /// 作为周期长度，保证「每周期 ≤ 2 条告警」的速率上界与 P3.1 名义速率一致。
    fn cycle_secs(&self, severity: Severity) -> u64 {
        let (window, cooldown) = self.window_for(severity);
        let secs = if window > 0 { window } else { cooldown };
        secs.max(1)
    }

    /// 事件时间所属周期：`floor(timestamp / cycle_secs)` 与周期宽度。
    ///
    /// `div_euclid` 保证负时间戳（1970 年之前）同样向下取整，不产生半开区间错位。
    fn cycle_of(&self, severity: Severity, at: DateTime<Utc>) -> (i64, u64) {
        let secs = self.cycle_secs(severity);
        (at.timestamp().div_euclid(secs as i64), secs)
    }
}

/// 周期起点：确定性的对齐时刻，同时作为聚合告警的 `event_time`。
fn cycle_start(cycle: i64, cycle_secs: u64) -> DateTime<Utc> {
    let secs = cycle.saturating_mul(cycle_secs as i64);
    DateTime::from_timestamp(secs, 0).unwrap_or_else(Utc::now)
}

/// 聚合指标（只读快照），覆盖验收要求的可观测口径。
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct AlertAggregationMetrics {
    /// 进入聚合层的原始命中数（规则/关联的真实触发次数）。
    pub raw_triggers: u64,
    /// 实际产出的告警数（聚合后）。
    pub alerts_emitted: u64,
    /// 被合并进已有周期的命中数。
    pub aggregated_triggers: u64,
    /// 处于冷却段因此未产生新告警的命中数。
    pub cooldown_suppressed: u64,
    /// 与已输出告警身份完全相同的重复（幂等抑制）次数。
    pub dedup_suppressed: u64,
    /// 因周期表满载被强制冲出的周期数（先写出，不丢）。
    pub forced_flushes: u64,
    /// 因调用方无余量而暂存失败的告警数（有界降级，可观测）。
    pub deferred_dropped: u64,
    /// 当前打开（累积或冷却）的周期数。
    pub active_buckets: u64,
}

/// 单次 `offer` 的结果分类，便于调用方记账。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferOutcome {
    /// 新周期开始，暂无告警输出。
    Opened,
    /// 已合并进累积段。
    Merged,
    /// 冷却段内被抑制（命中已累积，不丢）。
    CooldownSuppressed,
    /// 该命中直接产出了告警（周期到期或身份不可聚合）。
    Emitted,
}

#[derive(Default)]
struct AggregationCounters {
    raw_triggers: AtomicU64,
    alerts_emitted: AtomicU64,
    aggregated_triggers: AtomicU64,
    cooldown_suppressed: AtomicU64,
    dedup_suppressed: AtomicU64,
    forced_flushes: AtomicU64,
    deferred_dropped: AtomicU64,
}

/// 一个聚合周期（确定性时间网格上的一个格子）。
struct Bucket {
    /// 周期表键：`身份|周期编号`。
    key: String,
    /// 聚合身份 `rule|version|subject`，参与派生确定性 event_id。
    identity: String,
    /// 确定性周期编号 `floor(event_time / cycle_secs)`。
    cycle: i64,
    /// 周期宽度（秒）。
    cycle_secs: u64,
    /// 周期内首条命中的事件时间（仅作载荷 `window_start` 展示，不参与身份派生）。
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    /// 本轮累积的触发次数（本周期内尚未输出/待汇总的命中数）。
    triggers: u64,
    /// 本周期累计原始命中总数（含首次输出），用于窗口汇总与口径核对。
    cumulative_hits: u64,
    /// 本周期已输出的告警事件数（1 = 首报；2 = 首个摘要；依此类推）。
    emitted_count: u64,
    /// 有界证据引用（去重后保留前 `max_evidence_ids` 条）。
    evidence: Vec<Uuid>,
    /// 本轮出现过的证据引用总数（可大于 `evidence.len()`）。
    evidence_total: u64,
    /// 本轮处于累积段内被抑制的次数（仅用于观测）。
    suppressed: u64,
    /// 首条触发的原始告警，作为输出模板（保留 device/correlation 等上下文）。
    template: UnifiedEvent,
    /// 周期结束时刻（= 周期起点 + cycle_secs）。
    due_at: DateTime<Utc>,
    /// 本周期首条告警是否已输出（输出后剩余的命中进入累积段）。
    emitted_first: bool,
    /// 创建时该周期是否已结束（迟到/历史周期）。
    /// 此类周期必须以聚合身份输出，即便本周期只有一次触发，
    /// 否则原始 event_id 逐条不同，`emitted_ids` 永远无法收敛。
    late: bool,
}

/// 告警聚合器。每个阶段持有独立实例，全部状态有界。
pub struct AlertAggregator {
    config: AlertAggregationConfig,
    buckets: HashMap<String, Bucket>,
    /// 已输出告警身份的有界环，用于抑制重复输出。
    emitted_ids: VecDeque<Uuid>,
    counters: AggregationCounters,
}

/// `offer` 的返回值：分类 + 因满载而强制冲出的告警。
#[derive(Debug, Default)]
pub struct OfferResult {
    pub outcome: Option<OfferOutcome>,
    pub closed: Vec<UnifiedEvent>,
}

impl OfferResult {
    fn outcome(outcome: OfferOutcome) -> Self {
        Self {
            outcome: Some(outcome),
            closed: Vec::new(),
        }
    }
}

impl AlertAggregator {
    pub fn new(config: AlertAggregationConfig) -> Self {
        let capacity = config.max_emitted_ids.min(4096).max(1);
        Self {
            config,
            buckets: HashMap::new(),
            emitted_ids: VecDeque::with_capacity(capacity),
            counters: AggregationCounters::default(),
        }
    }

    pub fn config(&self) -> &AlertAggregationConfig {
        &self.config
    }

    pub fn metrics(&self) -> AlertAggregationMetrics {
        AlertAggregationMetrics {
            raw_triggers: self.counters.raw_triggers.load(Relaxed),
            alerts_emitted: self.counters.alerts_emitted.load(Relaxed),
            aggregated_triggers: self.counters.aggregated_triggers.load(Relaxed),
            cooldown_suppressed: self.counters.cooldown_suppressed.load(Relaxed),
            dedup_suppressed: self.counters.dedup_suppressed.load(Relaxed),
            forced_flushes: self.counters.forced_flushes.load(Relaxed),
            deferred_dropped: self.counters.deferred_dropped.load(Relaxed),
            active_buckets: self.buckets.len() as u64,
        }
    }

    /// 提交一条原始告警。
    ///
    /// 未到期时只合并；到期时先输出该周期，再开启新周期（旧告警随 `closed` 返回）。
    pub fn offer(&mut self, alert: UnifiedEvent, now: DateTime<Utc>) -> OfferResult {
        self.counters.raw_triggers.fetch_add(1, Relaxed);
        // 关键告警（Critical）首报不受普通冷却/聚合窗口抑制，立即输出；
        // 但完全相同身份（event_id）的重复重放仍按幂等抑制，避免同异常重复生成。
        if alert.severity == aegirn_event_model::Severity::Critical {
            if self.emitted_ids.iter().any(|id| *id == alert.event_id) {
                self.counters.dedup_suppressed.fetch_add(1, Relaxed);
                return OfferResult {
                    outcome: Some(OfferOutcome::CooldownSuppressed),
                    closed: Vec::new(),
                };
            }
            if self.emitted_ids.len() >= self.config.max_emitted_ids {
                self.emitted_ids.pop_front();
            }
            self.emitted_ids.push_back(alert.event_id);
            self.counters.alerts_emitted.fetch_add(1, Relaxed);
            return OfferResult {
                outcome: Some(OfferOutcome::Emitted),
                closed: vec![alert],
            };
        }
        if !self.config.enabled {
            return OfferResult {
                outcome: Some(OfferOutcome::Emitted),
                closed: vec![alert],
            };
        }
        let Some((rule_id, rule_version)) = identity_parts(&alert) else {
            // 载荷不可解析：不猜身份，直接输出，避免把不同规则错误合并。
            return OfferResult {
                outcome: Some(OfferOutcome::Emitted),
                closed: vec![alert],
            };
        };
        let identity = format!("{rule_id}|{rule_version}|{}", subject_of(&alert));
        let (window_secs, _cooldown) = self.config.window_for(alert.severity);
        // 周期由**事件时间**决定：重放/换批次/重启都不会改变归属的周期。
        let (cycle, cycle_secs) = self.config.cycle_of(alert.severity, alert.event_time);
        let key = format!("{identity}|{cycle}");

        let mut closed: Vec<UnifiedEvent> = Vec::new();
        match self.buckets.get_mut(&key) {
            Some(bucket) if now < bucket.due_at => {
                bucket.triggers = bucket.triggers.saturating_add(1);
                bucket.cumulative_hits = bucket.cumulative_hits.saturating_add(1);
                bucket.last_seen = bucket.last_seen.max(alert.event_time);
                bucket.evidence_total = bucket.evidence_total.saturating_add(1);
                let emitted_first = bucket.emitted_first;
                if emitted_first {
                    bucket.suppressed = bucket.suppressed.saturating_add(1);
                }
                let max_ids = self.config.max_evidence_ids;
                merge_evidence(&mut bucket.evidence, &alert, max_ids);
                if emitted_first {
                    // 首条告警已落地：后续命中不重复输出，只累积到周期结束的汇总。
                    self.counters.cooldown_suppressed.fetch_add(1, Relaxed);
                    return OfferResult::outcome(OfferOutcome::CooldownSuppressed);
                }
                self.counters.aggregated_triggers.fetch_add(1, Relaxed);
                return OfferResult::outcome(OfferOutcome::Merged);
            }
            Some(_) => {
                // 已到期但尚未被 flush（周期跨越了当前事件时间）：先输出旧周期。
                if let Some(bucket) = self.buckets.remove(&key) {
                    if let Some(event) = self.emit(bucket, now, false) {
                        closed.push(event);
                    }
                }
            }
            None => {}
        }

        // 周期表硬上限：先冲出最早期周期（写出而非丢弃）。
        if self.buckets.len() >= self.config.max_open_buckets {
            if let Some(victim) = self
                .buckets
                .iter()
                .min_by_key(|(_, b)| (b.due_at, b.first_seen))
                .map(|(k, _)| k.clone())
            {
                if let Some(bucket) = self.buckets.remove(&victim) {
                    self.counters.forced_flushes.fetch_add(1, Relaxed);
                    if let Some(event) = self.emit(bucket, now, true) {
                        closed.push(event);
                    }
                }
            }
        }

        let start = cycle_start(cycle, cycle_secs);
        // 周期终点由网格决定，不随到达时刻漂移。
        let due_at = start + TimeDelta::seconds(cycle_secs as i64);
        // 迟到/历史周期：周期终点早于当前处理时刻。此类周期无法再累积后续命中，
        // 必须以「聚合身份 + 周期起点」确定性输出，才能保证 emitted_ids 收敛。
        let late = due_at <= now;
        let mut bucket = Bucket {
            key: key.clone(),
            identity,
            cycle,
            cycle_secs,
            first_seen: alert.event_time,
            last_seen: alert.event_time,
            triggers: 1,
            cumulative_hits: 1,
            emitted_count: 0,
            evidence: Vec::new(),
            evidence_total: 1,
            suppressed: 0,
            template: alert.clone(),
            due_at,
            emitted_first: false,
            late,
        };
        merge_evidence(&mut bucket.evidence, &alert, self.config.max_evidence_ids);
        let in_delay_window = window_secs > 0;
        self.buckets.insert(key.clone(), bucket);

        // 窗口为 0（默认）：首个命中立即输出，检测时延与 P2 完全一致；
        // 窗口 > 0：等到周期结束再输出（延迟聚合，运维可选）。
        // 迟到的历史事件（周期已结束）无论窗口配置如何都必须立即输出，否则会被永久滞留。
        if !in_delay_window || late {
            if let Some(bucket) = self.buckets.remove(&key) {
                if let Some(event) = self.emit(bucket, now, false) {
                    closed.push(event);
                }
            }
        }

        let outcome = if closed.is_empty() {
            OfferOutcome::Opened
        } else {
            OfferOutcome::Emitted
        };
        OfferResult {
            outcome: Some(outcome),
            closed,
        }
    }

    /// 输出所有到期周期。调度器每个批次调用一次（批间隔 200ms 级）。
    pub fn flush_due(&mut self, now: DateTime<Utc>) -> Vec<UnifiedEvent> {
        if self.buckets.is_empty() {
            return Vec::new();
        }
        let due: Vec<String> = self
            .buckets
            .iter()
            .filter(|(_, bucket)| bucket.due_at <= now)
            .map(|(identity, _)| identity.clone())
            .collect();
        let mut out = Vec::with_capacity(due.len());
        for identity in due {
            let Some(bucket) = self.buckets.remove(&identity) else {
                continue;
            };
            if let Some(event) = self.emit(bucket, now, false) {
                out.push(event);
            }
        }
        out
    }

    pub fn active_buckets(&self) -> usize {
        self.buckets.len()
    }

    /// 把一个周期变成一条可持久化告警。
    ///
    /// 单次触发保留原始确定性 `event_id`（保持 P2 的严格重放幂等）；
    /// 多次触发使用「聚合身份 + 周期编号」派生的确定性 ID 与周期起点作为 `event_time`，
    /// 使数据库主键 `(event_id, event_time)` 成为真正的持久化幂等约束。
    /// 迟到的历史周期即使只有一次触发也走聚合身份：原始 event_id 逐条不同会让
    /// `emitted_ids` 失效，同一 rule × subject 的历史告警因此被反复输出。
    /// 首次输出后条目保留到周期结束；汇总输出后释放。
    fn emit(&mut self, bucket: Bucket, now: DateTime<Utc>, release: bool) -> Option<UnifiedEvent> {
        // 首条已输出且本周期没有新命中：周期结束只是释放条目，不产生空告警。
        if bucket.triggers == 0 {
            return None;
        }
        let (window_secs, cooldown_secs) = self.config.window_for(bucket.template.severity);
        let mut alert = bucket.template.clone();
        // 周期内已输出过首条告警、累积了多条、或属于迟到的历史周期时，
        // 必须以「聚合身份 + 周期起点」确定性输出。
        // 历史周期即使 triggers == 1 也不能沿用原始 event_id：否则每条历史
        // 告警的身份都不同，emitted_ids 无法收敛，造成同 rule×subject 重复告警。
        let aggregated = bucket.emitted_first || bucket.triggers > 1 || bucket.late;
        let mut bucket = bucket;
        bucket.emitted_count = bucket.emitted_count.saturating_add(1);
        let digest_seq = bucket.emitted_count.saturating_sub(1);
        if aggregated {
            let id = aggregate_id(&bucket.identity, bucket.cycle);
            alert.event_id = id;
            // 确定性时间：周期起点，只由事件时间网格决定，不随到达顺序漂移。
            alert.event_time = cycle_start(bucket.cycle, bucket.cycle_secs);
            alert.dedup_key = Some(format!("alert:agg/{id}"));
            rewrite_payload(
                &mut alert,
                &bucket,
                self.config.max_evidence_ids,
                window_secs,
                cooldown_secs,
                digest_seq,
            );
        }

        // 同一身份已输出过：不重复写出（下游本会 INSERT IGNORE，这里提前抑制并计数）。
        if self.emitted_ids.iter().any(|id| *id == alert.event_id) {
            self.counters.dedup_suppressed.fetch_add(1, Relaxed);
            return None;
        }
        if self.emitted_ids.len() >= self.config.max_emitted_ids {
            self.emitted_ids.pop_front();
        }
        self.emitted_ids.push_back(alert.event_id);

        // 首次输出后保留条目到周期结束（累积后续命中）；汇总输出后释放。
        // 强制冲出（周期表满载）与周期已结束的情形直接释放，不重新占位。
        if !release && !bucket.emitted_first && bucket.due_at > now {
            self.buckets.insert(
                bucket.key.clone(),
                Bucket {
                    key: bucket.key,
                    identity: bucket.identity,
                    cycle: bucket.cycle,
                    cycle_secs: bucket.cycle_secs,
                    first_seen: bucket.first_seen,
                    last_seen: bucket.last_seen,
                    triggers: 0,
                    cumulative_hits: bucket.cumulative_hits,
                    emitted_count: bucket.emitted_count,
                    evidence: Vec::new(),
                    evidence_total: 0,
                    suppressed: 0,
                    template: bucket.template,
                    due_at: bucket.due_at,
                    emitted_first: true,
                    late: bucket.late,
                },
            );
        }
        self.counters.alerts_emitted.fetch_add(1, Relaxed);
        Some(alert)
    }
}

/// 聚合告警的确定性 ID：`UUIDv5(域名, 身份|周期编号)`。
///
/// 只由「规则/版本/主体」与「周期编号」决定，因此重放、重启、换批次都不会改变身份；
/// 不同周期的同一主体必然得到不同 ID，不会被错误合并。
fn aggregate_id(identity: &str, cycle: i64) -> Uuid {
    Uuid::new_v5(
        &AGG_NAMESPACE,
        format!("{identity}|{cycle}").as_bytes(),
    )
}

/// 从告警载荷提取 `(rule_id, rule_version)`。缺失即视为不可聚合。
fn identity_parts(alert: &UnifiedEvent) -> Option<(String, String)> {
    let rule_id = alert.payload.get("rule_id")?.as_str()?.to_string();
    let rule_version = alert
        .payload
        .get("rule_version")
        .and_then(|value| value.as_str())
        .unwrap_or("0")
        .to_string();
    Some((rule_id, rule_version))
}

/// 主体标识：进程实例优先；无实例时按设备隔离，绝不跨设备合并。
fn subject_of(alert: &UnifiedEvent) -> String {
    match alert.process_instance_id {
        Some(instance) => format!("i:{instance}"),
        None => format!("d:{}", alert.device_id),
    }
}

/// 合并证据引用，去重并保持有界。
fn merge_evidence(evidence: &mut Vec<Uuid>, alert: &UnifiedEvent, max_ids: usize) {
    let Some(ids) = alert.payload.get("source_event_ids").and_then(|v| v.as_array()) else {
        return;
    };
    for id in ids {
        if evidence.len() >= max_ids {
            return;
        }
        if let Some(text) = id.as_str() {
            if let Ok(uuid) = Uuid::parse_str(text) {
                if !evidence.contains(&uuid) {
                    evidence.push(uuid);
                }
            }
        }
    }
}

/// 写回有界证据集与聚合统计。只截断并显式标记，绝不伪造引用。
fn rewrite_payload(
    alert: &mut UnifiedEvent,
    bucket: &Bucket,
    max_ids: usize,
    window_secs: u64,
    cooldown_secs: u64,
    digest_seq: u64,
) {
    let evidence: Vec<String> = bucket
        .evidence
        .iter()
        .take(max_ids)
        .map(|id| id.to_string())
        .collect();
    let truncated = bucket.evidence_total > evidence.len() as u64;
    let Some(object) = alert.payload.as_object_mut() else {
        return;
    };
    object.insert(
        "source_event_ids".to_string(),
        serde_json::Value::Array(
            evidence
                .into_iter()
                .map(serde_json::Value::String)
                .collect(),
        ),
    );
    object.insert(
        "aggregation".to_string(),
        serde_json::json!({
            "algorithm_version": AGGREGATION_VERSION,
            "window_secs": window_secs,
            "cooldown_secs": cooldown_secs,
            "triggers": bucket.triggers,
            "hit_count": bucket.triggers,
            "episode_count": bucket.emitted_count,
            "digest_seq": digest_seq,
            "cumulative_hits": bucket.cumulative_hits,
            "window_start": bucket.first_seen,
            "window_end": bucket.last_seen,
            "evidence_total": bucket.evidence_total,
            "evidence_truncated": truncated,
            "cooldown_suppressed": bucket.suppressed,
        }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use aegirn_app_common::{DeviceId, InstanceId};
    use aegirn_event_model::EventType;

    fn at(secs: i64) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 13, 10, 0, 0).unwrap() + TimeDelta::seconds(secs)
    }

    /// 构造阈值类告警：每次证据集都不同（模拟滑动窗口的真实特征）。
    fn alert(
        rule: &str,
        instance: Option<InstanceId>,
        severity: Severity,
        when: DateTime<Utc>,
    ) -> UnifiedEvent {
        let payload = serde_json::json!({
            "rule_id": rule,
            "rule_version": "1.0.0",
            "risk_level": "medium",
            "reason": "test",
            "confidence": 0.65,
            "evidence": {"threshold": 100},
            "source_event_ids": [Uuid::new_v4().to_string()],
            "detected_at": when,
            "source_event_time": when,
        });
        let mut event = UnifiedEvent::new(
            DeviceId::new(),
            EventType::Alert,
            when,
            "agg-test",
            severity,
            payload,
        );
        event.process_instance_id = instance;
        event.event_time = when;
        event
    }

    fn cfg() -> AlertAggregationConfig {
        AlertAggregationConfig::default()
    }

    #[test]
    fn config_validation_bounds() {
        assert!(cfg().validate());
        let mut bad = cfg();
        bad.max_open_buckets = 0;
        assert!(!bad.validate());
        let mut bad = cfg();
        bad.medium_bucket_secs = 7_200;
        assert!(!bad.validate());
        let mut bad = cfg();
        bad.max_evidence_ids = 10_000;
        assert!(!bad.validate());
    }

    /// 默认策略：首次触发立即输出（检测时延与 P2 相同），冷却期内只累积不输出。
    #[test]
    fn storm_is_bounded_by_cooldown() {
        let instance = InstanceId::new();
        let mut agg = AlertAggregator::new(cfg());
        let mut emitted = 0usize;
        // 100 秒内 100 次命中（真实风暴形态：每秒一次），每次证据集都不同。
        for tick in 0..100i64 {
            let result = agg.offer(
                alert("net.high_conn_rate", Some(instance), Severity::Medium, at(tick)),
                at(tick),
            );
            emitted += result.closed.len();
        }
        assert_eq!(emitted, 1, "风暴中只有首条告警落地");
        assert_eq!(agg.metrics().alerts_emitted, 1);
        assert_eq!(agg.metrics().cooldown_suppressed, 99);
        assert!(
            agg.flush_due(at(150)).is_empty(),
            "冷却期（medium=180s）内不输出"
        );

        // 冷却到期：输出一条汇总告警，携带冷却期全部触发计数与有界证据。
        let summary = agg.flush_due(at(400));
        assert_eq!(summary.len(), 1);
        let payload = &summary[0].payload;
        assert_eq!(payload["aggregation"]["triggers"], 99);
        assert_eq!(payload["aggregation"]["evidence_total"], 99);
        assert_eq!(
            payload["source_event_ids"].as_array().unwrap().len(),
            32,
            "证据引用必须有上限"
        );
        assert_eq!(payload["aggregation"]["evidence_truncated"], true);
        assert_eq!(payload["aggregation"]["algorithm_version"], AGGREGATION_VERSION);
        // 100 次触发 → 2 条告警，而不是 1000 条/分钟。
        assert_eq!(agg.metrics().alerts_emitted, 2);
    }

    /// 可选延迟聚合：窗口 > 0 时同一窗口内的命中合并为一条。
    #[test]
    fn deferred_window_merges_hits_within_window() {
        let mut config = cfg();
        config.low_bucket_secs = 60;
        let instance = InstanceId::new();
        let mut agg = AlertAggregator::new(config);
        let mut emitted = 0usize;
        for tick in 0..59i64 {
            emitted += agg
                .offer(
                    alert("net.high_conn_rate", Some(instance), Severity::Low, at(tick)),
                    at(tick),
                )
                .closed
                .len();
        }
        assert_eq!(emitted, 0, "窗口未到期不输出");
        let flushed = agg.flush_due(at(60));
        assert_eq!(flushed.len(), 1);
        assert_eq!(flushed[0].payload["aggregation"]["triggers"], 59);
        assert_eq!(agg.metrics().aggregated_triggers, 58);
    }

    #[test]
    fn different_instances_are_never_merged() {
        let a = InstanceId::new();
        let b = InstanceId::new();
        let mut agg = AlertAggregator::new(cfg());
        let first = agg.offer(alert("net.high_conn_rate", Some(a), Severity::Low, at(0)), at(0));
        let second = agg.offer(alert("net.high_conn_rate", Some(b), Severity::Low, at(0)), at(0));
        assert_eq!(first.closed.len(), 1);
        assert_eq!(second.closed.len(), 1);
        assert_ne!(
            first.closed[0].event_id, second.closed[0].event_id,
            "不同进程实例必须独立成告警"
        );
        assert_eq!(agg.active_buckets(), 2);
    }

    #[test]
    fn different_rules_on_same_subject_are_isolated() {
        let instance = InstanceId::new();
        let mut agg = AlertAggregator::new(cfg());
        let a = agg.offer(
            alert("beh.file_then_connect.v1", Some(instance), Severity::Medium, at(0)),
            at(0),
        );
        let b = agg.offer(
            alert("beh.exec_file_connect.v1", Some(instance), Severity::Medium, at(0)),
            at(0),
        );
        assert_eq!(a.closed.len(), 1);
        assert_eq!(b.closed.len(), 1);
        assert_ne!(a.closed[0].event_id, b.closed[0].event_id);
    }

    #[test]
    fn cooldown_suppresses_then_reopens_with_accumulated_evidence() {
        let instance = InstanceId::new();
        let mut agg = AlertAggregator::new(cfg());
        let first = agg.offer(
            alert("beh.file_then_connect.v1", Some(instance), Severity::Medium, at(0)),
            at(0),
        );
        assert_eq!(first.closed.len(), 1);

        for tick in 1..90i64 {
            let result = agg.offer(
                alert("beh.file_then_connect.v1", Some(instance), Severity::Medium, at(tick)),
                at(tick),
            );
            assert!(result.closed.is_empty(), "冷却期内不得产生新告警");
            assert_eq!(result.outcome, Some(OfferOutcome::CooldownSuppressed));
        }
        assert_eq!(agg.metrics().cooldown_suppressed, 89);
        assert!(agg.flush_due(at(100)).is_empty(), "冷却未结束不得输出");

        let second = agg.flush_due(at(400));
        assert_eq!(second.len(), 1);
        assert_eq!(
            second[0].payload["aggregation"]["triggers"], 89,
            "冷却期内的触发必须被记录而非丢弃"
        );
        assert_eq!(agg.active_buckets(), 0, "冷却段输出后条目释放");
    }

    #[test]
    fn high_severity_is_emitted_without_delay() {
        let instance = InstanceId::new();
        let mut agg = AlertAggregator::new(cfg());
        let result = agg.offer(
            alert("proc.parent_child_combo", Some(instance), Severity::High, at(0)),
            at(0),
        );
        assert_eq!(result.closed.len(), 1, "高风险告警不得因聚合产生时延");
    }

    #[test]
    fn open_bucket_table_is_bounded_and_never_drops() {
        let mut config = cfg();
        config.max_open_buckets = 4;
        let mut agg = AlertAggregator::new(config);
        let mut emitted = 0usize;
        for tick in 0..12i64 {
            let result = agg.offer(
                alert(
                    "net.high_conn_rate",
                    Some(InstanceId::new()),
                    Severity::Medium,
                    at(tick),
                ),
                at(tick),
            );
            emitted += result.closed.len();
            assert!(agg.active_buckets() <= 4, "聚合周期表不得超过硬上限");
        }
        // 12 个不同主体、上限 4：满载时强冲最早期周期，仍然全部写出（不丢）。
        assert_eq!(emitted, 12);
        assert!(agg.metrics().forced_flushes > 0);
    }

    #[test]
    fn unparsable_identity_is_emitted_immediately() {
        let mut agg = AlertAggregator::new(cfg());
        let mut event = alert("x", None, Severity::Low, at(0));
        event.payload = serde_json::json!({"reason": "no rule id"});
        let result = agg.offer(event, at(0));
        assert_eq!(result.closed.len(), 1, "身份不可解析时必须直接输出");
        assert_eq!(result.outcome, Some(OfferOutcome::Emitted));
    }

    #[test]
    fn single_trigger_keeps_original_event_id() {
        let instance = InstanceId::new();
        let mut agg = AlertAggregator::new(cfg());
        let event = alert("proc.parent_child_combo", Some(instance), Severity::High, at(0));
        let original = event.event_id;
        let result = agg.offer(event, at(0));
        assert_eq!(result.closed.len(), 1);
        assert_eq!(
            result.closed[0].event_id, original,
            "单次触发保持原始确定性 event_id（重放幂等）"
        );
        // 单次触发不写入聚合元数据，载荷与 P2 完全一致。
        assert!(result.closed[0].payload.get("aggregation").is_none());
    }

    #[test]
    fn replay_of_same_cycle_derives_same_identity() {
        let instance = InstanceId::new();
        let mut agg = AlertAggregator::new(cfg());
        agg.offer(alert("net.high_conn_rate", Some(instance), Severity::Low, at(0)), at(0));
        for tick in 1..5i64 {
            agg.offer(
                alert("net.high_conn_rate", Some(instance), Severity::Low, at(tick)),
                at(tick),
            );
        }
        let summary = agg.flush_due(at(1000));
        assert_eq!(summary.len(), 1);
        let id = summary[0].event_id;

        let mut replay = AlertAggregator::new(cfg());
        replay.offer(alert("net.high_conn_rate", Some(instance), Severity::Low, at(0)), at(0));
        for tick in 1..5i64 {
            replay.offer(
                alert("net.high_conn_rate", Some(instance), Severity::Low, at(tick)),
                at(tick),
            );
        }
        let replay_summary = replay.flush_due(at(1000));
        assert_eq!(replay_summary[0].event_id, id, "重放必须得到相同聚合身份");
    }

    /// 幂等的根：同一 `(主体, 规则, 周期)` 的汇总告警，其主键 `(event_id, event_time)`
    /// 与累积了多少条触发、以何种批次到达完全无关。
    ///
    /// 这正是数据库 `INSERT IGNORE` 能够真正去重的前提（P3.2 之前 event_time 取
    /// 首条到达时刻，同一逻辑周期会因到达顺序产生不同主键 → 重放多出告警）。
    #[test]
    fn summary_primary_key_is_stable_across_trigger_counts() {
        let instance = InstanceId::new();
        let summarize = |ticks: std::ops::Range<i64>| {
            let mut agg = AlertAggregator::new(cfg());
            for tick in ticks {
                agg.offer(
                    alert("net.high_conn_rate", Some(instance), Severity::Medium, at(tick)),
                    at(tick),
                );
            }
            let out = agg.flush_due(at(100_000));
            assert_eq!(out.len(), 1, "一个周期只产出一条汇总告警");
            (out[0].event_id, out[0].event_time, out[0].dedup_key.clone())
        };
        let two = summarize(0..2);
        let five = summarize(0..5);
        assert_eq!(two.0, five.0, "累积条数不得改变聚合身份");
        assert_eq!(two.1, five.1, "周期起点必须确定性对齐，不随首条到达时间漂移");
        assert_eq!(two.2, five.2, "去重键必须随身份确定性派生");
    }

    /// 重放：不同的「当前时刻」（模拟批次/重启差异）不得产生新的聚合身份。
    #[test]
    fn replay_from_a_different_clock_keeps_the_same_summary() {
        let instance = InstanceId::new();
        let mut base = AlertAggregator::new(cfg());
        for tick in 0..8i64 {
            base.offer(
                alert("net.high_conn_rate", Some(instance), Severity::Medium, at(tick)),
                at(tick),
            );
        }
        let base_summary = base.flush_due(at(100_000));
        assert_eq!(base_summary.len(), 1);

        // 重放同样的 0..8，但「当前时钟」整体偏移 37 秒（批次边界不同、进程重启亦可）。
        let mut replay = AlertAggregator::new(cfg());
        let offset = TimeDelta::seconds(37);
        for tick in 0..8i64 {
            replay.offer(
                alert("net.high_conn_rate", Some(instance), Severity::Medium, at(tick)),
                at(tick) + offset,
            );
        }
        let replay_summary = replay.flush_due(at(100_000) + offset);
        assert_eq!(replay_summary.len(), 1);
        assert_eq!(
            (replay_summary[0].event_id, replay_summary[0].event_time),
            (base_summary[0].event_id, base_summary[0].event_time),
            "重放必须命中同一主键，由 INSERT IGNORE 收敛为一条"
        );
        assert_eq!(replay.metrics().dedup_suppressed, 0);
    }

    /// 不同周期必须得到不同身份：不能把不同时段的真实行为错误合并。
    #[test]
    fn different_cycles_are_never_merged() {
        let instance = InstanceId::new();
        let mut agg = AlertAggregator::new(cfg());
        // medium 周期 = 冷却期 180s：at(0)/at(1) 属于第一个周期，at(180)/at(181) 属于下一个。
        for tick in [0i64, 1, 180, 181] {
            agg.offer(
                alert("net.high_conn_rate", Some(instance), Severity::Medium, at(tick)),
                at(tick),
            );
        }
        let out = agg.flush_due(at(100_000));
        assert_eq!(out.len(), 2, "两个周期各一条汇总告警");
        assert_ne!(out[0].event_id, out[1].event_id);
        // 汇总只统计「首条点告警之后被抑制的命中」，与 P3.1 口径一致（1 条/周期）。
        assert_eq!(out[0].payload["aggregation"]["triggers"], 1);
        assert_eq!(out[1].payload["aggregation"]["triggers"], 1);
    }

    #[test]
    fn disabled_aggregation_matches_p2_behaviour() {
        let mut config = cfg();
        config.enabled = false;
        let mut agg = AlertAggregator::new(config);
        for tick in 0..5i64 {
            let result = agg.offer(
                alert(
                    "net.high_conn_rate",
                    Some(InstanceId::new()),
                    Severity::Low,
                    at(tick),
                ),
                at(tick),
            );
            assert_eq!(result.closed.len(), 1);
        }
        assert!(agg.flush_due(at(1000)).is_empty());
    }

    #[test]
    fn critical_first_reports_bypass_cooldown() {
        let instance = InstanceId::new();
        let mut agg = AlertAggregator::new(cfg());
        for tick in 0..5i64 {
            let result = agg.offer(
                alert("net.high_conn_rate", Some(instance), Severity::Critical, at(tick)),
                at(tick),
            );
            assert_eq!(result.closed.len(), 1, "Critical 首报必须立即输出，不受冷却抑制");
            assert_eq!(result.closed[0].severity, Severity::Critical);
        }
        let metrics = agg.metrics();
        assert_eq!(metrics.alerts_emitted, 5);
        assert_eq!(metrics.cooldown_suppressed, 0, "关键告警不得计入普通冷却抑制");
    }

    #[test]
    fn hit_count_episode_count_digest_seq_are_distinct_and_replay_deterministic() {
        let instance = InstanceId::new();
        // 重放必须使用完全相同的输入事件（同一 event_id / 载荷），否则随机证据 ID
        // 会改变确定性 event_id，无法验证重放幂等。
        let inputs: Vec<UnifiedEvent> = (0..100i64)
            .map(|tick| {
                alert("net.high_conn_rate", Some(instance), Severity::Medium, at(tick))
            })
            .collect();
        let run = || {
            let mut agg = AlertAggregator::new(cfg());
            let mut first_payload = None;
            let mut first_id = None;
            for (tick, input) in inputs.iter().enumerate() {
                let result = agg.offer(input.clone(), at(tick as i64));
                if let Some(event) = result.closed.first() {
                    if first_payload.is_none() {
                        first_payload = Some(event.payload.clone());
                        first_id = Some(event.event_id);
                    }
                }
            }
            let flushed = agg.flush_due(at(400));
            assert_eq!(flushed.len(), 1);
            let summary_payload = flushed[0].payload.clone();
            let summary_id = flushed[0].event_id;
            (agg.metrics(), first_id, summary_id, first_payload.unwrap(), summary_payload)
        };
        let (metrics, first_id, summary_id, first_payload, summary_payload) = run();
        // 原始触发 100 次；只有 2 条告警事件；99 次处于冷却/累积抑制；
        // 聚合合并与去重抑制各自独立，不与冷却抑制混算。
        assert_eq!(metrics.raw_triggers, 100);
        assert_eq!(metrics.alerts_emitted, 2);
        assert_eq!(metrics.cooldown_suppressed, 99);
        assert_eq!(metrics.aggregated_triggers, 0);
        assert_eq!(metrics.dedup_suppressed, 0);

        // 单次触发告警不写聚合元数据（保持 P2 载荷兼容）；其隐式口径为
        // hit_count=1 / episode_count=1 / digest_seq=0，由聚合摘要中的显式字段
        // 与 cumulative_hits 共同闭合验证（1 + 99 = 100）。
        assert!(
            first_payload.get("aggregation").is_none(),
            "single trigger keeps P2 payload without aggregation metadata"
        );
        let summary = &summary_payload["aggregation"];
        assert_eq!(summary["hit_count"], 99, "summary hit_count = hits collapsed into this digest");
        assert_eq!(summary["episode_count"], 2, "second alert event of the same episode");
        assert_eq!(summary["digest_seq"], 1, "first digest after initial report");
        assert_eq!(summary["cumulative_hits"], 100, "implicit first hit (1) + 99 summarized hits");
        assert_eq!(summary["triggers"], 99);
        assert!(first_id.is_some());
        assert_ne!(first_id.unwrap(), summary_id);

        // 重放：新聚合器/同一输入生成相同确定性 event_id 与相同计数字段（不重复累加）。
        let (metrics_replay, first_id_replay, summary_id_replay, first_replay, summary_replay) = run();
        assert_eq!(first_id_replay, Some(first_id.unwrap()));
        assert_eq!(summary_id_replay, summary_id);
        assert_eq!(first_replay, first_payload);
        assert_eq!(summary_replay, summary_payload);
        assert_eq!(metrics_replay.raw_triggers, 100);
        assert_eq!(metrics_replay.alerts_emitted, 2);
        assert_eq!(metrics_replay.cooldown_suppressed, 99);
    }

    /// 迟到/历史告警批量聚合收敛：window_secs=0 默认配置下，同一 rule×subject
    /// 的历史命中即使每条都因周期已结束而立即输出，也必须共享同一个确定性
    /// 聚合身份（aggregate_id(identity,cycle) + cycle_start），
    /// 由 emitted_ids 收敛为「每周期一条」，而不是逐条以原始 event_id 写出。
    #[test]
    fn late_historical_alerts_converge_to_one_aggregate_per_cycle() {
        let instance = InstanceId::new();
        let config = cfg();
        let rule = "net.high_conn_rate";
        let severity = Severity::Medium; // 窗口=0，周期长度取冷却期 180s
        let identity = format!("{rule}|1.0.0|i:{instance}");
        let mut agg = AlertAggregator::new(config.clone());

        // 两个已经结束的历史周期，每个周期内有多条命中（同一 rule×subject）。
        let (cycle0, cycle_secs) = config.cycle_of(severity, at(0));
        let cycle1 = config
            .cycle_of(severity, at(0) + TimeDelta::seconds(3 * cycle_secs as i64))
            .0;
        let now = at(100_000); // 远晚于两个周期的终点

        let mut emitted: Vec<UnifiedEvent> = Vec::new();
        for cycle in [cycle0, cycle1] {
            let base = cycle_start(cycle, cycle_secs);
            for k in 0..12i64 {
                let when = base + TimeDelta::seconds(k);
                let result = agg.offer(alert(rule, Some(instance), severity, when), now);
                emitted.extend(result.closed);
            }
        }

        assert_eq!(emitted.len(), 2, "每个历史周期只收敛为一条告警");
        for (event, cycle) in emitted.iter().zip([cycle0, cycle1]) {
            let expected_id = aggregate_id(&identity, cycle);
            assert_eq!(event.event_id, expected_id, "triggers==1 的历史周期也用聚合身份");
            assert_eq!(
                event.event_time,
                cycle_start(cycle, cycle_secs),
                "输出时间取确定性周期起点"
            );
            assert!(
                event
                    .dedup_key
                    .as_deref()
                    .unwrap_or("")
                    .starts_with("alert:agg/"),
                "历史告警必须携带聚合去重键"
            );
        }
        assert_eq!(agg.metrics().dedup_suppressed, 22, "其余历史命中被幂等收敛");
        assert_eq!(agg.metrics().alerts_emitted, 2);
    }
}

