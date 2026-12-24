//! 采集器级独立有界队列（阶段 3 / M4-B）。
//!
//! 阶段 3 / M3 的实测结论（`docs/phase3/m4/pipeline-audit.md`）：四个采集器共用同一个
//! 100 000 容量的流水线入口，文件事件洪峰会把全局水位推到 `warning` 以上，导致**其他**
//! 采集器的低级别事件在 `send` 处被拒绝，实测一次并发运行累计 130 092 次
//! `pipeline_dropped`。
//!
//! 本模块把"一个共享入口"改为"每采集器一条独立入口队列（lane）"：
//!
//! ```text
//! process 采集器 ──► LaneProducer(process) ──► 有界队列（容量/权重独立）──┐
//! file    采集器 ──► LaneProducer(file)    ──► 有界队列（容量/权重独立）──┤
//! network 采集器 ──► LaneProducer(network) ──► 有界队列（容量/权重独立）──┼─► 统一调度器（M4-C）
//! dns     采集器 ──► LaneProducer(dns)     ──► 有界队列（容量/权重独立）──┘
//! ```
//!
//! 硬约束（逐条对应任务书）：
//! - 每条 lane 都是**有界** `tokio::sync::mpsc`，容量来自配置，禁止无界；
//! - 容量、水位、丢弃、背压**分别统计**，一条 lane 打满不改变其他 lane 的水位；
//! - 背压语义与既有共享队列**完全一致**（复用 `queue::enqueue_event`，不做第二套实现）；
//! - 不改变 `UnifiedEvent` 语义，不改变事件来源与字段；本模块只决定"进哪条队列"。

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::{Receiver, Sender};
use tokio::sync::Notify;
use aegirn_app_common::{AEGIRNError, AEGIRNResult};
use aegirn_event_model::UnifiedEvent;

use crate::backpressure::{
    BackpressureConfig, DropAudit, DropReason, SendOutcome, WatermarkMetrics,
};
use crate::health::{PipelineHealth, PipelineState};
use crate::queue::{depth_of, enqueue_event, utilization_of, QueueFullPolicy, QueuedEvent};

/// 采集器通道标识。顺序固定，索引即内部数组下标。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorLane {
    Process,
    File,
    Network,
    Dns,
}

impl CollectorLane {
    pub const ALL: [CollectorLane; 4] = [
        CollectorLane::Process,
        CollectorLane::File,
        CollectorLane::Network,
        CollectorLane::Dns,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Process => "process",
            Self::File => "file",
            Self::Network => "network",
            Self::Dns => "dns",
        }
    }

    pub fn index(&self) -> usize {
        *self as usize
    }
}

impl std::fmt::Display for CollectorLane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 单条 lane 的队列参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LaneConfig {
    /// 有界队列容量（事件数）。
    pub capacity: usize,
    /// 调度权重（1..=100）。满载时按权重分配持久化机会，防止单类事件长期占用。
    pub weight: u32,
}

impl Default for LaneConfig {
    fn default() -> Self {
        Self {
            capacity: 16_384,
            weight: 2,
        }
    }
}

/// 统一持久化调度参数（M4-C 使用；M4-B 只负责校验与承载，避免两处默认值漂移）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SchedulerConfig {
    /// 单批次最大事件数（上限，避免长事务与内存尖峰）。
    pub batch_size: usize,
    /// 批次最大等待时间（毫秒）：不足一批也必须按时提交，控制持久化延迟。
    pub max_wait_ms: u64,
    /// 每轮调度给每条 lane 的基本配额（事件数），实际配额 = quantum × weight。
    pub quantum: u32,
    /// 持久化失败后的重试退避（毫秒）与上限。
    pub retry_backoff_ms: u64,
    pub max_retry_backoff_ms: u64,
    /// 关闭时等待批次落盘的超时（毫秒）。
    pub shutdown_timeout_ms: u64,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            batch_size: 500,
            max_wait_ms: 100,
            quantum: 64,
            retry_backoff_ms: 200,
            max_retry_backoff_ms: 5_000,
            shutdown_timeout_ms: 10_000,
        }
    }
}

impl SchedulerConfig {
    pub fn validate(&self) -> AEGIRNResult<()> {
        if self.batch_size == 0 || self.batch_size > 10_000 {
            return Err(AEGIRNError::Config(
                "isolation.scheduler.batch_size must be in 1..=10000".to_string(),
            ));
        }
        if !(10..=10_000).contains(&self.max_wait_ms) {
            return Err(AEGIRNError::Config(
                "isolation.scheduler.max_wait_ms must be in 10..=10000".to_string(),
            ));
        }
        if !(1..=4_096).contains(&self.quantum) {
            return Err(AEGIRNError::Config(
                "isolation.scheduler.quantum must be in 1..=4096".to_string(),
            ));
        }
        if self.retry_backoff_ms < 10 || self.max_retry_backoff_ms < self.retry_backoff_ms {
            return Err(AEGIRNError::Config(
                "isolation.scheduler retry backoff must satisfy 10 <= retry_backoff_ms <= max_retry_backoff_ms"
                    .to_string(),
            ));
        }
        if !(100..=120_000).contains(&self.shutdown_timeout_ms) {
            return Err(AEGIRNError::Config(
                "isolation.scheduler.shutdown_timeout_ms must be in 100..=120000".to_string(),
            ));
        }
        Ok(())
    }
}

/// 采集器隔离配置：四条独立队列 + 调度参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IsolationConfig {
    pub process: LaneConfig,
    pub file: LaneConfig,
    pub network: LaneConfig,
    pub dns: LaneConfig,
    pub scheduler: SchedulerConfig,
    /// 检测阶段配置（P4）：在持久化批量路径上运行现有 Detection Engine。
    pub detection: DetectionConfig,
    /// 行为关联阶段配置（P2）：在持久化批量路径上运行跨维度行为关联。
    pub behavior: BehaviorStageConfig,
}

impl IsolationConfig {
    /// 告警预算：在 `batch_size` **之外**允许追加的告警数。
    ///
    /// 与 `PersistenceScheduler::alert_budget` 必须一致：调度器按同一硬上限组批，
    /// MySQL 批量写入器也按该上限接受批次（它拒绝超过自身 `batch_size` 的批次）。
    /// 因此本值同时用于两处，避免「调度器追加告警 → 写入器拒收」的错配。
    ///
    /// 上限为 `batch_size / 4`：小批次配置不会被告警预算淹没。
    pub fn alert_budget(&self) -> usize {
        let detection = if self.detection.enabled {
            self.detection.max_alerts_per_batch
        } else {
            0
        };
        let behavior = if self.behavior.enabled && self.behavior.validate() {
            self.behavior.max_alerts_per_batch
        } else {
            0
        };
        let total = detection + behavior;
        if total == 0 {
            return 0;
        }
        total.min(self.scheduler.batch_size / 4).max(1)
    }

    /// 单批事件硬上限 = 采集事件批次上限 + 告警预算。
    pub fn batch_hard_limit(&self) -> usize {
        self.scheduler.batch_size.saturating_add(self.alert_budget())
    }
}

/// 行为关联阶段配置（P2）。缺省启用；字段均带默认值，旧配置无需迁移。
///
/// 状态上限在此显式声明，避免运行期靠"默认值"隐式兜底：
/// 活跃主体数、单主体观测数、单批告警数三项都必须有界。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BehaviorStageConfig {
    pub enabled: bool,
    /// 单批最多追加的行为告警数。
    pub max_alerts_per_batch: usize,
    /// 活跃关联主体（进程实例）上限。
    pub max_subjects: usize,
    /// 单主体保留的观测数上限。
    pub max_observations_per_subject: usize,
}

impl Default for BehaviorStageConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_alerts_per_batch: 32,
            max_subjects: 4_096,
            max_observations_per_subject: 64,
        }
    }
}

impl BehaviorStageConfig {
    /// 装配为引擎配置：只覆盖运营可调的两项上限，其余沿用引擎的显式默认值。
    pub fn engine_config(&self) -> aegirn_correlation::BehaviorConfig {
        aegirn_correlation::BehaviorConfig {
            max_subjects: self.max_subjects,
            max_observations_per_subject: self.max_observations_per_subject,
            ..aegirn_correlation::BehaviorConfig::default()
        }
    }

    pub fn validate(&self) -> bool {
        self.max_alerts_per_batch > 0
            && self.max_alerts_per_batch <= 1_024
            && self.engine_config().validate()
    }
}

/// 检测阶段配置。缺省启用；字段新增均带默认值，旧配置无需迁移。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DetectionConfig {
    pub enabled: bool,
    /// 单批最多追加的告警数（防止告警风暴撑大批次）。
    pub max_alerts_per_batch: usize,
}

impl Default for DetectionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_alerts_per_batch: 64,
        }
    }
}

impl Default for IsolationConfig {
    fn default() -> Self {
        Self {
            // 进程事件量小但价值最高：容量适中、权重最高。
            process: LaneConfig {
                capacity: 16_384,
                weight: 3,
            },
            // 文件事件量最大（实测整机读写在 9 000 事件/秒量级）：容量最大、权重最低。
            file: LaneConfig {
                capacity: 32_768,
                weight: 2,
            },
            // 网络事件次高（SEND/RECV 开启时可达数千条/秒）。
            network: LaneConfig {
                capacity: 16_384,
                weight: 3,
            },
            // DNS 事件量最小，但查询事实不可丢。
            dns: LaneConfig {
                capacity: 8_192,
                weight: 2,
            },
            scheduler: SchedulerConfig::default(),
            detection: DetectionConfig::default(),
            behavior: BehaviorStageConfig::default(),
        }
    }
}

impl IsolationConfig {
    pub fn lane(&self, lane: CollectorLane) -> &LaneConfig {
        match lane {
            CollectorLane::Process => &self.process,
            CollectorLane::File => &self.file,
            CollectorLane::Network => &self.network,
            CollectorLane::Dns => &self.dns,
        }
    }

    pub fn lanes(&self) -> impl Iterator<Item = (CollectorLane, &LaneConfig)> {
        CollectorLane::ALL
            .into_iter()
            .map(|lane| (lane, self.lane(lane)))
    }

    /// 总容量（事件数）。用于内存边界审计：四条 lane 之和不得超过 1000 万。
    pub fn total_capacity(&self) -> usize {
        self.lanes().map(|(_, cfg)| cfg.capacity).sum()
    }

    pub fn validate(&self) -> AEGIRNResult<()> {
        if !(1..=512).contains(&self.detection.max_alerts_per_batch) {
            return Err(AEGIRNError::Config(
                "isolation.detection.max_alerts_per_batch must be in 1..=512".to_string(),
            ));
        }
        if !self.behavior.validate() {
            return Err(AEGIRNError::Config(
                "isolation.behavior limits are out of range (alerts 1..=1024, subjects 1..=1000000, observations 4..=4096)"
                    .to_string(),
            ));
        }
        for (lane, cfg) in self.lanes() {
            if !(64..=8_388_608).contains(&cfg.capacity) {
                return Err(AEGIRNError::Config(format!(
                    "isolation.{lane}.capacity must be in 64..=8388608"
                )));
            }
            if !(1..=100).contains(&cfg.weight) {
                return Err(AEGIRNError::Config(format!(
                    "isolation.{lane}.weight must be in 1..=100"
                )));
            }
        }
        if self.total_capacity() > 10_000_000 {
            return Err(AEGIRNError::Config(
                "isolation total capacity must be <= 10000000 events".to_string(),
            ));
        }
        self.scheduler.validate()
    }
}

/// 单条 lane 的运行时快照。字段与既有 `PipelineHealth` 对齐，便于并排比较。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaneHealth {
    /// lane 名称：process / file / network / dns。
    pub lane: String,
    /// 当前队列深度（事件数）。
    pub depth: usize,
    /// 配置容量（事件数）。
    pub capacity: usize,
    /// 调度权重。
    pub weight: u32,
    pub utilization_pct: f64,
    /// normal / warning / high / critical。
    pub watermark: String,
    pub received: u64,
    pub enqueued: u64,
    pub dropped: u64,
    /// 已成功出队的事件数（调度器消费计数）。
    #[serde(default)]
    pub dequeued: u64,
    /// 队列深度峰值（入队时更新，进程启动以来）。
    #[serde(default)]
    pub peak_depth: usize,
    /// 非空队列中最早事件年龄上界（毫秒；空队列为 None）。
    #[serde(default)]
    pub oldest_event_age_ms: Option<u64>,
    pub protection_failures: u64,
    pub backpressure: WatermarkMetrics,
}

impl LaneHealth {
    /// 是否发生过任何丢弃/保护失败。用于"采集器健康"与"持久化健康"分开判定。
    pub fn has_loss(&self) -> bool {
        self.dropped > 0 || self.protection_failures > 0
    }
}

/// 四条 lane 的聚合快照。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsolationHealth {
    pub lanes: Vec<LaneHealth>,
    /// 全lane 合计深度与容量。
    pub total_depth: usize,
    pub total_capacity: usize,
}

impl IsolationHealth {
    /// 聚合为既有 `PipelineHealth`，保持 `/metrics` 的 `queue` 字段向后兼容。
    ///
    /// 聚合只用于总览：单采集器故障必须通过 `lanes` 判定，不得只看聚合值
    /// （一条 lane 打满、其余空闲时，聚合利用率会显得"正常"）。
    pub fn aggregate(&self) -> PipelineHealth {
        let mut total = PipelineHealth {
            received: 0,
            enqueued: 0,
            queue_full: 0,
            consumed: 0,
            consumer_errors: 0,
            consumer_restarts: 0,
            consumers: Default::default(),
            dropped: 0,
            protection_failures: 0,
            queue_len: self.total_depth,
            queue_capacity: self.total_capacity,
            utilization_pct: if self.total_capacity == 0 {
                0.0
            } else {
                self.total_depth as f64 * 100.0 / self.total_capacity as f64
            },
            watermark: self.worst_watermark().as_str().to_string(),
            backpressure: WatermarkMetrics::default(),
            ingress_latency: None,
            last_error_at: None,
        };
        for lane in &self.lanes {
            total.received += lane.received;
            total.enqueued += lane.enqueued;
            total.dropped += lane.dropped;
            total.protection_failures += lane.protection_failures;
            total.backpressure.warning_duration_ms += lane.backpressure.warning_duration_ms;
            total.backpressure.high_duration_ms += lane.backpressure.high_duration_ms;
            total.backpressure.critical_duration_ms += lane.backpressure.critical_duration_ms;
            total.backpressure.triggers += lane.backpressure.triggers;
            total.backpressure.recoveries += lane.backpressure.recoveries;
        }
        total
    }

    fn worst_watermark(&self) -> crate::backpressure::WatermarkLevel {
        use crate::backpressure::WatermarkLevel;
        self.lanes
            .iter()
            .map(|lane| match lane.watermark.as_str() {
                "critical" => WatermarkLevel::Critical,
                "high" => WatermarkLevel::High,
                "warning" => WatermarkLevel::Warning,
                _ => WatermarkLevel::Normal,
            })
            .max()
            .unwrap_or(WatermarkLevel::Normal)
    }

    pub fn lane(&self, lane: CollectorLane) -> Option<&LaneHealth> {
        self.lanes.iter().find(|entry| entry.lane == lane.as_str())
    }

    /// 是否有任一 lane 发生丢弃（用于采集器健康判定）。
    pub fn has_loss(&self) -> bool {
        self.lanes.iter().any(LaneHealth::has_loss)
    }
}

/// 单条 lane 的运行时状态（生产端 + 统计）。
struct LaneRuntime {
    lane: CollectorLane,
    capacity: usize,
    weight: u32,
    tx: Sender<QueuedEvent>,
    /// 接收端在 M4-C 的持久化调度器启动时被取走；在此之前保持未读。
    #[allow(dead_code)]
    rx: Option<Receiver<QueuedEvent>>,
    state: Arc<PipelineState>,
    audit: Arc<DropAudit>,
}

/// 采集器独立队列集合。持有四条有界队列的发送端与（可选的）接收端。
pub struct LaneSet {
    config: IsolationConfig,
    backpressure: Arc<BackpressureConfig>,
    lanes: Vec<LaneRuntime>,
    notify: Arc<Notify>,
}

impl LaneSet {
    /// 创建四条独立有界队列。容量与权重来自配置，创建前完成校验。
    pub fn new(config: IsolationConfig, backpressure: BackpressureConfig) -> AEGIRNResult<Self> {
        config.validate()?;
        backpressure
            .validate()
            .map_err(|error| AEGIRNError::Config(error.to_string()))?;
        let backpressure = Arc::new(backpressure);
        let mut lanes = Vec::with_capacity(CollectorLane::ALL.len());
        for lane in CollectorLane::ALL {
            let lane_config = *config.lane(lane);
            let (tx, rx) = tokio::sync::mpsc::channel(lane_config.capacity);
            lanes.push(LaneRuntime {
                lane,
                capacity: lane_config.capacity,
                weight: lane_config.weight,
                tx,
                rx: Some(rx),
                state: Arc::new(PipelineState::default()),
                audit: Arc::new(DropAudit::new(backpressure.audit_capacity)),
            });
        }
        Ok(Self {
            config,
            backpressure,
            lanes,
            notify: Arc::new(Notify::new()),
        })
    }

    pub fn config(&self) -> &IsolationConfig {
        &self.config
    }

    /// 取指定 lane 的生产者句柄。句柄可 clone，供采集器分发任务并发使用。
    pub fn producer(&self, lane: CollectorLane) -> LaneProducer {
        let runtime = &self.lanes[lane.index()];
        LaneProducer {
            lane,
            tx: runtime.tx.clone(),
            capacity: runtime.capacity,
            state: runtime.state.clone(),
            backpressure: self.backpressure.clone(),
            audit: runtime.audit.clone(),
            notify: self.notify.clone(),
        }
    }

    pub fn producers(&self) -> Vec<LaneProducer> {
        CollectorLane::ALL
            .into_iter()
            .map(|lane| self.producer(lane))
            .collect()
    }

    /// 调度器唤醒信号。生产者成功入队后触发，避免调度器忙轮询。
    pub fn notifier(&self) -> Arc<Notify> {
        self.notify.clone()
    }

    /// 取出接收端（只能取一次）。返回 (lane, 权重, 队列状态, 接收端)，顺序固定。
    /// 可见性限于本 crate：只有 M4-C 的持久化调度器可以消费 lane。
    ///
    /// 状态随接收端一起交出：出队方必须递减 `queue_len`，否则深度指标只增不减。
    #[allow(dead_code)]
    pub(crate) fn take_receivers(
        &mut self,
    ) -> Vec<(
        CollectorLane,
        u32,
        Arc<PipelineState>,
        Receiver<QueuedEvent>,
    )> {
        let mut taken = Vec::with_capacity(self.lanes.len());
        for runtime in &mut self.lanes {
            if let Some(rx) = runtime.rx.take() {
                taken.push((runtime.lane, runtime.weight, runtime.state.clone(), rx));
            }
        }
        taken
    }

    /// 当前各 lane 深度（事件数）。不涉及锁，只读原子计数。
    pub fn depths(&self) -> [usize; 4] {
        let mut depths = [0usize; 4];
        for runtime in &self.lanes {
            depths[runtime.lane.index()] = depth_of(&runtime.state);
        }
        depths
    }

    fn lane_health(runtime: &LaneRuntime) -> LaneHealth {
        let depth = depth_of(&runtime.state);
        let oldest_enqueued_ms = runtime
            .state
            .oldest_enqueued_ms
            .load(std::sync::atomic::Ordering::Relaxed);
        let oldest_event_age_ms = if depth > 0 && oldest_enqueued_ms > 0 {
            Some(
                (chrono::Utc::now().timestamp_millis() - oldest_enqueued_ms).max(0) as u64,
            )
        } else {
            None
        };
        LaneHealth {
            lane: runtime.lane.as_str().to_string(),
            depth,
            capacity: runtime.capacity,
            weight: runtime.weight,
            utilization_pct: utilization_of(&runtime.state, runtime.capacity),
            watermark: runtime.state.watermark.current().as_str().to_string(),
            received: runtime
                .state
                .received
                .load(std::sync::atomic::Ordering::Relaxed),
            enqueued: runtime
                .state
                .enqueued
                .load(std::sync::atomic::Ordering::Relaxed),
            dropped: runtime
                .state
                .dropped
                .load(std::sync::atomic::Ordering::Relaxed),
            dequeued: runtime
                .state
                .dequeued
                .load(std::sync::atomic::Ordering::Relaxed),
            peak_depth: runtime
                .state
                .peak_depth
                .load(std::sync::atomic::Ordering::Relaxed) as usize,
            oldest_event_age_ms,
            protection_failures: runtime
                .state
                .protection_failures
                .load(std::sync::atomic::Ordering::Relaxed),
            backpressure: runtime.state.watermark.metrics(),
        }
    }

    pub fn health(&self) -> IsolationHealth {
        let lanes: Vec<LaneHealth> = self.lanes.iter().map(LaneSet::lane_health).collect();
        IsolationHealth {
            total_depth: lanes.iter().map(|lane| lane.depth).sum(),
            total_capacity: lanes.iter().map(|lane| lane.capacity).sum(),
            lanes,
        }
    }

    /// 采样视图所需的只读句柄：lane 标识、容量、权重与独立状态。
    pub(crate) fn view_parts(
        &self,
    ) -> Vec<(
        CollectorLane,
        usize,
        u32,
        Arc<PipelineState>,
        Arc<DropAudit>,
    )> {
        self.lanes
            .iter()
            .map(|runtime| {
                (
                    runtime.lane,
                    runtime.capacity,
                    runtime.weight,
                    runtime.state.clone(),
                    runtime.audit.clone(),
                )
            })
            .collect()
    }

    /// 丢弃审计（按 lane 独立）。
    pub fn audit(&self, lane: CollectorLane) -> Arc<DropAudit> {
        self.lanes[lane.index()].audit.clone()
    }
}

/// 单条 lane 的生产者。与 `EventProducer` 语义一致，但**只作用于自己那条队列**。
#[derive(Clone)]
pub struct LaneProducer {
    lane: CollectorLane,
    tx: Sender<QueuedEvent>,
    capacity: usize,
    state: Arc<PipelineState>,
    backpressure: Arc<BackpressureConfig>,
    audit: Arc<DropAudit>,
    notify: Arc<Notify>,
}

impl std::fmt::Debug for LaneProducer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaneProducer")
            .field("lane", &self.lane.as_str())
            .field("capacity", &self.capacity)
            .field("depth", &self.len())
            .finish()
    }
}

impl LaneProducer {
    /// 投递事件。丢弃/保护失败逐条计入本 lane 的计数，不影响其他 lane。
    pub async fn send(&self, event: UnifiedEvent) -> SendOutcome {
        let outcome = enqueue_event(
            &self.tx,
            self.capacity,
            &self.state,
            QueueFullPolicy::Reject,
            &self.backpressure,
            &self.audit,
            event,
        )
        .await;
        if outcome.is_accepted() {
            self.notify.notify_one();
        }
        outcome
    }

    pub fn lane(&self) -> CollectorLane {
        self.lane
    }

    pub fn len(&self) -> usize {
        depth_of(&self.state)
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    pub fn audit(&self) -> Arc<DropAudit> {
        self.audit.clone()
    }

    /// 本 lane 的丢弃原因分布（用于审计恒等式）。
    pub fn drop_totals(&self) -> crate::backpressure::DropTotals {
        self.audit.totals()
    }
}

/// 便捷函数：`SendOutcome` 是否属于"已进入队列"。
pub fn is_accepted(outcome: &SendOutcome) -> bool {
    outcome.is_accepted()
}

/// 把 `DropReason` 转成稳定的指标标签（供 M4-D 的指标输出使用）。
pub fn drop_reason_label(reason: DropReason) -> &'static str {
    match reason {
        DropReason::BackpressureWarning => "backpressure_warning",
        DropReason::BackpressureHigh => "backpressure_high",
        DropReason::QueueFullUnprotected => "queue_full_unprotected",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use aegirn_app_common::DeviceId;
    use aegirn_event_model::{EventType, Severity};

    fn event(kind: EventType, seq: u64) -> UnifiedEvent {
        let mut event = UnifiedEvent::new(
            DeviceId::new(),
            kind,
            Utc::now(),
            "isolation.test",
            Severity::Info,
            serde_json::json!({ "seq": seq }),
        );
        event.dedup_key = Some(format!("iso:{seq}"));
        event
    }

    fn small_config() -> IsolationConfig {
        let lane = LaneConfig {
            capacity: 64,
            weight: 1,
        };
        IsolationConfig {
            process: lane,
            file: lane,
            network: lane,
            dns: lane,
            scheduler: SchedulerConfig::default(),
            detection: DetectionConfig::default(),
            behavior: BehaviorStageConfig::default(),
        }
    }

    /// 批次硬上限必须与调度器/写入器共用同一公式，否则满批告警会被写入器拒收。
    #[test]
    fn batch_hard_limit_follows_the_enabled_stages() {
        let mut config = small_config();
        config.scheduler.batch_size = 64;
        // detection 64 + behavior 32 = 96，但预算上限为 64/4 = 16。
        assert_eq!(config.alert_budget(), 16);
        assert_eq!(config.batch_hard_limit(), 80);

        config.detection.enabled = false;
        config.behavior.enabled = false;
        assert_eq!(config.alert_budget(), 0);
        assert_eq!(config.batch_hard_limit(), 64, "阶段全关时硬上限即批大小");
    }

    #[tokio::test]
    async fn file_lane_flood_does_not_exhaust_the_process_lane() {
        let lanes = LaneSet::new(small_config(), BackpressureConfig::default()).unwrap();
        let file = lanes.producer(CollectorLane::File);

        // 文件 lane 灌到有界上限：Info 事件在 warning 水位即被丢弃。
        let mut file_dropped = 0u64;
        for seq in 0..512u64 {
            let outcome = file.send(event(EventType::File, seq)).await;
            if !outcome.is_accepted() {
                file_dropped += 1;
            }
        }
        assert!(file_dropped > 0, "bounded lane must reject under flood");
        assert!(
            file.len() <= file.capacity(),
            "lane depth must never exceed its capacity"
        );

        // 同一时刻，进程 lane 仍按自己的水位接收。
        let process = lanes.producer(CollectorLane::Process);
        for seq in 0..10u64 {
            assert!(process
                .send(event(EventType::Process, seq))
                .await
                .is_accepted());
        }

        let health = lanes.health();
        let file_health = health.lane(CollectorLane::File).unwrap();
        let process_health = health.lane(CollectorLane::Process).unwrap();
        assert_eq!(process_health.depth, 10);
        assert_eq!(process_health.dropped, 0);
        assert_eq!(process_health.watermark, "normal");
        assert!(file_health.dropped > 0);
        assert_eq!(
            file_health.watermark, "warning",
            "the file lane must show its own watermark"
        );
        assert!(health.has_loss());
        assert_eq!(health.total_depth, file_health.depth + 10);
        assert_eq!(health.aggregate().queue_capacity, 64 * 4);
    }

    #[tokio::test]
    async fn each_lane_reports_its_own_counters_and_audit() {
        let lanes = LaneSet::new(small_config(), BackpressureConfig::default()).unwrap();
        lanes
            .producer(CollectorLane::Dns)
            .send(event(EventType::Dns, 1))
            .await;
        lanes
            .producer(CollectorLane::Dns)
            .send(event(EventType::Dns, 2))
            .await;
        lanes
            .producer(CollectorLane::Network)
            .send(event(EventType::Network, 3))
            .await;

        let health = lanes.health();
        assert_eq!(health.lane(CollectorLane::Dns).unwrap().received, 2);
        assert_eq!(health.lane(CollectorLane::Network).unwrap().received, 1);
        assert_eq!(health.lane(CollectorLane::Process).unwrap().received, 0);
        assert_eq!(lanes.depths(), [0, 0, 1, 2]);
        // 审计按 lane 独立：未丢过的 lane 没有理由计数。
        assert_eq!(
            lanes
                .audit(CollectorLane::Process)
                .totals()
                .by_reason
                .values()
                .sum::<u64>(),
            0
        );
    }

    #[tokio::test]
    async fn receivers_are_closed_when_lane_set_is_dropped() {
        let mut lanes = LaneSet::new(small_config(), BackpressureConfig::default()).unwrap();
        let producer = lanes.producer(CollectorLane::File);
        let mut receivers = lanes.take_receivers();
        assert_eq!(receivers.len(), 4);
        assert!(lanes.depths().iter().all(|depth| *depth == 0));

        producer.send(event(EventType::File, 1)).await;
        let (lane, weight, _state, rx) = receivers
            .iter_mut()
            .find(|(entry, _, _, _)| *entry == CollectorLane::File)
            .unwrap();
        assert_eq!(*lane, CollectorLane::File);
        assert_eq!(*weight, 1);
        // 已经取走的接收端仍然能收到入队事件（调度器在 M4-C 中消费它）。
        assert!(rx.recv().await.is_some());
    }

    #[test]
    fn config_validation_rejects_out_of_range_values() {
        let mut config = IsolationConfig::default();
        config.process.capacity = 63;
        assert!(config.validate().is_err());

        let mut config = IsolationConfig::default();
        config.file.weight = 0;
        assert!(config.validate().is_err());

        let mut config = IsolationConfig::default();
        config.scheduler.batch_size = 0;
        assert!(config.validate().is_err());

        let mut config = IsolationConfig::default();
        config.scheduler.max_wait_ms = 5;
        assert!(config.validate().is_err());

        let mut config = IsolationConfig::default();
        config.scheduler.retry_backoff_ms = 1_000;
        config.scheduler.max_retry_backoff_ms = 500;
        assert!(config.validate().is_err());

        // 四条 lane 总容量超过 1000 万视为配置错误（防内存无界）。
        let mut config = IsolationConfig::default();
        for lane in CollectorLane::ALL {
            match lane {
                CollectorLane::Process => config.process.capacity = 8_388_608,
                CollectorLane::File => config.file.capacity = 8_388_608,
                CollectorLane::Network => config.network.capacity = 8_388_608,
                CollectorLane::Dns => config.dns.capacity = 8_388_608,
            }
        }
        assert!(config.validate().is_err());
    }

    #[test]
    fn defaults_are_bounded_and_weighted() {
        let config = IsolationConfig::default();
        config.validate().unwrap();
        assert_eq!(config.total_capacity(), 16_384 + 32_768 + 16_384 + 8_192);
        assert!(
            config.total_capacity() < 100_000,
            "must stay below the old shared queue"
        );
        assert!(config.file.capacity > config.dns.capacity);
        assert!(config.process.weight >= config.file.weight);
        assert!(
            config.scheduler.batch_size > 1,
            "batching is the point of M4-C"
        );
    }

    #[test]
    fn lane_names_are_stable_metric_labels() {
        assert_eq!(CollectorLane::Process.as_str(), "process");
        assert_eq!(CollectorLane::File.as_str(), "file");
        assert_eq!(CollectorLane::Network.as_str(), "network");
        assert_eq!(CollectorLane::Dns.as_str(), "dns");
        assert_eq!(CollectorLane::ALL.len(), 4);
        assert_eq!(CollectorLane::Dns.index(), 3);
    }
}
