//! 独立检测规则引擎（阶段 4 / M5-B + M5-C）。
//!
//! 设计约束（与 `docs/phase4/m5/module-contract.md` 一致）：
//! - 只消费 `aegirn_event_model::UnifiedEvent`，不依赖 `aegirn-storage`，不持有 SQLx 连接池；
//! - 规则只读事件与有界窗口，不写库、不送 WAL、不阻断网络、不执行系统命令；
//! - 状态严格有界（主体数、窗口事件数、去重记录数），超限淘汰最旧主体；
//! - 单条规则 panic 由 `catch_unwind` 隔离并计入 `rule_errors`；
//! - 规则版本 `RuleMeta.version` 随命中进入 `RiskEventPayload`，可追踪。
//!
//! 本模块只产出命中结果；由上层把 `RuleHit` 转成 `UnifiedEvent::Alert`
//! 并经既有流水线回流，不新开持久化路径。

pub mod context;
pub mod model;
pub mod rules;
pub mod thresholds;

pub use context::{
    ChildActivity, DetectionContext, DetectorMetrics, Observation, ObservationKind,
    ProcessObservation, ProcessObservationKind,
};
pub use model::{
    DetectionRule, DetectorConfig, Evidence, RiskEventPayloadExt, RiskLevel, RuleHit, RuleMeta,
    HARD_MAX_RULES_PER_EVENT, HARD_MAX_SUBJECTS, HARD_MAX_WINDOW_EVENTS,
};
pub use rules::default_rules;
pub use thresholds::Thresholds;
