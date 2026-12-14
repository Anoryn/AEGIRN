//! AEGIRN 关联分析 crate（阶段 4 / M6）。
//!
//! 本 crate **只承载关联语义的纯逻辑**：证据等级、关联类型、关联依据、
//! 时间窗校验与算法版本号。它不访问数据库、不依赖 `aegirn-storage`、不缓存状态，
//! 因此所有判定都可在毫秒级纯内存测试中验证。
//!
//! 设计原则（M6 第一原则）：
//! 1. **先证据，后关联**：任何关联都必须携带 [`EvidenceLevel`] 与可读依据，
//!    不存在"无依据的默认关联"。
//! 2. **弱关联不得冒充事实**：[`EvidenceLevel::Weak`] 与
//!    [`EvidenceLevel::Unconfirmed`] 在类型层面即可被调用方识别并降级展示。
//! 3. **PID 永不作唯一标识**：所有基于 PID 的匹配必须附带时间窗判定。

pub mod attribution;
pub mod behavior;
pub mod evidence;
pub mod instance;
pub mod lineage;
pub mod temporal;

pub use attribution::{
    attribute_by_instance_id, attribute_by_pid, link_dns_to_connection, Attribution,
    CollectorAttribution, DnsConnectionInput,
};
pub use behavior::{
    BehaviorConfig, BehaviorCorrelator, BehaviorEvidence, BehaviorHit, BehaviorRisk,
    BehaviorStats, Observation, ObservationKind, BEHAVIOR_ALGORITHM_VERSION,
};
pub use evidence::{
    CorrelationBasis, CorrelationKind, CorrelationReason, EvidenceLevel, ALGORITHM_VERSION,
};
pub use instance::{InstanceCompleteness, InstanceFacts};
pub use lineage::{
    resolve_children, resolve_parent, ChildrenResolution, ParentResolution, MAX_PARENT_CANDIDATES,
};
pub use temporal::{WindowPolicy, DEFAULT_CONTEXT_WINDOW};
