//! 本地 LLM 研判 crate。
//!
//! 仅负责"取脱敏证据 → 调本地推理服务 → 强校验输出"的单一职责，
//! 不访问数据库、不驱动任何响应动作（隔离/阻断/终止），不进入采集热路径。
//!
//! 安全约束见 `docs/llm-security-constraints.md`。

pub mod client;
pub mod prompt;
pub mod redact;
pub mod schema;

pub use client::{AnalyzeInput, LlmClient, LlmStatus, AnalysisSummary};
pub use prompt::EvidenceItem;
pub use schema::{LlmVerdict, ReviewFlag, RiskLevel, ValidatedVerdict};
