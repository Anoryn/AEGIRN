//! AEGIRN V2 防御引擎 crate。
//!
//! 模块化提供：
//! - [`identity`]：文件身份（SHA-256、PE 结构、Authenticode 签名、信誉）
//! - [`reputation`]：文件哈希 / 路径 / 签名者的信誉与白黑灰名单
//! - [`yara`]：YARA 检测引擎与规则集管理
//! - [`scan`]：按需病毒扫描任务（单文件 / 目录 / 快速 / 自定义）
//! - [`behavior`]：可配置行为检测规则（时间窗、关联、风险评分、MITRE 映射）
//! - [`ransomware`]：反勒索保护（熵分析、批量操作检测、诱捕文件、版本化备份）
//! - [`response`]：统一自动响应编排（策略、幂等、审计、回滚）
//! - [`selfprotect`]：自保护与更新包签名校验
//! - [`intel`]：威胁情报库与带签名更新包

pub mod behavior;
pub mod identity;
pub mod intel;
pub mod minifilter;
pub mod model;
pub mod ransomware;
pub mod reputation;
pub mod response;
pub mod scan;
pub mod selfprotect;
pub mod wfp;
pub mod yara;

pub use ed25519_dalek::{SigningKey, VerifyingKey};
