//! 认证与授权模块（ADR D1）。
//!
//! - 令牌使用 CSPRNG 生成，至少 256 bit 熵；
//! - 持久化时使用 Windows DPAPI 保护；
//! - 校验使用 SHA-256 摘要 + 常数时间比较，避免时序侧信道；
//! - 权限按能力（Permission）划分，高风险操作需要显式授权。

pub mod permissions;
pub mod protector;
pub mod token;

pub use permissions::{Permission, Role};
pub use protector::{TokenProtector, WindowsDpapiProtector};
pub use token::{generate_token, token_fingerprint, token_matches, TokenVerifier};
