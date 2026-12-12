//! USP 核心服务库入口（阶段 4 / M5-H-D）。
//!
//! 将原 `main.rs` 内联的 `bootstrap` / `monitoring` 暴露为库模块，
//! 使 `tests/` 下的集成测试可以 `use usp_app::...` 引用，从而把
//! 真实 ETW/MySQL 用例按主题拆分到独立测试二进制，单条测试命令可控在 15 秒内。
//!
//! 行为与拆分前完全一致：`main.rs` 的二进制约入口仍复用本库的同一实现。

pub mod bootstrap;
pub mod monitoring;

#[cfg(windows)]
pub mod service;
