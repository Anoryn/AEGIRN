//! 应用编排层：服务生命周期、模块注册、依赖注入与优雅关闭。
//!
//! 本 crate 不实现具体业务逻辑，也不访问数据库。所有子模块通过 [`Module`] trait
//! 接入，由 `app` 二进制统一编排。

pub mod module;

pub use module::{HealthStatus, Module, ModuleContext, ModuleHealth};
