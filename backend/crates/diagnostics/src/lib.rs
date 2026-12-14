//! 诊断模块：结构化日志初始化与健康状态聚合。
//!
//! 日志同时输出到控制台与按日滚动的文件；文件写入使用非阻塞 appender，
//! 避免磁盘 IO 阻塞采集线程。

pub mod health;
pub mod logging;

pub use health::{HealthAggregator, HealthReport, OverallStatus};
pub use aegirn_app_core::{HealthStatus, ModuleHealth};
pub use logging::{
    cleanup_logs, init_service_tracing, init_tracing, service_log_path, LogCleanupReport,
    TracingGuard, SERVICE_LOG_NAME, SERVICE_LOG_ROTATE_BYTES,
};
