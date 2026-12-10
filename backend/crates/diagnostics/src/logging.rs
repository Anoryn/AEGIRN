use std::path::Path;

use tracing::info;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::fmt::writer::MakeWriterExt;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{fmt, EnvFilter};
use usp_app_common::{USPError, USPResult};

/// 持有的 guard 必须在服务退出前保持存活，否则日志缓冲可能丢失。
pub struct TracingGuard {
    _inner: WorkerGuard,
}

/// 初始化全局 tracing subscriber。
///
/// 注意：全局 subscriber 只能初始化一次。重复调用时返回 `E_CONFIG`，
/// 调用方应忽略该错误而不是让服务启动失败。
pub fn init_tracing(log_dir: &Path, level: &str, json_format: bool) -> USPResult<TracingGuard> {
    std::fs::create_dir_all(log_dir)?;

    let file_appender = tracing_appender::rolling::daily(log_dir, "usp-service.log");
    let (file_writer, guard) = tracing_appender::non_blocking(file_appender);

    let filter = EnvFilter::try_new(level)
        .or_else(|_| EnvFilter::try_new("info"))
        .map_err(|e| USPError::Config(format!("invalid log level: {}", e)))?;

    let registry = tracing_subscriber::registry().with(filter);

    if json_format {
        registry
            .with(fmt::layer().with_writer(std::io::stdout.with_max_level(tracing::Level::INFO)))
            .with(fmt::layer().json().with_ansi(false).with_writer(file_writer))
            .try_init()
            .map_err(|e| USPError::Config(format!("tracing init failed: {}", e)))?;
    } else {
        registry
            .with(fmt::layer().with_writer(std::io::stdout))
            .with(fmt::layer().with_ansi(false).with_writer(file_writer))
            .try_init()
            .map_err(|e| USPError::Config(format!("tracing init failed: {}", e)))?;
    }

    info!(target: "usp::diagnostics", "tracing initialized, dir={}", log_dir.display());
    Ok(TracingGuard { _inner: guard })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_is_idempotent_by_error() {
        let dir = tempfile::tempdir().unwrap();
        let first = init_tracing(dir.path(), "info", false);
        assert!(first.is_ok());
        let second = init_tracing(dir.path(), "info", false);
        assert!(second.is_err());
    }
}
