use std::io::Write;
use std::path::Path;

use chrono::{NaiveDate, Utc};
use tracing::info;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::fmt::writer::{MakeWriter, MakeWriterExt};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{fmt, EnvFilter};
use aegirn_app_common::{AEGIRNError, AEGIRNResult};

/// 服务日志固定文件名。Windows 服务没有标准输出，SCM 停止或异常退出后
/// 只能依赖磁盘日志，因此服务模式刻意不按天改名（便于 `tail -f` 与运维定位）。
pub const SERVICE_LOG_NAME: &str = "aegirn-service.log";

/// 服务日志单文件上限：超过后在启动时轮转为 `.1`（只保留一份历史）。
pub const SERVICE_LOG_ROTATE_BYTES: u64 = 64 * 1024 * 1024;

/// 持有的 guard 必须在服务退出前保持存活，否则日志缓冲可能丢失。
/// 服务模式使用同步写入，没有后台缓冲，因此 guard 为空。
pub struct TracingGuard {
    _inner: Option<WorkerGuard>,
}

/// 日志清理结果。清理是尽力而为：任何失败只记录，不影响启动与运行。
#[derive(Debug, Default, Clone)]
pub struct LogCleanupReport {
    pub deleted_files: u32,
    pub freed_bytes: u64,
    pub errors: Vec<String>,
}

/// 初始化全局 tracing subscriber（控制台兼容模式）。
///
/// 按天滚动 + 非阻塞缓冲：交互式运行允许在退出时容忍少量尾部日志丢失。
/// 服务模式请使用 [`init_service_tracing`]。
///
/// 注意：全局 subscriber 只能初始化一次。重复调用时返回 `E_CONFIG`，
/// 调用方应忽略该错误而不是让服务启动失败。
pub fn init_tracing(log_dir: &Path, level: &str, json_format: bool) -> AEGIRNResult<TracingGuard> {
    std::fs::create_dir_all(log_dir)?;

    let file_appender = tracing_appender::rolling::daily(log_dir, SERVICE_LOG_NAME);
    let (file_writer, guard) = tracing_appender::non_blocking(file_appender);
    install_layers(file_writer, level, json_format, true)?;

    // 初始化完成后回收过期日志（7 天 / 总量上限）。失败只告警，不阻断启动。
    let cleanup = cleanup_logs(log_dir, 7, 200 * 1024 * 1024);
    if !cleanup.errors.is_empty() {
        tracing::warn!(
            target: "aegirn::diagnostics",
            errors = ?cleanup.errors,
            "log cleanup encountered errors (startup continues)"
        );
    }
    if cleanup.deleted_files > 0 {
        info!(
            target: "aegirn::diagnostics",
            deleted = cleanup.deleted_files,
            freed_bytes = cleanup.freed_bytes,
            "expired logs cleaned"
        );
    }

    tracing::debug!(target: "aegirn::diagnostics", "tracing initialized, dir={}", log_dir.display());
    Ok(TracingGuard { _inner: Some(guard) })
}

/// 初始化服务模式日志：固定文件 `aegirn-service.log`，同步写入。
///
/// 与 [`init_tracing`] 的差异（均为 Windows 服务场景的硬要求）：
/// 1. 文件名不随日期变化，运维可直接 `tail -f <data_root>\var\log\aegirn-service.log`；
/// 2. 同步写入，不经过后台缓冲线程 —— 服务被 SCM 停止、日志线程来不及 flush 或
///    进程 panic 时，已经交给 tracing 的日志仍然完整落盘；
/// 3. 不挂 stdout layer：服务没有控制台，stdout 写入没有意义。
///
/// 文件超过 [`SERVICE_LOG_ROTATE_BYTES`] 时在启动阶段轮转为 `.1`，
/// 避免单文件无限增长；轮转失败不阻断启动（只记录错误）。
pub fn init_service_tracing(
    log_dir: &Path,
    level: &str,
    json_format: bool,
) -> AEGIRNResult<TracingGuard> {
    std::fs::create_dir_all(log_dir)?;
    rotate_service_log(log_dir);

    let file_appender = tracing_appender::rolling::never(log_dir, SERVICE_LOG_NAME);
    install_layers(file_appender, level, json_format, false)?;

    tracing::debug!(
        target: "aegirn::diagnostics",
        "service tracing initialized (synchronous), path={}",
        service_log_path(log_dir).display()
    );
    Ok(TracingGuard { _inner: None })
}

/// 服务日志绝对路径。启动失败兜底与日志初始化共用同一路径规则。
pub fn service_log_path(log_dir: &Path) -> std::path::PathBuf {
    log_dir.join(SERVICE_LOG_NAME)
}

/// 启动时轮转过大的服务日志：`aegirn-service.log` → `aegirn-service.log.1`。
///
/// 只保留一份历史文件；当日志仍在写入时不做任何删除，避免影响正在运行的实例。
fn rotate_service_log(log_dir: &Path) {
    let current = service_log_path(log_dir);
    let Ok(metadata) = std::fs::metadata(&current) else {
        return;
    };
    if metadata.len() < SERVICE_LOG_ROTATE_BYTES {
        return;
    }
    let archived = log_dir.join(format!("{SERVICE_LOG_NAME}.1"));
    if archived.exists() {
        let _ = std::fs::remove_file(&archived);
    }
    if let Err(error) = std::fs::rename(&current, &archived) {
        // 轮转失败不阻断启动：日志继续追加到原文件，由容量告警提示运维。
        let _ = writeln!(
            std::io::stderr(),
            "aegirn: service log rotation failed: {error}"
        );
    }
}

/// 装配订阅器。`with_stdout=false` 用于服务模式。
fn install_layers<W>(
    file_writer: W,
    level: &str,
    json_format: bool,
    with_stdout: bool,
) -> AEGIRNResult<()>
where
    W: for<'writer> MakeWriter<'writer> + Send + Sync + 'static,
{
    let filter = EnvFilter::try_new(level)
        .or_else(|_| EnvFilter::try_new("info"))
        .map_err(|e| AEGIRNError::Config(format!("invalid log level: {}", e)))?;
    let registry = tracing_subscriber::registry().with(filter);

    let result = if json_format {
        if with_stdout {
            registry
                .with(fmt::layer().with_writer(std::io::stdout.with_max_level(tracing::Level::INFO)))
                .with(
                    fmt::layer()
                        .json()
                        .with_ansi(false)
                        .with_writer(file_writer),
                )
                .try_init()
        } else {
            registry
                .with(fmt::layer().json().with_ansi(false).with_writer(file_writer))
                .try_init()
        }
    } else if with_stdout {
        registry
            .with(fmt::layer().with_writer(std::io::stdout))
            .with(fmt::layer().with_ansi(false).with_writer(file_writer))
            .try_init()
    } else {
        registry
            .with(fmt::layer().with_ansi(false).with_writer(file_writer))
            .try_init()
    };

    result.map_err(|e| AEGIRNError::Config(format!("tracing init failed: {}", e)))
}

/// 日志保留清理：删除超过 `max_age_days` 天的滚动日志，并保证总量不超过
/// `max_total_bytes`（超限先删最旧的非当日文件）。
///
/// 约定文件名：`aegirn-service.log.YYYY-MM-DD`（tracing-appender daily 滚动）。
/// **绝不删除当前正在写入的文件**（当日文件与无法解析日期的同前缀文件）。
/// 任何失败只记录到返回值，不 panic、不影响调用方。
pub fn cleanup_logs(log_dir: &Path, max_age_days: u32, max_total_bytes: u64) -> LogCleanupReport {
    const PREFIX: &str = "aegirn-service.log";
    let mut report = LogCleanupReport::default();
    let today = Utc::now().date_naive();

    let entries = match std::fs::read_dir(log_dir) {
        Ok(entries) => entries,
        Err(error) => {
            report.errors.push(format!("read_dir failed: {error}"));
            return report;
        }
    };

    // (file_name, path, size, date) — date=None 表示无法解析日期（视为当前文件，不删）。
    let mut files: Vec<(String, std::path::PathBuf, u64, Option<NaiveDate>)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(name) if name.starts_with(PREFIX) => name.to_string(),
            _ => continue,
        };
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        let date = name
            .strip_prefix(&format!("{PREFIX}."))
            .and_then(|suffix| NaiveDate::parse_from_str(suffix, "%Y-%m-%d").ok());
        files.push((name, path, size, date));
    }

    // 1) 按天过期删除（不碰当日与无法解析日期的文件）。
    let cutoff = today - chrono::Duration::days(i64::from(max_age_days));
    files.retain(|(name, path, size, date)| {
        let expired = match date {
            Some(date) => *date < cutoff,
            None => false,
        };
        if !expired {
            return true;
        }
        match std::fs::remove_file(path) {
            Ok(()) => {
                report.deleted_files += 1;
                report.freed_bytes += *size;
                false
            }
            Err(error) => {
                report.errors.push(format!("remove {name} failed: {error}"));
                true
            }
        }
    });

    // 2) 总量上限：先删最旧的可删文件（当日文件永不删）。
    let mut total: u64 = files.iter().map(|(_, _, size, _)| *size).sum();
    if total > max_total_bytes {
        files.sort_by_key(|(_, _, _, date)| *date);
        for (name, path, size, date) in &files {
            if total <= max_total_bytes {
                break;
            }
            // 当日文件（或无日期文件）是正在写入的文件，跳过。
            if date.is_none() || *date == Some(today) {
                continue;
            }
            match std::fs::remove_file(path) {
                Ok(()) => {
                    report.deleted_files += 1;
                    report.freed_bytes += *size;
                    total -= *size;
                }
                Err(error) => {
                    report.errors.push(format!("remove {name} failed: {error}"));
                }
            }
        }
        if total > max_total_bytes {
            report.errors.push(format!(
                "log total {total} bytes still exceeds limit {max_total_bytes} (current file kept)"
            ));
        }
    }

    report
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

    #[test]
    fn service_log_uses_a_stable_file_name() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            service_log_path(dir.path()),
            dir.path().join("aegirn-service.log")
        );
    }

    #[test]
    fn oversized_service_log_is_rotated_to_single_archive() {
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join(SERVICE_LOG_NAME);
        let archived = dir.path().join(format!("{SERVICE_LOG_NAME}.1"));
        std::fs::write(&archived, b"previous").unwrap();
        std::fs::write(&current, vec![0u8; (SERVICE_LOG_ROTATE_BYTES + 1) as usize]).unwrap();

        rotate_service_log(dir.path());

        assert!(!current.exists());
        assert_eq!(
            std::fs::metadata(&archived).unwrap().len(),
            SERVICE_LOG_ROTATE_BYTES + 1
        );
    }

    #[test]
    fn small_service_log_is_left_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join(SERVICE_LOG_NAME);
        std::fs::write(&current, b"small").unwrap();

        rotate_service_log(dir.path());

        assert!(current.exists());
        assert!(!dir.path().join(format!("{SERVICE_LOG_NAME}.1")).exists());
    }

    #[test]
    fn cleanup_deletes_expired_and_keeps_current() {
        let dir = tempfile::tempdir().unwrap();
        let today = Utc::now().date_naive();
        let old = (today - chrono::Duration::days(10)).format("%Y-%m-%d");
        let recent = (today - chrono::Duration::days(2)).format("%Y-%m-%d");
        let today_name = today.format("%Y-%m-%d");

        let expired = dir.path().join(format!("aegirn-service.log.{old}"));
        let kept = dir.path().join(format!("aegirn-service.log.{recent}"));
        let current = dir.path().join(format!("aegirn-service.log.{today_name}"));
        std::fs::write(&expired, vec![0u8; 100]).unwrap();
        std::fs::write(&kept, vec![0u8; 50]).unwrap();
        std::fs::write(&current, vec![0u8; 30]).unwrap();

        let report = cleanup_logs(dir.path(), 7, 200);
        assert_eq!(report.deleted_files, 1);
        assert!(report.errors.is_empty());
        assert!(!expired.exists());
        assert!(kept.exists());
        assert!(current.exists());
    }

    #[test]
    fn cleanup_enforces_total_cap_but_never_deletes_current() {
        let dir = tempfile::tempdir().unwrap();
        let today = Utc::now().date_naive();
        let d1 = (today - chrono::Duration::days(1)).format("%Y-%m-%d");
        let d2 = (today - chrono::Duration::days(2)).format("%Y-%m-%d");
        let today_name = today.format("%Y-%m-%d");

        let f1 = dir.path().join(format!("aegirn-service.log.{d1}"));
        let f2 = dir.path().join(format!("aegirn-service.log.{d2}"));
        let current = dir.path().join(format!("aegirn-service.log.{today_name}"));
        std::fs::write(&f1, vec![0u8; 100]).unwrap();
        std::fs::write(&f2, vec![0u8; 100]).unwrap();
        std::fs::write(&current, vec![0u8; 100]).unwrap();

        // 上限 150：应删最旧（f2），保留 f1 与当日文件？100+100+100=300 > 150，
        // 先删 f2 → 200 仍超 → 再删 f1 → 100（仅当日）≤ 150。
        let report = cleanup_logs(dir.path(), 7, 150);
        assert_eq!(report.deleted_files, 2);
        assert!(!f2.exists());
        assert!(!f1.exists());
        assert!(current.exists(), "current log file must never be deleted");

        // 当日文件自身超限时：保留并记录错误，不删除。
        let report = cleanup_logs(dir.path(), 7, 50);
        assert!(current.exists());
        assert!(!report.errors.is_empty());
    }
}
