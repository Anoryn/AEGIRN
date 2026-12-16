use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration as StdDuration, SystemTime};

use chrono::{Datelike, NaiveDate, Utc};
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
    /// 当前写入文件因单独超过 `max_total_bytes` 而被安全裁剪时，从头部丢弃的字节数。
    /// 保留的是最近日志（含最新错误/审计记录），裁剪事实本身也会写入该文件。
    pub trimmed_bytes: u64,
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
/// 文件超过 [`SERVICE_LOG_ROTATE_BYTES`] 时在启动阶段轮转为 `.1`；运行期间由
/// 独立日志维护任务周期调用 [`cleanup_logs`]，按 `log_max_total_bytes` 对当前
/// 文件安全裁剪并删除有界归档，避免单文件无限增长。轮转失败不阻断启动。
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

/// 日志文件的分类：`Current` 是服务模式固定名正在写入的文件（永不删除，只在
/// 单独超限时裁剪），`Dated` 是 tracing-appender daily 滚动文件，`Archive` 是
/// 按大小轮转产生的有界数字归档，二者都可删；无法识别的同前缀文件保守保留。
#[derive(Clone, Copy, PartialEq, Eq)]
enum LogFileKind {
    Current,
    Dated(NaiveDate),
    Archive(u32),
    Unknown,
}

struct LogFileEntry {
    name: String,
    path: PathBuf,
    size: u64,
    modified: Option<SystemTime>,
    kind: LogFileKind,
}

/// 是否可作为总量超限时的删除候选：数字归档，或日期早于当日的滚动文件。
/// 当日文件与无法解析日期的文件仍视为正在写入，保留。
fn deletable_for_cap(kind: LogFileKind, today: NaiveDate) -> bool {
    match kind {
        LogFileKind::Archive(_) => true,
        LogFileKind::Dated(date) => date < today,
        _ => false,
    }
}

/// 从当前文件头部裁剪，只保留最近 `keep_bytes` 字节（最新的错误/审计记录），
/// 并在保留内容前写入一行截断标记，使“发生过裁剪”这一事实本身也留在日志里。
///
/// 服务模式 writer 以 append 方式持有句柄：另一句柄以 truncate 重写后，后续
/// 日志仍追加到新文件末尾，因此不会中断写入、也不会丢掉最新的错误语义。
fn trim_current_log(path: &Path, keep_bytes: u64) -> std::io::Result<u64> {
    const MARKER: &[u8] = b"aegirn: service log trimmed to enforce log_max_total_bytes\n";
    let size = std::fs::metadata(path)?.len();
    if size <= keep_bytes {
        return Ok(0);
    }
    let (marker, tail_cap) = if keep_bytes >= MARKER.len() as u64 {
        (MARKER, keep_bytes - MARKER.len() as u64)
    } else {
        (&b""[..], 0)
    };
    // 必须先读完尾部再 truncate：truncate 后原句柄的偏移会落在 EOF 之后。
    let mut tail = Vec::with_capacity(usize::try_from(tail_cap.min(size)).unwrap_or(usize::MAX));
    if tail_cap > 0 {
        let mut reader = std::fs::File::open(path)?;
        reader.seek(SeekFrom::Start(size - tail_cap))?;
        reader.take(tail_cap).read_to_end(&mut tail)?;
    }
    let mut writer = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)?;
    writer.write_all(marker)?;
    writer.write_all(&tail)?;
    writer.flush()?;
    Ok(size.saturating_sub(marker.len() as u64 + tail.len() as u64))
}

/// 日志保留清理：删除超过 `max_age_days` 天的滚动日志/数字归档，并保证总量
/// 不超过 `max_total_bytes`（超限先删最旧的可删文件）。
///
/// 识别三类文件名（前缀均为 `aegirn-service.log`）：
/// - 无后缀：服务模式当前写入文件，永不删除；单独超限时保留最近内容并裁剪；
/// - `.YYYY-MM-DD`：tracing-appender daily 滚动文件；
/// - `.N`（N≥1）：按大小轮转产生的数字归档，按 N 从小到大（最旧）删除。
///
/// 当日文件、无法解析日期/序号的同前缀文件始终保留。任何失败只记录到返回值，
/// 不 panic、不影响调用方（清理是尽力而为）。
pub fn cleanup_logs(log_dir: &Path, max_age_days: u32, max_total_bytes: u64) -> LogCleanupReport {
    const PREFIX: &str = "aegirn-service.log";
    let mut report = LogCleanupReport::default();
    let today = Utc::now().date_naive();
    let prefix_dot = format!("{PREFIX}.");

    let entries = match std::fs::read_dir(log_dir) {
        Ok(entries) => entries,
        Err(error) => {
            report.errors.push(format!("read_dir failed: {error}"));
            return report;
        }
    };

    let mut files: Vec<LogFileEntry> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(name) if name.starts_with(PREFIX) => name.to_string(),
            _ => continue,
        };
        let kind = if name == PREFIX {
            LogFileKind::Current
        } else if let Some(suffix) = name.strip_prefix(&prefix_dot) {
            if let Ok(date) = NaiveDate::parse_from_str(suffix, "%Y-%m-%d") {
                LogFileKind::Dated(date)
            } else if let Ok(index) = suffix.parse::<u32>() {
                if index >= 1 {
                    LogFileKind::Archive(index)
                } else {
                    LogFileKind::Unknown
                }
            } else {
                LogFileKind::Unknown
            }
        } else {
            LogFileKind::Unknown
        };
        let metadata = entry.metadata().ok();
        let size = metadata.as_ref().map_or(0, |m| m.len());
        let modified = metadata.and_then(|m| m.modified().ok());
        files.push(LogFileEntry { name, path, size, modified, kind });
    }

    // 1) 按保留天数删除：按日文件看文件名日期，数字归档看 mtime。
    let cutoff = today - chrono::Duration::days(i64::from(max_age_days));
    let age_limit = SystemTime::now()
        .checked_sub(StdDuration::from_secs(u64::from(max_age_days) * 86_400));
    files.retain(|entry| {
        let expired = match entry.kind {
            LogFileKind::Dated(date) => date < cutoff,
            LogFileKind::Archive(_) => age_limit
                .zip(entry.modified)
                .is_some_and(|(limit, modified)| modified < limit),
            _ => false,
        };
        if !expired {
            return true;
        }
        match std::fs::remove_file(&entry.path) {
            Ok(()) => {
                report.deleted_files += 1;
                report.freed_bytes += entry.size;
                false
            }
            Err(error) => {
                report.errors.push(format!("remove {} failed: {error}", entry.name));
                true
            }
        }
    });

    // 2) 总量上限：先删最旧的可删文件（数字归档优先，再按日文件），为当前
    //    写入文件留出预算；当前文件自身超限时安全裁剪其头部（保留最近日志）。
    let current_size = files
        .iter()
        .find(|e| e.kind == LogFileKind::Current)
        .map_or(0, |e| e.size);
    let mut rest_total: u64 = files
        .iter()
        .filter(|e| e.kind != LogFileKind::Current)
        .map(|e| e.size)
        .sum();
    let mut total = current_size + rest_total;
    if total > max_total_bytes {
        let rest_budget = max_total_bytes.saturating_sub(current_size);
        let mut deletables: Vec<&LogFileEntry> = files
            .iter()
            .filter(|e| deletable_for_cap(e.kind, today))
            .collect();
        deletables.sort_by_key(|e| match e.kind {
            // 数字归档最旧优先（序号小者先删），其次按日文件按日期升序。
            LogFileKind::Archive(index) => (0u8, index, 0i64),
            LogFileKind::Dated(date) => (1u8, 0, date.num_days_from_ce() as i64),
            _ => (2u8, 0, 0),
        });
        for entry in deletables {
            if rest_total <= rest_budget {
                break;
            }
            match std::fs::remove_file(&entry.path) {
                Ok(()) => {
                    report.deleted_files += 1;
                    report.freed_bytes += entry.size;
                    rest_total = rest_total.saturating_sub(entry.size);
                    total = total.saturating_sub(entry.size);
                }
                Err(error) => {
                    report.errors.push(format!("remove {} failed: {error}", entry.name));
                }
            }
        }
        if current_size > max_total_bytes {
            if let Some(current) = files.iter().find(|e| e.kind == LogFileKind::Current) {
                match trim_current_log(&current.path, max_total_bytes) {
                    Ok(trimmed) => {
                        report.trimmed_bytes += trimmed;
                        report.freed_bytes += trimmed;
                        total = total.saturating_sub(trimmed);
                    }
                    Err(error) => {
                        report.errors.push(format!("trim {} failed: {error}", current.name));
                    }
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

    fn total_log_bytes(dir: &Path) -> u64 {
        std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter_map(|entry| entry.metadata().ok())
            .filter(|metadata| metadata.is_file())
            .map(|metadata| metadata.len())
            .sum()
    }

    /// 定向回归：运行中主文件单独超过 `log_max_total_bytes` 时必须被裁剪，
    /// 旧实现对其一律跳过，导致上限对当前文件失效、日志无限增长。
    #[test]
    fn cleanup_trims_active_service_log_when_it_exceeds_total_cap() {
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join(SERVICE_LOG_NAME);
        std::fs::write(&current, vec![b'x'; 1_000]).unwrap();

        let report = cleanup_logs(dir.path(), 7, 200);

        assert!(report.trimmed_bytes > 0);
        assert!(report.errors.is_empty());
        assert!(current.exists(), "active log must never be deleted");
        assert!(std::fs::metadata(&current).unwrap().len() <= 200);
        assert!(total_log_bytes(dir.path()) <= 200, "total usage must be bounded by the cap");
    }

    /// 裁剪不能丢失关键审计/错误语义：保留最近内容，并在文件内留下裁剪标记。
    #[test]
    fn cleanup_preserves_recent_audit_and_error_records_when_trimming() {
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join(SERVICE_LOG_NAME);
        let early = "AUDIT early login";
        let late = "ERROR latest audit record";
        std::fs::write(
            &current,
            format!("{early}\n{}\n{late}\n", "x".repeat(2_000)),
        )
        .unwrap();

        let report = cleanup_logs(dir.path(), 7, 256);

        let kept = std::fs::read_to_string(&current).unwrap();
        assert!(report.trimmed_bytes > 0);
        assert!(kept.contains("service log trimmed"), "trim fact must stay in the log");
        assert!(!kept.contains(early), "oldest bytes are the ones dropped");
        assert!(kept.contains(late), "most recent error/audit record must survive");
        assert!(std::fs::metadata(&current).unwrap().len() <= 256);
    }

    /// 数字归档 `.1`/`.2` 不再是"无法解析日期的当前文件"，应按序号最旧优先
    /// 删除，与 `log_max_total_bytes` 一起把总占用压回上限内。
    #[test]
    fn cleanup_deletes_numeric_archives_and_bounds_total_usage() {
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join(SERVICE_LOG_NAME);
        let archive_1 = dir.path().join(format!("{SERVICE_LOG_NAME}.1"));
        let archive_2 = dir.path().join(format!("{SERVICE_LOG_NAME}.2"));
        std::fs::write(&current, vec![b'c'; 30]).unwrap();
        std::fs::write(&archive_1, vec![b'1'; 30]).unwrap();
        std::fs::write(&archive_2, vec![b'2'; 30]).unwrap();

        let report = cleanup_logs(dir.path(), 7, 50);

        assert_eq!(report.deleted_files, 2);
        assert_eq!(report.trimmed_bytes, 0);
        assert!(report.errors.is_empty());
        assert!(current.exists());
        assert!(!archive_1.exists(), "oldest archive must be deleted first");
        assert!(!archive_2.exists());
        assert!(total_log_bytes(dir.path()) <= 50);
    }

    /// 模拟维护任务周期：每轮继续追加日志后再清理，总占用每轮都回落到上限内。
    #[test]
    fn cleanup_keeps_total_usage_bounded_across_repeated_cycles() {
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join(SERVICE_LOG_NAME);
        for _ in 0..3 {
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&current)
                .unwrap();
            file.write_all(&vec![b'L'; 1_000]).unwrap();
            drop(file);

            let report = cleanup_logs(dir.path(), 7, 300);
            assert!(report.errors.is_empty());
            assert!(total_log_bytes(dir.path()) <= 300, "each cycle must bound total usage");
        }
    }
}
