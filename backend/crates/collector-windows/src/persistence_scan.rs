//! 用户态持久化扫描（阶段 5 / 降级通道）。
//!
//! 覆盖范围：
//! - **启动文件夹**（用户 + 公共）：无论 ETW 是否可用都监控，因为注册表 ETW 不覆盖文件；
//! - **Run / RunOnce 注册表值**：仅在 ETW 注册表提供程序不可用时启用（降级）；
//! - **计划任务**：`%SystemRoot%\System32\Tasks` 目录快照对比，作为 ETW TaskCache 的兜底。
//!
//! 扫描采用"基线 + 差异"：首次扫描只建立基线、不告警（避免启动瞬间把已有自启动项全部
//! 当成新增而刷屏）；之后只对新增 / 内容变化的条目产生告警。不删除、不修改任何条目。

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use chrono::{DateTime, Utc};

/// 扫描条目的类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanKind {
    Run,
    StartupFolder,
    ScheduledTask,
}

/// 一次扫描得到的持久化条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedItem {
    /// 稳定标识（路径或 键路径+值名，小写），用于差异比较。
    pub id: String,
    pub kind: ScanKind,
    /// 内容摘要（值数据 / 文件大小与修改时间），变化即视为修改。
    pub detail: String,
    pub registry_key_path: Option<String>,
    pub registry_value_name: Option<String>,
    pub registry_value_data: Option<String>,
    pub file_path: Option<String>,
    pub task_name: Option<String>,
}

/// 扫描报告。`errors` 为非致命读取失败（权限/缺失），用于健康消息。
#[derive(Debug, Default, Clone)]
pub struct ScanReport {
    pub changes: Vec<ScannedItem>,
    pub errors: Vec<String>,
    pub item_count: usize,
    pub baseline_created: bool,
}

/// 持久化扫描器。持有上一轮基线；容量随实际条目数，自然有界（启动项与任务数量有限）。
pub struct PersistenceScanner {
    watch_startup: bool,
    watch_registry: bool,
    watch_tasks: bool,
    baseline: Option<HashMap<String, ScannedItem>>,
    last_scan_at: Option<DateTime<Utc>>,
}

impl PersistenceScanner {
    pub fn new(watch_startup: bool, watch_registry: bool, watch_tasks: bool) -> Self {
        Self {
            watch_startup,
            watch_registry,
            watch_tasks,
            baseline: None,
            last_scan_at: None,
        }
    }

    #[cfg(test)]
    pub fn last_scan_at(&self) -> Option<DateTime<Utc>> {
        self.last_scan_at
    }

    /// 执行一轮扫描并返回相对上一轮的变更。
    pub fn scan(&mut self) -> ScanReport {
        let mut report = ScanReport::default();
        let mut current: HashMap<String, ScannedItem> = HashMap::new();

        if self.watch_registry {
            for (item, error) in scan_run_values() {
                match item {
                    Some(item) => {
                        current.insert(item.id.clone(), item);
                    }
                    None => {
                        if let Some(error) = error {
                            report.errors.push(error);
                        }
                    }
                }
            }
        }
        if self.watch_startup {
            for directory in startup_directories() {
                collect_files(&directory, 2, "startup", ScanKind::StartupFolder, &mut current, &mut report.errors);
            }
        }
        if self.watch_tasks {
            if let Some(directory) = tasks_directory() {
                collect_files(&directory, 4, "task", ScanKind::ScheduledTask, &mut current, &mut report.errors);
            } else {
                report.errors.push("tasks directory unavailable".to_string());
            }
        }

        report.item_count = current.len();
        self.last_scan_at = Some(Utc::now());
        match self.baseline.take() {
            None => {
                report.baseline_created = true;
                self.baseline = Some(current);
            }
            Some(previous) => {
                report.changes = diff_snapshots(&previous, &current);
                self.baseline = Some(current);
            }
        }
        // 错误信息去重并截断，避免同一目录反复失败刷满健康消息。
        report.errors.sort();
        report.errors.dedup();
        report.errors.truncate(4);
        report
    }
}

/// 计算新增 / 内容变化的条目。纯函数，便于单元测试。
pub fn diff_snapshots(
    previous: &HashMap<String, ScannedItem>,
    current: &HashMap<String, ScannedItem>,
) -> Vec<ScannedItem> {
    let mut changes: Vec<ScannedItem> = current
        .iter()
        .filter(|(id, item)| previous.get(*id).is_none_or(|old| old.detail != item.detail))
        .map(|(_, item)| item.clone())
        .collect();
    changes.sort_by(|left, right| left.id.cmp(&right.id));
    changes
}

/// 启动文件夹（用户 + 公共）。环境变量缺失时跳过，不构造伪路径。
pub fn startup_directories() -> Vec<PathBuf> {
    let mut directories = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        directories.push(
            PathBuf::from(appdata)
                .join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
        );
    }
    if let Ok(program_data) = std::env::var("PROGRAMDATA") {
        directories.push(
            PathBuf::from(program_data)
                .join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
        );
    }
    directories
}

fn tasks_directory() -> Option<PathBuf> {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let directory = PathBuf::from(root).join(r"System32\Tasks");
    directory.is_dir().then_some(directory)
}

fn modified_seconds(metadata: &fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// 有界目录遍历：限制深度与条目数，只收集**文件**（任务目录中的空目录不是任务）。
fn collect_files(
    root: &Path,
    max_depth: usize,
    id_prefix: &str,
    kind: ScanKind,
    out: &mut HashMap<String, ScannedItem>,
    errors: &mut Vec<String>,
) {
    const MAX_ENTRIES: usize = 4_096;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut visited = 0usize;
    while let Some((directory, depth)) = stack.pop() {
        if depth > max_depth {
            continue;
        }
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) => {
                errors.push(format!(
                    "scan {} failed: {}",
                    directory.display(),
                    error.kind()
                ));
                continue;
            }
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > MAX_ENTRIES {
                errors.push(format!("scan {} truncated", root.display()));
                return;
            }
            let path = entry.path();
            let Ok(metadata) = entry.metadata() else { continue };
            if metadata.is_dir() {
                stack.push((path, depth + 1));
                continue;
            }
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let display = path.to_string_lossy().to_string();
            let id = format!("{id_prefix}:{}", display.to_ascii_lowercase());
            let detail = format!("{}:{}", metadata.len(), modified_seconds(&metadata));
            let task_name = match kind {
                ScanKind::ScheduledTask => path
                    .strip_prefix(root)
                    .ok()
                    .map(|relative| relative.to_string_lossy().replace('/', "\\")),
                _ => None,
            };
            out.insert(
                id.clone(),
                ScannedItem {
                    id,
                    kind,
                    detail,
                    registry_key_path: None,
                    registry_value_name: None,
                    registry_value_data: None,
                    file_path: Some(display),
                    task_name,
                },
            );
        }
    }
}

/// 扫描 Run / RunOnce / RunOnceEx。仅在 ETW 不可用时调用。
fn scan_run_values() -> Vec<(Option<ScannedItem>, Option<String>)> {
    #[cfg(windows)]
    {
        crate::persistence_scan_registry::scan_run_values()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

#[cfg(not(windows))]
mod non_windows_placeholder {}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(id: &str, detail: &str) -> ScannedItem {
        ScannedItem {
            id: id.to_string(),
            kind: ScanKind::StartupFolder,
            detail: detail.to_string(),
            registry_key_path: None,
            registry_value_name: None,
            registry_value_data: None,
            file_path: Some(format!(r"C:\Startup\{id}")),
            task_name: None,
        }
    }

    #[test]
    fn diff_reports_new_and_changed_only() {
        let mut previous = HashMap::new();
        previous.insert("a".to_string(), item("a", "1"));
        previous.insert("b".to_string(), item("b", "1"));
        let mut current = HashMap::new();
        current.insert("a".to_string(), item("a", "1"));
        current.insert("b".to_string(), item("b", "2"));
        current.insert("c".to_string(), item("c", "1"));

        let changes = diff_snapshots(&previous, &current);
        let ids: Vec<&str> = changes.iter().map(|item| item.id.as_str()).collect();
        assert_eq!(ids, vec!["b", "c"]);
    }

    #[test]
    fn first_scan_only_builds_baseline() {
        let mut scanner = PersistenceScanner::new(true, false, false);
        let report = scanner.scan();
        assert!(report.baseline_created);
        assert!(report.changes.is_empty());
        assert!(scanner.last_scan_at().is_some());
    }

    #[test]
    fn item_detail_changes_are_detected() {
        let mut previous = HashMap::new();
        previous.insert("x".to_string(), item("x", "10:100"));
        let mut current = HashMap::new();
        current.insert("x".to_string(), item("x", "10:200"));
        assert_eq!(diff_snapshots(&previous, &current).len(), 1);
    }

    /// 启动文件夹 / 计划任务目录共用的文件收集逻辑：
    /// 用临时目录验证"新文件进入快照 + 任务相对路径正确"，不需要写用户 Startup。
    #[test]
    fn collects_startup_and_scheduled_task_files() {
        let root = std::env::temp_dir().join(format!(
            "aegirn-persistence-scan-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let nested = root.join("Vendor");
        fs::create_dir_all(&nested).expect("create temp dirs");
        fs::write(root.join("agent.lnk"), b"startup").expect("write startup file");
        fs::write(nested.join("Updater"), b"task").expect("write task file");

        let mut startup = HashMap::new();
        let mut errors = Vec::new();
        collect_files(
            &root,
            2,
            "startup",
            ScanKind::StartupFolder,
            &mut startup,
            &mut errors,
        );
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
        assert!(startup.values().any(|entry| entry
            .file_path
            .as_deref()
            .is_some_and(|path| path.ends_with("agent.lnk"))));

        let mut tasks = HashMap::new();
        collect_files(
            &root,
            4,
            "task",
            ScanKind::ScheduledTask,
            &mut tasks,
            &mut errors,
        );
        let task = tasks
            .values()
            .find(|entry| {
                entry
                    .task_name
                    .as_deref()
                    .is_some_and(|name| name.ends_with(r"Vendor\Updater"))
            })
            .expect("nested task entry");
        assert_eq!(task.kind, ScanKind::ScheduledTask);
        assert!(errors.is_empty());

        let _ = fs::remove_dir_all(&root);
    }
}
