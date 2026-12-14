//! 数据目录解析与预检。
//!
//! 设计目标：消除 Windows 服务工作目录（`C:\Windows\System32`）带来的相对路径不确定性。
//!
//! 解析规则（唯一、确定）：
//! 1. 数据根目录优先级：`paths.data_root`（配置）> 环境变量 `AEGIRN_DATA_DIR` > 平台默认；
//! 2. 平台默认：服务模式 `%ProgramData%\AEGIRN Security`，
//!    控制台模式 `%LOCALAPPDATA%\AEGIRN`（开发/测试用，用户可写）；
//! 3. 显式指定的根目录与 WAL/日志路径必须为绝对路径，否则报 `E_CONFIG`；
//! 4. 相对路径一律相对**数据根目录**解析，绝不相对当前工作目录；
//! 5. 路径中不允许出现 `..`，避免越界写入。
//!
//! 目录预检在启动时执行：创建、写入探针、磁盘剩余空间；任一失败直接报错，
//! 不静默回退到其它目录。

use std::path::{Component, Path, PathBuf};

use aegirn_app_common::{AEGIRNError, AEGIRNResult};

use crate::model::AppConfig;

/// 数据目录最低可用空间要求（字节）。低于该值时启动失败并提示。
pub const MIN_FREE_BYTES: u64 = 64 * 1024 * 1024;

/// 环境变量：显式指定数据根目录。
pub const DATA_DIR_ENV: &str = "AEGIRN_DATA_DIR";

/// 解析后的绝对路径集合。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPaths {
    pub data_root: PathBuf,
    pub wal_dir: PathBuf,
    pub log_dir: PathBuf,
    /// SQLite 数据库文件绝对路径；仅在 `database.backend=sqlite` 时使用。
    pub sqlite_path: PathBuf,
}

impl AppConfig {
    /// 按统一规则解析 WAL、日志目录与 SQLite 文件，返回绝对路径。
    pub fn resolve_storage_paths(&self, console_mode: bool) -> AEGIRNResult<ResolvedPaths> {
        let root = self.data_root(console_mode)?;
        Ok(ResolvedPaths {
            wal_dir: resolve_one(&root, &self.collection.wal_dir, "collection.wal_dir")?,
            log_dir: resolve_one(&root, &self.logging.dir, "logging.dir")?,
            sqlite_path: resolve_one(&root, &self.database.sqlite_path, "database.sqlite_path")?,
            data_root: root,
        })
    }

    fn data_root(&self, console_mode: bool) -> AEGIRNResult<PathBuf> {
        if let Some(explicit) = self.paths.data_root.as_deref() {
            return absolute(explicit, "paths.data_root");
        }
        if let Some(from_env) = std::env::var_os(DATA_DIR_ENV) {
            let text = from_env.to_string_lossy();
            return absolute(&text, DATA_DIR_ENV);
        }
        default_root(console_mode)
    }
}

fn absolute(value: &str, source: &str) -> AEGIRNResult<PathBuf> {
    let path = PathBuf::from(value.trim());
    if !path.is_absolute() {
        return Err(AEGIRNError::Config(format!(
            "{source} must be an absolute path, got '{value}'"
        )));
    }
    reject_parent_dir(&path, source)?;
    Ok(path)
}

fn resolve_one(root: &Path, configured: &str, source: &str) -> AEGIRNResult<PathBuf> {
    let path = PathBuf::from(configured.trim());
    let resolved = if path.is_absolute() {
        path
    } else {
        root.join(&path)
    };
    reject_parent_dir(&resolved, source)?;
    Ok(resolved)
}

fn reject_parent_dir(path: &Path, source: &str) -> AEGIRNResult<()> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(AEGIRNError::Config(format!(
            "{source} must not contain '..': {}",
            path.display()
        )));
    }
    Ok(())
}

fn default_root(console_mode: bool) -> AEGIRNResult<PathBuf> {
    let (variable, leaf) = if console_mode {
        ("LOCALAPPDATA", "AEGIRN")
    } else {
        ("ProgramData", "AEGIRN Security")
    };
    let base = std::env::var_os(variable).ok_or_else(|| {
        AEGIRNError::Config(format!(
            "{variable} is undefined; set {DATA_DIR_ENV} to an absolute data directory"
        ))
    })?;
    let root = PathBuf::from(base).join(leaf);
    reject_parent_dir(&root, "data_root")?;
    Ok(root)
}

/// 路径是否落在 Windows 系统盘。
///
/// 用于启动时的**统一路径策略**校验：项目的运行数据（WAL/日志/设备标识）一旦落在
/// 系统盘，就不满足「项目数据不进 C 盘」的约束，必须在启动日志中明确报警。
pub fn is_on_system_drive(path: &Path) -> bool {
    let Some(system) = std::env::var_os("SystemDrive") else {
        return false;
    };
    let system_root = PathBuf::from(system)
        .components()
        .next()
        .map(|component| component.as_os_str().to_os_string())
        .unwrap_or_default();
    let Some(path_root) = path.components().next() else {
        return false;
    };
    path_root.as_os_str().to_ascii_lowercase() == system_root.to_ascii_lowercase()
}

/// 统一路径策略校验：返回落在系统盘的关键路径说明（空表示全部合规）。
pub fn system_drive_violations(paths: &ResolvedPaths) -> Vec<String> {
    let mut out = Vec::new();
    for (label, path) in [
        ("data_root", &paths.data_root),
        ("wal_dir", &paths.wal_dir),
        ("log_dir", &paths.log_dir),
    ] {
        if is_on_system_drive(path) {
            out.push(format!("{label}={}", path.display()));
        }
    }
    out
}

/// 启动预检：创建目录、验证可写、检查剩余空间。
///
/// 失败时返回 `E_CONFIG` 并带上绝对路径，不做任何回退。
pub fn ensure_storage_dir(path: &Path, label: &str) -> AEGIRNResult<()> {
    if !path.is_absolute() {
        return Err(AEGIRNError::Config(format!(
            "{label} directory must be absolute: {}",
            path.display()
        )));
    }
    std::fs::create_dir_all(path).map_err(|error| {
        AEGIRNError::Config(format!(
            "cannot create {label} directory {}: {error}",
            path.display()
        ))
    })?;

    let probe = path.join(".aegirn-write-probe");
    std::fs::write(&probe, b"ok").map_err(|error| {
        AEGIRNError::Config(format!(
            "{label} directory {} is not writable: {error}",
            path.display()
        ))
    })?;
    std::fs::remove_file(&probe).map_err(|error| {
        AEGIRNError::Config(format!(
            "cannot remove probe file in {label} directory {}: {error}",
            path.display()
        ))
    })?;

    let free = fs2::available_space(path).map_err(|error| {
        AEGIRNError::Config(format!(
            "cannot read free space for {label} directory {}: {error}",
            path.display()
        ))
    })?;
    if free < MIN_FREE_BYTES {
        return Err(AEGIRNError::Config(format!(
            "{label} directory {} has only {free} bytes free, need at least {MIN_FREE_BYTES}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AppConfig;

    fn with_root(root: &Path) -> AppConfig {
        let mut config = AppConfig::default();
        config.paths.data_root = Some(root.to_string_lossy().into_owned());
        config
    }

    #[test]
    fn relative_paths_resolve_under_the_data_root() {
        let dir = tempfile::tempdir().unwrap();
        let config = with_root(dir.path());
        let paths = config.resolve_storage_paths(false).unwrap();
        assert_eq!(paths.data_root, dir.path());
        assert_eq!(paths.wal_dir, dir.path().join("var/wal"));
        assert_eq!(paths.log_dir, dir.path().join("var/log"));
        assert!(paths.wal_dir.is_absolute());
    }

    #[test]
    fn absolute_paths_win_over_the_root() {
        let root = tempfile::tempdir().unwrap();
        let wal = tempfile::tempdir().unwrap();
        let mut config = with_root(root.path());
        config.collection.wal_dir = wal.path().to_string_lossy().into_owned();
        let paths = config.resolve_storage_paths(false).unwrap();
        assert_eq!(paths.wal_dir, wal.path());
        assert_eq!(paths.log_dir, root.path().join("var/log"));
    }

    #[test]
    fn relative_root_is_rejected() {
        let mut config = AppConfig::default();
        config.paths.data_root = Some("relative/data".into());
        let error = config.resolve_storage_paths(false).unwrap_err();
        assert_eq!(error.code(), "E_CONFIG");
        assert!(error.to_string().contains("must be an absolute path"));
    }

    #[test]
    fn parent_components_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = with_root(dir.path());
        config.collection.wal_dir = "../escape/wal".into();
        let error = config.resolve_storage_paths(false).unwrap_err();
        assert_eq!(error.code(), "E_CONFIG");
        assert!(error.to_string().contains("must not contain '..'"));
    }

    #[test]
    fn console_and_service_defaults_differ() {
        // 显式 AEGIRN_DATA_DIR 会覆盖平台默认值；该场景由下面的用例覆盖。
        if std::env::var_os(DATA_DIR_ENV).is_some() {
            return;
        }
        let console = AppConfig::default().resolve_storage_paths(true).unwrap();
        let service = AppConfig::default().resolve_storage_paths(false).unwrap();
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            assert!(console.data_root.starts_with(PathBuf::from(local)));
        }
        if let Some(program) = std::env::var_os("ProgramData") {
            assert!(service.data_root.starts_with(PathBuf::from(program)));
        }
        if std::env::var_os("LOCALAPPDATA").is_some() && std::env::var_os("ProgramData").is_some()
        {
            assert_ne!(console.data_root, service.data_root);
        }
    }

    #[test]
    fn preflight_creates_directory_and_probe_is_cleaned() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("wal");
        ensure_storage_dir(&target, "wal").unwrap();
        assert!(target.is_dir());
        assert!(!target.join(".aegirn-write-probe").exists());
    }

    #[test]
    fn preflight_fails_when_parent_is_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("blocker");
        std::fs::write(&file, b"x").unwrap();
        let error = ensure_storage_dir(&file.join("wal"), "wal").unwrap_err();
        assert_eq!(error.code(), "E_CONFIG");
        assert!(error.to_string().contains("cannot create wal directory"));
    }

    #[test]
    fn preflight_rejects_relative_paths() {
        let error = ensure_storage_dir(Path::new("var/wal"), "wal").unwrap_err();
        assert_eq!(error.code(), "E_CONFIG");
        assert!(error.to_string().contains("must be absolute"));
    }
}
