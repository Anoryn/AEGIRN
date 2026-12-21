use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use fs2::FileExt;

use aegirn_app_common::{AEGIRNError, AEGIRNResult};

use crate::model::AppConfig;

/// 配置文件路径解析顺序：
/// 1. 环境变量 `AEGIRN_CONFIG_PATH`
/// 2. 当前目录下的 `config.json`（开发模式）
/// 3. 系统 ProgramData 下的安装配置（由安装程序写入，阶段 6 实现）
pub fn config_path_from_env() -> PathBuf {
    std::env::var_os("AEGIRN_CONFIG_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("config.json"))
}

/// 从指定路径加载并校验配置。
pub fn load_from_path(path: &Path) -> AEGIRNResult<AppConfig> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        AEGIRNError::Config(format!("cannot read config file {}: {}", path.display(), e))
    })?;

    let config: AppConfig = serde_json::from_str(&raw).map_err(|e| {
        AEGIRNError::Config(format!("invalid config file {}: {}", path.display(), e))
    })?;

    config.validate()?;
    Ok(config)
}

/// 使用默认路径解析加载配置。
pub fn load() -> AEGIRNResult<AppConfig> {
    load_from_path(&config_path_from_env())
}

/// 进程内串行化配置保存。跨进程互斥由同目录 `.lock` 文件的独占锁保证。
static SAVE_LOCK: Mutex<()> = Mutex::new(());

/// 校验、序列化并原子保存完整配置。
///
/// 先写入同目录临时文件并 `sync_all`，再通过 `MoveFileExW(REPLACE_EXISTING)`
/// （非 Windows 使用 `rename`）替换目标，避免写到一半导致配置文件损坏。
pub fn save_to_path(path: &Path, config: &AppConfig) -> AEGIRNResult<()> {
    config.validate()?;
    let _process_guard = SAVE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                AEGIRNError::Config(format!(
                    "cannot create config directory {}: {}",
                    parent.display(),
                    e
                ))
            })?;
        }
    }

    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("config.json");
    let lock_path = path.with_file_name(format!(".{file_name}.lock"));
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(&lock_path)
        .map_err(|e| {
            AEGIRNError::Config(format!(
                "cannot open config lock {}: {}",
                lock_path.display(),
                e
            ))
        })?;
    lock_file.lock_exclusive().map_err(|e| {
        AEGIRNError::Config(format!(
            "cannot lock config {}: {}",
            lock_path.display(),
            e
        ))
    })?;

    let json = serde_json::to_string_pretty(config).map_err(|e| {
        AEGIRNError::Config(format!("cannot serialize config {}: {}", path.display(), e))
    })?;
    let temp_path = path.with_file_name(format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));

    let write_result = (|| -> AEGIRNResult<()> {
        let mut temp = File::create(&temp_path).map_err(|e| {
            AEGIRNError::Config(format!(
                "cannot create temporary config {}: {}",
                temp_path.display(),
                e
            ))
        })?;
        temp.write_all(json.as_bytes()).map_err(|e| {
            AEGIRNError::Config(format!(
                "cannot write temporary config {}: {}",
                temp_path.display(),
                e
            ))
        })?;
        temp.write_all(b"\n").map_err(|e| {
            AEGIRNError::Config(format!(
                "cannot write temporary config {}: {}",
                temp_path.display(),
                e
            ))
        })?;
        temp.sync_all().map_err(|e| {
            AEGIRNError::Config(format!(
                "cannot flush temporary config {}: {}",
                temp_path.display(),
                e
            ))
        })?;
        drop(temp);
        atomic_replace(&temp_path, path).map_err(|e| {
            AEGIRNError::Config(format!(
                "cannot replace config {} with {}: {}",
                path.display(),
                temp_path.display(),
                e
            ))
        })?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = std::fs::remove_file(&temp_path);
    }
    let _ = fs2::FileExt::unlock(&lock_file);
    write_result?;

    // 重新加载一次作为落盘自检；任何解析或校验问题都在此明确失败。
    let persisted = load_from_path(path)?;
    if persisted.protection != config.protection {
        return Err(AEGIRNError::Config(
            "persisted config failed policy verification".to_string(),
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn atomic_replace(source: &Path, target: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let source: Vec<u16> = source.as_os_str().encode_wide().chain(Some(0)).collect();
    let target: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
    let result = unsafe {
        MoveFileExW(
            source.as_ptr(),
            target.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if result == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn atomic_replace(source: &Path, target: &Path) -> std::io::Result<()> {
    std::fs::rename(source, target)
}
/// 写出默认配置模板（不覆盖已存在文件），用于首次部署。
pub fn write_default_template(path: &Path) -> AEGIRNResult<()> {
    if path.exists() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let template = AppConfig::default();
    let json = serde_json::to_string_pretty(&template)
        .map_err(|e| AEGIRNError::Config(format!("cannot serialize default config: {}", e)))?;
    std::fs::write(path, json)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_rejects_invalid_json() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.json");
        std::fs::write(&path, "{ not json").unwrap();
        assert!(load_from_path(&path).is_err());
    }

    #[test]
    fn load_and_template_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        write_default_template(&path).unwrap();
        let cfg = load_from_path(&path).unwrap();
        assert_eq!(cfg.server.port, 8787);
        assert_eq!(cfg.collection.queue_capacity, 100_000);
    }

    #[test]
    fn template_does_not_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(&path, "{}").unwrap();
        write_default_template(&path).unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content, "{}");
    }

    #[test]
    fn save_to_path_roundtrips_full_config_and_protection_flags() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("config.json");
        let mut cfg = AppConfig::default();
        cfg.server.port = 9091;
        cfg.logging.json_format = false;
        cfg.protection = aegirn_app_common::ProtectionFlags {
            paused: true,
            behavior_correlation: false,
            malicious_file_drop: true,
            persistence_monitoring: false,
            large_file_monitoring: true,
        };
        save_to_path(&path, &cfg).unwrap();

        let reloaded = load_from_path(&path).unwrap();
        assert_eq!(reloaded.server.port, 9091);
        assert!(!reloaded.logging.json_format);
        assert_eq!(reloaded.protection, cfg.protection);
        // 落盘内容必须包含完整五个开关（可被外部直接读取核对）。
        let raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(raw["protection"]["paused"], true);
        assert_eq!(raw["protection"]["behavior_correlation"], false);
        assert_eq!(raw["protection"]["malicious_file_drop"], true);
        assert_eq!(raw["protection"]["persistence_monitoring"], false);
        assert_eq!(raw["protection"]["large_file_monitoring"], true);

        // 再次覆盖保存为默认策略：旧值不得残留。
        cfg.protection = aegirn_app_common::ProtectionFlags::default();
        save_to_path(&path, &cfg).unwrap();
        let reloaded = load_from_path(&path).unwrap();
        assert_eq!(reloaded.protection, aegirn_app_common::ProtectionFlags::default());
    }

    #[test]
    fn save_to_path_rejects_invalid_config_without_overwriting_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let original = AppConfig::default();
        save_to_path(&path, &original).unwrap();
        let before = std::fs::read_to_string(&path).unwrap();

        let mut invalid = AppConfig::default();
        invalid.server.bind = "0.0.0.0".to_string();
        invalid.protection.paused = true;
        let error = save_to_path(&path, &invalid).unwrap_err();
        assert_eq!(error.code(), "E_CONFIG");

        // 非法配置不得覆盖原文件，也不得遗留临时文件。
        let after = std::fs::read_to_string(&path).unwrap();
        assert_eq!(before, after);
        assert_eq!(load_from_path(&path).unwrap().protection, original.protection);
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temporary files leaked: {leftovers:?}");
    }

    #[test]
    fn save_to_path_fails_cleanly_when_target_is_not_a_file() {
        let dir = tempfile::tempdir().unwrap();
        // 目标是目录：原子替换必然失败，错误必须显式返回。
        let target = dir.path().join("config.json");
        std::fs::create_dir(&target).unwrap();
        let error = save_to_path(&target, &AppConfig::default()).unwrap_err();
        assert_eq!(error.code(), "E_CONFIG");
        assert!(target.is_dir(), "existing target must not be destroyed");
    }
}
