use std::path::{Path, PathBuf};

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
}
