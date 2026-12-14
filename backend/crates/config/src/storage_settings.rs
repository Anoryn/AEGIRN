//! 存储后端选择持久化。
//!
//! 该设置**不写入 SQLite/MySQL 自身**，而是保存在数据目录下独立 JSON 文件，
//! 避免切换后端后因目标库不可读而无法得知当前选择。切换后需重启服务生效。

use std::path::{Path, PathBuf};

use aegirn_app_common::{AEGIRNError, AEGIRNResult};
use serde::{Deserialize, Serialize};

use crate::model::DatabaseBackend;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct StorageBackendSettings {
    pub backend: DatabaseBackend,
}

/// 设置文件路径：`data_root/runtime/storage-backend.json`。
pub fn storage_backend_path(data_root: &Path) -> PathBuf {
    data_root.join("runtime").join("storage-backend.json")
}

/// 读取已保存的后端；文件不存在或损坏时返回 `None`，由调用方回退到主配置。
pub fn load(path: &Path) -> AEGIRNResult<Option<StorageBackendSettings>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(path).map_err(|error| {
        AEGIRNError::Config(format!("cannot read {}: {error}", path.display()))
    })?;
    let settings: StorageBackendSettings = serde_json::from_str(&raw).map_err(|error| {
        AEGIRNError::Config(format!("invalid storage backend settings {}: {error}", path.display()))
    })?;
    Ok(Some(settings))
}

/// 原子写入后端选择。先写同目录临时文件再 rename，避免服务重启时读到半截 JSON。
pub fn save(path: &Path, backend: DatabaseBackend) -> AEGIRNResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            AEGIRNError::Config(format!("cannot create {}: {error}", parent.display()))
        })?;
    }
    let payload = serde_json::to_vec_pretty(&StorageBackendSettings { backend }).map_err(
        |error| AEGIRNError::Config(format!("cannot serialize storage backend: {error}")),
    )?;
    let temp = path.with_extension("json.tmp");
    std::fs::write(&temp, &payload).map_err(|error| {
        AEGIRNError::Config(format!("cannot write {}: {error}", temp.display()))
    })?;
    std::fs::rename(&temp, path).map_err(|error| {
        AEGIRNError::Config(format!("cannot rename {} -> {}: {error}", temp.display(), path.display()))
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_outside_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = storage_backend_path(dir.path());
        assert!(load(&path).unwrap().is_none());
        save(&path, DatabaseBackend::MySql).unwrap();
        assert_eq!(load(&path).unwrap().unwrap().backend, DatabaseBackend::MySql);
        assert!(path.is_file());
        assert!(!path.with_extension("json.tmp").exists());
    }

    #[test]
    fn invalid_file_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = storage_backend_path(dir.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"{ broken").unwrap();
        assert!(load(&path).is_err());
    }
}
