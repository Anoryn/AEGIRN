//! 设备标识持久化。
//!
//! 阶段 2 的事件模型只要求 `DeviceId`，但一直没有落盘实现（`device_registry` 表无写入方）。
//! 阶段 3 / M1 需要"重启后仍是同一设备"的稳定标识，否则同一主机的事件无法归并。
//!
//! 规则：
//! - 文件位置：`<data_root>/var/device.id`（数据根目录内，随既有的目录权限与备份策略）；
//! - 内容：单个 UUID（36 字符）+ 换行；
//! - 首次启动创建（`create_new` 语义，绝不覆盖已存在文件）；
//! - 文件存在但内容非法时**报错**而不是悄悄换新标识——静默更换会让历史事件与
//!   新事件分属两台"设备"，属数据完整性问题；
//! - 未迁移任何既有数据、未改变 Token 存储方案。

use std::io::Write;
use std::path::{Path, PathBuf};

use aegirn_app_common::{DeviceId, AEGIRNError, AEGIRNResult};
use uuid::Uuid;

/// 相对于数据根目录的设备标识文件路径。
pub const DEVICE_ID_RELATIVE_PATH: &str = "var/device.id";

/// 设备标识文件绝对路径。
pub fn device_id_path(data_root: &Path) -> PathBuf {
    data_root.join(DEVICE_ID_RELATIVE_PATH)
}

/// 读取或创建设备标识。
pub fn load_or_create_device_id(data_root: &Path) -> AEGIRNResult<DeviceId> {
    let path = device_id_path(data_root);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            AEGIRNError::Config(format!(
                "cannot create device id directory {}: {error}",
                parent.display()
            ))
        })?;
    }

    match std::fs::read_to_string(&path) {
        Ok(text) => parse_device_id(&text, &path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => create_device_id(&path),
        Err(error) => Err(AEGIRNError::Config(format!(
            "cannot read device id file {}: {error}",
            path.display()
        ))),
    }
}

fn parse_device_id(text: &str, path: &Path) -> AEGIRNResult<DeviceId> {
    let trimmed = text.trim();
    let uuid = Uuid::parse_str(trimmed).map_err(|error| {
        AEGIRNError::Config(format!(
            "device id file {} contains an invalid UUID ({error}); delete the file to regenerate (events already stored keep their previous device id)",
            path.display()
        ))
    })?;
    if uuid.is_nil() {
        return Err(AEGIRNError::Config(format!(
            "device id file {} contains the nil UUID",
            path.display()
        )));
    }
    Ok(DeviceId::from_uuid(uuid))
}

fn create_device_id(path: &Path) -> AEGIRNResult<DeviceId> {
    let device = DeviceId::new();
    // create_new：并发启动时只有一个进程能创建成功，另一个读取既有值。
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(mut file) => {
            let content = format!("{}\n", device);
            file.write_all(content.as_bytes()).map_err(|error| {
                AEGIRNError::Config(format!(
                    "cannot write device id file {}: {error}",
                    path.display()
                ))
            })?;
            file.sync_all().ok();
            Ok(device)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let text = std::fs::read_to_string(path).map_err(|read_error| {
                AEGIRNError::Config(format!(
                    "device id file {} appeared concurrently but cannot be read: {read_error}",
                    path.display()
                ))
            })?;
            parse_device_id(&text, path)
        }
        Err(error) => Err(AEGIRNError::Config(format!(
            "cannot create device id file {}: {error}",
            path.display()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_then_reuses_the_same_id() {
        let dir = tempfile::tempdir().unwrap();
        let first = load_or_create_device_id(dir.path()).unwrap();
        let second = load_or_create_device_id(dir.path()).unwrap();
        assert_eq!(first, second);
        let text = std::fs::read_to_string(device_id_path(dir.path())).unwrap();
        assert_eq!(text.trim(), first.to_string());
        assert!(dir.path().join("var").is_dir());
    }

    #[test]
    fn existing_file_is_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let expected = DeviceId::new();
        std::fs::create_dir_all(dir.path().join("var")).unwrap();
        std::fs::write(device_id_path(dir.path()), format!("{expected}\n")).unwrap();
        assert_eq!(load_or_create_device_id(dir.path()).unwrap(), expected);
    }

    #[test]
    fn invalid_content_fails_instead_of_rotating_identity() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("var")).unwrap();
        std::fs::write(device_id_path(dir.path()), "not-a-uuid\n").unwrap();
        let error = load_or_create_device_id(dir.path()).unwrap_err();
        assert_eq!(error.code(), "E_CONFIG");
        assert!(error.to_string().contains("invalid UUID"));
    }

    #[test]
    fn nil_uuid_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("var")).unwrap();
        std::fs::write(
            device_id_path(dir.path()),
            "00000000-0000-0000-0000-000000000000\n",
        )
        .unwrap();
        assert!(load_or_create_device_id(dir.path()).is_err());
    }
}
