//! 配置系统：配置模型、文件加载、校验与环境变量引用。
//!
//! 安全约束：数据库凭据不得写入配置文件或日志。配置中只保存环境变量名，
//! 运行时通过 [`DatabaseConfig::database_url`] 读取，且该值不参与 Debug 输出。

pub mod device;
pub mod loader;
pub mod model;
pub mod paths;
pub mod storage_settings;

pub use loader::{config_path_from_env, load, load_from_path, write_default_template};
pub use model::{
    AppConfig, CollectionConfig, DatabaseBackend, DatabaseConfig, LoggingConfig, MaintenanceConfig,
    PathsConfig, ServerConfig,
};
pub use device::{device_id_path, load_or_create_device_id, DEVICE_ID_RELATIVE_PATH};
pub use paths::{ensure_storage_dir, ResolvedPaths, DATA_DIR_ENV, MIN_FREE_BYTES};
pub use storage_settings::{
    load as load_storage_backend, save as save_storage_backend, storage_backend_path,
    StorageBackendSettings,
};
