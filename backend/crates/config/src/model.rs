use serde::{Deserialize, Serialize};
use usp_app_common::{USPError, USPResult};
use usp_collector_core::{
    DnsCollectorConfig, FileCollectorConfig, NetworkCollectorConfig, ProcessCollectorConfig,
};
use usp_event_pipeline::IsolationConfig;

/// 应用总配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub collection: CollectionConfig,
    pub logging: LoggingConfig,
    pub metrics: MetricsConfig,
    /// 数据目录配置。缺省时按平台默认目录解析，详见 `paths` 模块。
    pub paths: PathsConfig,
    /// Windows 进程采集器配置（阶段 3 / M1）。缺省即为默认值，不影响既有部署配置。
    pub collector: ProcessCollectorConfig,
    /// Windows 文件系统事件采集器配置（阶段 3 / M2）。缺省即为默认值。
    pub file_collector: FileCollectorConfig,
    /// Windows 网络连接采集器配置（阶段 3 / M3-A）。缺省即为默认值（默认关闭）。
    pub network_collector: NetworkCollectorConfig,
    /// Windows DNS 查询采集器配置（阶段 3 / M3-B）。缺省即为默认值（默认关闭）。
    pub dns_collector: DnsCollectorConfig,
    /// 采集器独立队列与持久化调度配置（阶段 3 / M4）。缺省即为默认值，
    /// 旧配置文件中没有该字段时按默认值运行，不需要迁移。
    pub isolation: IsolationConfig,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            database: DatabaseConfig::default(),
            collection: CollectionConfig::default(),
            logging: LoggingConfig::default(),
            metrics: MetricsConfig::default(),
            paths: PathsConfig::default(),
            collector: ProcessCollectorConfig::default(),
            file_collector: FileCollectorConfig::default(),
            network_collector: NetworkCollectorConfig::default(),
            dns_collector: DnsCollectorConfig::default(),
            isolation: IsolationConfig::default(),
        }
    }
}

impl AppConfig {
    /// 校验配置。校验失败时返回 `E_CONFIG`，由上层统一处理。
    pub fn validate(&self) -> USPResult<()> {
        self.server.validate()?;
        self.database.validate()?;
        self.collection.validate()?;
        self.logging.validate()?;
        self.metrics.validate()?;
        self.paths.validate()?;
        self.collector.validate()?;
        self.file_collector.validate()?;
        self.network_collector.validate()?;
        self.dns_collector.validate()?;
        self.isolation.validate()?;
        Ok(())
    }
}

/// 数据目录配置。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PathsConfig {
    /// 数据根目录（绝对路径）。为 `None` 时使用平台默认目录。
    pub data_root: Option<String>,
}

impl PathsConfig {
    pub fn validate(&self) -> USPResult<()> {
        if let Some(root) = self.data_root.as_deref() {
            if root.trim().is_empty() {
                return Err(USPError::Config("paths.data_root must not be empty".into()));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsConfig {
    pub sample_interval_ms: u64,
    pub history_samples: usize,
    pub probe_timeout_ms: u64,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            sample_interval_ms: 1_000,
            history_samples: 300,
            probe_timeout_ms: 500,
        }
    }
}

impl MetricsConfig {
    pub fn validate(&self) -> USPResult<()> {
        if !(250..=60_000).contains(&self.sample_interval_ms) {
            return Err(USPError::Config(
                "metrics.sample_interval_ms must be in 250..=60000".into(),
            ));
        }
        if self.history_samples > usp_app_common::metrics::SampleWindow::<()>::MAX_SAMPLES {
            return Err(USPError::Config(
                "metrics.history_samples must be in 0..=3600".into(),
            ));
        }
        if !(1..=self.sample_interval_ms).contains(&self.probe_timeout_ms) {
            return Err(USPError::Config(
                "metrics probe timeout must fit within its sample interval".into(),
            ));
        }
        Ok(())
    }
}

/// 本地 API 服务配置。第一版强制 loopback，禁止配置为 `0.0.0.0`。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    pub bind: String,
    pub port: u16,
    pub request_timeout_ms: u64,
    pub token_env: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1".to_string(),
            port: 8787,
            request_timeout_ms: 10_000,
            token_env: "USP_API_TOKEN".to_string(),
        }
    }
}

impl ServerConfig {
    pub fn validate(&self) -> USPResult<()> {
        if self.bind != "127.0.0.1" && self.bind != "localhost" && self.bind != "::1" {
            return Err(USPError::Config(
                "server.bind must be loopback-only in v1".to_string(),
            ));
        }
        if self.port == 0 {
            return Err(USPError::Config("server.port must be > 0".to_string()));
        }
        if self.request_timeout_ms < 1_000 {
            return Err(USPError::Config(
                "server.request_timeout_ms must be >= 1000".to_string(),
            ));
        }
        if self.token_env.trim().is_empty() {
            return Err(USPError::Config(
                "server.token_env must not be empty".to_string(),
            ));
        }
        Ok(())
    }
}

/// 数据库配置。只保存环境变量名，不保存 URL 或密码。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DatabaseConfig {
    pub url_env: String,
    pub max_connections: u32,
    pub acquire_timeout_sec: u64,
    pub migrate_on_start: bool,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            url_env: "USP_DATABASE_URL".to_string(),
            max_connections: 10,
            acquire_timeout_sec: 5,
            migrate_on_start: true,
        }
    }
}

impl DatabaseConfig {
    pub fn validate(&self) -> USPResult<()> {
        if self.url_env.trim().is_empty() {
            return Err(USPError::Config(
                "database.url_env must not be empty".to_string(),
            ));
        }
        if self.max_connections == 0 || self.max_connections > 100 {
            return Err(USPError::Config(
                "database.max_connections must be in 1..=100".to_string(),
            ));
        }
        if self.acquire_timeout_sec == 0 {
            return Err(USPError::Config(
                "database.acquire_timeout_sec must be > 0".to_string(),
            ));
        }
        Ok(())
    }

    /// 读取数据库连接串。返回值标记为 `#[secret]` 语义，禁止写入日志。
    #[tracing::instrument(skip_all)]
    pub fn database_url(&self) -> USPResult<String> {
        let url = std::env::var(&self.url_env).map_err(|_| {
            USPError::Config(format!("environment variable {} is not set", self.url_env))
        })?;
        if url.trim().is_empty() {
            return Err(USPError::Config(format!(
                "environment variable {} is empty",
                self.url_env
            )));
        }
        Ok(url)
    }
}

/// 事件流水线配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CollectionConfig {
    pub queue_capacity: usize,
    pub batch_size: usize,
    pub batch_interval_ms: u64,
    pub wal_dir: String,
}

impl Default for CollectionConfig {
    fn default() -> Self {
        Self {
            queue_capacity: 100_000,
            batch_size: 500,
            batch_interval_ms: 200,
            wal_dir: "var/wal".to_string(),
        }
    }
}

impl CollectionConfig {
    pub fn validate(&self) -> USPResult<()> {
        if self.queue_capacity < 1_000 {
            return Err(USPError::Config(
                "collection.queue_capacity must be >= 1000".to_string(),
            ));
        }
        if self.batch_size == 0 || self.batch_size > 10_000 {
            return Err(USPError::Config(
                "collection.batch_size must be in 1..=10000".to_string(),
            ));
        }
        if self.batch_interval_ms < 10 {
            return Err(USPError::Config(
                "collection.batch_interval_ms must be >= 10".to_string(),
            ));
        }
        if self.wal_dir.trim().is_empty() {
            return Err(USPError::Config(
                "collection.wal_dir must not be empty".to_string(),
            ));
        }
        Ok(())
    }
}

/// 日志配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    pub level: String,
    pub dir: String,
    pub json_format: bool,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            dir: "var/log".to_string(),
            json_format: true,
        }
    }
}

impl LoggingConfig {
    pub fn validate(&self) -> USPResult<()> {
        let valid = ["trace", "debug", "info", "warn", "error", "off"];
        if !valid.contains(&self.level.to_lowercase().as_str()) {
            return Err(USPError::Config(format!(
                "logging.level must be one of {:?}",
                valid
            )));
        }
        if self.dir.trim().is_empty() {
            return Err(USPError::Config(
                "logging.dir must not be empty".to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        let cfg = AppConfig::default();
        cfg.validate().unwrap();
        assert_eq!(cfg.server.bind, "127.0.0.1");
    }

    #[test]
    fn rejects_non_loopback_bind() {
        let mut cfg = AppConfig::default();
        cfg.server.bind = "0.0.0.0".to_string();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn database_url_reads_env_only() {
        let cfg = DatabaseConfig {
            url_env: "USP_TEST_DB_URL_UNIQUE_0001".to_string(),
            ..Default::default()
        };
        assert!(cfg.database_url().is_err());
        std::env::set_var("USP_TEST_DB_URL_UNIQUE_0001", "mysql://example");
        assert_eq!(cfg.database_url().unwrap(), "mysql://example");
        std::env::remove_var("USP_TEST_DB_URL_UNIQUE_0001");
    }

    #[test]
    fn collector_defaults_are_part_of_the_app_config() {
        let cfg = AppConfig::default();
        assert!(cfg.collector.enabled);
        assert_eq!(cfg.collector.session_name, "USP-ProcessCollector");
        assert_eq!(
            serde_json::to_value(&cfg).unwrap()["collector"]["bridge_capacity"],
            8_192
        );
    }

    #[test]
    fn invalid_collector_config_fails_app_validation() {
        let mut cfg = AppConfig::default();
        cfg.collector.bridge_capacity = 1;
        let error = cfg.validate().unwrap_err();
        assert_eq!(error.code(), "E_CONFIG");
    }

    #[test]
    fn file_collector_defaults_are_part_of_the_app_config() {
        let cfg = AppConfig::default();
        assert!(cfg.file_collector.enabled);
        assert!(!cfg.file_collector.include_read_write);
        assert_eq!(cfg.file_collector.session_name, "USP-FileCollector");
        assert_eq!(
            serde_json::to_value(&cfg).unwrap()["file_collector"]["bridge_capacity"],
            16_384
        );
    }

    #[test]
    fn invalid_file_collector_config_fails_app_validation() {
        let mut cfg = AppConfig::default();
        cfg.file_collector.path_cache_ttl_sec = 0;
        assert_eq!(cfg.validate().unwrap_err().code(), "E_CONFIG");

        // 两个采集器不得共用会话名。
        let mut cfg = AppConfig::default();
        cfg.file_collector.session_name = cfg.collector.session_name.clone();
        assert_eq!(cfg.validate().unwrap_err().code(), "E_CONFIG");
    }

    #[test]
    fn isolation_defaults_are_part_of_the_app_config() {
        let cfg = AppConfig::default();
        assert_eq!(cfg.isolation.file.capacity, 32_768);
        assert_eq!(cfg.isolation.file.weight, 2);
        assert_eq!(cfg.isolation.process.weight, 3);
        assert_eq!(cfg.isolation.scheduler.batch_size, 500);
        assert!(cfg.isolation.total_capacity() < 100_000);
        let json = serde_json::to_value(&cfg).unwrap();
        assert_eq!(json["isolation"]["network"]["capacity"], 16_384);
        assert_eq!(json["isolation"]["scheduler"]["max_wait_ms"], 100);
    }

    #[test]
    fn invalid_isolation_config_fails_app_validation() {
        let mut cfg = AppConfig::default();
        cfg.isolation.file.capacity = 10;
        assert_eq!(cfg.validate().unwrap_err().code(), "E_CONFIG");

        let mut cfg = AppConfig::default();
        cfg.isolation.scheduler.batch_size = 0;
        assert_eq!(cfg.validate().unwrap_err().code(), "E_CONFIG");
    }

    #[test]
    fn legacy_config_without_isolation_keeps_working() {
        // 旧配置文件没有 isolation 字段：必须按默认值加载，不得报错或静默覆盖其他字段。
        let cfg: AppConfig = serde_json::from_str(r#"{"server":{"port":9090}}"#).unwrap();
        assert_eq!(cfg.server.port, 9090);
        assert_eq!(cfg.isolation.dns.capacity, 8_192);
        cfg.validate().unwrap();
    }

    #[test]
    fn config_does_not_contain_password_field() {
        let json = serde_json::to_string(&DatabaseConfig::default()).unwrap();
        assert!(!json.to_lowercase().contains("password"));
        assert!(json.contains("url_env"));
    }
}
