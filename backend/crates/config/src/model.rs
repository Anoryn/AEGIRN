use serde::{Deserialize, Serialize};
use aegirn_app_common::{AEGIRNError, AEGIRNResult, ProtectionFlags};
use aegirn_collector_core::{
    DnsCollectorConfig, FileCollectorConfig, NetworkCollectorConfig, ProcessCollectorConfig,
    RegistryCollectorConfig,
};
use aegirn_event_pipeline::IsolationConfig;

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
    /// Windows 持久化防护配置（阶段 5）。缺省即为默认值（默认启用）。
    pub registry_collector: RegistryCollectorConfig,
    /// 采集器独立队列与持久化调度配置（阶段 3 / M4）。缺省即为默认值，
    /// 旧配置文件中没有该字段时按默认值运行，不需要迁移。
    pub isolation: IsolationConfig,
    /// 数据保留清理与 MySQL 容量治理配置（阶段 3 / 存储治理）。
    /// 缺省即为默认值，旧配置文件无需迁移。
    pub maintenance: MaintenanceConfig,
    /// 本地 LLM 研判配置（本机自用）。缺省即为默认值，旧配置无需迁移。
    pub llm: LlmConfig,
    /// 防护策略开关。缺省时启用全部保护能力且不暂停，旧配置无需迁移。
    pub protection: ProtectionFlags,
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
            registry_collector: RegistryCollectorConfig::default(),
            isolation: IsolationConfig::default(),
            maintenance: MaintenanceConfig::default(),
            llm: LlmConfig::default(),
            protection: ProtectionFlags::default(),
        }
    }
}

impl AppConfig {
    /// 校验配置。校验失败时返回 `E_CONFIG`，由上层统一处理。
    pub fn validate(&self) -> AEGIRNResult<()> {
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
        self.registry_collector.validate()?;
        self.isolation.validate()?;
        self.maintenance.validate()?;
        self.llm.validate()?;
        // ProtectionFlags 当前仅含布尔开关，没有非法取值；保留此入口便于后续扩展。
        let _ = self.protection;
        Ok(())
    }
}

/// 数据保留与容量治理配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MaintenanceConfig {
    /// 是否启用定时清理任务。
    pub enabled: bool,
    /// 清理任务执行间隔（秒）。
    pub interval_sec: u64,
    /// 每批 DELETE 行数（避免长事务/长锁）。
    pub delete_batch_size: u32,
    /// 单个周期内每个目标的最大批次数（限制单次工作量）。
    pub max_batches_per_cycle: u32,
    /// 普通事件保留天数（process/file/network/dns 且 severity < 3）；未设置小时覆盖值时使用。
    pub event_retention_days: u32,
    /// 普通事件保留小时数（>= 1）；未设置或为 null 时使用 `event_retention_days`。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_retention_hours: Option<u32>,
    /// 重要安全数据（告警/高风险/审计/安全类）保留天数；0 = 永不按时间删除。
    pub protected_retention_days: u32,
    /// 进程归因实例保留天数（应 ≥ 重要数据保留期，保护仍在引用的上下文）。
    pub process_retention_days: u32,
    /// 采集统计保留天数。
    pub stat_retention_days: u32,
    /// 运行日志保留天数。
    pub log_retention_days: u32,
    /// 运行日志总量上限（字节）。当前正在写入的日志永不删除。
    pub log_max_total_bytes: u64,
    /// MySQL 本库容量预算（字节）。0 = 不启用容量上限（仍做监控）。
    pub db_capacity_bytes: u64,
    /// 容量预警阈值（百分比，占容量预算）。
    pub db_warning_pct: u8,
    /// 同一清理目标连续失败多少次后暂停该目标（避免无限重试）。
    pub max_consecutive_failures: u32,
    /// 物理磁盘保护线（字节）：数据库所在卷剩余空间低于该值时**强制**进入 Protect。
    ///
    /// 与 `db_capacity_bytes` 相互独立，两者不可互相替代：
    /// - `db_capacity_bytes` 是应用层预算（业务数据能长多大、普通事件准入）；
    /// - 本值是物理保护线（整个卷不能被写满，binlog/undo/其他文件同样计入）。
    /// `0` = 不启用磁盘保护线（仍做只读监控与报警）。
    pub disk_free_floor_bytes: u64,
    /// binlog 总量预警线（字节）。`0` = 不预警。
    ///
    /// 注意：MySQL 的 `max_binlog_size` 只限制**单文件**大小，不是总量上限；
    /// binlog 的真实总量上限由 `binlog_expire_logs_seconds` 与写入速率共同决定。
    pub binlog_budget_bytes: u64,
    /// binlog 总量保护线（字节）：达到后保护普通事件写入以降低增速。`0` = 仅预警不限制。
    pub binlog_protect_bytes: u64,
    /// 单轮保留清理的时间预算（毫秒）：到期结束本轮，下一轮续删。
    pub cleanup_time_budget_ms: u64,
    /// 独立容量观测任务的采样间隔（秒）。
    ///
    /// 容量观测与 Retention 删除是两个独立机制：观测任务无论 `enabled` 与否
    /// 都会按此间隔运行（只测量文件大小并刷新容量状态，绝不删除）。
    pub capacity_interval_sec: u64,
    /// 加压水位（百分比，占容量预算）：达到后进入 Pressure 态。
    ///
    /// 默认 85%，且该级默认**仅"观测+日志"**：激进行为（自动清理、低价值摘要
    /// 削减）必须由 `auto_cleanup_on_pressure` / `suppress_low_value_on_pressure`
    /// 显式启用，保证缺省行为与既有部署兼容。
    /// `0` = 不启用加压级。低于 `db_warning_pct` 时按预警线处理。
    pub db_pressure_pct: u8,
    /// 严格水位（百分比，占容量预算）：达到后进入 Strict 态，仅接受核心安全事件
    /// （severity >= High、告警/审计/安全类、pinned 证据引用）；普通事件计入
    /// `dropped_ordinary`。退出 Strict 与退出 Protect 共用同一滞回线（防抖）。
    /// `0` = 不启用严格级。
    pub db_strict_pct: u8,
    /// 高危事件预留预算（百分比，默认 5）：普通事件的硬限触发点 =
    /// `db_capacity_bytes * (1 - reserve/100)`；高严重度/告警/pinned 证据事件
    /// 可用到 `db_capacity_bytes` 全额。预留不被普通事件挤占。
    /// `0` = 不启用预留。取值范围 0..=50。
    pub db_critical_reserve_pct: u8,
    /// 加压（>= `db_pressure_pct`）自动触发一次**有界**过期清理轮。
    ///
    /// 默认 `false`：与 `maintenance.enabled=false` 现网语义兼容（不产生任何
    /// 自动删除）。启用后由独立容量观测任务在**进入加压区的边沿**上执行，
    /// 与 `maintenance.enabled` 无关；每轮只回收过期普通事件/进程实例/统计，
    /// 不删除重要安全数据、不做证据 GC，并受 `MAX_ROWS_PER_CYCLE`、
    /// `delete_batch_size`、`max_batches_per_cycle` 与时间预算硬约束。
    pub auto_cleanup_on_pressure: bool,
    /// 加压（>= `db_pressure_pct`）停止低价值聚合摘要的逐条持久化
    /// （单触发摘要 triggers<=1 与重复摘要 digest_seq>=1）。
    ///
    /// 默认 `false`。检测、关联与内存实时侧不受影响——只影响持久化层是否落库；
    /// 高严重度（>= High）、非聚合首报告警与普通事件不受该削减影响。
    pub suppress_low_value_on_pressure: bool,
    /// 证据完整性对账（含 legacy 孤儿分类与 pin_state 重算）的最小轮次间隔。
    ///
    /// 对账是全表级只读扫描（当前库 45 万事件 + 13 万证据字典规模下单轮可达数十秒），
    /// 无需每轮执行：默认每 10 轮执行一次（按 300s 周期约 50 分钟一次），
    /// 上一轮对账不健康时自动忽略间隔、每轮复查（持续阻断危险删除并尽快恢复）。
    /// `1` = 每轮执行（兼容旧行为）。校验范围 1..=1000。
    pub reconcile_interval_rounds: u32,
    /// 证据字典 GC（零引用且过安全窗的字典条目回收）的最小轮次间隔。
    ///
    /// 当前库全部 13 万字典条目 `ref_count>0`，每轮 GC 都是空跑；
    /// 默认每 5 轮执行一次，失败后下一轮自动复查。`1` = 每轮执行。校验范围 1..=1000。
    pub evidence_gc_interval_rounds: u32,
}

impl Default for MaintenanceConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_sec: 3600,
            delete_batch_size: 500,
            max_batches_per_cycle: 1000,
            event_retention_days: 3,
            event_retention_hours: None,
            protected_retention_days: 90,
            process_retention_days: 90,
            stat_retention_days: 3,
            log_retention_days: 7,
            log_max_total_bytes: 200 * 1024 * 1024,
            // 预算依据（2026-12-13 实测，暂定值）：
            // security_event 分区逻辑占用约 1.39GiB；仓库+backend/target+外置缓存约 3.1GiB。
            // 按项目 5GB 总预算反推，数据库可分配上限约 1.6GiB；取 1536MiB 留出余量。
            // 尚无 3 天连续增长数据，后续需按真实增长复核；不构成 MySQL 硬配额。
            db_capacity_bytes: 2 * 1024 * 1024 * 1024,
            db_warning_pct: 70,
            max_consecutive_failures: 3,
            // 依据：数据库卷与构建产物同盘时，保留 5GiB 可避免一次构建（目标 10GB 上限
            // 中的增量部分）把盘写满；该线只影响普通事件准入，不影响重要数据保留。
            disk_free_floor_bytes: 5 * 1024 * 1024 * 1024,
            // 依据（2026-12-13 实测）：3 天过期窗口下 binlog 常态 5.4–12GiB（75–168MB/h），
            // 21.78GiB 为批量写入后的峰值；超过 12GiB 说明写入量明显高于常态。
            binlog_budget_bytes: 12 * 1024 * 1024 * 1024,
            // 默认只预警不限制：总量保护一旦触发会丢弃普通事件，需显式授权后再启用。
            binlog_protect_bytes: 0,
            // 单轮清理 120s 上限，避免长时间占用数据库。
            cleanup_time_budget_ms: 120_000,
            // 容量观测 30s 一次：只做文件 stat，成本可忽略；保证 Protect 判定
            // 不依赖 Retention 调度（maintenance.enabled=false 时仍然生效）。
            capacity_interval_sec: 30,
            // 多级水位默认：70/85/95/100 口径。70% 预警为代码默认值（生产配置
            // 可显式覆盖，不改生产配置），85/95 默认仅收紧写入准入语义中与
            // 预留线重合的 95% 一档；85 级默认仅观测+日志（见字段文档）。
            db_pressure_pct: 85,
            db_strict_pct: 95,
            db_critical_reserve_pct: 5,
            // 默认关闭激进行为：缺省部署不产生新的自动删除或持久化削减。
            auto_cleanup_on_pressure: false,
            suppress_low_value_on_pressure: false,
            // 对账/GC 降频缺省：每 10 轮对账一次、每 5 轮字典 GC 一次；
            // 上一轮不健康时门控忽略间隔强制复查，不牺牲引用保护语义。
            reconcile_interval_rounds: 10,
            evidence_gc_interval_rounds: 5,
        }
    }
}

impl MaintenanceConfig {
    pub fn validate(&self) -> AEGIRNResult<()> {
        if self.interval_sec < 60 {
            return Err(AEGIRNError::Config(
                "maintenance.interval_sec must be >= 60".to_string(),
            ));
        }
        if self.delete_batch_size == 0 || self.delete_batch_size > 10_000 {
            return Err(AEGIRNError::Config(
                "maintenance.delete_batch_size must be in 1..=10000".to_string(),
            ));
        }
        if self.max_batches_per_cycle == 0 || self.max_batches_per_cycle > 10_000 {
            return Err(AEGIRNError::Config(
                "maintenance.max_batches_per_cycle must be in 1..=10000".to_string(),
            ));
        }
        if self.event_retention_days == 0 {
            return Err(AEGIRNError::Config(
                "maintenance.event_retention_days must be >= 1".to_string(),
            ));
        }
        if self.event_retention_hours == Some(0) {
            return Err(AEGIRNError::Config(
                "maintenance.event_retention_hours must be >= 1".to_string(),
            ));
        }
        if self.db_warning_pct == 0 || self.db_warning_pct > 100 {
            return Err(AEGIRNError::Config(
                "maintenance.db_warning_pct must be in 1..=100".to_string(),
            ));
        }
        if self.log_max_total_bytes < 1024 * 1024 {
            return Err(AEGIRNError::Config(
                "maintenance.log_max_total_bytes must be >= 1MiB".to_string(),
            ));
        }
        if !(5..=3600).contains(&self.capacity_interval_sec) {
            return Err(AEGIRNError::Config(
                "maintenance.capacity_interval_sec must be in 5..=3600".to_string(),
            ));
        }
        if self.db_pressure_pct > 100 {
            return Err(AEGIRNError::Config(
                "maintenance.db_pressure_pct must be in 0..=100".to_string(),
            ));
        }
        if self.db_strict_pct > 100 {
            return Err(AEGIRNError::Config(
                "maintenance.db_strict_pct must be in 0..=100".to_string(),
            ));
        }
        if self.db_critical_reserve_pct > 50 {
            return Err(AEGIRNError::Config(
                "maintenance.db_critical_reserve_pct must be in 0..=50".to_string(),
            ));
        }
        if self.reconcile_interval_rounds == 0 || self.reconcile_interval_rounds > 1000 {
            return Err(AEGIRNError::Config(
                "maintenance.reconcile_interval_rounds must be in 1..=1000".to_string(),
            ));
        }
        if self.evidence_gc_interval_rounds == 0 || self.evidence_gc_interval_rounds > 1000 {
            return Err(AEGIRNError::Config(
                "maintenance.evidence_gc_interval_rounds must be in 1..=1000".to_string(),
            ));
        }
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
    pub fn validate(&self) -> AEGIRNResult<()> {
        if let Some(root) = self.data_root.as_deref() {
            if root.trim().is_empty() {
                return Err(AEGIRNError::Config("paths.data_root must not be empty".into()));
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
    pub fn validate(&self) -> AEGIRNResult<()> {
        if !(250..=60_000).contains(&self.sample_interval_ms) {
            return Err(AEGIRNError::Config(
                "metrics.sample_interval_ms must be in 250..=60000".into(),
            ));
        }
        if self.history_samples > aegirn_app_common::metrics::SampleWindow::<()>::MAX_SAMPLES {
            return Err(AEGIRNError::Config(
                "metrics.history_samples must be in 0..=3600".into(),
            ));
        }
        if !(1..=self.sample_interval_ms).contains(&self.probe_timeout_ms) {
            return Err(AEGIRNError::Config(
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
            token_env: "AEGIRN_API_TOKEN".to_string(),
        }
    }
}

impl ServerConfig {
    pub fn validate(&self) -> AEGIRNResult<()> {
        if self.bind != "127.0.0.1" && self.bind != "localhost" && self.bind != "::1" {
            return Err(AEGIRNError::Config(
                "server.bind must be loopback-only in v1".to_string(),
            ));
        }
        if self.port == 0 {
            return Err(AEGIRNError::Config("server.port must be > 0".to_string()));
        }
        if self.request_timeout_ms < 1_000 {
            return Err(AEGIRNError::Config(
                "server.request_timeout_ms must be >= 1000".to_string(),
            ));
        }
        if self.token_env.trim().is_empty() {
            return Err(AEGIRNError::Config(
                "server.token_env must not be empty".to_string(),
            ));
        }
        Ok(())
    }
}

/// 本地 LLM 研判配置（本机自用场景，默认启用）。
///
/// 安全约束：
/// - `endpoint` 强制 loopback，禁止 `0.0.0.0` 与任意公网地址；
/// - `enabled=false` 时路由保持"服务未接入"，不尝试连接推理服务；
/// - `model` 只应为已确认的安全模型 ID（本机为 gemma-4-12b-it），
///   配置校验不强制枚举（便于替换），但运维须确保不误填 Uncensored 模型。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LlmConfig {
    pub enabled: bool,
    /// OpenAI 兼容端点根地址，例如 http://127.0.0.1:9931/v1。
    pub endpoint: String,
    /// /v1/models 返回的实际 model id。
    pub model: String,
    /// 单次推理超时（秒）。
    pub timeout_secs: u64,
    /// 最大并发推理数（本地单模型建议 1）。
    pub max_concurrency: usize,
    /// 有界等待队列容量；满时直接返回"忙"，不无限排队。
    pub max_queue: usize,
    /// 上下文长度（默认 8192，文本研判足够）。
    pub num_ctx: usize,
    /// 可选：主权重 GGUF 路径与 SHA-256，用于加载前完整性校验。
    pub model_path: Option<String>,
    pub model_sha256: Option<String>,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            endpoint: "http://127.0.0.1:9931/v1".to_string(),
            model: "google/gemma-4-12B-it-qat-q4_0-gguf:Q4_0".to_string(),
            // 实测 gemma-4-12b-it 推理链约 34s 产出 JSON，60s 留有余量；
            // 分析为独立路由，不占用全局 10s 预算。
            timeout_secs: 60,
            max_concurrency: 1,
            max_queue: 8,
            num_ctx: 8192,
            model_path: None,
            model_sha256: None,
        }
    }
}

impl LlmConfig {
    pub fn validate(&self) -> AEGIRNResult<()> {
        // 强制 loopback：与 ServerConfig::validate 同款约束。
        let host = self
            .endpoint
            .strip_prefix("http://")
            .or_else(|| self.endpoint.strip_prefix("https://"))
            .map(|rest| rest.split('/').next().unwrap_or(""))
            .map(|hostport| {
                hostport
                    .rsplit_once('@')
                    .map(|(_, h)| h)
                    .unwrap_or(hostport)
            })
            .map(|hostport| {
                if hostport.starts_with('[') {
                    hostport.split(']').next().unwrap_or(hostport).trim_start_matches('[')
                } else {
                    hostport.split(':').next().unwrap_or(hostport)
                }
            })
            .unwrap_or("");
        if !matches!(host.to_ascii_lowercase().as_str(), "127.0.0.1" | "localhost" | "::1") {
            return Err(AEGIRNError::Config(
                "llm.endpoint must be loopback-only (127.0.0.1/localhost/::1)".to_string(),
            ));
        }
        if self.model.trim().is_empty() {
            return Err(AEGIRNError::Config("llm.model must not be empty".to_string()));
        }
        // 明确拒绝 Uncensored 模型 ID，防止误用无安全对齐版本。
        if self.model.to_ascii_lowercase().contains("uncensored") {
            return Err(AEGIRNError::Config(
                "llm.model must not be an uncensored model".to_string(),
            ));
        }
        if self.timeout_secs < 1 {
            return Err(AEGIRNError::Config("llm.timeout_secs must be >= 1".to_string()));
        }
        if self.max_concurrency == 0 {
            return Err(AEGIRNError::Config("llm.max_concurrency must be >= 1".to_string()));
        }
        if self.num_ctx == 0 || self.num_ctx > 32768 {
            return Err(AEGIRNError::Config(
                "llm.num_ctx must be within 1..=32768".to_string(),
            ));
        }
        Ok(())
    }
}

/// 存储后端类型。固定为 SQLite（零配置）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatabaseBackend {
    Sqlite,
}

impl std::fmt::Display for DatabaseBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sqlite => f.write_str("sqlite"),
        }
    }
}

impl DatabaseBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
        }
    }

    pub fn parse(value: &str) -> AEGIRNResult<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "sqlite" => Ok(Self::Sqlite),
            _ => Err(AEGIRNError::Config(
                "database.backend must be sqlite".to_string(),
            )),
        }
    }
}

/// SQLite 数据库配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DatabaseConfig {
    /// 当前启用的后端；默认 sqlite。
    pub backend: DatabaseBackend,
    pub migrate_on_start: bool,
    /// SQLite 数据库文件位置（相对路径基于 data_root）。
    pub sqlite_path: String,
    /// SQLite busy_timeout（毫秒）。
    ///
    /// 写锁竞争（批量写入、Retention 删批、checkpoint）在 WAL 下可能持续数秒；
    /// 5s 在 2000 行/批的删除事务与高写入并发时会导致 `database is locked` 整轮失败，
    /// 默认提高到 10s 以吸收一次完整删批事务的持锁时间，同时仍在请求超时（10s）量级内。
    pub busy_timeout_ms: u64,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            backend: DatabaseBackend::Sqlite,
            migrate_on_start: true,
            sqlite_path: "var/aegirn.db".to_string(),
            busy_timeout_ms: 10_000,
        }
    }
}

impl DatabaseConfig {
    pub fn validate(&self) -> AEGIRNResult<()> {
        if self.sqlite_path.trim().is_empty() {
            return Err(AEGIRNError::Config(
                "database.sqlite_path must not be empty".to_string(),
            ));
        }
        if !(100..=60_000).contains(&self.busy_timeout_ms) {
            return Err(AEGIRNError::Config(
                "database.busy_timeout_ms must be in 100..=60000".to_string(),
            ));
        }
        Ok(())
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
    pub fn validate(&self) -> AEGIRNResult<()> {
        if self.queue_capacity < 1_000 {
            return Err(AEGIRNError::Config(
                "collection.queue_capacity must be >= 1000".to_string(),
            ));
        }
        if self.batch_size == 0 || self.batch_size > 10_000 {
            return Err(AEGIRNError::Config(
                "collection.batch_size must be in 1..=10000".to_string(),
            ));
        }
        if self.batch_interval_ms < 10 {
            return Err(AEGIRNError::Config(
                "collection.batch_interval_ms must be >= 10".to_string(),
            ));
        }
        if self.wal_dir.trim().is_empty() {
            return Err(AEGIRNError::Config(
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
    pub fn validate(&self) -> AEGIRNResult<()> {
        let valid = ["trace", "debug", "info", "warn", "error", "off"];
        if !valid.contains(&self.level.to_lowercase().as_str()) {
            return Err(AEGIRNError::Config(format!(
                "logging.level must be one of {:?}",
                valid
            )));
        }
        if self.dir.trim().is_empty() {
            return Err(AEGIRNError::Config(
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
    fn ordinary_event_retention_hours_are_optional_and_must_be_positive() {
        for legacy in [
            r#"{"maintenance":{"event_retention_days":1}}"#,
            r#"{"maintenance":{"event_retention_days":1,"event_retention_hours":null}}"#,
        ] {
            let config: AppConfig = serde_json::from_str(legacy).unwrap();
            config.validate().unwrap();
            assert_eq!(config.maintenance.event_retention_days, 1);
            assert_eq!(config.maintenance.event_retention_hours, None);
            let json = serde_json::to_value(&config).unwrap();
            assert!(json["maintenance"].get("event_retention_hours").is_none());
        }

        let mut config: AppConfig =
            serde_json::from_str(r#"{"maintenance":{"event_retention_hours":12}}"#).unwrap();
        config.validate().unwrap();
        assert_eq!(config.maintenance.event_retention_days, 3);
        assert_eq!(config.maintenance.event_retention_hours, Some(12));

        config.maintenance.event_retention_hours = Some(0);
        let error = config.validate().unwrap_err();
        assert_eq!(error.code(), "E_CONFIG");
        assert!(error.to_string().contains("maintenance.event_retention_hours"));
    }

    #[test]
    fn rejects_non_loopback_bind() {
        let mut cfg = AppConfig::default();
        cfg.server.bind = "0.0.0.0".to_string();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn collector_defaults_are_part_of_the_app_config() {
        let cfg = AppConfig::default();
        assert!(cfg.collector.enabled);
        assert_eq!(cfg.collector.session_name, "AEGIRN-ProcessCollector");
        assert_eq!(
            serde_json::to_value(&cfg).unwrap()["collector"]["bridge_capacity"],
            8_192
        );
    }

    /// 持久化防护默认启用：自启动写入是最常见的"防卸载复活"手段，
    /// 关闭会让防线静默失效；旧配置缺字段时按默认值启用。
    #[test]
    fn registry_collector_is_enabled_by_default() {
        let cfg = AppConfig::default();
        assert!(cfg.registry_collector.enabled);
        assert_eq!(
            cfg.registry_collector.session_name,
            "AEGIRN-PersistenceCollector"
        );
        assert!(cfg.registry_collector.watch_startup_folders);
        assert!(cfg.registry_collector.watch_scheduled_tasks);
        let legacy: AppConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        assert!(
            legacy.registry_collector.enabled,
            "legacy config without the field must keep persistence protection on"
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
        assert_eq!(cfg.file_collector.session_name, "AEGIRN-FileCollector");
        assert_eq!(
            serde_json::to_value(&cfg).unwrap()["file_collector"]["bridge_capacity"],
            32_768
        );
        assert_eq!(
            serde_json::to_value(&cfg).unwrap()["file_collector"]["path_cache_capacity"],
            65_536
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
    }

    /// 多级水位与高危预留：默认值、旧配置兼容（缺新字段按默认加载）与越界拒绝。
    #[test]
    fn capacity_water_levels_defaults_validation_and_legacy_compat() {
        let cfg = MaintenanceConfig::default();
        assert_eq!(cfg.db_warning_pct, 70, "默认四级水位为 70/85/95/100");
        assert_eq!(cfg.db_pressure_pct, 85);
        assert_eq!(cfg.db_strict_pct, 95);
        assert_eq!(cfg.db_critical_reserve_pct, 5);
        assert!(!cfg.auto_cleanup_on_pressure, "默认不产生新的自动删除");
        assert!(!cfg.suppress_low_value_on_pressure, "默认不削减持久化");
        cfg.validate().unwrap();

        // 旧配置文件没有新字段：按默认值加载且整体有效（serde(default)）。
        let legacy: AppConfig =
            serde_json::from_str(r#"{"maintenance":{"db_warning_pct":80}}"#).unwrap();
        legacy.validate().unwrap();
        assert_eq!(legacy.maintenance.db_pressure_pct, 85);
        assert_eq!(legacy.maintenance.db_strict_pct, 95);
        assert_eq!(legacy.maintenance.db_critical_reserve_pct, 5);

        // 越界拒绝：预留 > 50% 与水位 > 100。
        let mut bad = AppConfig::default();
        bad.maintenance.db_critical_reserve_pct = 51;
        assert_eq!(bad.validate().unwrap_err().code(), "E_CONFIG");
        bad.maintenance.db_critical_reserve_pct = 5;
        bad.maintenance.db_strict_pct = 101;
        assert_eq!(bad.validate().unwrap_err().code(), "E_CONFIG");
        bad.maintenance.db_strict_pct = 95;
        bad.maintenance.db_pressure_pct = 101;
        assert_eq!(bad.validate().unwrap_err().code(), "E_CONFIG");
        // 0 = 关闭该级/预留，合法。
        bad.maintenance.db_pressure_pct = 0;
        bad.maintenance.db_strict_pct = 0;
        bad.maintenance.db_critical_reserve_pct = 0;
        bad.validate().unwrap();
    }

    /// 维护降频参数默认值、兼容旧配置与越界拒绝；数据库 busy_timeout 默认提升到 10s。
    #[test]
    fn maintenance_throttle_and_busy_timeout_defaults() {
        let cfg = AppConfig::default();
        assert_eq!(cfg.maintenance.reconcile_interval_rounds, 10);
        assert_eq!(cfg.maintenance.evidence_gc_interval_rounds, 5);
        assert_eq!(cfg.database.busy_timeout_ms, 10_000);
        cfg.validate().unwrap();

        // 旧配置缺字段：按默认加载，busy_timeout_ms 仅在显式给出时才使用旧值。
        let legacy: AppConfig = serde_json::from_str(
            r#"{"maintenance":{"reconcile_interval_rounds":1},"database":{"busy_timeout_ms":5000}}"#,
        )
        .unwrap();
        assert_eq!(legacy.maintenance.reconcile_interval_rounds, 1, "1 = 每轮，合法");
        assert_eq!(legacy.maintenance.evidence_gc_interval_rounds, 5);
        assert_eq!(legacy.database.busy_timeout_ms, 5000);
        legacy.validate().unwrap();

        // 越界拒绝。
        let mut bad = AppConfig::default();
        bad.maintenance.reconcile_interval_rounds = 0;
        assert_eq!(bad.validate().unwrap_err().code(), "E_CONFIG");
        bad.maintenance.reconcile_interval_rounds = 1001;
        assert_eq!(bad.validate().unwrap_err().code(), "E_CONFIG");
        bad.maintenance.reconcile_interval_rounds = 10;
        bad.maintenance.evidence_gc_interval_rounds = 0;
        assert_eq!(bad.validate().unwrap_err().code(), "E_CONFIG");
        bad.maintenance.evidence_gc_interval_rounds = 1001;
        assert_eq!(bad.validate().unwrap_err().code(), "E_CONFIG");
        bad.maintenance.evidence_gc_interval_rounds = 5;
        bad.database.busy_timeout_ms = 60_001;
        assert_eq!(bad.validate().unwrap_err().code(), "E_CONFIG");
        bad.database.busy_timeout_ms = 99;
        assert_eq!(bad.validate().unwrap_err().code(), "E_CONFIG");
    }
}
