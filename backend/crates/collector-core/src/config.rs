//! 进程采集器配置。作为 `AppConfig.collector` 嵌入应用配置。

use serde::{Deserialize, Serialize};
use aegirn_app_common::{AEGIRNError, AEGIRNResult};

pub const DEFAULT_SESSION_NAME: &str = "AEGIRN-ProcessCollector";

/// 进程采集器配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProcessCollectorConfig {
    /// 是否启用进程采集。关闭时服务其余功能照常运行。
    pub enabled: bool,
    /// 启动失败是否阻断整个服务。默认 `false`：采集失败降级，不影响查询与持久化。
    pub required: bool,
    /// ETW 实时会话名称。变更会让旧会话成为孤儿，必须同时清理。
    pub session_name: String,
    /// 回调与分发任务之间的有界队列容量（事件数）。
    pub bridge_capacity: usize,
    /// 进程实例追踪表容量上限。
    pub max_tracked_instances: usize,
    /// 是否通过 `QueryFullProcessImageNameW` 解析可执行文件绝对路径。
    pub resolve_image_path: bool,
    /// 载荷缺少用户 SID 时，是否通过进程令牌（只读）补全用户主体。
    pub resolve_identity: bool,
    /// 停止时等待分发任务排空队列的最长时间（毫秒）。
    pub shutdown_timeout_ms: u64,
}

impl Default for ProcessCollectorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            required: false,
            session_name: DEFAULT_SESSION_NAME.to_string(),
            bridge_capacity: 8_192,
            max_tracked_instances: 100_000,
            resolve_image_path: true,
            resolve_identity: true,
            shutdown_timeout_ms: 5_000,
        }
    }
}

impl ProcessCollectorConfig {
    pub fn validate(&self) -> AEGIRNResult<()> {
        if self.session_name.trim().is_empty() {
            return Err(AEGIRNError::Config(
                "collector.session_name must not be empty".to_string(),
            ));
        }
        if self.session_name.len() > 200 {
            return Err(AEGIRNError::Config(
                "collector.session_name must be shorter than 200 bytes".to_string(),
            ));
        }
        if !(64..=8_388_608).contains(&self.bridge_capacity) {
            return Err(AEGIRNError::Config(
                "collector.bridge_capacity must be in 64..=8388608".to_string(),
            ));
        }
        if !(1_000..=10_000_000).contains(&self.max_tracked_instances) {
            return Err(AEGIRNError::Config(
                "collector.max_tracked_instances must be in 1000..=10000000".to_string(),
            ));
        }
        if !(100..=120_000).contains(&self.shutdown_timeout_ms) {
            return Err(AEGIRNError::Config(
                "collector.shutdown_timeout_ms must be in 100..=120000".to_string(),
            ));
        }
        Ok(())
    }
}

/// 文件采集器 ETW 会话默认名称。
pub const DEFAULT_FILE_SESSION_NAME: &str = "AEGIRN-FileCollector";

/// Windows 文件系统事件采集器配置（阶段 3 / M2）。作为 `AppConfig.file_collector` 嵌入。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FileCollectorConfig {
    /// 是否启用文件事件采集。关闭时服务其余功能照常运行。
    pub enabled: bool,
    /// 启动失败是否阻断整个服务。默认 `false`：采集失败降级，不影响查询与持久化。
    pub required: bool,
    /// ETW 实时会话名称。变更会让旧会话成为孤儿，必须同时清理。
    pub session_name: String,
    /// 是否采集高频的 `Read`/`Write` 事件。
    ///
    /// 实测（Windows 11 26100，开发机空闲状态）：整机 Read+Write 约 9,000 事件/秒，
    /// 是本模块其它事件量级的上千倍。默认关闭以避免默认部署下压垮持久化。
    ///
    /// **开关落在解码层**：`Microsoft-Windows-Kernel-File` 的 `Read`/`Write`（事件 15/16）
    /// 同时受 `FILEIO`（0x20）关键字门控，而 `FILEIO` 还覆盖 `Cleanup`/`Close` 等必需事件，
    /// 因此仅靠关键字掩码无法排除读写。关闭时在解码入口跳过这两类事件并计入
    /// `read_write_skipped`（有意过滤，不计为丢失），需要读写字迹分析时显式开启，
    /// 并通过 `bridge_capacity` 与流水线背压控制内存。
    pub include_read_write: bool,
    /// 回调与分发任务之间的有界队列容量（事件数）。
    pub bridge_capacity: usize,
    /// 文件对象 → 路径关联缓存的容量上限（条目数）。
    pub path_cache_capacity: usize,
    /// 关联缓存的存活时间（秒）。超时即视为不可信并淘汰。
    pub path_cache_ttl_sec: u64,
    /// 是否按 PID 关联进程实例（复用 M1 的进程实例追踪表）。
    pub resolve_process_instance: bool,
    /// 停止时等待分发任务排空队列的最长时间（毫秒）。
    pub shutdown_timeout_ms: u64,
    /// 路径黑名单：命中（忽略大小写）的纯 Open 文件事件在分发层直接丢弃，不进入 pipeline。
    ///
    /// 默认覆盖系统目录、编译产物目录、包管理器缓存目录等高频垃圾路径。
    /// 匹配语义为「按卷根与路径组件连续匹配」（见 [`crate::excluded_paths::ExcludedPathMatcher`]）：
    /// 条目写成目录路径（前后可带 `\\`），必须完整对齐路径组件且位于该目录的后代，
    /// 不再使用原始子串包含；未知命名空间、含 `..`/ADS 的不确定路径与重解析点一律保留。
    pub excluded_paths: Vec<String>,
    /// Open 事件落库策略：仅落库"聚合摘要"（窗口内同一进程对同一路径重复打开过）的 Open，
    /// 单次孤立 Open 只参与路径关联、不逐条落库。Open 不进任何检测规则，路径关联在解码/
    /// 分发期已完成，因此该策略不影响检测与告警，仅减少文件访问历史的逐条存储量。
    ///
    /// 采样计划（固定常量，非配置）：聚合窗口 60 秒（按分发时刻）、单窗口阈值 128 次
    /// （达到即提前产出摘要）、跟踪表容量 4096 个 (进程实例, 路径) 键（超出按最早
    /// 截止时间淘汰并立即产出该窗口摘要）。摘要事件复用窗口内**首条** Open 事件的
    /// 路径/进程归因/文件对象与确定性 event_id，`open_summary.count/first_at/last_at`
    /// 记录窗口聚合事实；同一批事件重放得到相同 event_id，由数据库 `INSERT IGNORE`
    /// 幂等吸收，不重复计数。注意两点边界：(1) 无论本开关取值，Open 都按窗口聚合，
    /// `false` 只是让每个窗口（含单次窗口）都落库，并非逐条落库；(2) 跟踪表仅在
    /// 分发任务内存中存在，进程崩溃/分发任务异常退出时未到期的窗口随之中断，
    /// 窗口内未产出的摘要不恢复（单次 Open 本就不落库，重复打开史最多丢失一个窗口）。
    /// 抑制与聚合计数通过 `opens_suppressed` / `open_summaries` / `opens_summarized`
    /// 指标对账。默认 `true`。
    #[serde(default = "default_persist_open_summary_only")]
    pub persist_open_summary_only: bool,
}

fn default_persist_open_summary_only() -> bool {
    true
}

impl Default for FileCollectorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            required: false,
            session_name: DEFAULT_FILE_SESSION_NAME.to_string(),
            include_read_write: false,
            // bridge 32Ki 事件：ETW 解码突发（实测峰值 ~6K 事件/秒）下提供更厚的
            // 瞬时缓冲；按 FileSignal ~1KB 估算最坏 ~32MiB、常态远低于此。
            bridge_capacity: 32_768,
            // 路径缓存 64Ki 条目 / TTL 300s：实测 16Ki/120s 在 ~6K 事件/秒下
            // 约 3 秒即整表轮换（命中率 ~25%，淘汰百万级），是 path_unresolved
            // 偏高的主因。内存上界见 MAX_CACHED_PATH_BYTES（最坏 ≈75MiB，常态 ≈17MiB）。
            path_cache_capacity: 65_536,
            path_cache_ttl_sec: 300,
            resolve_process_instance: true,
            shutdown_timeout_ms: 5_000,
            excluded_paths: default_excluded_paths(),
            persist_open_summary_only: default_persist_open_summary_only(),
        }
    }
}

/// 默认路径黑名单：系统目录、编译产物、包管理器缓存、应用运行时缓存。
///
/// 匹配语义为**按卷根与路径组件匹配**（忽略大小写，见
/// [`crate::excluded_paths::ExcludedPathMatcher`]）：带盘符的条目只命中该卷，
/// 以 `\\` 开头的条目可命中任意盘符/UNC 共享根下的同名完整目录组件，
/// 且必须位于该目录的后代（如 `\target\release\` 命中
/// `D:\AEGIRN\backend\target\release\...`，但不命中 `target\release-old\...` 或含 `..` 的穿越路径）。
/// 这些路径是公认的高频噪声源，与终端安全检测无关，源头过滤可显著降低采集与存储压力。
fn default_excluded_paths() -> Vec<String> {
    vec![
        "c:\\windows\\system32\\".to_string(),
        "c:\\windows\\syswow64\\".to_string(),
        "c:\\windows\\apppatch\\".to_string(),
        "c:\\windows\\temp\\".to_string(),
        "\\target\\debug\\".to_string(),
        "\\target\\release\\".to_string(),
        "\\node_modules\\".to_string(),
        "\\.git\\".to_string(),
        "\\.cargo\\".to_string(),
        "\\.rustup\\".to_string(),
        "\\.cache\\".to_string(),
        "\\.workbuddy\\".to_string(),
        "\\npm-cache\\".to_string(),
        "\\appdata\\local\\temp\\".to_string(),
        "\\program files\\windowsapps\\".to_string(),
        "c:\\programdata\\microsoft\\windows defender\\".to_string(),
        "\\$recycle.bin\\".to_string(),
    ]
}

impl FileCollectorConfig {
    pub fn validate(&self) -> AEGIRNResult<()> {
        if self.session_name.trim().is_empty() {
            return Err(AEGIRNError::Config(
                "file_collector.session_name must not be empty".to_string(),
            ));
        }
        if self.session_name.len() > 200 {
            return Err(AEGIRNError::Config(
                "file_collector.session_name must be shorter than 200 bytes".to_string(),
            ));
        }
        // 两个采集器不得共用会话名：同名会话会被后启动者抢占。
        if self.session_name == DEFAULT_SESSION_NAME {
            return Err(AEGIRNError::Config(
                "file_collector.session_name must differ from the process collector session"
                    .to_string(),
            ));
        }
        if !(64..=8_388_608).contains(&self.bridge_capacity) {
            return Err(AEGIRNError::Config(
                "file_collector.bridge_capacity must be in 64..=8388608".to_string(),
            ));
        }
        if !(64..=1_048_576).contains(&self.path_cache_capacity) {
            return Err(AEGIRNError::Config(
                "file_collector.path_cache_capacity must be in 64..=1048576".to_string(),
            ));
        }
        if !(1..=3_600).contains(&self.path_cache_ttl_sec) {
            return Err(AEGIRNError::Config(
                "file_collector.path_cache_ttl_sec must be in 1..=3600".to_string(),
            ));
        }
        if !(100..=120_000).contains(&self.shutdown_timeout_ms) {
            return Err(AEGIRNError::Config(
                "file_collector.shutdown_timeout_ms must be in 100..=120000".to_string(),
            ));
        }
        Ok(())
    }
}

/// Windows 网络事件采集器配置（阶段 3 / M3-A）。
pub const DEFAULT_NETWORK_SESSION_NAME: &str = "AEGIRN-NetworkCollector";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkCollectorConfig {
    pub enabled: bool,
    pub required: bool,
    pub session_name: String,
    /// TCP SEND/RECV 默认关闭；UDP 数据报不受此开关影响。
    pub include_send_recv: bool,
    pub bridge_capacity: usize,
    pub resolve_process_instance: bool,
    pub shutdown_timeout_ms: u64,
}

impl Default for NetworkCollectorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            required: false,
            session_name: DEFAULT_NETWORK_SESSION_NAME.to_string(),
            include_send_recv: false,
            bridge_capacity: 8_192,
            resolve_process_instance: true,
            shutdown_timeout_ms: 3_000,
        }
    }
}

impl NetworkCollectorConfig {
    pub fn validate(&self) -> AEGIRNResult<()> {
        if self.session_name.trim().is_empty() {
            return Err(AEGIRNError::Config(
                "network_collector.session_name must not be empty".to_string(),
            ));
        }
        if self.session_name.len() > 200 {
            return Err(AEGIRNError::Config(
                "network_collector.session_name must be shorter than 200 bytes".to_string(),
            ));
        }
        if self.session_name == DEFAULT_SESSION_NAME
            || self.session_name == DEFAULT_FILE_SESSION_NAME
        {
            return Err(AEGIRNError::Config(
                "network_collector.session_name must differ from process/file collector sessions"
                    .to_string(),
            ));
        }
        if !(64..=8_388_608).contains(&self.bridge_capacity) {
            return Err(AEGIRNError::Config(
                "network_collector.bridge_capacity must be in 64..=8388608".to_string(),
            ));
        }
        if !(100..=120_000).contains(&self.shutdown_timeout_ms) {
            return Err(AEGIRNError::Config(
                "network_collector.shutdown_timeout_ms must be in 100..=120000".to_string(),
            ));
        }
        Ok(())
    }
}

/// DNS 采集器 ETW 会话默认名称。
pub const DEFAULT_DNS_SESSION_NAME: &str = "AEGIRN-DnsCollector";

/// Windows DNS 查询采集器配置（阶段 3 / M3-B）。
///
/// 默认**关闭**：DNS 查询名属于敏感元数据，是否采集由部署方显式决定。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsCollectorConfig {
    /// 是否启用 DNS 查询采集。
    pub enabled: bool,
    /// 启动失败是否阻断整个服务。默认 `false`：采集失败降级。
    pub required: bool,
    /// ETW 实时会话名称。变更会让旧会话成为孤儿，必须同时清理。
    pub session_name: String,
    /// 回调与分发任务之间的有界队列容量（原始事件数）。
    pub bridge_capacity: usize,
    /// 查询开始/结束的配对窗口（毫秒）。超时仍产出 `timeout` 事件，不丢事实。
    pub pair_timeout_ms: u64,
    /// 是否按 PID 关联进程实例（复用 M1 的进程实例追踪表）。
    pub resolve_process_instance: bool,
    /// 停止时等待分发任务排空队列的最长时间（毫秒）。
    pub shutdown_timeout_ms: u64,
}

impl Default for DnsCollectorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            required: false,
            session_name: DEFAULT_DNS_SESSION_NAME.to_string(),
            bridge_capacity: 4_096,
            pair_timeout_ms: 5_000,
            resolve_process_instance: true,
            shutdown_timeout_ms: 3_000,
        }
    }
}

impl DnsCollectorConfig {
    pub fn validate(&self) -> AEGIRNResult<()> {
        if self.session_name.trim().is_empty() {
            return Err(AEGIRNError::Config(
                "dns_collector.session_name must not be empty".to_string(),
            ));
        }
        if self.session_name.len() > 200 {
            return Err(AEGIRNError::Config(
                "dns_collector.session_name must be shorter than 200 bytes".to_string(),
            ));
        }
        if [
            DEFAULT_SESSION_NAME,
            DEFAULT_FILE_SESSION_NAME,
            DEFAULT_NETWORK_SESSION_NAME,
        ]
        .contains(&self.session_name.as_str())
        {
            return Err(AEGIRNError::Config(
                "dns_collector.session_name must differ from the process/file/network collector sessions"
                    .to_string(),
            ));
        }
        if !(1..=1_000_000).contains(&self.bridge_capacity) {
            return Err(AEGIRNError::Config(
                "dns_collector.bridge_capacity must be in 1..=1000000".to_string(),
            ));
        }
        if !(100..=60_000).contains(&self.pair_timeout_ms) {
            return Err(AEGIRNError::Config(
                "dns_collector.pair_timeout_ms must be in 100..=60000".to_string(),
            ));
        }
        if !(100..=120_000).contains(&self.shutdown_timeout_ms) {
            return Err(AEGIRNError::Config(
                "dns_collector.shutdown_timeout_ms must be in 100..=120000".to_string(),
            ));
        }
        Ok(())
    }
}

/// 持久化防护采集器 ETW 会话默认名称。
pub const DEFAULT_REGISTRY_SESSION_NAME: &str = "AEGIRN-PersistenceCollector";

/// Windows 持久化防护配置（阶段 5）：Run/RunOnce、启动文件夹、计划任务。
///
/// 默认启用：自启动写入是最常见的"防卸载复活"手段，关闭会让整条防线失效。
/// 启动失败默认降级（`required = false`），用户态轮询会接管 Run 键与任务目录。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RegistryCollectorConfig {
    /// 是否启用持久化防护。
    pub enabled: bool,
    /// 启动失败是否阻断整个服务。默认 `false`：降级为轮询。
    pub required: bool,
    /// ETW 实时会话名称。变更会让旧会话成为孤儿，必须同时清理。
    pub session_name: String,
    /// 回调与分发任务之间的有界队列容量（仅高危路径事件进入）。
    pub bridge_capacity: usize,
    /// 是否按 PID 关联进程实例（复用 M1 的进程实例追踪表）。
    pub resolve_process_instance: bool,
    /// 用户态轮询周期（秒）。覆盖启动文件夹；ETW 不可用时还覆盖 Run 键与任务目录。
    pub scan_interval_sec: u64,
    /// 是否监控用户 / 公共启动文件夹。
    pub watch_startup_folders: bool,
    /// 是否监控计划任务（ETW TaskCache 键 + `System32\Tasks` 目录兜底）。
    pub watch_scheduled_tasks: bool,
    /// 是否订阅 `OpenKey` 事件以建立 `KeyObject → 键路径` 映射。
    ///
    /// 多数 Windows 版本的 `SetValueKey` 载荷不带键路径，必须靠 OpenKey 关联；
    /// 但 OpenKey 是高频事件（整机注册表打开），在极端负载下可关闭本项，
    /// 仅依赖载荷中的 `KeyName`（缺失时该条写入无法归位，会计入 `key_cache_misses`）。
    pub subscribe_open_key: bool,
    /// 停止时等待分发任务排空队列的最长时间（毫秒）。
    pub shutdown_timeout_ms: u64,
}

impl Default for RegistryCollectorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            required: false,
            session_name: DEFAULT_REGISTRY_SESSION_NAME.to_string(),
            bridge_capacity: 4_096,
            resolve_process_instance: true,
            scan_interval_sec: 30,
            watch_startup_folders: true,
            watch_scheduled_tasks: true,
            subscribe_open_key: true,
            shutdown_timeout_ms: 3_000,
        }
    }
}

impl RegistryCollectorConfig {
    pub fn validate(&self) -> AEGIRNResult<()> {
        if self.session_name.trim().is_empty() {
            return Err(AEGIRNError::Config(
                "registry_collector.session_name must not be empty".to_string(),
            ));
        }
        if self.session_name.len() > 200 {
            return Err(AEGIRNError::Config(
                "registry_collector.session_name must be shorter than 200 bytes".to_string(),
            ));
        }
        if [
            DEFAULT_SESSION_NAME,
            DEFAULT_FILE_SESSION_NAME,
            DEFAULT_NETWORK_SESSION_NAME,
            DEFAULT_DNS_SESSION_NAME,
        ]
        .contains(&self.session_name.as_str())
        {
            return Err(AEGIRNError::Config(
                "registry_collector.session_name must differ from the process/file/network/dns collector sessions"
                    .to_string(),
            ));
        }
        if !(64..=1_000_000).contains(&self.bridge_capacity) {
            return Err(AEGIRNError::Config(
                "registry_collector.bridge_capacity must be in 64..=1000000".to_string(),
            ));
        }
        if !(5..=3_600).contains(&self.scan_interval_sec) {
            return Err(AEGIRNError::Config(
                "registry_collector.scan_interval_sec must be in 5..=3600".to_string(),
            ));
        }
        if !(100..=120_000).contains(&self.shutdown_timeout_ms) {
            return Err(AEGIRNError::Config(
                "registry_collector.shutdown_timeout_ms must be in 100..=120000".to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod registry_config_tests {
    use super::*;

    #[test]
    fn registry_collector_defaults_are_valid_and_enabled() {
        let config = RegistryCollectorConfig::default();
        config.validate().unwrap();
        assert!(config.enabled);
        assert!(!config.required);
        assert_eq!(config.session_name, DEFAULT_REGISTRY_SESSION_NAME);
        assert_eq!(config.scan_interval_sec, 30);
        assert!(config.watch_startup_folders);
        assert!(config.watch_scheduled_tasks);
    }

    #[test]
    fn registry_collector_rejects_invalid_limits_and_shared_sessions() {
        let mut config = RegistryCollectorConfig::default();
        config.session_name = " ".into();
        assert!(config.validate().is_err());

        for shared in [
            DEFAULT_SESSION_NAME,
            DEFAULT_FILE_SESSION_NAME,
            DEFAULT_NETWORK_SESSION_NAME,
            DEFAULT_DNS_SESSION_NAME,
        ] {
            let mut config = RegistryCollectorConfig::default();
            config.session_name = shared.to_string();
            assert!(config.validate().is_err(), "{shared} 不得复用");
        }

        let mut config = RegistryCollectorConfig::default();
        config.bridge_capacity = 63;
        assert!(config.validate().is_err());

        let mut config = RegistryCollectorConfig::default();
        config.scan_interval_sec = 4;
        assert!(config.validate().is_err());

        let mut config = RegistryCollectorConfig::default();
        config.shutdown_timeout_ms = 99;
        assert!(config.validate().is_err());
    }
}

#[cfg(test)]
mod dns_config_tests {
    use super::*;

    #[test]
    fn dns_collector_defaults_are_valid_and_disabled() {
        let config = DnsCollectorConfig::default();
        config.validate().unwrap();
        assert!(!config.enabled, "DNS 查询名属敏感元数据，默认关闭");
        assert!(!config.required);
        assert_eq!(config.session_name, DEFAULT_DNS_SESSION_NAME);
        assert_eq!(config.bridge_capacity, 4_096);
        assert_eq!(config.pair_timeout_ms, 5_000);
        assert_eq!(config.shutdown_timeout_ms, 3_000);
        assert!(config.resolve_process_instance);
    }

    #[test]
    fn dns_collector_rejects_invalid_limits_and_shared_sessions() {
        let mut config = DnsCollectorConfig::default();
        config.session_name = " ".into();
        assert!(config.validate().is_err());

        for shared in [
            DEFAULT_SESSION_NAME,
            DEFAULT_FILE_SESSION_NAME,
            DEFAULT_NETWORK_SESSION_NAME,
        ] {
            let mut config = DnsCollectorConfig::default();
            config.session_name = shared.to_string();
            assert!(config.validate().is_err(), "{shared} 不得复用");
        }

        let mut config = DnsCollectorConfig::default();
        config.bridge_capacity = 0;
        assert!(config.validate().is_err());

        let mut config = DnsCollectorConfig::default();
        config.bridge_capacity = 1_000_001;
        assert!(config.validate().is_err());

        let mut config = DnsCollectorConfig::default();
        config.pair_timeout_ms = 99;
        assert!(config.validate().is_err());

        let mut config = DnsCollectorConfig::default();
        config.pair_timeout_ms = 60_001;
        assert!(config.validate().is_err());

        let mut config = DnsCollectorConfig::default();
        config.shutdown_timeout_ms = 1;
        assert!(config.validate().is_err());
    }
}

#[cfg(test)]
mod file_config_tests {
    use super::*;

    #[test]
    fn network_collector_defaults_are_valid_and_disabled() {
        let config = NetworkCollectorConfig::default();
        config.validate().unwrap();
        assert!(!config.enabled);
        assert!(!config.include_send_recv);
        assert_eq!(config.bridge_capacity, 8192);
        assert_eq!(config.shutdown_timeout_ms, 3000);
    }

    #[test]
    fn network_collector_rejects_invalid_limits() {
        let mut config = NetworkCollectorConfig::default();
        config.session_name = " ".into();
        assert!(config.validate().is_err());
        config = NetworkCollectorConfig::default();
        config.bridge_capacity = 8;
        assert!(config.validate().is_err());
        config = NetworkCollectorConfig::default();
        config.shutdown_timeout_ms = 1;
        assert!(config.validate().is_err());
        config = NetworkCollectorConfig::default();
        config.session_name = DEFAULT_FILE_SESSION_NAME.into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn file_collector_defaults_are_valid_and_conservative() {
        let config = FileCollectorConfig::default();
        config.validate().unwrap();
        assert!(config.enabled);
        assert!(!config.required);
        assert!(
            !config.include_read_write,
            "高频读/写事件默认关闭，避免默认部署压垮持久化"
        );
        assert_ne!(config.session_name, DEFAULT_SESSION_NAME);
    }

    #[test]
    fn file_collector_rejects_shared_session_and_bad_limits() {
        let mut config = FileCollectorConfig::default();
        config.session_name = DEFAULT_SESSION_NAME.to_string();
        assert!(config.validate().is_err());

        let mut config = FileCollectorConfig::default();
        config.session_name = " ".into();
        assert!(config.validate().is_err());

        let mut config = FileCollectorConfig::default();
        config.bridge_capacity = 8;
        assert!(config.validate().is_err());

        let mut config = FileCollectorConfig::default();
        config.path_cache_capacity = 1;
        assert!(config.validate().is_err());

        let mut config = FileCollectorConfig::default();
        config.path_cache_ttl_sec = 0;
        assert!(config.validate().is_err());

        let mut config = FileCollectorConfig::default();
        config.shutdown_timeout_ms = 1;
        assert!(config.validate().is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_and_enabled() {
        let config = ProcessCollectorConfig::default();
        config.validate().unwrap();
        assert!(config.enabled);
        assert!(!config.required);
        assert_eq!(config.session_name, DEFAULT_SESSION_NAME);
    }

    #[test]
    fn rejects_invalid_values() {
        let mut config = ProcessCollectorConfig::default();
        config.session_name = " ".into();
        assert!(config.validate().is_err());

        let mut config = ProcessCollectorConfig::default();
        config.bridge_capacity = 8;
        assert!(config.validate().is_err());

        let mut config = ProcessCollectorConfig::default();
        config.max_tracked_instances = 0;
        assert!(config.validate().is_err());

        let mut config = ProcessCollectorConfig::default();
        config.shutdown_timeout_ms = 1;
        assert!(config.validate().is_err());
    }
}
