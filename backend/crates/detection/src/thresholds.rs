//! 检测阈值集中定义。
//!
//! 以下数值均为**初始默认值，可调**。依据写在每条常量注释中；
//! 规则实现不得散落魔法数字，必须引用本模块常量。
//! 所有"计数达到阈值"均使用 `>=`（达到即触发），便于边界测试与口径一致。

/// 所有规则共用的证据样本上限：避免单条命中的证据 JSON 无限膨胀。
/// 依据：UI 证据详情只需代表性样本；32 条足以人工研判，且远低于 API payload 65536 字节上限。
pub const EVIDENCE_SAMPLE_LIMIT: usize = 32;

/// 每个主体最多保留的字符串样本数（域名/IP 原文，单个截断到 96 字节）。
/// 依据：证据展示与 query_then_connect 关联只需少量原文；配合有界事件窗口保证内存上界。
pub const MAX_STORED_STRINGS_PER_SUBJECT: usize = 16;
pub const MAX_STORED_STRING_BYTES: usize = 96;

/// 有界去重记录上限（命中 dedup_key 的环形缓冲）。
/// 依据：与默认 max_subjects 同量级即可覆盖窗口内重复事件；超出后淘汰最旧记录。
pub const MAX_SEEN_DEDUP: usize = 4096;

pub struct Thresholds;

impl Thresholds {
    /// 60 秒窗口内单进程网络连接数达到 100 触发。
    /// 依据：典型办公终端峰值 < 50 连接/分钟；100 约为峰值的 2 倍，兼顾突发 legitimate 流量。
    pub const NET_HIGH_CONN_RATE: usize = 100;

    /// 60 秒窗口内单进程不同远端 IP 数达到 50 触发。
    /// 依据：常规应用同分钟连接的不同主机通常 < 20；50 表示明显横向扫描/批量探测特征。
    pub const NET_MANY_UNIQUE_IPS: usize = 50;

    /// 60 秒窗口内单进程不同（归一化）域名数达到 80 触发。
    /// 依据：正常浏览/应用同分钟查询域名通常 < 40；80 约为 2 倍，属高频域名枚举线索。
    pub const DNS_MANY_UNIQUE_DOMAINS: usize = 80;

    /// 失败率规则的最小样本数：同窗口 DNS 查询少于 20 条不评估失败率。
    /// 依据：小样本下 1~2 次失败即可造成高比例，统计不稳定且易误报。
    pub const DNS_FAILURE_MIN_SAMPLES: usize = 20;

    /// 失败率阈值：失败查询占比 >= 0.6 触发（且必须满足最小样本数）。
    /// 依据：仅在 `query_status == "failure"` 计入失败；`timeout` 可能是配对产物，
    /// `no_records` 合并了 NXDOMAIN 等语义，两者只写入证据不参与定罪。
    pub const DNS_FAILURE_RATIO: f64 = 0.6;

    /// 60 秒窗口内单进程 DNS 查询数达到 120 触发。
    /// 依据：常见终端每分钟 DNS 查询 < 60（含浏览器与后台服务）；120 约为 2 倍。
    pub const DNS_HIGH_QUERY_RATE: usize = 120;

    /// DNS 应答 IP 与后续连接目标关联的最大滞后秒数。
    /// 依据：正常解析后连接通常在数秒内发生；30 秒可覆盖重试与连接排队，过长则关联噪声大。
    pub const QUERY_THEN_CONNECT_MAX_LAG_SECS: i64 = 30;

    /// 组合规则：满足的弱信号条数达到 2 才触发。
    /// 依据：单点信号误报率高，至少两条独立弱信号同时出现才升级为中等风险线索。
    pub const COMBO_MIN_SIGNALS: usize = 2;

    /// 组合规则中"高频连接"信号使用主规则阈值的 80%。
    /// 依据：组合已要求多信号共振，单条信号可适度放宽以提高召回。
    pub const COMBO_CONN_RATIO: f64 = 0.8;

    /// 组合规则中"多远端 IP"信号使用主规则阈值的 80%（理由同上）。
    pub const COMBO_IP_RATIO: f64 = 0.8;

    /// 组合规则中"多远端端口"信号阈值：60 秒内 >= 20 个不同远端端口。
    /// 依据：普通客户端同分钟接触端口通常 < 10；20 表示端口枚举倾向，仅作弱信号。
    pub const COMBO_PORT_DIVERSITY: usize = 20;

    // --- 置信度：低置信度一律 < 0.7，且 reason 显式标注需人工研判 ---
    pub const CONF_HIGH_CONN_RATE: f64 = 0.65;
    pub const CONF_MANY_UNIQUE_IPS: f64 = 0.60;
    pub const CONF_MANY_UNIQUE_DOMAINS: f64 = 0.62;
    pub const CONF_HIGH_FAILURE_RATIO: f64 = 0.55;
    pub const CONF_HIGH_QUERY_RATE: f64 = 0.64;
    pub const CONF_QUERY_THEN_CONNECT: f64 = 0.58;
    /// 组合规则置信度 0.72：多信号共振高于单点，但仍非恶意结论。
    pub const CONF_SUSPICIOUS_COMBO: f64 = 0.72;

    // ---- 进程行为规则（P3）----
    /// 父子路径组合的关联窗口：父进程启动观测需在子进程启动前 5 分钟内。
    pub const PROC_PARENT_CHILD_WINDOW_SECS: u64 = 300;
    /// 同一父实例短时创建子进程的统计窗口与阈值。
    /// 依据：正常交互式/构建类程序单父进程 10 秒内通常 < 20 个子进程；30 约为 1.5 倍。
    pub const PROC_BURST_WINDOW_SECS: u64 = 10;
    pub const PROC_BURST_CHILD_COUNT: usize = 30;
    /// 同一父实例下"带非零退出码"的退出聚集窗口与阈值。
    /// 依据：正常退出（0）不参与计数；缺失退出码不参与计数。
    pub const PROC_ABNORMAL_EXIT_WINDOW_SECS: u64 = 30;
    pub const PROC_ABNORMAL_EXIT_COUNT: usize = 10;
    /// 每个父实例保留的子活动条目上限（有界内存）。
    pub const PROC_MAX_CHILDREN_PER_PARENT: usize = 256;
    /// 最多索引的父实例数量（与主体上限同量级）。
    pub const PROC_MAX_INDEXED_PARENTS: usize = 4096;
    pub const CONF_PROC_PARENT_CHILD: f64 = 0.45;
    pub const CONF_PROC_BURST: f64 = 0.55;
    pub const CONF_PROC_EXIT_CLUSTER: f64 = 0.50;

    // --- DNS 四态编码（与 DnsPayload.query_status 对齐） ---
    pub const DNS_STATUS_SUCCESS: u8 = 0;
    pub const DNS_STATUS_NO_RECORDS: u8 = 1;
    pub const DNS_STATUS_FAILURE: u8 = 2;
    pub const DNS_STATUS_TIMEOUT: u8 = 3;
    pub const DNS_STATUS_UNKNOWN: u8 = 255;

    // ---- 网络告警排除策略（R5-6）----
    /// 每类排除条目（方向 / 端点 / 连接实例）上限，防配置膨胀。
    /// 依据：单终端人工维护的收敛清单远小于此；超限属配置错误，一律截断。
    pub const NET_EXCLUSION_MAX_ENTRIES: usize = 256;
    /// 连接实例排除窗口上限（秒）：排除必须是有限时间窗，不允许永久放行。
    pub const NET_EXCLUSION_MAX_WINDOW_SECS: u64 = 86_400;
    /// 引擎跟踪的"连接关闭"（五元组 -> 最近关闭时间）条目上限，
    /// 用于防止五元组复用的新连接被旧排除误伤；超出淘汰最旧记录。
    pub const NET_CLOSED_CONN_TRACK_MAX: usize = 1024;
}
