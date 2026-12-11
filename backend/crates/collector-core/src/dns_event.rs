//! 原始 DNS 查询事件模型（平台无关，阶段 3 / M3-B）。
//!
//! 这一层只描述"从 ETW 采集到的原始事实"：查询名（原样）、查询类型、状态码、应答地址串、
//! 事件时间与阶段。**不做任何补全或推断**：应答地址缺失即缺失，不以占位地址（`127.0.0.1`、
//! `0.0.0.0`）冒充；查询名不做小写化、不做 IDN 转码、不去掉末尾点。
//!
//! 实测依据（本机 `Microsoft-Windows-DNS-Client`，见
//! `docs/phase3/m3/provider-probe-evidence.md` §4.5/§4.6/§4.8）：
//!
//! | 事件 ID | 语义（实测） | 关键属性 |
//! | --- | --- | --- |
//! | 3006 | 客户端查询开始 | `QueryName`、`QueryType` |
//! | 3008 | 客户端查询结束 | `QueryName`、`QueryType`、`QueryStatus`、`QueryResults` |
//! | 3016 | DNS 客户端服务发出查询 | `QueryName`、`QueryType`、`ClientPID` |
//! | 3018 | DNS 客户端服务收到响应 | `QueryName`、`QueryType`、`Status`、`QueryResults`、`ClientPID` |
//!
//! 3009/1001 在本窗口出现，但其字段（`QueryBlob`、`Address` 等）与"一次查询"不对应，
//! 语义未经证实，本模块**不消费**，也不据此推测查询结果。

use chrono::{DateTime, Datelike, Utc};

/// DNS 事件缺失字段的稳定标识。写入 `DnsPayload.completeness`（只允许小写与 `_`）。
pub mod dns_fields {
    /// 查询名缺失（事件不可用）。
    pub const QUERY_NAME: &str = "query_name";
    /// 查询类型缺失。
    pub const QUERY_TYPE: &str = "query_type";
    /// 状态码缺失（`QueryStatus` / `Status` 两个属性名都取不到）。
    pub const RESPONSE_CODE: &str = "response_code";
    /// 应答地址缺失或为空。**不得用占位地址替代**。
    pub const ANSWER_IPS: &str = "answer_ips";
    /// 查询耗时缺失（结束事件未配对到开始事件）。
    pub const DURATION: &str = "duration_ms";
    /// 真正发起查询的进程 PID 缺失（服务侧事件无 `ClientPID`）。
    pub const CLIENT_PID: &str = "client_pid";
    /// 进程实例关联缺失或不可信。
    pub const PROCESS_INSTANCE: &str = "process_instance";
}

/// 采集器为 DNS 事件标注的固定来源。写入 `UnifiedEvent.source`。
pub const ETW_DNS_SOURCE: &str = "etw.dns_client";
/// 提供程序名称，用于诊断与审计（不写入事件字段名，只写入采集器元数据）。
pub const ETW_DNS_PROVIDER: &str = "Microsoft-Windows-DNS-Client";

/// 客户端查询开始。
pub const EVENT_DNS_QUERY_START: u16 = 3006;
/// 客户端查询结束。
pub const EVENT_DNS_QUERY_COMPLETE: u16 = 3008;
/// DNS 客户端服务发出查询。
pub const EVENT_DNS_NETWORK_QUERY_START: u16 = 3016;
/// DNS 客户端服务收到响应。
pub const EVENT_DNS_NETWORK_QUERY_COMPLETE: u16 = 3018;

/// DNS RCODE 名称不存在（NXDOMAIN）。实测未直接捕获该码，取自 DNS RCODE 段约定：
/// 9001..=9005 为 RCODE，其中 9003 是 NXDOMAIN。
pub const DNS_ERROR_RCODE_NAME_ERROR: u32 = 9003;

/// 查询成功但无记录（Windows `DNS_INFO_NO_RECORDS`）。
///
/// 与 NXDOMAIN 的区别见任务书要求：`no_records` 表示"域名存在/查询完成但没有该类型的记录"，
/// `failure` 表示"查询过程失败"。两者都不能与 `timeout` 混为一谈。
/// 该码本机未在探测窗口内捕获（探测只覆盖 `localhost` 的 NXDOMAIN 路径），按 Windows
/// 公开错误码约定映射，未做实测确认。
pub const DNS_INFO_NO_RECORDS: u32 = 9501;

/// 查询超时（Windows `ERROR_TIMEOUT`）。由客户端返回超时状态时使用；
/// 与"配对超时"（事件缺失导致的 `QueryState::Timeout`）区分来源，但语义一致。
pub const ERROR_TIMEOUT: u32 = 1460;

/// 查询阶段。配对只在分发任务内进行，回调线程不做跨事件状态机。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QueryPhase {
    /// 查询开始（3006 / 3016）。
    Start,
    /// 查询结束（3008 / 3018）。
    Complete,
}

impl QueryPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Complete => "complete",
        }
    }

    pub fn is_start(self) -> bool {
        matches!(self, Self::Start)
    }
}

/// 服务侧事件（由 `svchost.exe` 写出，PID 必须取自 `ClientPID`）。
pub fn is_service_side(event_id: u16) -> bool {
    matches!(
        event_id,
        EVENT_DNS_NETWORK_QUERY_START | EVENT_DNS_NETWORK_QUERY_COMPLETE
    )
}

/// 查询结果四态。**不可混为一谈**：
///
/// - `Success`：有应答地址；
/// - `NoRecords`：NXDOMAIN 或应答地址为空（查询完成但没有记录）；
/// - `Failure`：查询失败（非零状态且非 NXDOMAIN）；
/// - `Timeout`：开始后配对超时，结果未知——"查询发生了"本身是事实，必须保留。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QueryState {
    Success,
    NoRecords,
    Failure,
    Timeout,
}

impl QueryState {
    /// 稳定文本口径。写入 `DnsPayload.query_status`，与查询筛选参数一致。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::NoRecords => "no_records",
            Self::Failure => "failure",
            Self::Timeout => "timeout",
        }
    }

    /// 由状态码与应答地址判定终态（不含 `Timeout`：超时由配对超时显式给出）。
    ///
    /// 判定顺序固定：**状态码优先**（状态码是提供程序的权威结论），状态码缺失时才按
    /// 应答地址是否为空区分。状态码非零且非 NXDOMAIN 一律 `Failure`，即使地址为空。
    pub fn from_status(status_code: Option<u32>, results: &[String]) -> Self {
        match status_code {
            Some(0) if !results.is_empty() => Self::Success,
            Some(0) => Self::NoRecords,
            Some(code) if is_nxdomain(code) => Self::NoRecords,
            Some(DNS_INFO_NO_RECORDS) => Self::NoRecords,
            Some(ERROR_TIMEOUT) => Self::Timeout,
            Some(_) => Self::Failure,
            None if !results.is_empty() => Self::Success,
            None => Self::NoRecords,
        }
    }
}

/// 状态码是否为"无记录"一类（NXDOMAIN 或查询完成但无该类型记录）。
pub fn is_nxdomain(status_code: u32) -> bool {
    status_code == DNS_ERROR_RCODE_NAME_ERROR || status_code == DNS_INFO_NO_RECORDS
}

/// 查询类型的稳定文本。已知类型用大写助记符（与查询接口的枚举口径一致），
/// 未知类型用十进制数字，绝不猜测助记符。
pub fn query_type_name(value: u16) -> String {
    let name = match value {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        35 => "NAPTR",
        65 => "HTTPS",
        255 => "ANY",
        other => return other.to_string(),
    };
    name.to_string()
}

/// 从 ETW 解码得到的原始 DNS 事件（一次查询的开始或结束）。
#[derive(Debug, Clone)]
pub struct RawDnsEvent {
    /// 提供程序事件 ID（3006 / 3008 / 3016 / 3018）。
    pub event_id: u16,
    /// 提供程序事件版本（实测 3006/3008 为 0，3016/3018 为 2）。
    pub event_version: u8,
    /// 真正发起查询的进程 PID（客户端事件取事件头，服务侧事件取 `ClientPID`）。
    pub pid: u32,
    /// 查询名。**保留原始值**：大小写、末尾点、非 ASCII 一律原样。
    pub query_name: String,
    /// 查询类型（DNS TYPE 数值，1=A、28=AAAA）。
    pub query_type: u16,
    /// 状态码。仅结束事件有；`QueryStatus`（3008）与 `Status`（3018）两个名字都尝试。
    pub status_code: Option<u32>,
    /// 应答地址串切分后的原值（`;` 分隔，已去掉空项）。可能为空。
    pub results: Vec<String>,
    /// 事件记录时间（UTC，微秒精度）。
    pub timestamp: DateTime<Utc>,
    /// 该事件属于查询开始还是结束。
    pub phase: QueryPhase,
    /// 解码期即可判定的字段缺失标记。
    pub missing: Vec<&'static str>,
}

impl RawDnsEvent {
    /// 截断到微秒，保证与 `DATETIME(6)` 和查询接口的时间校验一致。
    pub fn truncate_to_micros(time: DateTime<Utc>) -> DateTime<Utc> {
        let nanos = time.timestamp_subsec_nanos() / 1_000 * 1_000;
        DateTime::from_timestamp(time.timestamp(), nanos).unwrap_or(time)
    }

    pub fn event_time(&self) -> DateTime<Utc> {
        Self::truncate_to_micros(self.timestamp)
    }

    /// 配对用的归一化副本（**仅内部使用，不入库**）。
    ///
    /// 只做"是否同一查询"的判等：小写化、去掉末尾点与首尾空白。原始查询名仍以
    /// `query_name` 原样入库。
    pub fn normalized_query_name(&self) -> String {
        normalize_query_name(&self.query_name)
    }

    /// 该事件的终态判定（仅对结束事件有意义）。
    pub fn state(&self) -> QueryState {
        QueryState::from_status(self.status_code, &self.results)
    }

    /// 校验事件可用性。返回 `Err` 表示事件无法安全标准化，调用方必须记录并丢弃。
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.query_name.trim().is_empty() {
            return Err("query_name is empty");
        }
        if self.query_name.len() > 255 {
            return Err("query_name is longer than the dns name limit");
        }
        if self.pid == 0 || self.pid == u32::MAX {
            return Err("pid is not a real process");
        }
        if !(1000..=9999).contains(&self.timestamp.year()) {
            return Err("timestamp is out of the supported range");
        }
        Ok(())
    }

    /// 记录缺失字段（去重）。
    pub fn mark_missing(&mut self, field: &'static str) {
        if !self.missing.contains(&field) {
            self.missing.push(field);
        }
    }
}

/// 归一化查询名：仅用于配对判等，**不得写入事件载荷**。
pub fn normalize_query_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_lowercase()
}

/// 日志脱敏：只保留前 3 个字符与总长度。
///
/// 查询名是敏感元数据：日志中不得出现完整域名（`www.example.com` 会暴露用户访问意图）。
/// 入库仍保留原值（数据不出本机）。长度不足 3 个字符时连前缀也不给。
pub fn redact_query_name(name: &str) -> String {
    let total = name.chars().count();
    if total <= 3 {
        return format!("***len={total}");
    }
    let prefix: String = name.chars().take(3).collect();
    format!("{prefix}***len={total}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn raw(phase: QueryPhase) -> RawDnsEvent {
        RawDnsEvent {
            event_id: match phase {
                QueryPhase::Start => EVENT_DNS_QUERY_START,
                QueryPhase::Complete => EVENT_DNS_QUERY_COMPLETE,
            },
            event_version: 0,
            pid: 4242,
            query_name: "WWW.Example.COM.".to_string(),
            query_type: 1,
            status_code: Some(0),
            results: vec!["203.0.113.9".to_string()],
            timestamp: RawDnsEvent::truncate_to_micros(
                Utc.with_ymd_and_hms(2026, 12, 11, 10, 0, 0).unwrap(),
            ),
            phase,
            missing: Vec::new(),
        }
    }

    #[test]
    fn query_names_are_preserved_verbatim_and_normalized_only_for_pairing() {
        let event = raw(QueryPhase::Start);
        assert_eq!(event.query_name, "WWW.Example.COM.", "原始查询名必须原样保留");
        assert_eq!(event.normalized_query_name(), "www.example.com");
        // 归一化不影响原始值。
        assert_eq!(event.query_name, "WWW.Example.COM.");
    }

    #[test]
    fn redaction_never_leaks_the_full_name() {
        assert_eq!(redact_query_name("www.example.com"), "www***len=15");
        assert_eq!(redact_query_name("localhost"), "loc***len=9");
        assert_eq!(redact_query_name("ab"), "***len=2");
        assert_eq!(redact_query_name(""), "***len=0");
        assert_eq!(redact_query_name("例子.测试"), "例子.***len=5");
        assert!(!redact_query_name("www.example.com").contains("example"));
    }

    #[test]
    fn four_states_are_distinguishable() {
        // 有地址 → 成功。
        assert_eq!(
            QueryState::from_status(Some(0), &["203.0.113.9".to_string()]),
            QueryState::Success
        );
        // 状态 0 但无地址 → 无记录。
        assert_eq!(QueryState::from_status(Some(0), &[]), QueryState::NoRecords);
        // NXDOMAIN → 无记录（不是失败）。
        assert_eq!(
            QueryState::from_status(Some(DNS_ERROR_RCODE_NAME_ERROR), &[]),
            QueryState::NoRecords
        );
        // 其它非零状态 → 失败，即使地址为空。
        assert_eq!(QueryState::from_status(Some(9701), &[]), QueryState::Failure);
        assert_eq!(
            QueryState::from_status(Some(9701), &["203.0.113.9".to_string()]),
            QueryState::Failure
        );
        // 状态缺失：按地址是否为空区分，绝不假装成功。
        assert_eq!(QueryState::from_status(None, &[]), QueryState::NoRecords);
        assert_eq!(
            QueryState::from_status(None, &["203.0.113.9".to_string()]),
            QueryState::Success
        );
        // 超时是独立的第四态。
        assert_eq!(QueryState::Timeout.as_str(), "timeout");
        assert_ne!(QueryState::Timeout, QueryState::NoRecords);
    }

    #[test]
    fn state_tokens_match_the_query_filter_vocabulary() {
        assert_eq!(QueryState::Success.as_str(), "success");
        assert_eq!(QueryState::NoRecords.as_str(), "no_records");
        assert_eq!(QueryState::Failure.as_str(), "failure");
        assert_eq!(QueryState::Timeout.as_str(), "timeout");
    }

    #[test]
    fn known_query_types_use_uppercase_mnemonics_and_unknown_stay_numeric() {
        assert_eq!(query_type_name(1), "A");
        assert_eq!(query_type_name(28), "AAAA");
        assert_eq!(query_type_name(5), "CNAME");
        assert_eq!(query_type_name(255), "ANY");
        // 未实测过的类型不猜助记符。
        assert_eq!(query_type_name(4242), "4242");
    }

    #[test]
    fn validation_rejects_unusable_events() {
        let mut event = raw(QueryPhase::Start);
        event.pid = 0;
        assert!(event.validate().is_err());
        event.pid = u32::MAX;
        assert!(event.validate().is_err());
        event.pid = 4;
        event.query_name = "   ".to_string();
        assert!(event.validate().is_err());
        event.query_name = "a".repeat(256);
        assert!(event.validate().is_err());
        event.query_name = "localhost".to_string();
        event.timestamp = DateTime::from_timestamp(-40_000_000_000, 0).unwrap();
        assert!(event.validate().is_err());
    }

    #[test]
    fn missing_markers_are_deduplicated() {
        let mut event = raw(QueryPhase::Complete);
        event.mark_missing(dns_fields::ANSWER_IPS);
        event.mark_missing(dns_fields::ANSWER_IPS);
        assert_eq!(event.missing, vec![dns_fields::ANSWER_IPS]);
    }

    #[test]
    fn micros_truncation_matches_database_precision() {
        let time = DateTime::from_timestamp(1_700_000_000, 123_456_789).unwrap();
        let truncated = RawDnsEvent::truncate_to_micros(time);
        assert_eq!(truncated.timestamp_subsec_nanos(), 123_456_000);
        assert_eq!(truncated.timestamp(), time.timestamp());
    }
}
