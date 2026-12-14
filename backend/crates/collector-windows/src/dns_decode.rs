//! `Microsoft-Windows-DNS-Client` 事件解码（阶段 3 / M3-B）。
//!
//! 只做三件事：按事件 ID 判定查询阶段、用 TDH **按属性名**取值、把结果投递到 DNS 桥接队列。
//! 任何字段取不到都只记缺失标记，不补全、不伪造应答地址。
//!
//! 实测事实（本机，见 `docs/phase3/m3/provider-probe-evidence.md` §4.5/§4.6/§4.8）：
//! - 3006/3008 为客户端查询开始/结束，属性 `QueryName`、`QueryType`、`QueryStatus`、`QueryResults`；
//! - 3016/3018 为 DNS 客户端服务侧发出/响应，状态属性名为 `Status`，PID 取 `ClientPID`；
//! - `QueryType` 本机实测为 `T8`（UINT32），不是 UINT16；取值统一走 `first_u32`，两种宽度都能读；
//! - `QueryResults` 是分号分隔的字符串，可能为空（如失败路径）。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use tracing::{error, info};
use aegirn_collector_core::dns_event::{
    is_service_side, EVENT_DNS_NETWORK_QUERY_COMPLETE, EVENT_DNS_NETWORK_QUERY_START,
    EVENT_DNS_QUERY_COMPLETE, EVENT_DNS_QUERY_START,
};
use aegirn_collector_core::{dns_fields, BridgeOffer, DnsCollectorMetrics, QueryPhase, RawDnsEvent};

use windows_sys::core::GUID;
use windows_sys::Win32::System::Diagnostics::Etw::EVENT_RECORD;

use crate::etw::RecordSink;
use crate::{tdh, time};

/// `Microsoft-Windows-DNS-Client` 提供程序 GUID。
pub(crate) const DNS_CLIENT_PROVIDER: u128 = 0x1c95_126e_7eea_49a9_a3fe_a378_b03d_db4d;

/// 订阅掩码。**必须包含高位 `0x8000000000000000`**。
///
/// 实测：`0x100` 收到 **0** 条事件（"接上了但永远没数据"的陷阱）；
/// `0x8000000000000000` 在 3.5 秒窗口收到 10 条（3006×4、3008×4、1001×2）。
pub(crate) const DNS_KEYWORDS: u64 = 0x8000_0000_0000_0000;

/// 状态属性的候选名。3008 用 `QueryStatus`，3018 用 `Status`，两者都必须尝试。
const STATUS_CANDIDATES: &[&str] = &["QueryStatus", "Status"];

/// 事件 ID → 查询阶段。未列出的 ID（3009、1001 等）语义未证实，一律忽略。
pub(crate) fn classify(event_id: u16) -> Option<QueryPhase> {
    match event_id {
        EVENT_DNS_QUERY_START | EVENT_DNS_NETWORK_QUERY_START => Some(QueryPhase::Start),
        EVENT_DNS_QUERY_COMPLETE | EVENT_DNS_NETWORK_QUERY_COMPLETE => Some(QueryPhase::Complete),
        _ => None,
    }
}

/// `QueryResults` 串 → 地址列表。分号分隔，去空白、去空项；顺序与提供程序一致。
fn parse_results(text: &str) -> Vec<String> {
    text.split(';')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(|item| item.to_string())
        .collect()
}

/// 属性取值的最小抽象：生产实现走 TDH，测试实现用固定表（同一候选名语义）。
trait FieldSource {
    fn u32(&self, candidates: &[&str]) -> Option<u32>;
    fn string(&self, candidates: &[&str]) -> Option<String>;
}

/// TDH 实现：所有调用都基于已解析的属性表，按属性名取值。
struct SchemaSource<'a> {
    schema: &'a tdh::EventSchema,
    record: *const EVENT_RECORD,
}

impl FieldSource for SchemaSource<'_> {
    fn u32(&self, candidates: &[&str]) -> Option<u32> {
        unsafe { self.schema.first_u32(self.record, candidates) }
    }

    fn string(&self, candidates: &[&str]) -> Option<String> {
        unsafe { self.schema.first_string(self.record, candidates) }
    }
}

/// 解码失败的稳定原因（决定计入哪个计数）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecodeError {
    /// 查询名缺失：没有配对键，事件不可用。
    MissingQueryName,
    /// PID 无效（0 / 保留值）。
    BadPid,
    /// 事件 ID 不属于本模块消费的两个阶段。
    UnsupportedEvent,
}

/// 纯解码：从字段源 + 事件头信息构造原始 DNS 事件。可在单元测试中完整覆盖。
fn build_event(
    event_id: u16,
    event_version: u8,
    header_pid: u32,
    recorded_at: DateTime<Utc>,
    source: &impl FieldSource,
) -> Result<RawDnsEvent, DecodeError> {
    let Some(phase) = classify(event_id) else {
        return Err(DecodeError::UnsupportedEvent);
    };
    let Some(query_name) = source.string(&["QueryName"]) else {
        return Err(DecodeError::MissingQueryName);
    };

    let mut missing: Vec<&'static str> = Vec::new();

    // 服务侧事件由 svchost 写出，真实调用者在 ClientPID；缺失时如实标记，不冒充 svchost。
    let client_pid = source.u32(&["ClientPID"]);
    let pid = match (client_pid, is_service_side(event_id)) {
        (Some(pid), _) => pid,
        (None, true) => {
            missing.push(dns_fields::CLIENT_PID);
            header_pid
        }
        (None, false) => header_pid,
    };
    if pid == 0 {
        return Err(DecodeError::BadPid);
    }

    let query_type = match source.u32(&["QueryType"]) {
        Some(value) => u16::try_from(value).unwrap_or(0),
        None => 0,
    };
    if query_type == 0 {
        missing.push(dns_fields::QUERY_TYPE);
    }

    let (status_code, results) = if phase.is_start() {
        // 开始事件不携带状态与结果。
        (None, Vec::new())
    } else {
        let status = source.u32(STATUS_CANDIDATES);
        if status.is_none() {
            missing.push(dns_fields::RESPONSE_CODE);
        }
        let results = source
            .string(&["QueryResults"])
            .map(|text| parse_results(&text))
            .unwrap_or_default();
        if results.is_empty() {
            missing.push(dns_fields::ANSWER_IPS);
        }
        (status, results)
    };

    Ok(RawDnsEvent {
        event_id,
        event_version,
        pid,
        query_name,
        query_type,
        status_code,
        results,
        timestamp: RawDnsEvent::truncate_to_micros(recorded_at),
        phase,
        missing,
    })
}

/// DNS 事件回调上下文。由会话持有 `Arc`，回调通过 `EVENT_RECORD.UserContext` 取回。
pub struct DnsCallbackContext {
    pub metrics: Arc<DnsCollectorMetrics>,
    pub bridge: aegirn_collector_core::bridge::Bridge<RawDnsEvent>,
    /// 已记录过属性表的事件 ID 位掩码（诊断每个事件 ID 一次，避免刷日志）。
    schema_seen: AtomicU64,
}

impl DnsCallbackContext {
    pub fn new(
        metrics: Arc<DnsCollectorMetrics>,
        bridge: aegirn_collector_core::bridge::Bridge<RawDnsEvent>,
    ) -> Self {
        Self {
            metrics,
            bridge,
            schema_seen: AtomicU64::new(0),
        }
    }
}

impl RecordSink for DnsCallbackContext {
    fn on_event(&self, record: &EVENT_RECORD) {
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            decode_record(record, self);
        }))
        .is_err()
        {
            // 单个异常事件只丢弃自己，绝不让 panic 越过 FFI 边界。
            error!("ETW dns decode panicked; event dropped");
            DnsCollectorMetrics::inc(&self.metrics.malformed);
        }
    }

    fn on_events_lost(&self, lost: u32) {
        self.metrics.observe_events_lost(lost);
    }
}

fn guid_matches(left: &GUID, right: &GUID) -> bool {
    left.data1 == right.data1
        && left.data2 == right.data2
        && left.data3 == right.data3
        && left.data4 == right.data4
}

/// 解码单条事件并投递到桥接队列。失败只计数，不中断采集。
unsafe fn decode_record(record: &EVENT_RECORD, context: &DnsCallbackContext) {
    let provider = GUID::from_u128(DNS_CLIENT_PROVIDER);
    if !guid_matches(&record.EventHeader.ProviderId, &provider) {
        return;
    }
    let descriptor = record.EventHeader.EventDescriptor;
    let event_id = descriptor.Id;
    if classify(event_id).is_none() {
        return;
    }
    let Some(recorded_at) = time::filetime_to_utc(record.EventHeader.TimeStamp as u64)
        .map(RawDnsEvent::truncate_to_micros)
    else {
        DnsCollectorMetrics::inc(&context.metrics.malformed);
        return;
    };
    let Some(schema) = tdh::EventSchema::resolve(record) else {
        // 属性表不可用：无法按名字取值，如实计入 schema_miss，不猜偏移。
        DnsCollectorMetrics::inc(&context.metrics.schema_miss);
        return;
    };

    let bit = 1u64 << event_id.min(63);
    if context.schema_seen.fetch_or(bit, Ordering::Relaxed) & bit == 0 {
        info!(
            event_id,
            version = descriptor.Version,
            properties = ?schema.property_descriptors(),
            "ETW dns event schema"
        );
    }

    let source = SchemaSource {
        schema: &schema,
        record,
    };
    let event = match build_event(
        event_id,
        descriptor.Version,
        record.EventHeader.ProcessId,
        recorded_at,
        &source,
    ) {
        Ok(event) => event,
        Err(_) => {
            DnsCollectorMetrics::inc(&context.metrics.malformed);
            return;
        }
    };

    match context.bridge.try_offer(event) {
        BridgeOffer::Accepted => DnsCollectorMetrics::inc(&context.metrics.decoded),
        BridgeOffer::DroppedFull => DnsCollectorMetrics::inc(&context.metrics.bridge_dropped),
        // 停止过程中关闭：不计入丢失，属于预期行为。
        BridgeOffer::Closed => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    /// 固定字段源：模拟 TDH 的"按候选名依次尝试"语义。
    struct FakeSource {
        numbers: Vec<(&'static str, u32)>,
        strings: Vec<(&'static str, String)>,
    }

    impl FakeSource {
        fn new() -> Self {
            Self {
                numbers: Vec::new(),
                strings: Vec::new(),
            }
        }

        fn with_u32(mut self, name: &'static str, value: u32) -> Self {
            self.numbers.push((name, value));
            self
        }

        fn with_str(mut self, name: &'static str, value: &str) -> Self {
            self.strings.push((name, value.to_string()));
            self
        }
    }

    impl FieldSource for FakeSource {
        fn u32(&self, candidates: &[&str]) -> Option<u32> {
            candidates.iter().find_map(|candidate| {
                self.numbers
                    .iter()
                    .find(|(name, _)| name == candidate)
                    .map(|(_, value)| *value)
            })
        }

        fn string(&self, candidates: &[&str]) -> Option<String> {
            candidates.iter().find_map(|candidate| {
                self.strings
                    .iter()
                    .find(|(name, _)| name == candidate)
                    .map(|(_, value)| value.clone())
            })
        }
    }

    fn at() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 11, 10, 0, 0).unwrap()
    }

    fn complete_source() -> FakeSource {
        FakeSource::new()
            .with_str("QueryName", "WWW.Example.COM.")
            .with_u32("QueryType", 28)
            .with_u32("QueryStatus", 0)
            .with_str("QueryResults", "111.31.3.49;111.31.2.250;")
    }

    #[test]
    fn real_event_ids_map_to_the_two_phases() {
        assert_eq!(classify(3006), Some(QueryPhase::Start));
        assert_eq!(classify(3008), Some(QueryPhase::Complete));
        assert_eq!(classify(3016), Some(QueryPhase::Start));
        assert_eq!(classify(3018), Some(QueryPhase::Complete));
        // 3009/1001 语义未证实，不得解释成查询结果。
        for id in [3009, 1001, 3005, 3007, 0, 999] {
            assert_eq!(classify(id), None, "event {id} must be ignored");
        }
    }

    #[test]
    fn query_status_and_status_are_both_readable() {
        // 3008：只有 QueryStatus。
        let source = FakeSource::new().with_u32("QueryStatus", 0);
        assert_eq!(source.u32(STATUS_CANDIDATES), Some(0));
        // 3018：只有 Status（实测 9701 为失败路径）。
        let source = FakeSource::new().with_u32("Status", 9_701);
        assert_eq!(source.u32(STATUS_CANDIDATES), Some(9_701));
        // 两个都在时以 QueryStatus 为准。
        let source = FakeSource::new()
            .with_u32("QueryStatus", 0)
            .with_u32("Status", 9_701);
        assert_eq!(source.u32(STATUS_CANDIDATES), Some(0));
        assert!(STATUS_CANDIDATES.contains(&"QueryStatus"));
        assert!(STATUS_CANDIDATES.contains(&"Status"));
    }

    #[test]
    fn client_complete_event_keeps_the_raw_name_and_answers() {
        let source = complete_source();
        let event = build_event(3008, 0, 42, at(), &source).unwrap();
        assert_eq!(event.phase, QueryPhase::Complete);
        assert_eq!(event.pid, 42, "客户端事件的 PID 取事件头");
        assert_eq!(event.query_name, "WWW.Example.COM.");
        assert_eq!(event.query_type, 28);
        assert_eq!(event.status_code, Some(0));
        assert_eq!(
            event.results,
            vec!["111.31.3.49".to_string(), "111.31.2.250".to_string()]
        );
        assert!(event.missing.is_empty(), "字段齐全时不得声称缺失");
        assert_eq!(event.state().as_str(), "success");
    }

    #[test]
    fn service_side_event_uses_client_pid() {
        let source = FakeSource::new()
            .with_str("QueryName", "www.workbuddy.cn")
            .with_u32("QueryType", 28)
            .with_u32("Status", 0)
            .with_str("QueryResults", "111.31.3.49;")
            .with_u32("ClientPID", 8564);
        // 事件头 PID 是 svchost（3140），真实调用者必须是 ClientPID。
        let event = build_event(3018, 2, 3140, at(), &source).unwrap();
        assert_eq!(event.pid, 8564);
        assert_eq!(event.event_version, 2);
        assert_eq!(event.results, vec!["111.31.3.49".to_string()]);
    }

    #[test]
    fn service_side_event_without_client_pid_is_marked_not_faked() {
        let source = FakeSource::new()
            .with_str("QueryName", "www.workbuddy.cn")
            .with_u32("QueryType", 1)
            .with_u32("Status", 0);
        let event = build_event(3016, 2, 3140, at(), &source).unwrap();
        assert_eq!(event.pid, 3140);
        assert!(event.missing.contains(&"client_pid"));
        // 开始事件不携带结果，缺失标记由标准化阶段按"结束事件是否有地址"统一给出。
        assert!(event.results.is_empty());
        assert_eq!(event.phase, QueryPhase::Start);
    }

    #[test]
    fn empty_query_results_yield_no_answers_and_a_missing_marker() {
        let source = FakeSource::new()
            .with_str("QueryName", "localhost")
            .with_u32("QueryType", 1)
            .with_u32("Status", 9_701)
            .with_str("QueryResults", "");
        let event = build_event(3018, 2, 32748, at(), &source).unwrap();
        assert!(event.results.is_empty(), "空结果不得填充任何地址");
        assert!(event.missing.contains(&"answer_ips"));
        assert_eq!(event.status_code, Some(9_701));
        assert_eq!(event.state().as_str(), "failure");
    }

    #[test]
    fn missing_results_property_is_marked_not_invented() {
        let source = FakeSource::new()
            .with_str("QueryName", "localhost")
            .with_u32("QueryType", 1)
            .with_u32("QueryStatus", 9_003);
        let event = build_event(3008, 0, 32748, at(), &source).unwrap();
        assert!(event.results.is_empty());
        assert!(event.missing.contains(&"answer_ips"));
        // NXDOMAIN 是"无记录"，不是失败。
        assert_eq!(event.state().as_str(), "no_records");
    }

    #[test]
    fn start_event_never_claims_status_or_results() {
        let source = FakeSource::new()
            .with_str("QueryName", "localhost")
            .with_u32("QueryType", 1);
        let event = build_event(3006, 0, 32748, at(), &source).unwrap();
        assert_eq!(event.phase, QueryPhase::Start);
        assert!(event.status_code.is_none());
        assert!(event.results.is_empty());
    }

    #[test]
    fn missing_query_name_is_rejected() {
        let source = FakeSource::new().with_u32("QueryType", 1);
        assert_eq!(
            build_event(3006, 0, 32748, at(), &source).unwrap_err(),
            DecodeError::MissingQueryName
        );
    }

    #[test]
    fn zero_pid_is_rejected() {
        let source = FakeSource::new()
            .with_str("QueryName", "localhost")
            .with_u32("QueryType", 1);
        assert_eq!(
            build_event(3006, 0, 0, at(), &source).unwrap_err(),
            DecodeError::BadPid
        );
    }

    #[test]
    fn results_are_split_on_semicolons_and_trimmed() {
        assert_eq!(parse_results("127.0.0.1;"), vec!["127.0.0.1".to_string()]);
        assert_eq!(
            parse_results("111.31.3.49;111.31.2.250;"),
            vec!["111.31.3.49".to_string(), "111.31.2.250".to_string()]
        );
        assert!(parse_results("").is_empty());
        assert!(parse_results(" ; ;").is_empty());
        assert_eq!(
            parse_results(" 2001:db8::1 ; 2001:db8::2"),
            vec!["2001:db8::1".to_string(), "2001:db8::2".to_string()]
        );
    }

    #[test]
    fn subscription_mask_must_include_the_high_bit() {
        // 回归保护：写成 0x100 会静默收不到任何事件。
        assert_eq!(DNS_KEYWORDS & 0x8000_0000_0000_0000, 0x8000_0000_0000_0000);
        assert_ne!(DNS_KEYWORDS & 0x100, 0x100);
        assert_ne!(DNS_CLIENT_PROVIDER, 0);
    }
}
