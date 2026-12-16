//! `Microsoft-Windows-Kernel-Network` 元数据解码（阶段 3 / M3-A）。
//! 按 TDH 属性名取值，不读负载；未知/缺失字段显式标记。

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tracing::{error, info};
use aegirn_collector_core::{
    network_fields, BridgeOffer, NetworkCollectorMetrics, NetworkDirection, NetworkProtocol,
    RawNetworkEvent,
};
use windows_sys::core::GUID;
use windows_sys::Win32::System::Diagnostics::Etw::EVENT_RECORD;

use crate::constants::KERNEL_NETWORK_PROVIDER;
use crate::etw::RecordSink;
use crate::{tdh, time};

pub struct NetworkCallbackContext {
    pub metrics: Arc<NetworkCollectorMetrics>,
    pub bridge: aegirn_collector_core::bridge::Bridge<RawNetworkEvent>,
    pub include_send_recv: bool,
    schema_seen: AtomicU64,
}

impl NetworkCallbackContext {
    pub fn new(
        metrics: Arc<NetworkCollectorMetrics>,
        bridge: aegirn_collector_core::bridge::Bridge<RawNetworkEvent>,
        include_send_recv: bool,
    ) -> Self {
        Self {
            metrics,
            bridge,
            include_send_recv,
            schema_seen: AtomicU64::new(0),
        }
    }
}

/// 高频数据传输事件（SEND=10、RECV=11）。
///
/// **不能按方向判定**：`CONNECT(12)`/`ACCEPT(15)` 的方向同样是 Outbound/Inbound，
/// 按方向抑制会把连接建立一并丢弃（实测默认配置下 connect 事件为 0 条、
/// `send_recv_skipped` 6.6 万）。抑制必须按事件 ID。
pub(crate) fn is_data_transfer(event_id: u16) -> bool {
    matches!(event_id, 10 | 11)
}

pub(crate) fn is_suppressed(event_id: u16, include_send_recv: bool) -> bool {
    is_data_transfer(event_id) && !include_send_recv
}

/// task 优先，事件 ID 兜底；不支持的 ID 返回 None。
pub(crate) fn classify(
    event_id: u16,
    opcode: u8,
    task: u16,
) -> Option<(NetworkProtocol, NetworkDirection)> {
    let direction = match opcode {
        10 => NetworkDirection::Outbound,
        11 => NetworkDirection::Inbound,
        12 => NetworkDirection::Outbound,
        15 | 18 => NetworkDirection::Inbound,
        13 => NetworkDirection::Other,
        42 => NetworkDirection::DatagramSend,
        43 => NetworkDirection::DatagramRecv,
        _ => match event_id {
            10 | 12 => NetworkDirection::Outbound,
            11 => NetworkDirection::Inbound,
            15 | 18 => NetworkDirection::Inbound,
            13 => NetworkDirection::Other,
            42 => NetworkDirection::DatagramSend,
            43 => NetworkDirection::DatagramRecv,
            _ => return None,
        },
    };
    let protocol = if task == 11 {
        NetworkProtocol::Udp
    } else if task == 10 {
        NetworkProtocol::Tcp
    } else {
        match event_id {
            42 | 43 => NetworkProtocol::Udp,
            10 | 11 | 12 | 13 | 15 | 18 => NetworkProtocol::Tcp,
            _ => NetworkProtocol::Unknown,
        }
    };
    Some((protocol, direction))
}

impl RecordSink for NetworkCallbackContext {
    fn on_event(&self, record: &EVENT_RECORD) {
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            decode_record(record, self);
        }))
        .is_err()
        {
            error!("ETW network decode panicked; event dropped");
            NetworkCollectorMetrics::inc(&self.metrics.malformed);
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

unsafe fn decode_record(record: &EVENT_RECORD, context: &NetworkCallbackContext) {
    let provider = GUID::from_u128(KERNEL_NETWORK_PROVIDER);
    if !guid_matches(&record.EventHeader.ProviderId, &provider) {
        return;
    }
    let descriptor = record.EventHeader.EventDescriptor;
    let event_id = descriptor.Id;
    let Some((protocol, direction)) = classify(event_id, descriptor.Opcode, descriptor.Task as u16)
    else {
        return;
    };
    if is_suppressed(event_id, context.include_send_recv) {
        NetworkCollectorMetrics::inc(&context.metrics.send_recv_skipped);
        return;
    }
    let Some(schema) = tdh::EventSchema::resolve(record) else {
        NetworkCollectorMetrics::inc(&context.metrics.schema_miss);
        return;
    };
    let bit = 1u64 << event_id.min(63);
    if context.schema_seen.fetch_or(bit, Ordering::Relaxed) & bit == 0 {
        info!(event_id, version = descriptor.Version, properties = ?schema.property_descriptors(), "ETW network event schema");
    }
    let pid = schema
        .first_u32(record, &["PID"])
        .unwrap_or(record.EventHeader.ProcessId);
    if pid == 0 {
        NetworkCollectorMetrics::inc(&context.metrics.malformed);
        return;
    }
    let Some(timestamp) = time::filetime_to_utc(record.EventHeader.TimeStamp as u64) else {
        NetworkCollectorMetrics::inc(&context.metrics.malformed);
        return;
    };

    // 只有实测的 IPv4 属性可以解码。IPv6 事件不猜属性名，地址保持缺失。
    // 字节序：`saddr`/`daddr`/`sport`/`dport` 在网络序中存放，TDH 按小端读出，
    // 因此必须还原字节序，否则 `127.0.0.1` 会显示成 `1.0.0.127`、端口 `8121` 变 `47391`。
    let source_addr = schema
        .first_u32(record, &["saddr"])
        .map(|value| IpAddr::V4(Ipv4Addr::from(value.to_le_bytes())));
    let dest_addr = schema
        .first_u32(record, &["daddr"])
        .map(|value| IpAddr::V4(Ipv4Addr::from(value.to_le_bytes())));
    let source_port = schema
        .first_u32(record, &["sport"])
        .and_then(|value| u16::try_from(value).ok())
        .map(u16::swap_bytes);
    let dest_port = schema
        .first_u32(record, &["dport"])
        .and_then(|value| u16::try_from(value).ok())
        .map(u16::swap_bytes);
    let (local_addr, remote_addr, local_port, remote_port) = match direction {
        NetworkDirection::Inbound | NetworkDirection::DatagramRecv => {
            (dest_addr, source_addr, dest_port, source_port)
        }
        _ => (source_addr, dest_addr, source_port, dest_port),
    };
    let conn_id = schema.first_u64(record, &["connid"]);
    let mut missing = Vec::new();
    if local_addr.is_none() {
        missing.push(network_fields::LOCAL_ADDR);
    }
    if remote_addr.is_none() {
        missing.push(network_fields::REMOTE_ADDR);
    }
    if local_port.is_none() {
        missing.push(network_fields::LOCAL_PORT);
    }
    if remote_port.is_none() {
        missing.push(network_fields::REMOTE_PORT);
    }
    if conn_id.is_none() {
        missing.push(network_fields::CONN_ID);
    }
    // 只有数据传输事件带真实长度；连接建立/断开/接受的 `size` 不是传输字节数。
    let transfer = is_data_transfer(event_id) || matches!(event_id, 42 | 43);
    let bytes = if transfer {
        schema.first_u64(record, &["size"]).unwrap_or(0)
    } else {
        0
    };
    if !transfer {
        missing.push(network_fields::BYTES);
    }

    let raw = RawNetworkEvent {
        event_id,
        event_version: descriptor.Version,
        pid,
        protocol,
        direction,
        local_addr,
        remote_addr,
        local_port,
        remote_port,
        bytes,
        bytes_sent: None,
        bytes_recv: None,
        conn_id,
        // 稳定连接 ID 由分发任务的连接缓存（连接纪元/generation 管理）分配。
        stable_conn_id: None,
        timestamp: RawNetworkEvent::truncate_to_micros(timestamp),
        missing,
    };
    match context.bridge.try_offer(raw) {
        BridgeOffer::Accepted => NetworkCollectorMetrics::inc(&context.metrics.decoded),
        BridgeOffer::DroppedFull => NetworkCollectorMetrics::inc(&context.metrics.bridge_dropped),
        BridgeOffer::Closed => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegirn_collector_core::{channel, BridgeOffer};

    #[test]
    fn documented_ids_and_tasks_are_deterministic() {
        assert_eq!(
            classify(12, 12, 10),
            Some((NetworkProtocol::Tcp, NetworkDirection::Outbound))
        );
        assert_eq!(
            classify(11, 11, 10),
            Some((NetworkProtocol::Tcp, NetworkDirection::Inbound))
        );
        assert_eq!(
            classify(42, 42, 11),
            Some((NetworkProtocol::Udp, NetworkDirection::DatagramSend))
        );
        assert_eq!(
            classify(43, 43, 11),
            Some((NetworkProtocol::Udp, NetworkDirection::DatagramRecv))
        );
        assert_eq!(
            classify(12, 0, 0),
            Some((NetworkProtocol::Tcp, NetworkDirection::Outbound))
        );
        assert_eq!(classify(99, 0, 0), None);
    }

    #[test]
    fn send_recv_switch_skips_and_counts_without_loss() {
        let metrics = Arc::new(NetworkCollectorMetrics::default());
        let (bridge, _receiver) = channel::<RawNetworkEvent>(64);
        let context = NetworkCallbackContext::new(metrics.clone(), bridge, false);
        // SEND(10) 与 RECV(11) 是高频数据传输，默认跳过。
        assert!(is_suppressed(10, context.include_send_recv));
        assert!(is_suppressed(11, context.include_send_recv));
        // 与生产解码相同的早退路径：开关关闭时 SEND/RECV 被跳过且计数 +1。
        NetworkCollectorMetrics::inc(&context.metrics.send_recv_skipped);
        assert_eq!(metrics.snapshot().send_recv_skipped, 1);
        assert!(!metrics.snapshot().has_loss());
        // 连接生命周期与 UDP 数据报不受该开关影响（回归：曾按方向误抑制 CONNECT/ACCEPT）。
        for event_id in [12, 13, 15, 18, 42, 43] {
            assert!(!is_suppressed(event_id, false));
        }
        assert!(!is_suppressed(10, true));
        assert!(!is_suppressed(11, true));
    }

    #[test]
    fn enabled_send_recv_enters_the_bridge() {
        let metrics = Arc::new(NetworkCollectorMetrics::default());
        let (bridge, mut receiver) = channel::<RawNetworkEvent>(1);
        let context = NetworkCallbackContext::new(metrics, bridge, true);
        assert!(!is_suppressed(10, context.include_send_recv));
        let event = RawNetworkEvent {
            event_id: 10,
            event_version: 0,
            pid: 4,
            protocol: NetworkProtocol::Tcp,
            direction: NetworkDirection::Outbound,
            local_addr: None,
            remote_addr: None,
            local_port: None,
            remote_port: None,
            bytes: 0,
            bytes_sent: None,
            bytes_recv: None,
            conn_id: None,
            stable_conn_id: None,
            timestamp: chrono::Utc::now(),
            missing: Vec::new(),
        };
        assert_eq!(context.bridge.try_offer(event), BridgeOffer::Accepted);
        assert!(receiver.try_recv().is_ok());
    }
}
