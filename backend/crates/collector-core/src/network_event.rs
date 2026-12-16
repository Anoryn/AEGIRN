//! 原始网络事件模型（平台无关，阶段 3 / M3-A）。仅元数据，不含负载。

use std::net::IpAddr;

use chrono::{DateTime, Utc};

pub mod network_fields {
    pub const LOCAL_ADDR: &str = "local_addr";
    pub const REMOTE_ADDR: &str = "remote_addr";
    pub const LOCAL_PORT: &str = "local_port";
    pub const REMOTE_PORT: &str = "remote_port";
    pub const BYTES: &str = "bytes";
    pub const CONN_ID: &str = "conn_id";
    pub const PROCESS_INSTANCE: &str = "process_instance";
}

pub const ETW_NETWORK_SOURCE: &str = "etw.kernel_network";
pub const ETW_NETWORK_PROVIDER: &str = "Microsoft-Windows-Kernel-Network";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetworkProtocol {
    Tcp,
    Udp,
    Unknown,
}

impl NetworkProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetworkDirection {
    Outbound,
    Inbound,
    DatagramSend,
    DatagramRecv,
    Other,
}

impl NetworkDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Outbound => "outbound",
            Self::Inbound => "inbound",
            Self::DatagramSend => "datagram_send",
            Self::DatagramRecv => "datagram_recv",
            Self::Other => "other",
        }
    }

    pub fn is_send_recv(self) -> bool {
        matches!(self, Self::Outbound | Self::Inbound)
    }
}

#[derive(Debug, Clone)]
pub struct RawNetworkEvent {
    pub event_id: u16,
    pub event_version: u8,
    pub pid: u32,
    pub protocol: NetworkProtocol,
    pub direction: NetworkDirection,
    pub local_addr: Option<IpAddr>,
    pub remote_addr: Option<IpAddr>,
    pub local_port: Option<u16>,
    pub remote_port: Option<u16>,
    /// 单条记录的传输长度；生命周期事件为 0。连接累计值使用下面的可选字段。
    pub bytes: u64,
    /// 分发任务按 connid 归并后的累计值（仅启用 SEND/RECV 时存在）。
    pub bytes_sent: Option<u64>,
    pub bytes_recv: Option<u64>,
    /// 内核 ETW `connid` 原值；缺失（未解码）时为 `None`。
    pub conn_id: Option<u64>,
    /// 采集器侧生命周期管理后的稳定连接标识 `<epoch>-<connid>[-<generation>]`。
    /// 由分发任务的连接缓存分配；`None` 表示未经采集器分配（如直接构造的事件），
    /// 标准化时回退到内核原值。
    pub stable_conn_id: Option<String>,
    pub timestamp: DateTime<Utc>,
    pub missing: Vec<&'static str>,
}

impl RawNetworkEvent {
    pub fn truncate_to_micros(time: DateTime<Utc>) -> DateTime<Utc> {
        let nanos = time.timestamp_subsec_nanos() / 1_000 * 1_000;
        DateTime::from_timestamp(time.timestamp(), nanos).unwrap_or(time)
    }

    pub fn event_time(&self) -> DateTime<Utc> {
        Self::truncate_to_micros(self.timestamp)
    }

    pub fn mark_missing(&mut self, field: &'static str) {
        if !self.missing.contains(&field) {
            self.missing.push(field);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directions_are_stable_and_only_tcp_io_is_suppressed() {
        assert!(NetworkDirection::Outbound.is_send_recv());
        assert!(NetworkDirection::Inbound.is_send_recv());
        assert!(!NetworkDirection::DatagramSend.is_send_recv());
        assert!(!NetworkDirection::DatagramRecv.is_send_recv());
    }
}
