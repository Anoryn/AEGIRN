//! 网络事件标准化：原始连接元数据 → `UnifiedEvent`。

#[cfg(test)]
use chrono::{DateTime, TimeZone, Utc};
use aegirn_app_common::{CorrelationId, DeviceId, InstanceId, AEGIRNError, AEGIRNResult};
use aegirn_event_model::{
    EventType, NetworkCollectorMetadata, NetworkPayload, Severity, UnifiedEvent,
};
use uuid::Uuid;

use crate::network_event::{
    network_fields, NetworkDirection, RawNetworkEvent, ETW_NETWORK_PROVIDER, ETW_NETWORK_SOURCE,
};

const NETWORK_EVENT_NAMESPACE: Uuid = Uuid::from_u128(0x3a98_5f27_4c61_4b92_a0d7_7e31_6c42_b985);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkProcessAttribution {
    Live {
        instance_id: InstanceId,
        correlation: CorrelationId,
    },
    Unmatched,
    Mismatch,
}

impl NetworkProcessAttribution {
    pub fn instance_id(&self) -> Option<InstanceId> {
        match self {
            Self::Live { instance_id, .. } => Some(*instance_id),
            _ => None,
        }
    }

    pub fn correlation(&self) -> Option<CorrelationId> {
        match self {
            Self::Live { correlation, .. } => Some(*correlation),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Live { .. } => "live_instance",
            Self::Unmatched => "unmatched",
            Self::Mismatch => "mismatch",
        }
    }

    pub fn is_matched(&self) -> bool {
        matches!(self, Self::Live { .. })
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedNetworkEvent {
    pub raw: RawNetworkEvent,
    pub process: NetworkProcessAttribution,
}

#[derive(Debug, Clone)]
pub struct NetworkEventNormalizer {
    device_id: DeviceId,
}

impl NetworkEventNormalizer {
    pub fn new(device_id: DeviceId) -> Self {
        Self { device_id }
    }

    /// 键包含设备、来源、事件种类、PID、事件时间（微秒）、方向与 connid。
    /// 五元组不参与键：相同五元组的不同连接由 connid/时间区分。
    pub fn event_id(device_id: DeviceId, raw: &RawNetworkEvent) -> Uuid {
        let name = format!(
            "aegirn/network-event/{}/{}/{}/{}/{}/{}/{}",
            device_id,
            ETW_NETWORK_SOURCE,
            raw.event_id,
            raw.pid,
            raw.event_time().timestamp_micros(),
            raw.direction.as_str(),
            raw.conn_id
                .map(|id| id.to_string())
                .unwrap_or_else(|| "-".to_string())
        );
        Uuid::new_v5(&NETWORK_EVENT_NAMESPACE, name.as_bytes())
    }

    pub fn normalize(
        &self,
        raw: RawNetworkEvent,
        process: Option<InstanceId>,
    ) -> AEGIRNResult<UnifiedEvent> {
        let attribution = match process {
            Some(instance_id) => NetworkProcessAttribution::Live {
                instance_id,
                correlation: CorrelationId::new(),
            },
            None => NetworkProcessAttribution::Unmatched,
        };
        self.build(&ResolvedNetworkEvent {
            raw,
            process: attribution,
        })
    }

    pub fn build(&self, resolved: &ResolvedNetworkEvent) -> AEGIRNResult<UnifiedEvent> {
        let raw = &resolved.raw;
        let payload = self.payload(resolved);
        let mut event = UnifiedEvent::new(
            self.device_id,
            EventType::Network,
            raw.event_time(),
            ETW_NETWORK_SOURCE,
            Severity::Info,
            serde_json::to_value(&payload).map_err(|error| {
                AEGIRNError::Internal(format!("network payload serialization failed: {error}"))
            })?,
        );
        event.event_id = Self::event_id(self.device_id, raw);
        event.process_instance_id = resolved.process.instance_id();
        event.correlation_id = resolved.process.correlation();
        Ok(event)
    }

    fn payload(&self, resolved: &ResolvedNetworkEvent) -> NetworkPayload {
        let raw = &resolved.raw;
        let mut missing = raw.missing.clone();
        push(
            &mut missing,
            raw.local_addr.is_none(),
            network_fields::LOCAL_ADDR,
        );
        push(
            &mut missing,
            raw.remote_addr.is_none(),
            network_fields::REMOTE_ADDR,
        );
        push(
            &mut missing,
            raw.local_port.is_none(),
            network_fields::LOCAL_PORT,
        );
        push(
            &mut missing,
            raw.remote_port.is_none(),
            network_fields::REMOTE_PORT,
        );
        push(&mut missing, raw.conn_id.is_none(), network_fields::CONN_ID);
        push(
            &mut missing,
            raw.bytes_sent.is_none() || raw.bytes_recv.is_none(),
            network_fields::BYTES,
        );
        push(
            &mut missing,
            !resolved.process.is_matched(),
            network_fields::PROCESS_INSTANCE,
        );
        missing.sort_unstable();
        missing.dedup();

        let (bytes_sent, bytes_recv) = match (raw.bytes_sent, raw.bytes_recv) {
            (Some(sent), Some(recv)) => (sent, recv),
            _ => match raw.direction {
                NetworkDirection::Outbound | NetworkDirection::DatagramSend => (raw.bytes, 0),
                NetworkDirection::Inbound | NetworkDirection::DatagramRecv => (0, raw.bytes),
                NetworkDirection::Other => (0, 0),
            },
        };
        let state = match raw.direction {
            NetworkDirection::Outbound => "connect",
            NetworkDirection::Inbound => "accept",
            NetworkDirection::Other if raw.event_id == 13 => "closed",
            _ => "observed",
        };
        NetworkPayload {
            protocol: raw.protocol.as_str().to_string(),
            local_addr: raw
                .local_addr
                .map(|addr| addr.to_string())
                .unwrap_or_default(),
            local_port: raw.local_port.unwrap_or(0),
            remote_addr: raw
                .remote_addr
                .map(|addr| addr.to_string())
                .unwrap_or_default(),
            remote_port: raw.remote_port.unwrap_or(0),
            direction: raw.direction.as_str().to_string(),
            bytes_sent,
            bytes_recv,
            state: state.to_string(),
            completeness: missing.into_iter().map(str::to_string).collect(),
            pid: Some(raw.pid),
            collector: Some(NetworkCollectorMetadata {
                provider: ETW_NETWORK_PROVIDER.to_string(),
                event_id: raw.event_id,
                event_version: raw.event_version,
                conn_id: raw
                .stable_conn_id
                .clone()
                .or_else(|| raw.conn_id.map(|id| id.to_string())),
                attribution: resolved.process.as_str().to_string(),
            }),
        }
    }
}

fn push(missing: &mut Vec<&'static str>, condition: bool, field: &'static str) {
    if condition && !missing.contains(&field) {
        missing.push(field);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_event::NetworkProtocol;
    use std::net::Ipv4Addr;

    fn raw(conn_id: u64) -> RawNetworkEvent {
        RawNetworkEvent {
            event_id: 12,
            event_version: 0,
            pid: 4242,
            protocol: NetworkProtocol::Tcp,
            direction: NetworkDirection::Outbound,
            local_addr: Some(Ipv4Addr::LOCALHOST.into()),
            remote_addr: Some(Ipv4Addr::LOCALHOST.into()),
            local_port: Some(50000),
            remote_port: Some(443),
            bytes: 0,
            bytes_sent: None,
            bytes_recv: None,
            conn_id: Some(conn_id),
            stable_conn_id: None,
            timestamp: Utc.with_ymd_and_hms(2026, 12, 11, 10, 0, 0).unwrap(),
            missing: Vec::new(),
        }
    }

    #[test]
    fn same_tuple_different_connections_have_different_event_ids() {
        let normalizer = NetworkEventNormalizer::new(DeviceId::new());
        let first = normalizer.normalize(raw(100), None).unwrap();
        let second = normalizer.normalize(raw(200), None).unwrap();
        assert_ne!(first.event_id, second.event_id);
        assert_eq!(
            first.event_id,
            normalizer.normalize(raw(100), None).unwrap().event_id
        );
        assert_eq!(first.event_type, EventType::Network);
        let payload: NetworkPayload = serde_json::from_value(first.payload).unwrap();
        assert_eq!(payload.local_addr, "127.0.0.1");
        assert_eq!(payload.collector.unwrap().conn_id.as_deref(), Some("100"));
    }

    #[test]
    fn collector_stable_conn_id_takes_precedence_and_fallback_keeps_legacy() {
        let normalizer = NetworkEventNormalizer::new(DeviceId::new());
        // 采集器已分配稳定 ID：payload 使用稳定 ID（含纪元与 generation）。
        let mut assigned = raw(100);
        assigned.stable_conn_id = Some("18f3a2b1c4d5-100-2".to_string());
        let payload: NetworkPayload =
            serde_json::from_value(normalizer.normalize(assigned, None).unwrap().payload).unwrap();
        assert_eq!(
            payload.collector.as_ref().unwrap().conn_id.as_deref(),
            Some("18f3a2b1c4d5-100-2")
        );
        // 兼容路径：未经采集器分配（stable_conn_id 为 None）时回退内核原值，与现状一致。
        let legacy = raw(100);
        let payload: NetworkPayload =
            serde_json::from_value(normalizer.normalize(legacy, None).unwrap().payload).unwrap();
        assert_eq!(payload.collector.unwrap().conn_id.as_deref(), Some("100"));
    }

    #[test]
    fn missing_metadata_is_never_fabricated() {
        let mut event = raw(1);
        event.local_addr = None;
        event.local_port = None;
        let normalizer = NetworkEventNormalizer::new(DeviceId::new());
        let payload: NetworkPayload =
            serde_json::from_value(normalizer.normalize(event, None).unwrap().payload).unwrap();
        assert_eq!(payload.local_addr, "");
        assert_eq!(payload.local_port, 0);
        assert!(payload.completeness.contains(&"local_addr".to_string()));
        assert!(payload
            .completeness
            .contains(&"process_instance".to_string()));
    }

    #[test]
    fn event_id_includes_timestamp_direction_and_kind() {
        let device = DeviceId::new();
        let mut event = raw(1);
        let base = NetworkEventNormalizer::event_id(device, &event);
        event.timestamp = DateTime::from_timestamp(event.timestamp.timestamp() + 1, 0).unwrap();
        assert_ne!(base, NetworkEventNormalizer::event_id(device, &event));
        event.timestamp = DateTime::from_timestamp(event.timestamp.timestamp() - 1, 0).unwrap();
        event.direction = NetworkDirection::Inbound;
        assert_ne!(base, NetworkEventNormalizer::event_id(device, &event));
        event.direction = NetworkDirection::Outbound;
        event.event_id = 13;
        assert_ne!(base, NetworkEventNormalizer::event_id(device, &event));
    }
}
