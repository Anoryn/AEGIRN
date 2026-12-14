//! WAL 二进制格式（M7-2）。
//!
//! 小端字节序；CRC32(IEEE) 逐条校验；禁止依赖 Rust 内存布局。
//! 格式规范见 docs/phase2-m7-design.md 第 3 节。

use std::path::Path;

use chrono::{DateTime, Utc};
use aegirn_event_model::UnifiedEvent;

use super::error::WalError;

/// Segment 头：36 字节。
pub const SEGMENT_MAGIC: [u8; 4] = [0x55, 0x53, 0x50, 0x57]; // "AEGIRNW"
pub const FORMAT_VERSION: u16 = 1;
pub const SEGMENT_HEADER_LEN: usize = 36;
/// 记录头：36 字节。
pub const RECORD_MAGIC: u16 = 0x4556; // "EV"
pub const RECORD_HEADER_LEN: usize = 36;
pub const RECORD_TYPE_EVENT: u8 = 1;
pub const RECORD_TYPE_ACK: u8 = 2;
/// UUID 字节数。
pub const EVENT_ID_LEN: usize = 16;

/// Segment 头。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentHeader {
    pub version: u16,
    pub segment_id: u64,
    pub created_at_ms: i64,
}

impl SegmentHeader {
    pub fn encode(&self) -> [u8; SEGMENT_HEADER_LEN] {
        let mut buf = [0u8; SEGMENT_HEADER_LEN];
        buf[0..4].copy_from_slice(&SEGMENT_MAGIC);
        buf[4..6].copy_from_slice(&self.version.to_le_bytes());
        buf[6..8].copy_from_slice(&(SEGMENT_HEADER_LEN as u16).to_le_bytes());
        buf[8..16].copy_from_slice(&self.segment_id.to_le_bytes());
        buf[16..24].copy_from_slice(&self.created_at_ms.to_le_bytes());
        // 24..32 reserved = 0
        let crc = crc32fast::hash(&buf[0..32]);
        buf[32..36].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    /// 解码并验证。版本不兼容或 CRC 错误返回明确错误。
    pub fn decode(path: &Path, buf: &[u8]) -> Result<Self, WalError> {
        if buf.len() < SEGMENT_HEADER_LEN {
            return Err(WalError::TruncatedTail {
                path: path.to_path_buf(),
                expected: SEGMENT_HEADER_LEN,
                found: buf.len(),
            });
        }
        if buf[0..4] != SEGMENT_MAGIC {
            return Err(WalError::HeaderCorrupt {
                path: path.to_path_buf(),
                reason: "bad segment magic".to_string(),
            });
        }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        let header_len = u16::from_le_bytes([buf[6], buf[7]]) as usize;
        if version != FORMAT_VERSION {
            return Err(WalError::UnsupportedVersion {
                path: path.to_path_buf(),
                found: version,
            });
        }
        if header_len != SEGMENT_HEADER_LEN {
            return Err(WalError::HeaderCorrupt {
                path: path.to_path_buf(),
                reason: format!("unexpected header_len {header_len}"),
            });
        }
        let expected_crc = u32::from_le_bytes([buf[32], buf[33], buf[34], buf[35]]);
        let actual_crc = crc32fast::hash(&buf[0..32]);
        if expected_crc != actual_crc {
            return Err(WalError::HeaderCorrupt {
                path: path.to_path_buf(),
                reason: "header crc mismatch".to_string(),
            });
        }
        Ok(Self {
            version,
            segment_id: u64::from_le_bytes(buf[8..16].try_into().unwrap()),
            created_at_ms: i64::from_le_bytes(buf[16..24].try_into().unwrap()),
        })
    }

    pub fn created_at(&self) -> DateTime<Utc> {
        DateTime::from_timestamp_millis(self.created_at_ms).unwrap_or(DateTime::UNIX_EPOCH)
    }
}

/// 记录类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordType {
    Event,
    Ack,
}

impl RecordType {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            RECORD_TYPE_EVENT => Some(Self::Event),
            RECORD_TYPE_ACK => Some(Self::Ack),
            _ => None,
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            Self::Event => RECORD_TYPE_EVENT,
            Self::Ack => RECORD_TYPE_ACK,
        }
    }
}

/// 已编码的记录（通用结构，payload 为原始字节）。
#[derive(Debug, Clone)]
pub struct WalRecord {
    pub record_type: RecordType,
    pub sequence: u64,
    pub event_id: uuid::Uuid,
    pub payload: Vec<u8>,
}

impl WalRecord {
    pub fn event(sequence: u64, event_id: uuid::Uuid, payload: Vec<u8>) -> Self {
        Self {
            record_type: RecordType::Event,
            sequence,
            event_id,
            payload,
        }
    }

    pub fn ack(sequence: u64, acked_sequence: u64) -> Self {
        Self {
            record_type: RecordType::Ack,
            sequence,
            event_id: uuid::Uuid::nil(),
            payload: acked_sequence.to_le_bytes().to_vec(),
        }
    }

    /// CRC 覆盖范围：header 除 CRC 字段外的 32 字节 + payload。
    fn crc_input(header_no_crc: &[u8; 32], payload: &[u8]) -> u32 {
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(header_no_crc);
        hasher.update(payload);
        hasher.finalize()
    }

    pub fn encode_exact(&self, max_payload: u32) -> Result<Vec<u8>, WalError> {
        if self.payload.len() as u32 > max_payload {
            return Err(WalError::PayloadTooLarge {
                found: self.payload.len() as u32,
                limit: max_payload,
            });
        }
        let mut header = [0u8; 32];
        header[0..2].copy_from_slice(&RECORD_MAGIC.to_le_bytes());
        header[2] = self.record_type.to_u8();
        header[3] = 0;
        header[4..8].copy_from_slice(&(self.payload.len() as u32).to_le_bytes());
        header[8..16].copy_from_slice(&self.sequence.to_le_bytes());
        header[16..32].copy_from_slice(self.event_id.as_bytes());
        let crc = Self::crc_input(&header, &self.payload);

        let mut buf = Vec::with_capacity(RECORD_HEADER_LEN + self.payload.len());
        buf.extend_from_slice(&header);
        buf.extend_from_slice(&crc.to_le_bytes());
        buf.extend_from_slice(&self.payload);
        Ok(buf)
    }
}

/// 解码后的记录（含原始 payload 字节，由调用方按类型解释）。
#[derive(Debug, Clone)]
pub struct DecodedRecord {
    pub record_type: RecordType,
    pub sequence: u64,
    pub event_id: uuid::Uuid,
    pub payload: Vec<u8>,
    /// 记录总字节数（含头），用于推进文件偏移。
    pub total_len: usize,
}

/// 从缓冲区解码一条记录。`offset` 为记录起始位置。
/// 返回 Ok(None) 表示剩余字节不足以构成完整记录（不完整尾部）。
pub fn decode_record_at(
    path: &Path,
    buf: &[u8],
    offset: usize,
    max_payload: u32,
) -> Result<Option<DecodedRecord>, WalError> {
    let remaining = buf.len() - offset;
    if remaining == 0 {
        return Ok(None);
    }
    if remaining < RECORD_HEADER_LEN {
        return Err(WalError::TruncatedTail {
            path: path.to_path_buf(),
            expected: RECORD_HEADER_LEN,
            found: remaining,
        });
    }
    let header = &buf[offset..offset + RECORD_HEADER_LEN];
    let magic = u16::from_le_bytes([header[0], header[1]]);
    if magic != RECORD_MAGIC {
        // 边界错乱：既不是完整记录也不是简单截断，按 CRC 级别损坏处理
        return Err(WalError::RecordCrcMismatch {
            path: path.to_path_buf(),
            sequence: u64::from_le_bytes(header[8..16].try_into().unwrap()),
        });
    }
    let record_type = RecordType::from_u8(header[2]).ok_or(WalError::UnknownRecordType {
        path: path.to_path_buf(),
        found: header[2],
    })?;
    let payload_len = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
    if payload_len as u32 > max_payload {
        return Err(WalError::PayloadTooLarge {
            found: payload_len as u32,
            limit: max_payload,
        });
    }
    let total_len = RECORD_HEADER_LEN + payload_len;
    if remaining < total_len {
        return Err(WalError::TruncatedTail {
            path: path.to_path_buf(),
            expected: total_len,
            found: remaining,
        });
    }
    let sequence = u64::from_le_bytes(header[8..16].try_into().unwrap());
    let event_id = uuid::Uuid::from_bytes(header[16..32].try_into().unwrap());
    let payload = buf[offset + RECORD_HEADER_LEN..offset + total_len].to_vec();

    // CRC 校验：header 前 32 字节 + payload
    let stored_crc = u32::from_le_bytes(header[32..36].try_into().unwrap());
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&header[0..32]);
    hasher.update(&payload);
    if hasher.finalize() != stored_crc {
        return Err(WalError::RecordCrcMismatch {
            path: path.to_path_buf(),
            sequence,
        });
    }

    Ok(Some(DecodedRecord {
        record_type,
        sequence,
        event_id,
        payload,
        total_len,
    }))
}

/// Ack 记录 payload → acked_sequence。
pub fn decode_ack_payload(payload: &[u8]) -> Option<u64> {
    if payload.len() != 8 {
        return None;
    }
    Some(u64::from_le_bytes(payload.try_into().unwrap()))
}

/// UnifiedEvent ↔ payload 编解码（JSON，独立于内存布局）。
pub fn encode_event(event: &UnifiedEvent) -> Vec<u8> {
    serde_json::to_vec(event).expect("event serialization cannot fail")
}

pub fn decode_event(payload: &[u8]) -> Result<UnifiedEvent, WalError> {
    serde_json::from_slice(payload)
        .map_err(|e| WalError::Failed(format!("event payload deserialize failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use aegirn_app_common::DeviceId;
    use aegirn_event_model::{EventType, Severity};

    fn sample_event(_sequence: u64) -> UnifiedEvent {
        let mut e = UnifiedEvent::new(
            DeviceId::new(),
            EventType::Process,
            Utc::now(),
            "wal.test",
            Severity::Medium,
            serde_json::json!({"pid": 1234, "name": "svc.exe"}),
        );
        e.schema_version = 1;
        e
    }

    #[test]
    fn segment_header_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("h.seg");
        let header = SegmentHeader {
            version: FORMAT_VERSION,
            segment_id: 7,
            created_at_ms: Utc::now().timestamp_millis(),
        };
        let encoded = header.encode();
        let decoded = SegmentHeader::decode(&path, &encoded).unwrap();
        assert_eq!(decoded, header);
    }

    #[test]
    fn segment_header_detects_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("h.seg");
        let mut buf = SegmentHeader {
            version: FORMAT_VERSION,
            segment_id: 1,
            created_at_ms: 0,
        }
        .encode();
        buf[8] ^= 0xFF; // 破坏 segment_id
        assert!(matches!(
            SegmentHeader::decode(&path, &buf),
            Err(WalError::HeaderCorrupt { .. })
        ));
    }

    #[test]
    fn segment_header_rejects_unknown_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("h.seg");
        let mut buf = SegmentHeader {
            version: FORMAT_VERSION,
            segment_id: 1,
            created_at_ms: 0,
        }
        .encode();
        buf[4..6].copy_from_slice(&99u16.to_le_bytes());
        // 版本变了 CRC 也变，先重算 CRC 模拟"合法但未知版本"
        let crc = crc32fast::hash(&buf[0..32]);
        buf[32..36].copy_from_slice(&crc.to_le_bytes());
        assert!(matches!(
            SegmentHeader::decode(&path, &buf),
            Err(WalError::UnsupportedVersion { .. })
        ));
    }

    #[test]
    fn record_roundtrip_and_crc() {
        let event = sample_event(1);
        let record = WalRecord::event(1, event.event_id, encode_event(&event));
        let encoded = record.encode_exact(16 * 1024 * 1024).unwrap();
        let decoded = decode_record_at(Path::new("t"), &encoded, 0, 16 * 1024 * 1024)
            .unwrap()
            .unwrap();
        assert_eq!(decoded.record_type, RecordType::Event);
        assert_eq!(decoded.sequence, 1);
        assert_eq!(decoded.event_id, event.event_id);
        assert_eq!(decoded.total_len, encoded.len());
        let restored = decode_event(&decoded.payload).unwrap();
        assert_eq!(restored.event_id, event.event_id);
    }

    #[test]
    fn record_crc_error_detected() {
        let event = sample_event(1);
        let record = WalRecord::event(1, event.event_id, encode_event(&event));
        let mut encoded = record.encode_exact(16 * 1024 * 1024).unwrap();
        let last = encoded.len() - 1;
        encoded[last] ^= 0xFF; // 破坏 payload
        assert!(matches!(
            decode_record_at(Path::new("t"), &encoded, 0, 16 * 1024 * 1024),
            Err(WalError::RecordCrcMismatch { .. })
        ));
    }

    #[test]
    fn truncated_record_detected() {
        let event = sample_event(1);
        let record = WalRecord::event(1, event.event_id, encode_event(&event));
        let encoded = record.encode_exact(16 * 1024 * 1024).unwrap();
        let cut = encoded.len() - 5;
        match decode_record_at(Path::new("t"), &encoded[..cut], 0, 16 * 1024 * 1024) {
            Err(WalError::TruncatedTail {
                expected, found, ..
            }) => {
                assert_eq!(expected, encoded.len());
                assert_eq!(found, cut);
            }
            other => panic!("expected truncated tail, got {other:?}"),
        }
    }

    #[test]
    fn oversize_payload_rejected() {
        let record = WalRecord::event(1, uuid::Uuid::new_v4(), vec![0u8; 1024]);
        assert!(matches!(
            record.encode_exact(512),
            Err(WalError::PayloadTooLarge { .. })
        ));
        let encoded = record.encode_exact(16 * 1024 * 1024).unwrap();
        assert!(matches!(
            decode_record_at(Path::new("t"), &encoded, 0, 512),
            Err(WalError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn unknown_record_type_rejected() {
        let mut header = [0u8; 32];
        header[0..2].copy_from_slice(&RECORD_MAGIC.to_le_bytes());
        header[2] = 0x7F; // 未知类型
        header[4..8].copy_from_slice(&0u32.to_le_bytes());
        let crc = {
            let mut h = crc32fast::Hasher::new();
            h.update(&header);
            h.finalize()
        };
        let mut buf = Vec::new();
        buf.extend_from_slice(&header);
        buf.extend_from_slice(&crc.to_le_bytes());
        assert!(matches!(
            decode_record_at(Path::new("t"), &buf, 0, 1024),
            Err(WalError::UnknownRecordType { .. })
        ));
    }

    #[test]
    fn multiple_records_sequential_roundtrip() {
        let mut buf: Vec<u8> = Vec::new();
        let events: Vec<UnifiedEvent> = (0..5).map(sample_event).collect();
        for (i, e) in events.iter().enumerate() {
            let record = WalRecord::event(i as u64 + 1, e.event_id, encode_event(e));
            buf.extend_from_slice(&record.encode_exact(16 * 1024 * 1024).unwrap());
        }
        let mut offset = 0;
        let mut count = 0;
        while offset < buf.len() {
            let decoded = decode_record_at(Path::new("t"), &buf, offset, 16 * 1024 * 1024)
                .unwrap()
                .unwrap();
            offset += decoded.total_len;
            count += 1;
        }
        assert_eq!(count, 5);
    }

    #[test]
    fn ack_record_roundtrip() {
        let record = WalRecord::ack(100, 42);
        let encoded = record.encode_exact(1024).unwrap();
        let decoded = decode_record_at(Path::new("t"), &encoded, 0, 1024)
            .unwrap()
            .unwrap();
        assert_eq!(decoded.record_type, RecordType::Ack);
        assert_eq!(decode_ack_payload(&decoded.payload), Some(42));
    }

    #[test]
    fn empty_tail_returns_none() {
        assert!(decode_record_at(Path::new("t"), &[], 0, 1024)
            .unwrap()
            .is_none());
    }
}
