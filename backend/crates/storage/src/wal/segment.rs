//! WAL Segment 读写器（M7-3 / M7-4）。
//!
//! Writer：BufWriter 追加写 + 三种刷盘策略（EveryRecord / Batch / Manual）。
//! Reader：整段加载 + 逐条边界/CRC 校验 + 不完整尾部分离。
//! 持久化边界：Buffered → OsCached（write 完成）→ Synced（sync_data 完成）。

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use chrono::Utc;

use super::config::WalConfig;
use super::error::WalError;
use super::format::{
    decode_record_at, DecodedRecord, SegmentHeader, WalRecord, SEGMENT_HEADER_LEN,
};

/// 持久化边界级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Durability {
    /// 数据在用户态缓冲区（BufWriter），进程崩溃可能丢失。
    Buffered,
    /// 数据已 write() 到操作系统页缓存，进程崩溃不丢，断电可能丢。
    OsCached,
    /// 数据已 sync_data()（Win32 FlushFileBuffers），达到所选策略的保证边界。
    /// 注意：磁盘自身 write-back 缓存的断电窗口超出软件可控范围。
    Synced,
}

/// Segment 写入器。持有文件句柄；`next_sequence` 由调用方（Manager）分配。
pub struct SegmentWriter {
    path: PathBuf,
    header: SegmentHeader,
    writer: BufWriter<File>,
    bytes_written: u64,
    /// 自上次刷盘以来写入的记录数。
    records_since_flush: u64,
    last_sync: std::time::Instant,
}

impl SegmentWriter {
    #[cfg(test)]
    pub(super) fn fail_next_buffer_flush(&mut self) {
        let read_only = File::open(&self.path).unwrap();
        self.writer = BufWriter::new(read_only);
        self.writer.write_all(&[0]).unwrap();
    }

    /// 创建新 Segment 文件并写入头部。
    pub fn create(config: &WalConfig, segment_id: u64) -> Result<Self, WalError> {
        let path = config.dir.join(config.segment_file_name(segment_id));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .map_err(|source| WalError::Io {
                path: path.clone(),
                source,
            })?;
        let header = SegmentHeader {
            version: super::format::FORMAT_VERSION,
            segment_id,
            created_at_ms: Utc::now().timestamp_millis(),
        };
        file.write_all(&header.encode())
            .map_err(|source| WalError::Io {
                path: path.clone(),
                source,
            })?;
        file.sync_data().map_err(|source| WalError::Io {
            path: path.clone(),
            source,
        })?;
        Ok(Self {
            path,
            header,
            writer: BufWriter::new(file),
            bytes_written: SEGMENT_HEADER_LEN as u64,
            records_since_flush: 0,
            last_sync: std::time::Instant::now(),
        })
    }

    /// 追加一条已编码记录（仅写入 BufWriter 用户态缓冲，不保证到达 OS/磁盘）。
    /// 持久化边界为 Buffered；调用方按策略调用 sync() 推进到 OsCached/Synced。
    pub fn append_encoded(&mut self, encoded: &[u8]) -> Result<Durability, WalError> {
        self.writer
            .write_all(encoded)
            .map_err(|source| WalError::Io {
                path: self.path.clone(),
                source,
            })?;
        self.bytes_written += encoded.len() as u64;
        self.records_since_flush += 1;
        Ok(Durability::Buffered)
    }

    /// Flush the userspace buffer to the operating system without syncing the device.
    pub fn flush_to_os(&mut self) -> Result<Durability, WalError> {
        self.writer.flush().map_err(|source| WalError::Io {
            path: self.path.clone(),
            source,
        })?;
        Ok(Durability::OsCached)
    }

    /// 刷盘：flush 用户态缓冲 + sync_data 到磁盘。失败返回明确错误。
    pub fn sync(&mut self) -> Result<Durability, WalError> {
        self.flush_to_os()?;
        self.writer
            .get_ref()
            .sync_data()
            .map_err(|source| WalError::Io {
                path: self.path.clone(),
                source,
            })?;
        self.records_since_flush = 0;
        self.last_sync = std::time::Instant::now();
        Ok(Durability::Synced)
    }

    /// 关闭前最终刷盘。
    pub fn finalize(self: &mut Self) -> Result<Durability, WalError> {
        self.sync()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn header(&self) -> &SegmentHeader {
        &self.header
    }

    pub fn segment_id(&self) -> u64 {
        self.header.segment_id
    }

    pub fn size_bytes(&self) -> u64 {
        self.bytes_written
    }

    pub fn records_since_flush(&self) -> u64 {
        self.records_since_flush
    }

    pub fn elapsed_since_sync(&self) -> std::time::Duration {
        self.last_sync.elapsed()
    }
}

/// Segment 读取结果：有效记录 + 尾部截断审计。
#[derive(Debug)]
pub struct SegmentScan {
    pub header: SegmentHeader,
    pub records: Vec<DecodedRecord>,
    /// 尾部被截断的字节数（0 表示完整）。
    pub truncated_tail_bytes: u64,
    /// 截断发生前最后一条完整记录的 sequence（用于审计）。
    pub last_complete_sequence: Option<u64>,
}

/// 读取并校验整个 Segment。
/// 返回 Err 的情况：头部损坏、非尾部 CRC 损坏、未知版本/类型（保留现场，不删文件）。
pub fn scan_segment(path: &Path, max_payload: u32) -> Result<SegmentScan, WalError> {
    let mut file = File::open(path).map_err(|source| WalError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).map_err(|source| WalError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    let header = SegmentHeader::decode(path, &buf)?;

    let mut records = Vec::new();
    let mut offset = SEGMENT_HEADER_LEN;
    let mut last_complete_sequence = None;
    let mut truncated_tail_bytes = 0u64;

    while offset < buf.len() {
        match decode_record_at(path, &buf, offset, max_payload) {
            Ok(Some(record)) => {
                last_complete_sequence = Some(record.sequence);
                offset += record.total_len;
                records.push(record);
            }
            Ok(None) => break,
            // 不完整尾部：可安全截断（数据未完整写入），记录审计信息
            Err(WalError::TruncatedTail {
                expected, found, ..
            }) => {
                truncated_tail_bytes = (buf.len() - offset) as u64;
                tracing::debug!(
                    path = %path.display(),
                    expected,
                    found,
                    "wal segment has truncated tail; will truncate to last complete record"
                );
                break;
            }
            // 其余错误向上传播：由 Recovery 决定状态（Failed/保留现场）
            Err(e) => return Err(e),
        }
    }

    Ok(SegmentScan {
        header,
        records,
        truncated_tail_bytes,
        last_complete_sequence,
    })
}

/// 按 sequence 重放顺序校验辅助：事件记录是否连续。
pub fn sequences_are_ordered(records: &[DecodedRecord]) -> bool {
    records.windows(2).all(|w| w[0].sequence <= w[1].sequence)
}

/// 编码便捷函数：事件 → 记录。
pub fn encode_event_record(
    event: &aegirn_event_model::UnifiedEvent,
    sequence: u64,
    max_payload: u32,
) -> Result<Vec<u8>, WalError> {
    let payload = super::format::encode_event(event);
    let event_id = event.event_id;
    WalRecord::event(sequence, event_id, payload).encode_exact(max_payload)
}

/// 单条事件在应用 WAL 中的实际编码字节数（记录头 + 编码载荷，不含段头/ACK）。
/// 用于按事件类别统计真实编码字节，而不是按行数占比估算字节占比。
pub fn encoded_event_record_len(
    event: &aegirn_event_model::UnifiedEvent,
    max_payload: u32,
) -> Result<u64, WalError> {
    encode_event_record(event, 0, max_payload).map(|encoded| encoded.len() as u64)
}

/// 编码便捷函数：Ack 记录。
pub fn encode_ack_record(
    acked_sequence: u64,
    sequence: u64,
    max_payload: u32,
) -> Result<Vec<u8>, WalError> {
    WalRecord::ack(sequence, acked_sequence).encode_exact(max_payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wal::format::{decode_event, RecordType};
    use chrono::Utc;
    use aegirn_app_common::DeviceId;
    use aegirn_event_model::{EventType, Severity, UnifiedEvent};

    fn sample_event() -> UnifiedEvent {
        UnifiedEvent::new(
            DeviceId::new(),
            EventType::System,
            Utc::now(),
            "seg.test",
            Severity::Low,
            serde_json::json!({"v": 1}),
        )
    }

    fn config(dir: &Path) -> WalConfig {
        WalConfig {
            dir: dir.to_path_buf(),
            ..Default::default()
        }
    }

    #[test]
    fn writer_creates_segment_with_valid_header() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path()).unwrap();
        let cfg = config(dir.path());
        let mut writer = SegmentWriter::create(&cfg, 1).unwrap();
        writer.sync().unwrap();
        assert_eq!(writer.size_bytes(), SEGMENT_HEADER_LEN as u64);

        let scan_path = writer.path().to_path_buf();
        drop(writer);
        let scan = scan_segment(&scan_path, cfg.max_record_payload).unwrap();
        assert_eq!(scan.header.segment_id, 1);
        assert_eq!(scan.records.len(), 0);
        assert_eq!(scan.truncated_tail_bytes, 0);
    }

    #[test]
    fn append_then_read_back_events() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path()).unwrap();
        let cfg = config(dir.path());
        let mut writer = SegmentWriter::create(&cfg, 1).unwrap();

        let events: Vec<UnifiedEvent> = (0..10).map(|_| sample_event()).collect();
        for (i, e) in events.iter().enumerate() {
            let encoded = encode_event_record(e, (i + 1) as u64, cfg.max_record_payload).unwrap();
            writer.append_encoded(&encoded).unwrap();
        }
        writer.sync().unwrap();
        let scan_path = writer.path().to_path_buf();
        drop(writer);

        let scan = scan_segment(&scan_path, cfg.max_record_payload).unwrap();
        assert_eq!(scan.records.len(), 10);
        assert!(sequences_are_ordered(&scan.records));
        for (i, rec) in scan.records.iter().enumerate() {
            assert_eq!(rec.record_type, RecordType::Event);
            assert_eq!(rec.sequence, (i + 1) as u64);
            let restored = decode_event(&rec.payload).unwrap();
            assert_eq!(restored.event_id, events[i].event_id);
        }
    }

    #[test]
    fn sync_returns_synced_level() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path()).unwrap();
        let cfg = config(dir.path());
        let mut writer = SegmentWriter::create(&cfg, 1).unwrap();
        let d = writer.append_encoded(&[1u8; 8]).unwrap();
        assert_eq!(
            d,
            Durability::Buffered,
            "append only reaches user-space buffer"
        );
        let d2 = writer.sync().unwrap();
        assert_eq!(d2, Durability::Synced);
    }

    #[test]
    fn truncated_tail_is_detected_not_error() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path()).unwrap();
        let cfg = config(dir.path());
        let mut writer = SegmentWriter::create(&cfg, 1).unwrap();

        let e1 = sample_event();
        let e2 = sample_event();
        let r1 = encode_event_record(&e1, 1, cfg.max_record_payload).unwrap();
        let r2 = encode_event_record(&e2, 2, cfg.max_record_payload).unwrap();
        writer.append_encoded(&r1).unwrap();
        writer.sync().unwrap();
        // 第二条只写一半（模拟崩溃时半写入）
        writer.append_encoded(&r2[..r2.len() / 2]).unwrap();
        let scan_path = writer.path().to_path_buf();
        drop(writer);

        let scan = scan_segment(&scan_path, cfg.max_record_payload).unwrap();
        assert_eq!(scan.records.len(), 1);
        assert_eq!(scan.last_complete_sequence, Some(1));
        assert_eq!(
            scan.truncated_tail_bytes,
            (r2.len() / 2) as u64,
            "half-written tail must be reported"
        );
    }

    #[test]
    fn create_new_rejects_existing_segment() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path()).unwrap();
        let cfg = config(dir.path());
        SegmentWriter::create(&cfg, 1).unwrap();
        assert!(matches!(
            SegmentWriter::create(&cfg, 1),
            Err(WalError::Io { .. })
        ));
    }
}
