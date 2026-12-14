//! WAL 崩溃恢复（M7-6 / M7-7）。
//!
//! 启动时扫描全部 Segment：验证头与记录边界/CRC，收集 Ack 高水位，
//! 区分不完整尾部（可安全截断，记录审计）与真实损坏（Failed，保留现场）。

use std::path::{Path, PathBuf};

use serde::Serialize;
use tracing::{error, info, warn};
use aegirn_event_model::UnifiedEvent;

use super::config::WalStatus;
use super::error::WalError;
use super::format::{decode_ack_payload, decode_event};
use super::segment::{scan_segment, SegmentScan};

/// 尾部截断审计。
#[derive(Debug, Clone, Serialize)]
pub struct TruncationAudit {
    pub segment_id: u64,
    pub file: String,
    pub truncated_bytes: u64,
    pub last_complete_sequence: Option<u64>,
    pub action: String,
}

/// 数据损坏报告（保留现场，不删除文件）。
#[derive(Debug, Clone, Serialize)]
pub struct CorruptionReport {
    pub file: String,
    pub error: String,
}

/// 恢复报告。
#[derive(Debug, Clone, Serialize)]
pub struct RecoveryReport {
    pub segments_scanned: usize,
    pub event_records: u64,
    pub ack_records: u64,
    pub acked_sequence: u64,
    /// 需要重放的未确认事件（按 sequence 升序）。
    pub replay_events: Vec<UnifiedEvent>,
    pub replay_sequences: Vec<u64>,
    pub truncations: Vec<TruncationAudit>,
    pub corruptions: Vec<CorruptionReport>,
    pub status: WalStatus,
}

/// 扫描目录下全部 Segment，执行恢复分析。
/// 返回 (按顺序的 segment 扫描结果, 恢复报告)。
/// 状态判定：
/// - 任一 Segment 头部损坏/非尾部 CRC 损坏/未知版本 → Failed（保留现场）
/// - 存在尾部截断 → Recovering（截断后可服务）
/// - 其余 → Healthy
pub fn recover(
    wal_dir: &Path,
    max_payload: u32,
) -> Result<(Vec<(PathBuf, SegmentScan)>, RecoveryReport), WalError> {
    let mut report = RecoveryReport {
        segments_scanned: 0,
        event_records: 0,
        ack_records: 0,
        acked_sequence: 0,
        replay_events: Vec::new(),
        replay_sequences: Vec::new(),
        truncations: Vec::new(),
        corruptions: Vec::new(),
        status: WalStatus::Healthy,
    };

    let mut entries: Vec<PathBuf> = std::fs::read_dir(wal_dir)
        .map_err(|source| WalError::Io {
            path: wal_dir.to_path_buf(),
            source,
        })?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().map(|ext| ext == "seg").unwrap_or(false))
        .collect();
    // 按文件名排序 == 按 segment_id 排序（零填充命名保证）
    entries.sort();

    let mut scans = Vec::new();
    for path in &entries {
        report.segments_scanned += 1;
        match scan_segment(path, max_payload) {
            Ok(scan) => {
                for record in &scan.records {
                    match record.record_type {
                        super::format::RecordType::Event => {
                            report.event_records += 1;
                        }
                        super::format::RecordType::Ack => {
                            report.ack_records += 1;
                            if let Some(acked) = decode_ack_payload(&record.payload) {
                                report.acked_sequence = report.acked_sequence.max(acked);
                            }
                        }
                    }
                }

                if scan.truncated_tail_bytes > 0 {
                    warn!(
                        segment = scan.header.segment_id,
                        file = %path.display(),
                        bytes = scan.truncated_tail_bytes,
                        "wal truncated tail; truncating to last complete record"
                    );
                    truncate_segment_tail(path, scan.truncated_tail_bytes)?;
                    report.truncations.push(TruncationAudit {
                        segment_id: scan.header.segment_id,
                        file: path.display().to_string(),
                        truncated_bytes: scan.truncated_tail_bytes,
                        last_complete_sequence: scan.last_complete_sequence,
                        action: "truncated to last complete record".to_string(),
                    });
                    if report.status == WalStatus::Healthy {
                        report.status = WalStatus::Recovering;
                    }
                }

                scans.push((path.clone(), scan));
            }
            Err(err) => {
                // 真实损坏：保留现场，报告为 Failed，不删除文件
                error!(
                    file = %path.display(),
                    error = %err,
                    "wal segment corrupt; entering Failed state, file preserved"
                );
                report.corruptions.push(CorruptionReport {
                    file: path.display().to_string(),
                    error: err.to_string(),
                });
                report.status = WalStatus::Failed;
                return Ok((scans, report));
            }
        }
    }

    let mut unconfirmed: Vec<_> = scans
        .iter()
        .flat_map(|(_, scan)| &scan.records)
        .filter(|record| {
            record.record_type == super::format::RecordType::Event
                && record.sequence > report.acked_sequence
        })
        .collect();
    unconfirmed.sort_by_key(|record| record.sequence);
    for record in unconfirmed {
        report.replay_events.push(decode_event(&record.payload)?);
        report.replay_sequences.push(record.sequence);
    }

    info!(
        segments = report.segments_scanned,
        events = report.event_records,
        acked = report.acked_sequence,
        replay = report.replay_events.len(),
        status = ?report.status,
        "wal recovery scan complete"
    );

    Ok((scans, report))
}

/// 截断 Segment 尾部到 `keep_bytes`。
pub fn truncate_segment_tail(path: &Path, remove_bytes: u64) -> Result<(), WalError> {
    use std::fs::OpenOptions;

    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|source| WalError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let len = file
        .metadata()
        .map_err(|source| WalError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .len();
    let new_len = len.saturating_sub(remove_bytes);
    file.set_len(new_len).map_err(|source| WalError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.sync_data().map_err(|source| WalError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wal::config::WalConfig;
    use crate::wal::format::WalRecord;
    use crate::wal::segment::{encode_event_record, SegmentWriter};
    use chrono::Utc;
    use aegirn_app_common::DeviceId;
    use aegirn_event_model::{EventType, Severity, UnifiedEvent};

    fn sample_event() -> UnifiedEvent {
        UnifiedEvent::new(
            DeviceId::new(),
            EventType::System,
            Utc::now(),
            "recovery.test",
            Severity::Low,
            serde_json::json!({"v": 1}),
        )
    }

    fn setup_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path()).unwrap();
        dir
    }

    #[test]
    fn recover_empty_dir_is_healthy() {
        let dir = setup_dir();
        let (_, report) = recover(dir.path(), 16 * 1024 * 1024).unwrap();
        assert_eq!(report.status, WalStatus::Healthy);
        assert_eq!(report.segments_scanned, 0);
        assert!(report.replay_events.is_empty());
    }

    #[test]
    fn unacked_events_are_replayed_in_order() {
        let dir = setup_dir();
        let cfg = WalConfig {
            dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        let mut writer = SegmentWriter::create(&cfg, 1).unwrap();
        let events: Vec<UnifiedEvent> = (0..5).map(|_| sample_event()).collect();
        for (i, e) in events.iter().enumerate() {
            let encoded = encode_event_record(e, (i + 1) as u64, cfg.max_record_payload).unwrap();
            writer.append_encoded(&encoded).unwrap();
        }
        writer.sync().unwrap();
        let path = writer.path().to_path_buf();
        drop(writer);

        let (_, report) = recover(dir.path(), cfg.max_record_payload).unwrap();
        assert_eq!(report.status, WalStatus::Healthy);
        assert_eq!(report.acked_sequence, 0);
        assert_eq!(report.replay_events.len(), 5);
        // 顺序校验：replay 顺序与写入顺序一致
        for (i, e) in report.replay_events.iter().enumerate() {
            assert_eq!(e.event_id, events[i].event_id);
        }
        let _ = path;
    }

    #[test]
    fn acked_events_are_not_replayed() {
        let dir = setup_dir();
        let cfg = WalConfig {
            dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        let mut writer = SegmentWriter::create(&cfg, 1).unwrap();
        let events: Vec<UnifiedEvent> = (0..5).map(|_| sample_event()).collect();
        for (i, e) in events.iter().enumerate() {
            let encoded = encode_event_record(e, (i + 1) as u64, cfg.max_record_payload).unwrap();
            writer.append_encoded(&encoded).unwrap();
        }
        // 确认前 3 条：写入 Ack 记录（acked_sequence=3）
        let ack = WalRecord::ack(6, 3);
        writer
            .append_encoded(&ack.encode_exact(cfg.max_record_payload).unwrap())
            .unwrap();
        writer.sync().unwrap();
        let path = writer.path().to_path_buf();
        drop(writer);

        let (_, report) = recover(dir.path(), cfg.max_record_payload).unwrap();
        assert_eq!(report.acked_sequence, 3);
        assert_eq!(report.replay_events.len(), 2, "only unacked events replay");
        assert_eq!(report.replay_events[0].event_id, events[3].event_id);
        assert_eq!(report.replay_events[1].event_id, events[4].event_id);
        let _ = path;
    }

    #[test]
    fn truncated_tail_is_reported_and_recovering() {
        let dir = setup_dir();
        let cfg = WalConfig {
            dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        let mut writer = SegmentWriter::create(&cfg, 1).unwrap();
        let e1 = sample_event();
        let e2 = sample_event();
        let r1 = encode_event_record(&e1, 1, cfg.max_record_payload).unwrap();
        let r2 = encode_event_record(&e2, 2, cfg.max_record_payload).unwrap();
        writer.append_encoded(&r1).unwrap();
        writer.sync().unwrap();
        writer.append_encoded(&r2[..r2.len() / 2]).unwrap();
        let path = writer.path().to_path_buf();
        drop(writer);

        let (_, report) = recover(dir.path(), cfg.max_record_payload).unwrap();
        assert_eq!(report.status, WalStatus::Recovering);
        assert_eq!(report.truncations.len(), 1);
        assert_eq!(report.truncations[0].truncated_bytes, (r2.len() / 2) as u64);
        assert_eq!(report.replay_events.len(), 1, "complete record survives");

        // 截断后文件可再次干净恢复（幂等）
        let (_, report2) = recover(dir.path(), cfg.max_record_payload).unwrap();
        assert_eq!(
            report2.status,
            WalStatus::Healthy,
            "second recovery is clean"
        );
        assert_eq!(report2.truncations.len(), 0);
        assert_eq!(report2.replay_events.len(), 1);
        let _ = path;
    }

    #[test]
    fn crc_corruption_enters_failed_state_and_preserves_file() {
        let dir = setup_dir();
        let cfg = WalConfig {
            dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        let mut writer = SegmentWriter::create(&cfg, 1).unwrap();
        let e1 = sample_event();
        let e2 = sample_event();
        let r1 = encode_event_record(&e1, 1, cfg.max_record_payload).unwrap();
        let r2 = encode_event_record(&e2, 2, cfg.max_record_payload).unwrap();
        writer.append_encoded(&r1).unwrap();
        writer.sync().unwrap();
        writer.append_encoded(&r2).unwrap();
        writer.sync().unwrap();
        let path = writer.path().to_path_buf();
        drop(writer);

        // 破坏第一条记录的 payload（非尾部损坏）
        let mut file_bytes = std::fs::read(&path).unwrap();
        let idx =
            crate::wal::format::SEGMENT_HEADER_LEN + crate::wal::format::RECORD_HEADER_LEN + 2;
        file_bytes[idx] ^= 0xFF;
        std::fs::write(&path, &file_bytes).unwrap();

        let (_, report) = recover(dir.path(), cfg.max_record_payload).unwrap();
        assert_eq!(
            report.status,
            WalStatus::Failed,
            "corruption must fail loudly"
        );
        assert_eq!(report.corruptions.len(), 1);
        // 现场保留：文件仍在且未被删除
        assert!(path.exists(), "corrupted file must be preserved");
        let _ = r2;
    }

    #[test]
    fn multi_segment_recovery_in_order() {
        let dir = setup_dir();
        let cfg = WalConfig {
            dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        let events: Vec<UnifiedEvent> = (0..6).map(|_| sample_event()).collect();

        // Segment 1: events 1-3 (acked), Segment 2: events 4-6 (unacked)
        let mut w1 = SegmentWriter::create(&cfg, 1).unwrap();
        for (i, e) in events.iter().take(3).enumerate() {
            let encoded = encode_event_record(e, (i + 1) as u64, cfg.max_record_payload).unwrap();
            w1.append_encoded(&encoded).unwrap();
        }
        let ack = WalRecord::ack(9, 3);
        w1.append_encoded(&ack.encode_exact(cfg.max_record_payload).unwrap())
            .unwrap();
        w1.sync().unwrap();
        drop(w1);

        let mut w2 = SegmentWriter::create(&cfg, 2).unwrap();
        for (i, e) in events.iter().skip(3).enumerate() {
            let encoded = encode_event_record(e, (i + 4) as u64, cfg.max_record_payload).unwrap();
            w2.append_encoded(&encoded).unwrap();
        }
        w2.sync().unwrap();
        drop(w2);

        let (_, report) = recover(dir.path(), cfg.max_record_payload).unwrap();
        assert_eq!(report.segments_scanned, 2);
        assert_eq!(report.acked_sequence, 3);
        assert_eq!(report.replay_events.len(), 3);
        for (i, e) in report.replay_events.iter().enumerate() {
            assert_eq!(e.event_id, events[3 + i].event_id);
        }
    }

    #[test]
    fn unknown_version_enters_failed_state() {
        let dir = setup_dir();
        let cfg = WalConfig {
            dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        let mut writer = SegmentWriter::create(&cfg, 1).unwrap();
        let e = sample_event();
        writer
            .append_encoded(&encode_event_record(&e, 1, cfg.max_record_payload).unwrap())
            .unwrap();
        writer.sync().unwrap();
        let path = writer.path().to_path_buf();
        drop(writer);

        // 改写版本号为 99（重算头 CRC 模拟"合法但未知版本"的文件）
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[4..6].copy_from_slice(&99u16.to_le_bytes());
        let crc = crc32fast::hash(&bytes[0..32]);
        bytes[32..36].copy_from_slice(&crc.to_le_bytes());
        std::fs::write(&path, &bytes).unwrap();

        let (_, report) = recover(dir.path(), cfg.max_record_payload).unwrap();
        assert_eq!(report.status, WalStatus::Failed);
        assert!(path.exists(), "unknown-version file must be preserved");
    }
}
