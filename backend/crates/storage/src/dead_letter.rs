//! 死信隔离：把无法写入数据库的事件落盘保留，避免单个事件永久阻塞 WAL 确认前缀。
//!
//! 设计约束：
//! - 只在事件被判定为**不可重试**（字段越界、载荷非法）时写入，数据库故障仍走重试与重放；
//! - 写死信失败时不确认该事件，宁可阻塞也不静默丢弃；
//! - 文件为追加式 JSONL，按大小轮转，位于 WAL 目录下的 `dead_letter/`。

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::Utc;
use usp_app_common::{USPError, USPResult};
use usp_event_model::UnifiedEvent;

/// 单个死信文件的大小上限，超过后轮转。
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// 死信目录与当前文件的写入器。多消费者共享，写入串行化。
pub struct DeadLetter {
    dir: PathBuf,
    lock: Mutex<()>,
}

impl DeadLetter {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            lock: Mutex::new(()),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// 追加一条死信记录，返回写入的文件路径。
    pub fn append(
        &self,
        event: &UnifiedEvent,
        sequence: Option<u64>,
        code: &str,
        reason: &str,
    ) -> USPResult<PathBuf> {
        let record = serde_json::json!({
            "quarantined_at": Utc::now(),
            "sequence": sequence,
            "event_id": event.event_id.to_string(),
            "event_time": event.event_time,
            "device_id": event.device_id.to_string(),
            "event_type": event.event_type.as_str(),
            "severity": event.severity as i8,
            "source": event.source,
            "code": code,
            "reason": reason,
            // 保留原始载荷，供人工复核与补写，代价是死信文件含有明文事件内容。
            "payload": event.payload,
        });
        let mut line = serde_json::to_vec(&record)
            .map_err(|error| USPError::Internal(format!("dead letter encode failed: {error}")))?;
        line.push(b'\n');

        let _guard = self
            .lock
            .lock()
            .map_err(|_| USPError::Internal("dead letter lock poisoned".into()))?;
        fs::create_dir_all(&self.dir)?;
        let path = self.rotate_if_needed()?;
        let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
        file.write_all(&line)?;
        file.flush()?;
        Ok(path)
    }

    fn rotate_if_needed(&self) -> USPResult<PathBuf> {
        let path = self.current_path();
        let too_large = fs::metadata(&path).map(|meta| meta.len() >= MAX_FILE_BYTES).unwrap_or(false);
        if too_large {
            let suffix = Utc::now().timestamp_millis();
            let rotated = self.dir.join(format!("events-{suffix}.jsonl"));
            fs::rename(&path, &rotated)?;
        }
        Ok(path)
    }

    fn current_path(&self) -> PathBuf {
        self.dir.join("events.jsonl")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use usp_app_common::DeviceId;
    use usp_event_model::{EventType, Severity};

    fn event() -> UnifiedEvent {
        UnifiedEvent::new(
            DeviceId::new(),
            EventType::System,
            Utc::now(),
            "dead-letter.test",
            Severity::High,
            serde_json::json!({"k": "v"}),
        )
    }

    #[test]
    fn appends_jsonl_records() {
        let dir = tempfile::tempdir().unwrap();
        let dead = DeadLetter::new(dir.path().join("dead_letter"));
        let event = event();
        let path = dead
            .append(&event, Some(7), "E_INVALID_INPUT", "source too long")
            .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 1);
        let parsed: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
        assert_eq!(parsed["event_id"], event.event_id.to_string());
        assert_eq!(parsed["sequence"], 7);
        assert_eq!(parsed["code"], "E_INVALID_INPUT");
        assert_eq!(parsed["payload"]["k"], "v");

        dead.append(&event, None, "E_INVALID_INPUT", "again").unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
    }
}
