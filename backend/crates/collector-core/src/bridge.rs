//! 采集回调与异步分发之间的有界桥接队列（进程事件与文件事件共用）。
//!
//! ETW 回调运行在 `ProcessTrace` 线程上，**绝不能阻塞**：一旦阻塞，ETW 缓冲区会积压并丢事件。
//! 因此回调只做解码 + `try_send`，队列满即丢弃并计数；下游背压由流水线队列承担。
//!
//! 每个采集器各有一条独立的桥接队列：文件事件洪峰不会挤占进程事件的队列，
//! 两类事件的丢弃分别计数，便于定位"是谁在丢"。

use std::fmt;
use std::marker::PhantomData;

use tokio::sync::mpsc;

use crate::event::RawProcessEvent;
use crate::file_event::FileSignal;

/// 桥接投递结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeOffer {
    Accepted,
    /// 队列已满：事件被丢弃（必须计入指标）。
    DroppedFull,
    /// 接收端已关闭（采集器正在停止）。
    Closed,
}

/// 桥接队列的生产端（可在回调线程上克隆使用）。
pub struct Bridge<T> {
    tx: mpsc::Sender<T>,
    capacity: usize,
    _marker: PhantomData<T>,
}

impl<T> Clone for Bridge<T> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            capacity: self.capacity,
            _marker: PhantomData,
        }
    }
}

impl<T> fmt::Debug for Bridge<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Bridge")
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

impl<T> Bridge<T> {
    pub fn try_offer(&self, event: T) -> BridgeOffer {
        match self.tx.try_send(event) {
            Ok(()) => BridgeOffer::Accepted,
            Err(mpsc::error::TrySendError::Full(_)) => BridgeOffer::DroppedFull,
            Err(mpsc::error::TrySendError::Closed(_)) => BridgeOffer::Closed,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

/// 创建有界桥接队列。容量必须为正，调用方负责校验配置。
pub fn channel<T>(capacity: usize) -> (Bridge<T>, mpsc::Receiver<T>) {
    let capacity = capacity.max(1);
    let (tx, rx) = mpsc::channel(capacity);
    (
        Bridge {
            tx,
            capacity,
            _marker: PhantomData,
        },
        rx,
    )
}

/// 进程事件桥接队列。
pub type EventBridge = Bridge<RawProcessEvent>;
/// 文件事件桥接队列。
pub type FileEventBridge = Bridge<FileSignal>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::ProcessEventKind;
    use crate::file_event::FileEventKind;
    use crate::file_event::RawFileEvent;
    use chrono::Utc;

    fn raw(pid: u32) -> RawProcessEvent {
        RawProcessEvent {
            kind: ProcessEventKind::Start,
            recorded_at: Utc::now(),
            pid,
            parent_pid: None,
            image_name: None,
            image_path: None,
            command_line: None,
            user_sid: None,
            user_name: None,
            session_id: None,
            exit_status: None,
            process_exit_time: None,
            process_create_time: None,
            provider_event_id: 1,
            provider_event_version: 0,
            missing: Vec::new(),
        }
    }

    fn raw_file(pid: u32) -> FileSignal {
        FileSignal::Event(RawFileEvent {
            kind: FileEventKind::Write,
            recorded_at: Utc::now(),
            pid,
            tid: None,
            file_object: Some(pid as u64),
            file_key: None,
            raw_path: None,
            raw_old_path: None,
            path: None,
            old_path: None,
            io_size: None,
            create_attributes: None,
            provider_event_id: 16,
            provider_event_version: 1,
            missing: Vec::new(),
        })
    }

    #[tokio::test]
    async fn bridge_is_bounded_and_reports_full() {
        let (bridge, mut rx) = channel(2);
        assert_eq!(bridge.try_offer(raw(1)), BridgeOffer::Accepted);
        assert_eq!(bridge.try_offer(raw(2)), BridgeOffer::Accepted);
        assert_eq!(bridge.try_offer(raw(3)), BridgeOffer::DroppedFull);
        assert!(rx.recv().await.is_some());
        assert_eq!(bridge.try_offer(raw(4)), BridgeOffer::Accepted);
    }

    #[tokio::test]
    async fn closed_bridge_reports_closed() {
        let (bridge, rx) = channel(4);
        drop(rx);
        assert_eq!(bridge.try_offer(raw(9)), BridgeOffer::Closed);
        assert!(bridge.is_closed());
    }

    /// 文件事件队列与进程事件队列互相独立：文件洪峰不阻塞进程投递。
    #[tokio::test]
    async fn file_and_process_queues_are_independent() {
        let (file_bridge, mut file_rx): (FileEventBridge, _) = channel(2);
        let (process_bridge, mut process_rx): (EventBridge, _) = channel(2);
        assert_eq!(file_bridge.try_offer(raw_file(1)), BridgeOffer::Accepted);
        assert_eq!(file_bridge.try_offer(raw_file(2)), BridgeOffer::Accepted);
        assert_eq!(file_bridge.try_offer(raw_file(3)), BridgeOffer::DroppedFull);
        assert_eq!(process_bridge.try_offer(raw(1)), BridgeOffer::Accepted);
        assert!(file_rx.recv().await.is_some());
        assert!(process_rx.recv().await.is_some());
    }
}
