//! 采集回调与异步分发之间的有界桥接队列。
//!
//! ETW 回调运行在 `ProcessTrace` 线程上，**绝不能阻塞**：一旦阻塞，ETW 缓冲区会积压并丢事件。
//! 因此回调只做解码 + `try_send`，队列满即丢弃并计数；下游背压由流水线队列承担。

use tokio::sync::mpsc;

use crate::event::RawProcessEvent;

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
#[derive(Debug, Clone)]
pub struct EventBridge {
    tx: mpsc::Sender<RawProcessEvent>,
    capacity: usize,
}

impl EventBridge {
    pub fn try_offer(&self, event: RawProcessEvent) -> BridgeOffer {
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
pub fn channel(capacity: usize) -> (EventBridge, mpsc::Receiver<RawProcessEvent>) {
    let capacity = capacity.max(1);
    let (tx, rx) = mpsc::channel(capacity);
    (EventBridge { tx, capacity }, rx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{ProcessEventKind, RawProcessEvent};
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
}
