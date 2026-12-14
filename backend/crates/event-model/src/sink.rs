//! 事件消费者契约。由 event-model 定义，pipeline 与 storage 共同实现。
//!
//! 放置在 model 层是为了让 storage（WAL/BatchSink）无需依赖 pipeline 即可实现
//! 同一消费者接口；event-pipeline 通过 re-export 保持既有路径兼容。

use std::time::Instant;

use aegirn_app_common::AEGIRNResult;

use crate::model::UnifiedEvent;

/// 消费者处理结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsumeOutcome {
    Success,
    Failure,
}

/// 事件消费者 trait。实现者负责处理事件（WAL 落盘、MySQL 批量写入等）。
#[async_trait::async_trait]
pub trait EventSink: Send + Sync + 'static {
    async fn consume(&self, event: UnifiedEvent) -> AEGIRNResult<ConsumeOutcome>;
    async fn consume_received(
        &self,
        event: UnifiedEvent,
        _received_at: Instant,
    ) -> AEGIRNResult<ConsumeOutcome> {
        self.consume(event).await
    }
    fn name(&self) -> &'static str {
        "unnamed-consumer"
    }
}
