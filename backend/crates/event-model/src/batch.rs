//! 批量持久化端口（阶段 3 / M4-C）。
//!
//! 与 [`crate::sink::EventSink`] 同层：定义在 event-model，让 storage 实现它而不必依赖
//! event-pipeline（维持"存储层不感知流水线实现"的分层）。
//!
//! 两阶段协议（为什么不能合成一次 `persist`）：
//!
//! ```text
//! stage(events)  -> StagedBatch { first_sequence, last_sequence }   // 只写 WAL 一次
//! commit(staged) -> BatchPersistOutcome                            // MySQL 事务 + 前缀 Ack，可重试
//! ```
//!
//! 若合成一步，MySQL 提交失败后重试会再次 append：同一事件在 WAL 中出现两条不同 sequence，
//! 崩溃重放时产生重复写，WAL 体积与序号语义被污染。拆成两步后，重试只重复 commit。

use async_trait::async_trait;
use aegirn_app_common::AEGIRNResult;

use crate::model::UnifiedEvent;

/// 批次句柄：由 `stage` 产生，交给 `commit`。只记录序号区间，不复制事件。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StagedBatch {
    /// 批次内第一条事件的 WAL sequence。
    pub first_sequence: u64,
    /// 批次内最后一条事件的 WAL sequence（前缀 Ack 以此为界）。
    pub last_sequence: u64,
    /// 批次内事件数。
    pub events: usize,
}

/// 持久化结果。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchPersistOutcome {
    /// 实际写入 MySQL 的新行数。
    pub persisted: u64,
    /// 因幂等被忽略的重复行数。
    pub duplicates: u64,
    /// 因不可重试错误被隔离到死信的事件数。
    pub quarantined: u64,
}

/// 批量持久化端口。实现者必须保证：
/// - `stage` 只在事件真正写入 WAL 成功后返回，且返回连续序号区间；
/// - `commit` 成功意味着 MySQL 事务已提交且前缀 Ack 已推进；
/// - `commit` 重试**不得**重新 append；
/// - `commit` 返回可重试错误时事件仍在 WAL 中，不会丢失。
#[async_trait]
pub trait BatchEventSink: Send + Sync {
    async fn stage(&self, events: &[UnifiedEvent]) -> AEGIRNResult<StagedBatch>;

    async fn commit(
        &self,
        staged: &StagedBatch,
        events: &[UnifiedEvent],
    ) -> AEGIRNResult<BatchPersistOutcome>;

    /// 最近一次 commit 等待 SQLite 写锁的耗时（由存储实现上报，供逐 lane 指标）。
    /// 默认实现返回 None（测试替身/无数据库 sink 不产生写锁等待样本）。
    fn take_write_lock_wait(&self) -> Option<std::time::Duration> {
        None
    }

    fn name(&self) -> &'static str {
        "batch-sink"
    }

    /// 记录无法进入持久化路径的丢弃事件。实现者应写入耐久记录；
    /// 默认实现返回 Ok 以兼容测试替身，生产 sink 必须覆盖。
    async fn record_drop(
        &self,
        _source: &str,
        _reason: &str,
        _count: u64,
        _detail: &str,
    ) -> AEGIRNResult<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoopBatch;

    #[async_trait]
    impl BatchEventSink for NoopBatch {
        async fn stage(&self, events: &[UnifiedEvent]) -> AEGIRNResult<StagedBatch> {
            Ok(StagedBatch {
                first_sequence: 1,
                last_sequence: events.len() as u64,
                events: events.len(),
            })
        }

        async fn commit(
            &self,
            _staged: &StagedBatch,
            events: &[UnifiedEvent],
        ) -> AEGIRNResult<BatchPersistOutcome> {
            Ok(BatchPersistOutcome {
                persisted: events.len() as u64,
                ..Default::default()
            })
        }
    }

    #[test]
    fn batch_port_is_object_safe() {
        // 调度器按 `Arc<dyn BatchEventSink>` 持有实现，因此必须 object-safe。
        let sink: std::sync::Arc<dyn BatchEventSink> = std::sync::Arc::new(NoopBatch);
        assert_eq!(sink.name(), "batch-sink");
    }

    #[test]
    fn staged_batch_carries_a_contiguous_range() {
        let staged = StagedBatch {
            first_sequence: 10,
            last_sequence: 14,
            events: 5,
        };
        assert_eq!(staged.last_sequence - staged.first_sequence + 1, 5);
        assert_eq!(BatchPersistOutcome::default().persisted, 0);
    }
}
