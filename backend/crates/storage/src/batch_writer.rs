//! 批量持久化写入器（阶段 2 / M5）。
//!
//! 只有本模块（storage crate）执行数据库写入。提供事务、幂等插入、
//! 指数退避重试与连接池健康检查。

use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::{MySql, QueryBuilder, Transaction};
use tracing::{debug, warn};
use usp_app_common::{USPError, USPResult};
use usp_event_model::UnifiedEvent;

use crate::database::Database;

/// 批量写入配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BatchWriterConfig {
    /// 单批次最大事件数。
    pub batch_size: usize,
    /// 最大等待时间（毫秒）——由上层批处理器使用。
    pub max_wait_ms: u64,
    /// 写入失败最大重试次数。
    pub max_retries: u32,
    /// 重试基础退避（毫秒）。
    pub retry_base_ms: u64,
}

impl Default for BatchWriterConfig {
    fn default() -> Self {
        Self {
            batch_size: 500,
            max_wait_ms: 200,
            max_retries: 3,
            retry_base_ms: 100,
        }
    }
}

impl BatchWriterConfig {
    pub fn validate(&self) -> USPResult<()> {
        if self.batch_size == 0 || self.batch_size > 10_000 {
            return Err(USPError::Config("batch_size must be 1..=10000".to_string()));
        }
        if self.max_wait_ms < 10 {
            return Err(USPError::Config("max_wait_ms must be >= 10".to_string()));
        }
        if self.max_retries > 10 {
            return Err(USPError::Config("max_retries must be <= 10".to_string()));
        }
        if self.retry_base_ms < 10 {
            return Err(USPError::Config("retry_base_ms must be >= 10".to_string()));
        }
        Ok(())
    }
}

/// 批量写入结果。
#[derive(Debug, Clone, Default)]
pub struct BatchWriteResult {
    /// 实际新插入的行数。
    pub inserted: u64,
    /// 因幂等（重复 event_id）被忽略的行数。
    pub duplicates: u64,
    /// 重试次数。
    pub retries: u32,
}

/// 批量写入器。
pub struct BatchWriter {
    config: BatchWriterConfig,
}

impl BatchWriter {
    pub fn new(config: BatchWriterConfig) -> USPResult<Self> {
        config.validate()?;
        Ok(Self { config })
    }

    /// 连接池健康检查。
    pub async fn health_check(db: &Database) -> USPResult<()> {
        db.health_check().await
    }

    /// 幂等批量写入。
    ///
    /// 使用 `INSERT ... ON DUPLICATE KEY UPDATE`，以 (event_id, event_time) 为主键实现幂等。
    /// 返回 inserted/duplicates 计数，用于区分真实写入与重复重放。
    /// 失败时指数退避重试；事务失败整体回滚，批次由调用方决定是否重投（幂等保证安全）。
    pub async fn write_batch(
        &self,
        db: &Database,
        events: &[UnifiedEvent],
    ) -> USPResult<BatchWriteResult> {
        if events.is_empty() {
            return Ok(BatchWriteResult::default());
        }
        if events.len() > self.config.batch_size {
            return Err(USPError::InvalidInput(format!(
                "batch too large: {} > {}",
                events.len(),
                self.config.batch_size
            )));
        }

        let mut result = BatchWriteResult::default();
        let mut attempt = 0u32;

        loop {
            match self.write_once(db, events).await {
                Ok((inserted, duplicates)) => {
                    result.inserted = inserted;
                    result.duplicates = duplicates;
                    result.retries = attempt;
                    return Ok(result);
                }
                Err(err) => {
                    if !err.is_retryable() || attempt >= self.config.max_retries {
                        warn!(attempt = attempt, error = %err, "batch write failed permanently");
                        return Err(err);
                    }
                    attempt += 1;
                    let backoff = self.config.retry_base_ms * (1u64 << (attempt - 1));
                    warn!(attempt = attempt, backoff_ms = backoff, "batch write retrying");
                    tokio::time::sleep(Duration::from_millis(backoff)).await;
                }
            }
        }
    }

    async fn write_once(
        &self,
        db: &Database,
        events: &[UnifiedEvent],
    ) -> USPResult<(u64, u64)> {
        let mut tx: Transaction<'_, MySql> = db.begin().await?;

        // INSERT IGNORE：主键冲突时跳过（幂等），rows_affected 精确等于新增行数。
        let mut builder: QueryBuilder<'_, MySql> = QueryBuilder::new(
            "INSERT IGNORE INTO security_event (event_id, device_id, event_type, event_time, ingest_time, source, process_instance_id, severity, correlation_id, schema_version, payload, dedup_key) ",
        );
        builder.push_values(events, |mut b, event| {
            b.push_bind(event.event_id.to_string())
                .push_bind(event.device_id.as_uuid())
                .push_bind(event.event_type.as_str())
                .push_bind(event.event_time)
                .push_bind(event.ingest_time)
                .push_bind(event.source.clone())
                .push_bind(event.process_instance_id.map(|v| v.as_uuid()))
                .push_bind(event.severity as i8)
                .push_bind(event.correlation_id.map(|v| v.as_uuid()))
                .push_bind(event.schema_version as i16)
                .push_bind(event.payload.clone())
                .push_bind(event.dedup_key.clone());
        });
        let query = builder.build();
        let affected = query
            .execute(&mut *tx)
            .await
            .map_err(|e| USPError::Database(format!("batch insert failed: {}", e)))?
            .rows_affected();

        tx.commit()
            .await
            .map_err(|e| USPError::Database(format!("commit failed: {}", e)))?;

        // INSERT IGNORE 下 rows_affected = 实际插入行数；
        // 差值即为被幂等跳过的重复事件数。
        let duplicates = events.len() as u64 - affected;
        debug!(inserted = affected, duplicates = duplicates, "batch committed");
        Ok((affected, duplicates))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation() {
        let cfg = BatchWriterConfig::default();
        cfg.validate().unwrap();
        let mut bad = cfg;
        bad.batch_size = 0;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn writer_creation_validates_config() {
        assert!(BatchWriter::new(BatchWriterConfig::default()).is_ok());
        let bad = BatchWriterConfig {
            max_retries: 99,
            ..Default::default()
        };
        assert!(BatchWriter::new(bad).is_err());
    }

    #[test]
    fn retry_config_defaults() {
        let cfg = BatchWriterConfig::default();
        assert_eq!(cfg.max_retries, 3);
        assert_eq!(cfg.batch_size, 500);
    }
}
