use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::FromRow;
use tracing::instrument;
use usp_app_common::{InstanceId, USPError, USPResult};
use uuid::Uuid;

use crate::database::Database;

/// 进程实例记录，供进程详情页与调查时间线使用。
#[derive(Debug, Clone, FromRow, Serialize)]
pub struct ProcessRecord {
    pub instance_id: Uuid,
    pub device_id: Uuid,
    pub pid: u32,
    pub parent_instance_id: Option<Uuid>,
    pub parent_pid: Option<u32>,
    pub process_name: String,
    pub image_path: Option<String>,
    pub command_line: Option<String>,
    pub user_name: Option<String>,
    pub signature_status: i8,
    pub file_hash: Option<String>,
    pub create_time: DateTime<Utc>,
    pub exit_time: Option<DateTime<Utc>>,
}

/// 进程实例仓储。以 `instance_id` 为主键，PID 仅为属性（ADR D3）。
pub struct ProcessRepository;

impl ProcessRepository {
    #[instrument(skip(db))]
    pub async fn upsert(
        db: &Database,
        instance_id: InstanceId,
        device_id: Uuid,
        pid: u32,
        parent_instance_id: Option<InstanceId>,
        parent_pid: Option<u32>,
        process_name: &str,
        image_path: Option<&str>,
        create_time: DateTime<Utc>,
    ) -> USPResult<()> {
        if process_name.is_empty() {
            return Err(USPError::InvalidInput(
                "process_name must not be empty".to_string(),
            ));
        }

        sqlx::query(
            "INSERT INTO process_instance \
             (instance_id, device_id, pid, parent_instance_id, parent_pid, process_name, image_path, signature_status, create_time) \
             VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?) \
             ON DUPLICATE KEY UPDATE process_name = VALUES(process_name), image_path = VALUES(image_path)",
        )
        .bind(instance_id.as_uuid())
        .bind(device_id)
        .bind(pid)
        .bind(parent_instance_id.map(|v| v.as_uuid()))
        .bind(parent_pid)
        .bind(process_name)
        .bind(image_path)
        .bind(create_time)
        .execute(db.pool())
        .await
        .map_err(|e| USPError::Database(format!("process upsert failed: {}", e)))?;
        Ok(())
    }

    pub async fn get(
        db: &Database,
        instance_id: InstanceId,
    ) -> USPResult<Option<ProcessRecord>> {
        let record = sqlx::query_as::<_, ProcessRecord>(
            "SELECT instance_id, device_id, pid, parent_instance_id, parent_pid, process_name, \
             image_path, command_line, user_name, signature_status, file_hash, create_time, exit_time \
             FROM process_instance WHERE instance_id = ?",
        )
        .bind(instance_id.as_uuid())
        .fetch_optional(db.pool())
        .await
        .map_err(|e| USPError::Database(format!("process query failed: {}", e)))?;
        Ok(record)
    }

    /// 查询某父进程的所有子进程。使用实例标识而非 PID（ADR D3）。
    pub async fn children(
        db: &Database,
        parent_instance_id: InstanceId,
    ) -> USPResult<Vec<ProcessRecord>> {
        let records = sqlx::query_as::<_, ProcessRecord>(
            "SELECT instance_id, device_id, pid, parent_instance_id, parent_pid, process_name, \
             image_path, command_line, user_name, signature_status, file_hash, create_time, exit_time \
             FROM process_instance WHERE parent_instance_id = ? ORDER BY create_time",
        )
        .bind(parent_instance_id.as_uuid())
        .fetch_all(db.pool())
        .await
        .map_err(|e| USPError::Database(format!("children query failed: {}", e)))?;
        Ok(records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_id_is_independent_from_pid() {
        let a = InstanceId::new();
        let b = InstanceId::new();
        assert_ne!(a, b);
    }
}
