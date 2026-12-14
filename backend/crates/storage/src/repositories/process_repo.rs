use std::collections::{HashSet, VecDeque};

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::FromRow;
use tracing::instrument;
use aegirn_app_common::{InstanceId, AEGIRNError, AEGIRNResult};
use uuid::Uuid;

use crate::database::Database;

/// 进程实例记录，供进程详情页与调查时间线使用。
#[derive(Debug, Clone, FromRow, Serialize)]
pub struct ProcessRecord {
    /// CHAR(36) ascii 文本列：以 String 解码，避免 sqlx 将 Uuid 当作 BINARY(16)。
    pub instance_id: String,
    pub device_id: String,
    pub pid: u32,
    pub parent_instance_id: Option<String>,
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

/// 进程树节点（子孙，不含查询根）。ID 保持 CHAR(36) 文本原样，避免二进制/文本混淆。
#[derive(Debug, Clone, Serialize)]
pub struct ProcessTreeNode {
    pub instance_id: String,
    pub parent_instance_id: Option<String>,
    pub pid: u32,
    pub process_name: String,
    pub image_path: Option<String>,
    pub create_time: DateTime<Utc>,
    pub exit_time: Option<DateTime<Utc>>,
    /// 相对查询根的深度；直接子进程为 1。
    pub depth: u32,
}

/// 有界进程树查询的硬上限（防止参数滥用导致大结果集或长事务）。
pub const MAX_TREE_DEPTH: u32 = 16;
pub const MAX_TREE_NODES: usize = 500;
/// 单次子进程查询的行数硬上限。
pub const MAX_CHILDREN: u32 = 200;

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
    ) -> AEGIRNResult<()>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => Self::upsert__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, instance_id, device_id, pid, parent_instance_id, parent_pid, process_name, image_path, create_time).await,
            crate::dialect::DbInner::Sqlite(pool) => Self::upsert__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, instance_id, device_id, pid, parent_instance_id, parent_pid, process_name, image_path, create_time).await,
        }
    }

    async fn upsert__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        instance_id: InstanceId,
        device_id: Uuid,
        pid: u32,
        parent_instance_id: Option<InstanceId>,
        parent_pid: Option<u32>,
        process_name: &str,
        image_path: Option<&str>,
        create_time: DateTime<Utc>,
    ) -> AEGIRNResult<()>
    
    {
        if process_name.is_empty() {
            return Err(AEGIRNError::InvalidInput(
                "process_name must not be empty".to_string(),
            ));
        }

        sqlx::query(
            "INSERT INTO process_instance \
             (instance_id, device_id, pid, parent_instance_id, parent_pid, process_name, image_path, signature_status, create_time) \
             VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?) \
             ON DUPLICATE KEY UPDATE process_name = VALUES(process_name), image_path = VALUES(image_path)",
        )
        .bind(instance_id.as_uuid().to_string())
        .bind(device_id.to_string())
        .bind(pid)
        .bind(parent_instance_id.map(|v| v.as_uuid().to_string()))
        .bind(parent_pid)
        .bind(process_name)
        .bind(image_path)
        .bind(create_time)
        .execute(pool)
        .await
        .map_err(|e| AEGIRNError::Database(format!("process upsert failed: {}", e)))?;
        Ok(())
    }

    async fn upsert__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        instance_id: InstanceId,
        device_id: Uuid,
        pid: u32,
        parent_instance_id: Option<InstanceId>,
        parent_pid: Option<u32>,
        process_name: &str,
        image_path: Option<&str>,
        create_time: DateTime<Utc>,
    ) -> AEGIRNResult<()>
    
    {
        if process_name.is_empty() {
            return Err(AEGIRNError::InvalidInput(
                "process_name must not be empty".to_string(),
            ));
        }

        sqlx::query(&crate::dialect::translate_sql(
            "INSERT INTO process_instance \
             (instance_id, device_id, pid, parent_instance_id, parent_pid, process_name, image_path, signature_status, create_time) \
             VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?) \
             ON DUPLICATE KEY UPDATE process_name = VALUES(process_name), image_path = VALUES(image_path)", dialect))
        .bind(instance_id.as_uuid().to_string())
        .bind(device_id.to_string())
        .bind(pid)
        .bind(parent_instance_id.map(|v| v.as_uuid().to_string()))
        .bind(parent_pid)
        .bind(process_name)
        .bind(image_path)
        .bind(create_time)
        .execute(pool)
        .await
        .map_err(|e| AEGIRNError::Database(format!("process upsert failed: {}", e)))?;
        Ok(())
    }

    pub async fn get(db: &Database, instance_id: InstanceId) -> AEGIRNResult<Option<ProcessRecord>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => Self::get__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, instance_id).await,
            crate::dialect::DbInner::Sqlite(pool) => Self::get__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, instance_id).await,
        }
    }

    async fn get__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        instance_id: InstanceId,
    ) -> AEGIRNResult<Option<ProcessRecord>>
    
    {
        let record = sqlx::query_as::<_, ProcessRecord>(
            "SELECT instance_id, device_id, pid, parent_instance_id, parent_pid, process_name, \
             image_path, command_line, user_name, signature_status, file_hash, create_time, exit_time \
             FROM process_instance WHERE instance_id = ?",
        )
        .bind(instance_id.as_uuid().to_string())
        .fetch_optional(pool)
        .await
        .map_err(|e| AEGIRNError::Database(format!("process query failed: {}", e)))?;
        Ok(record)
    }

    async fn get__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        instance_id: InstanceId,
    ) -> AEGIRNResult<Option<ProcessRecord>>
    
    {
        let record = sqlx::query_as::<_, ProcessRecord>(
            "SELECT instance_id, device_id, pid, parent_instance_id, parent_pid, process_name, \
             image_path, command_line, user_name, signature_status, file_hash, create_time, exit_time \
             FROM process_instance WHERE instance_id = ?",
        )
        .bind(instance_id.as_uuid().to_string())
        .fetch_optional(pool)
        .await
        .map_err(|e| AEGIRNError::Database(format!("process query failed: {}", e)))?;
        Ok(record)
    }

    /// 按 `instance_id` 标记进程退出时间。**绝不按 PID 更新**：PID 可能被复用，
    /// 错误按 PID 更新会把退出写到另一个进程实例上。
    ///
    /// 幂等保护：
    /// - `exit_time IS NULL` 只写一次，重复退出/迟到事件不会覆盖；
    /// - `create_time <= exit_time` 拒绝时间倒置的异常事件（PID 复用/时钟异常）。
    /// 返回实际更新行数（0 表示实例不存在、已退出或时间异常）。
    pub async fn mark_exit(
        db: &Database,
        instance_id: InstanceId,
        exit_time: DateTime<Utc>,
    ) -> AEGIRNResult<u64>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => Self::mark_exit__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, instance_id, exit_time).await,
            crate::dialect::DbInner::Sqlite(pool) => Self::mark_exit__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, instance_id, exit_time).await,
        }
    }

    async fn mark_exit__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        instance_id: InstanceId,
        exit_time: DateTime<Utc>,
    ) -> AEGIRNResult<u64>
    
    {
        let result = sqlx::query(
            "UPDATE process_instance SET exit_time = ? \
             WHERE instance_id = ? AND exit_time IS NULL AND create_time <= ?",
        )
        .bind(exit_time)
        .bind(instance_id.as_uuid().to_string())
        .bind(exit_time)
        .execute(pool)
        .await
        .map_err(|e| AEGIRNError::Database(format!("process exit update failed: {e}")))?;
        Ok(result.rows_affected())
    }

    async fn mark_exit__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        instance_id: InstanceId,
        exit_time: DateTime<Utc>,
    ) -> AEGIRNResult<u64>
    
    {
        let result = sqlx::query(
            "UPDATE process_instance SET exit_time = ? \
             WHERE instance_id = ? AND exit_time IS NULL AND create_time <= ?",
        )
        .bind(exit_time)
        .bind(instance_id.as_uuid().to_string())
        .bind(exit_time)
        .execute(pool)
        .await
        .map_err(|e| AEGIRNError::Database(format!("process exit update failed: {e}")))?;
        Ok(result.rows_affected())
    }

    /// 从指定实例查询有界的多层子孙树（BFS，按层展开）。
    ///
    /// - 仅按 `parent_instance_id`（InstanceId）关联，绝不按 PID；
    /// - `visited` 同时防重复节点与循环引用；
    /// - 父进程已退出不影响关系查询，返回其 `create_time`/`exit_time`；
    /// - 每批查询命中已有 `idx_parent` 索引，结果受 `max_depth`/`max_nodes` 双重限制；
    /// - 返回不含根节点；深度从 1 开始。
    pub async fn descendants(
        db: &Database,
        root: InstanceId,
        max_depth: u32,
        max_nodes: usize,
    ) -> AEGIRNResult<Vec<ProcessTreeNode>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => Self::descendants__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, root, max_depth, max_nodes).await,
            crate::dialect::DbInner::Sqlite(pool) => Self::descendants__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, root, max_depth, max_nodes).await,
        }
    }

    async fn descendants__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        root: InstanceId,
        max_depth: u32,
        max_nodes: usize,
    ) -> AEGIRNResult<Vec<ProcessTreeNode>>
    
    {
        let max_depth = max_depth.min(MAX_TREE_DEPTH).max(1);
        let max_nodes = max_nodes.min(MAX_TREE_NODES).max(1);
        let root_id = root.as_uuid().to_string();
        let root_exists =
            sqlx::query_as::<_, (i64,)>("SELECT 1 FROM process_instance WHERE instance_id = ?")
                .bind(&root_id)
                .fetch_optional(pool)
                .await
                .map_err(|e| AEGIRNError::Database(format!("process tree root query failed: {e}")))?;
        if root_exists.is_none() {
            return Ok(Vec::new());
        }

        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(root_id.clone());
        let mut queue: VecDeque<(String, u32)> = VecDeque::from([(root_id, 0)]);
        let mut nodes: Vec<ProcessTreeNode> = Vec::new();

        while let Some((parent, depth)) = queue.pop_front() {
            if nodes.len() >= max_nodes || depth >= max_depth {
                continue;
            }
            let rows = sqlx::query_as::<_, ProcessRecord>(
                "SELECT instance_id, device_id, pid, parent_instance_id, parent_pid, process_name, \
                 image_path, command_line, user_name, signature_status, file_hash, create_time, exit_time \
                 FROM process_instance WHERE parent_instance_id = ? ORDER BY create_time",
            )
            .bind(&parent)
            .fetch_all(pool)
            .await
            .map_err(|e| AEGIRNError::Database(format!("process tree query failed: {e}")))?;

            for row in rows {
                if nodes.len() >= max_nodes {
                    break;
                }
                if !visited.insert(row.instance_id.clone()) {
                    continue; // 重复节点或循环引用
                }
                queue.push_back((row.instance_id.clone(), depth + 1));
                nodes.push(ProcessTreeNode {
                    instance_id: row.instance_id,
                    parent_instance_id: row.parent_instance_id,
                    pid: row.pid,
                    process_name: row.process_name,
                    image_path: row.image_path,
                    create_time: row.create_time,
                    exit_time: row.exit_time,
                    depth: depth + 1,
                });
            }
        }
        Ok(nodes)
    }

    async fn descendants__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        root: InstanceId,
        max_depth: u32,
        max_nodes: usize,
    ) -> AEGIRNResult<Vec<ProcessTreeNode>>
    
    {
        let max_depth = max_depth.min(MAX_TREE_DEPTH).max(1);
        let max_nodes = max_nodes.min(MAX_TREE_NODES).max(1);
        let root_id = root.as_uuid().to_string();
        let root_exists =
            sqlx::query_as::<_, (i64,)>("SELECT 1 FROM process_instance WHERE instance_id = ?")
                .bind(&root_id)
                .fetch_optional(pool)
                .await
                .map_err(|e| AEGIRNError::Database(format!("process tree root query failed: {e}")))?;
        if root_exists.is_none() {
            return Ok(Vec::new());
        }

        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(root_id.clone());
        let mut queue: VecDeque<(String, u32)> = VecDeque::from([(root_id, 0)]);
        let mut nodes: Vec<ProcessTreeNode> = Vec::new();

        while let Some((parent, depth)) = queue.pop_front() {
            if nodes.len() >= max_nodes || depth >= max_depth {
                continue;
            }
            let rows = sqlx::query_as::<_, ProcessRecord>(
                "SELECT instance_id, device_id, pid, parent_instance_id, parent_pid, process_name, \
                 image_path, command_line, user_name, signature_status, file_hash, create_time, exit_time \
                 FROM process_instance WHERE parent_instance_id = ? ORDER BY create_time",
            )
            .bind(&parent)
            .fetch_all(pool)
            .await
            .map_err(|e| AEGIRNError::Database(format!("process tree query failed: {e}")))?;

            for row in rows {
                if nodes.len() >= max_nodes {
                    break;
                }
                if !visited.insert(row.instance_id.clone()) {
                    continue; // 重复节点或循环引用
                }
                queue.push_back((row.instance_id.clone(), depth + 1));
                nodes.push(ProcessTreeNode {
                    instance_id: row.instance_id,
                    parent_instance_id: row.parent_instance_id,
                    pid: row.pid,
                    process_name: row.process_name,
                    image_path: row.image_path,
                    create_time: row.create_time,
                    exit_time: row.exit_time,
                    depth: depth + 1,
                });
            }
        }
        Ok(nodes)
    }

    /// 查询某父进程的子进程（有界）。使用实例标识而非 PID（ADR D3）。
    ///
    /// 强制时间下界 + 行数上限：`create_time >= ?` 限定索引扫描窗口，
    /// `LIMIT ?` 防止极端进程树（如 fork 炸弹级子进程数）拖垮 API 与数据库。
    pub async fn children(
        db: &Database,
        parent_instance_id: InstanceId,
        since: DateTime<Utc>,
        limit: u32,
    ) -> AEGIRNResult<Vec<ProcessRecord>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => Self::children__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, parent_instance_id, since, limit).await,
            crate::dialect::DbInner::Sqlite(pool) => Self::children__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, parent_instance_id, since, limit).await,
        }
    }

    async fn children__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        parent_instance_id: InstanceId,
        since: DateTime<Utc>,
        limit: u32,
    ) -> AEGIRNResult<Vec<ProcessRecord>>
    
    {
        let limit = limit.clamp(1, MAX_CHILDREN) as i64;
        let records = sqlx::query_as::<_, ProcessRecord>(
            "SELECT instance_id, device_id, pid, parent_instance_id, parent_pid, process_name, \
             image_path, command_line, user_name, signature_status, file_hash, create_time, exit_time \
             FROM process_instance WHERE parent_instance_id = ? AND create_time >= ? \
             ORDER BY create_time DESC LIMIT ?",
        )
        .bind(parent_instance_id.as_uuid())
        .bind(since)
        .bind(limit)
        .fetch_all(pool)
        .await
        .map_err(|e| AEGIRNError::Database(format!("children query failed: {}", e)))?;
        Ok(records)
    }

    async fn children__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        parent_instance_id: InstanceId,
        since: DateTime<Utc>,
        limit: u32,
    ) -> AEGIRNResult<Vec<ProcessRecord>>
    
    {
        let limit = limit.clamp(1, MAX_CHILDREN) as i64;
        let records = sqlx::query_as::<_, ProcessRecord>(
            "SELECT instance_id, device_id, pid, parent_instance_id, parent_pid, process_name, \
             image_path, command_line, user_name, signature_status, file_hash, create_time, exit_time \
             FROM process_instance WHERE parent_instance_id = ? AND create_time >= ? \
             ORDER BY create_time DESC LIMIT ?",
        )
        .bind(parent_instance_id.as_uuid())
        .bind(since)
        .bind(limit)
        .fetch_all(pool)
        .await
        .map_err(|e| AEGIRNError::Database(format!("children query failed: {}", e)))?;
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
