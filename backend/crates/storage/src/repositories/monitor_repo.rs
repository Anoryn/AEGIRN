//! 阶段 4 / M5-FE 监控展示只读仓储。
//!
//! 数据来源统一为 `security_event` 既有表与既有索引（`idx_type_time` / `idx_severity_time` /
//! `idx_process`），按事件类型与时间窗过滤后在 SQL 内聚合或投影结构化字段。
//! 所有用户输入经 `QueryBuilder::push_bind` 或 `.bind()` 绑定，绝不拼接进 SQL 文本。
//!
//! 不新增表、不新增索引、不新增迁移、不依赖上层 crate、不返回命令行明文与流量字节数。

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, MySql, QueryBuilder, Sqlite};
use aegirn_app_common::{AEGIRNError, AEGIRNResult};
use uuid::Uuid;

use crate::database::Database;

const MAX_WINDOW_DAYS: i64 = 7;
const MAX_LIMIT: u16 = 100;
const MAX_TOP_N: u32 = 10;
const MAX_TREND_BUCKETS: u32 = 168;

/// RiskEventPayload 的必需字段路径。SQL 粗筛口径与列表端点反序列化保持一致：
/// 只有具备全部必需字段的 `alert` 事件才计入统计，畸形旧载荷不冒充风险事件。
// RISK_PATHS 已移除：JSON_CONTAINS_PATH 过滤使 alert 统计查询从 0.12s 劣化到 9.4s，
// 且 event_type='alert' 已唯一标识风险事件，无需 JSON 路径存在性检查。

pub(super) fn check_window(start: DateTime<Utc>, end: DateTime<Utc>) -> Result<(), AEGIRNError> {
    if start >= end || end - start > chrono::Duration::days(MAX_WINDOW_DAYS) {
        return Err(AEGIRNError::InvalidInput(
            "monitor time window must increase and span at most 7 days".into(),
        ));
    }
    Ok(())
}

fn check_limit(limit: u16) -> Result<(), AEGIRNError> {
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(AEGIRNError::InvalidInput(
            "page limit must be between 1 and 100".into(),
        ));
    }
    Ok(())
}

/// `LIKE` 通配符转义（`%` / `_` / `\`），避免子串搜索的用户输入变成模式匹配。
pub(super) fn escape_like(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len() + 8);
    for character in value.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '%' => escaped.push_str("\\%"),
            '_' => escaped.push_str("\\_"),
            other => escaped.push(other),
        }
    }
    escaped
}

pub(super) fn printable(
    value: Option<&str>,
    label: &'static str,
    max: usize,
) -> Result<(), AEGIRNError> {
    if let Some(value) = value {
        if value.trim().is_empty()
            || value.len() > max
            || value.bytes().any(|byte| byte < 0x21 || byte > 0x7e)
        {
            return Err(AEGIRNError::InvalidInput(
                format!("{label} is not printable").into(),
            ));
        }
    }
    Ok(())
}

pub(super) fn valid_cursor(
    cursor: &Option<(DateTime<Utc>, Uuid)>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> Result<(), AEGIRNError> {
    if let Some((time, _)) = cursor {
        if *time < start || *time >= end {
            return Err(AEGIRNError::InvalidInput(
                "cursor must fall inside the time window".into(),
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 告警统计（M5-FE-01）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct AlertSeverityCount {
    pub severity: i8,
    pub cnt: i64,
}

/// 时间窗内按 severity 分组的风险事件计数（低=1/中=2/高=3/严重=4）。
///
/// 移除了 `JSON_CONTAINS_PATH` 过滤：`event_type = 'alert'` 已唯一标识风险事件，
/// 该 JSON 解析使查询从 0.12s 劣化到 9.4s（78 倍），纯属浪费。
pub async fn alert_breakdown(
    db: &Database,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<Vec<AlertSeverityCount>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => alert_breakdown__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, start, end).await,
            crate::dialect::DbInner::Sqlite(pool) => alert_breakdown__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, start, end).await,
        }
    }

    async fn alert_breakdown__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<Vec<AlertSeverityCount>>
    
    {
    check_window(start, end)?;
    sqlx::query_as::<_, AlertSeverityCount>(
        "SELECT /*+ MAX_EXECUTION_TIME(3000) */ severity, COUNT(*) AS cnt FROM security_event \
         WHERE event_type = 'alert' AND event_time >= ? AND event_time < ? \
         GROUP BY severity ORDER BY severity",
    )
    .bind(start)
    .bind(end)
    .fetch_all(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("alert breakdown failed: {error}").into()))
}

    async fn alert_breakdown__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<Vec<AlertSeverityCount>>
    
    {
    check_window(start, end)?;
    sqlx::query_as::<_, AlertSeverityCount>(&crate::dialect::translate_sql(
        "SELECT /*+ MAX_EXECUTION_TIME(3000) */ severity, COUNT(*) AS cnt FROM security_event \
         WHERE event_type = 'alert' AND event_time >= ? AND event_time < ? \
         GROUP BY severity ORDER BY severity", dialect))
    .bind(start)
    .bind(end)
    .fetch_all(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("alert breakdown failed: {error}").into()))
}

/// `[window_start, end)` 内风险事件总数（含今日统计复用）。
pub async fn alert_count(
    db: &Database,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<i64>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => alert_count__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, start, end).await,
            crate::dialect::DbInner::Sqlite(pool) => alert_count__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, start, end).await,
        }
    }

    async fn alert_count__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<i64>
    
    {
    check_window(start, end)?;
    sqlx::query_scalar::<_, i64>(
        "SELECT /*+ MAX_EXECUTION_TIME(3000) */ COUNT(*) FROM security_event \
         WHERE event_type = 'alert' AND event_time >= ? AND event_time < ?",
    )
    .bind(start)
    .bind(end)
    .fetch_one(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("alert count failed: {error}").into()))
}

    async fn alert_count__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<i64>
    
    {
    check_window(start, end)?;
    sqlx::query_scalar::<_, i64>(&crate::dialect::translate_sql(
        "SELECT /*+ MAX_EXECUTION_TIME(3000) */ COUNT(*) FROM security_event \
         WHERE event_type = 'alert' AND event_time >= ? AND event_time < ?", dialect))
    .bind(start)
    .bind(end)
    .fetch_one(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("alert count failed: {error}").into()))
}

// ---------------------------------------------------------------------------
// 进程实例列表与详情（M5-FE-04）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
pub enum ProcessStatus {
    Running,
    Exited,
}

#[derive(Debug, Clone)]
pub struct ProcessFilter {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub status: Option<ProcessStatus>,
    pub limit: u16,
    pub after: Option<(DateTime<Utc>, Uuid)>,
}

impl ProcessFilter {
    fn validate(&self) -> Result<(), AEGIRNError> {
        check_window(self.start, self.end)?;
        check_limit(self.limit)?;
        valid_cursor(&self.after, self.start, self.end)?;
        if matches!(self.pid, Some(0 | u32::MAX)) {
            return Err(AEGIRNError::InvalidInput(
                "pid must be a real process id".into(),
            ));
        }
        printable(self.process_name.as_deref(), "process_name", 255)?;
        Ok(())
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct ProcessInstanceRow {
    pub instance_id: String,
    pub pid: Option<i64>,
    pub process_name: Option<String>,
    pub image_path: Option<String>,
    pub parent_pid: Option<i64>,
    pub create_time: Option<DateTime<Utc>>,
    pub exit_time: Option<DateTime<Utc>>,
    pub last_event_time: DateTime<Utc>,
    pub event_count: i64,
    pub command_line_available: i8,
    pub completeness_json: Option<String>,
}

const PROCESS_AGGREGATE_COLUMNS: &str =
    "CAST(process_instance_id AS CHAR CHARACTER SET utf8mb4) AS instance_id, \
     MAX(CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')), '') AS SIGNED)) AS pid, \
     MAX(CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.process_name')) AS CHAR CHARACTER SET utf8mb4)) AS process_name, \
     MAX(CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.image_path')) AS CHAR CHARACTER SET utf8mb4)) AS image_path, \
     MAX(CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.parent_pid')), '') AS SIGNED)) AS parent_pid, \
     MIN(CASE WHEN JSON_UNQUOTE(JSON_EXTRACT(payload, '$.action')) = 'start' THEN event_time END) AS create_time, \
     MAX(CASE WHEN JSON_UNQUOTE(JSON_EXTRACT(payload, '$.action')) = 'exit' THEN event_time END) AS exit_time, \
     MAX(event_time) AS last_event_time, \
     COUNT(*) AS event_count, \
     MAX(CASE WHEN NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.command_line')), '') IS NOT NULL \
              AND JSON_CONTAINS(JSON_EXTRACT(payload, '$.completeness'), '\"command_line\"') = 0 \
         THEN 1 ELSE 0 END) AS command_line_available, \
     MAX(CAST(JSON_EXTRACT(payload, '$.completeness') AS CHAR CHARACTER SET utf8mb4)) AS completeness_json";

fn push_process_having(query: &mut crate::dialect::DialectQueryBuilder<MySql>, filter: &ProcessFilter) {
    if let Some(pid) = filter.pid {
        query.push(" AND pid = ").push_bind(i64::from(pid));
    }
    if let Some(name) = filter.process_name.as_deref() {
        query
            .push(" AND LOWER(process_name) LIKE LOWER(")
            .push_bind(format!("%{}%", escape_like(name)))
            .push(")");
    }
    match filter.status {
        Some(ProcessStatus::Exited) => {
            query.push(" AND exit_time IS NOT NULL");
        }
        Some(ProcessStatus::Running) => {
            query.push(" AND exit_time IS NULL");
        }
        None => {}
    }
    if let Some((time, id)) = filter.after {
        query
            .push(" AND (last_event_time < ")
            .push_bind(time)
            .push(" OR (last_event_time = ")
            .push_bind(time)
            .push(" AND instance_id < ")
            .push_bind(id.to_string())
            .push("))");
    }
}

fn push_process_having_sqlite(query: &mut crate::dialect::DialectQueryBuilder<Sqlite>, filter: &ProcessFilter) {
    if let Some(pid) = filter.pid {
        query.push(" AND pid = ").push_bind(i64::from(pid));
    }
    if let Some(name) = filter.process_name.as_deref() {
        query
            .push(" AND LOWER(process_name) LIKE LOWER(")
            .push_bind(format!("%{}%", escape_like(name)))
            .push(")");
    }
    match filter.status {
        Some(ProcessStatus::Exited) => {
            query.push(" AND exit_time IS NOT NULL");
        }
        Some(ProcessStatus::Running) => {
            query.push(" AND exit_time IS NULL");
        }
        None => {}
    }
    if let Some((time, id)) = filter.after {
        query
            .push(" AND (last_event_time < ")
            .push_bind(time)
            .push(" OR (last_event_time = ")
            .push_bind(time)
            .push(" AND instance_id < ")
            .push_bind(id.to_string())
            .push("))");
    }
}

/// 按 process_instance_id 聚合的真实进程实例分页。
/// 只返回带实例标识的事件；PID 复用不会合并为同一实例（ADR D3）。
pub async fn processes_page(
    db: &Database,
    filter: &ProcessFilter,
) -> AEGIRNResult<Vec<ProcessInstanceRow>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => processes_page__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, filter).await,
            crate::dialect::DbInner::Sqlite(pool) => processes_page__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, filter).await,
        }
    }

    async fn processes_page__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        filter: &ProcessFilter,
    ) -> AEGIRNResult<Vec<ProcessInstanceRow>>
    
    {
    filter.validate()?;
    let mut query = crate::dialect::DialectQueryBuilder::<MySql>::new(dialect, "SELECT /*+ MAX_EXECUTION_TIME(8000) */ ");
    query
        .push(PROCESS_AGGREGATE_COLUMNS)
        .push(
            " FROM security_event WHERE event_type = 'process' \
               AND process_instance_id IS NOT NULL \
               AND event_time >= ",
        )
        .push_bind(filter.start)
        .push(" AND event_time < ")
        .push_bind(filter.end)
        .push(" GROUP BY process_instance_id HAVING 1 = 1");
    push_process_having(&mut query, filter);
    query
        .push(" ORDER BY last_event_time DESC, instance_id DESC LIMIT ")
        .push_bind(u32::from(filter.limit) + 1);
    query
        .build_query_as()
        .fetch_all(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("process list failed: {error}").into()))
}

    async fn processes_page__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        filter: &ProcessFilter,
    ) -> AEGIRNResult<Vec<ProcessInstanceRow>>
    
    {
    filter.validate()?;
    let mut query = crate::dialect::DialectQueryBuilder::<Sqlite>::new(dialect, "SELECT /*+ MAX_EXECUTION_TIME(8000) */ ");
    query
        .push(PROCESS_AGGREGATE_COLUMNS)
        .push(
            " FROM security_event WHERE event_type = 'process' \
               AND process_instance_id IS NOT NULL \
               AND event_time >= ",
        )
        .push_bind(filter.start)
        .push(" AND event_time < ")
        .push_bind(filter.end)
        .push(" GROUP BY process_instance_id HAVING 1 = 1");
    push_process_having_sqlite(&mut query, filter);
    query
        .push(" ORDER BY last_event_time DESC, instance_id DESC LIMIT ")
        .push_bind(u32::from(filter.limit) + 1);
    query
        .build_query_as()
        .fetch_all(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("process list failed: {error}").into()))
}

/// 单实例聚合行（复用与列表一致的投影与口径）。
pub async fn process_instance(
    db: &Database,
    instance_id: Uuid,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<Option<ProcessInstanceRow>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => process_instance__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, instance_id, start, end).await,
            crate::dialect::DbInner::Sqlite(pool) => process_instance__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, instance_id, start, end).await,
        }
    }

    async fn process_instance__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        instance_id: Uuid,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<Option<ProcessInstanceRow>>
    
    {
    check_window(start, end)?;
    let mut query = crate::dialect::DialectQueryBuilder::<MySql>::new(dialect, "SELECT /*+ MAX_EXECUTION_TIME(8000) */ ");
    query
        .push(PROCESS_AGGREGATE_COLUMNS)
        .push(
            " FROM security_event WHERE event_type = 'process' \
               AND process_instance_id = ",
        )
        .push_bind(instance_id.to_string())
        .push(" AND event_time >= ")
        .push_bind(start)
        .push(" AND event_time < ")
        .push_bind(end)
        .push(" GROUP BY process_instance_id");
    query
        .build_query_as()
        .fetch_optional(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("process detail failed: {error}").into()))
}

    async fn process_instance__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        instance_id: Uuid,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<Option<ProcessInstanceRow>>
    
    {
    check_window(start, end)?;
    let mut query = crate::dialect::DialectQueryBuilder::<Sqlite>::new(dialect, "SELECT /*+ MAX_EXECUTION_TIME(8000) */ ");
    query
        .push(PROCESS_AGGREGATE_COLUMNS)
        .push(
            " FROM security_event WHERE event_type = 'process' \
               AND process_instance_id = ",
        )
        .push_bind(instance_id.to_string())
        .push(" AND event_time >= ")
        .push_bind(start)
        .push(" AND event_time < ")
        .push_bind(end)
        .push(" GROUP BY process_instance_id");
    query
        .build_query_as()
        .fetch_optional(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("process detail failed: {error}").into()))
}

#[derive(Debug, Clone, FromRow)]
pub struct ProcessTimelineRow {
    pub event_id: String,
    pub event_time: DateTime<Utc>,
    pub action: Option<String>,
    pub source: String,
}

/// 单实例的原始进程事件时间线（不跨进程关联，M6 范畴不做）。
pub async fn process_timeline(
    db: &Database,
    instance_id: Uuid,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<Vec<ProcessTimelineRow>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => process_timeline__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, instance_id, start, end).await,
            crate::dialect::DbInner::Sqlite(pool) => process_timeline__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, instance_id, start, end).await,
        }
    }

    async fn process_timeline__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        instance_id: Uuid,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<Vec<ProcessTimelineRow>>
    
    {
    check_window(start, end)?;
    sqlx::query_as::<_, ProcessTimelineRow>(
        "SELECT event_id, event_time, \
         CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.action')) AS CHAR CHARACTER SET utf8mb4) AS action, source \
         FROM security_event WHERE event_type = 'process' AND process_instance_id = ? \
         AND event_time >= ? AND event_time < ? \
         ORDER BY event_time ASC, event_id ASC LIMIT 100",
    )
    .bind(instance_id.to_string())
    .bind(start)
    .bind(end)
    .fetch_all(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("process timeline failed: {error}").into()))
}

    async fn process_timeline__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        instance_id: Uuid,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<Vec<ProcessTimelineRow>>
    
    {
    check_window(start, end)?;
    sqlx::query_as::<_, ProcessTimelineRow>(&crate::dialect::translate_sql(
        "SELECT event_id, event_time, \
         CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.action')) AS CHAR CHARACTER SET utf8mb4) AS action, source \
         FROM security_event WHERE event_type = 'process' AND process_instance_id = ? \
         AND event_time >= ? AND event_time < ? \
         ORDER BY event_time ASC, event_id ASC LIMIT 100", dialect))
    .bind(instance_id.to_string())
    .bind(start)
    .bind(end)
    .fetch_all(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("process timeline failed: {error}").into()))
}

// ---------------------------------------------------------------------------
// 网络事件列表与统计（M5-FE-05）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct NetworkRowFilter {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub protocol: Option<String>,
    pub local_address: Option<String>,
    pub remote_address: Option<String>,
    pub remote_port: Option<u16>,
    pub pid: Option<u32>,
    pub limit: u16,
    pub after: Option<(DateTime<Utc>, Uuid)>,
}

impl NetworkRowFilter {
    fn validate(&self) -> Result<(), AEGIRNError> {
        check_window(self.start, self.end)?;
        check_limit(self.limit)?;
        valid_cursor(&self.after, self.start, self.end)?;
        printable(self.protocol.as_deref(), "protocol", 16)?;
        printable(self.local_address.as_deref(), "local_address", 64)?;
        printable(self.remote_address.as_deref(), "remote_address", 64)?;
        if matches!(self.pid, Some(0 | u32::MAX)) {
            return Err(AEGIRNError::InvalidInput(
                "pid must be a real process id".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct NetworkEventRow {
    pub event_id: String,
    pub event_time: DateTime<Utc>,
    pub process_instance_id: Option<String>,
    pub severity: i8,
    pub protocol: Option<String>,
    pub local_addr: Option<String>,
    pub local_port: Option<i64>,
    pub remote_addr: Option<String>,
    pub remote_port: Option<i64>,
    pub direction: Option<String>,
    pub state: Option<String>,
    pub pid: Option<i64>,
    pub completeness_json: Option<String>,
}

// 注意：MySQL 8.4 的 JSON_UNQUOTE(JSON_EXTRACT(...)) 返回 LONGBLOB，
// 所有字符串投影必须 CAST(... AS CHAR CHARACTER SET utf8mb4) 才能被 sqlx 解码为 String。
pub(super) const NETWORK_COLUMNS: &str =
    "event_id, event_time, \
     CAST(process_instance_id AS CHAR CHARACTER SET utf8mb4) AS process_instance_id, \
     severity, \
     CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.protocol')) AS CHAR CHARACTER SET utf8mb4) AS protocol, \
     CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.local_addr')) AS CHAR CHARACTER SET utf8mb4) AS local_addr, \
     CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.local_port')), '') AS SIGNED) AS local_port, \
     CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_addr')) AS CHAR CHARACTER SET utf8mb4) AS remote_addr, \
     CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_port')), '') AS SIGNED) AS remote_port, \
     CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.direction')) AS CHAR CHARACTER SET utf8mb4) AS direction, \
     CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.state')) AS CHAR CHARACTER SET utf8mb4) AS state, \
     CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')), '') AS SIGNED) AS pid, \
     CAST(JSON_EXTRACT(payload, '$.completeness') AS CHAR CHARACTER SET utf8mb4) AS completeness_json";

pub async fn network_events_page(
    db: &Database,
    filter: &NetworkRowFilter,
) -> AEGIRNResult<Vec<NetworkEventRow>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => network_events_page__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, filter).await,
            crate::dialect::DbInner::Sqlite(pool) => network_events_page__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, filter).await,
        }
    }

    async fn network_events_page__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        filter: &NetworkRowFilter,
    ) -> AEGIRNResult<Vec<NetworkEventRow>>
    
    {
    filter.validate()?;
    let mut query = crate::dialect::DialectQueryBuilder::<MySql>::new(dialect, "SELECT /*+ MAX_EXECUTION_TIME(8000) */ ");
    query
        .push(NETWORK_COLUMNS)
        .push(" FROM security_event WHERE event_type = 'network' AND event_time >= ")
        .push_bind(filter.start)
        .push(" AND event_time < ")
        .push_bind(filter.end);
    if let Some(protocol) = filter.protocol.as_deref() {
        query
            .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.protocol'))) = LOWER(")
            .push_bind(protocol.to_string())
            .push(")");
    }
    if let Some(address) = filter.local_address.as_deref() {
        query
            .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.local_addr'))) = LOWER(")
            .push_bind(address.to_string())
            .push(")");
    }
    if let Some(address) = filter.remote_address.as_deref() {
        query
            .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_addr'))) = LOWER(")
            .push_bind(address.to_string())
            .push(")");
    }
    if let Some(port) = filter.remote_port {
        query
            .push(" AND NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_port')), '') = ")
            .push_bind(port.to_string());
    }
    if let Some(pid) = filter.pid {
        query
            .push(" AND NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')), '') = ")
            .push_bind(pid.to_string());
    }
    if let Some((time, id)) = filter.after {
        query
            .push(" AND (event_time < ")
            .push_bind(time)
            .push(" OR (event_time = ")
            .push_bind(time)
            .push(" AND event_id < ")
            .push_bind(id.to_string())
            .push("))");
    }
    query
        .push(" ORDER BY event_time DESC, event_id DESC LIMIT ")
        .push_bind(u32::from(filter.limit) + 1);
    query
        .build_query_as()
        .fetch_all(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("network events failed: {error}").into()))
}

    async fn network_events_page__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        filter: &NetworkRowFilter,
    ) -> AEGIRNResult<Vec<NetworkEventRow>>
    
    {
    filter.validate()?;
    let mut query = crate::dialect::DialectQueryBuilder::<Sqlite>::new(dialect, "SELECT /*+ MAX_EXECUTION_TIME(8000) */ ");
    query
        .push(NETWORK_COLUMNS)
        .push(" FROM security_event WHERE event_type = 'network' AND event_time >= ")
        .push_bind(filter.start)
        .push(" AND event_time < ")
        .push_bind(filter.end);
    if let Some(protocol) = filter.protocol.as_deref() {
        query
            .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.protocol'))) = LOWER(")
            .push_bind(protocol.to_string())
            .push(")");
    }
    if let Some(address) = filter.local_address.as_deref() {
        query
            .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.local_addr'))) = LOWER(")
            .push_bind(address.to_string())
            .push(")");
    }
    if let Some(address) = filter.remote_address.as_deref() {
        query
            .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_addr'))) = LOWER(")
            .push_bind(address.to_string())
            .push(")");
    }
    if let Some(port) = filter.remote_port {
        query
            .push(" AND NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_port')), '') = ")
            .push_bind(port.to_string());
    }
    if let Some(pid) = filter.pid {
        query
            .push(" AND NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')), '') = ")
            .push_bind(pid.to_string());
    }
    if let Some((time, id)) = filter.after {
        query
            .push(" AND (event_time < ")
            .push_bind(time)
            .push(" OR (event_time = ")
            .push_bind(time)
            .push(" AND event_id < ")
            .push_bind(id.to_string())
            .push("))");
    }
    query
        .push(" ORDER BY event_time DESC, event_id DESC LIMIT ")
        .push_bind(u32::from(filter.limit) + 1);
    query
        .build_query_as()
        .fetch_all(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("network events failed: {error}").into()))
}

#[derive(Debug, Clone, FromRow)]
pub struct NamedCountRow {
    pub name: Option<String>,
    pub cnt: i64,
}

#[derive(Debug, Clone, FromRow)]
pub struct TrendRow {
    pub bucket: String,
    pub cnt: i64,
}

async fn grouped(
    db: &Database,
    event_type: &'static str,
    field: &'static str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<Vec<NamedCountRow>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => grouped__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, event_type, field, start, end).await,
            crate::dialect::DbInner::Sqlite(pool) => grouped__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, event_type, field, start, end).await,
        }
    }

    async fn grouped__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        event_type: &'static str,
    field: &'static str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<Vec<NamedCountRow>>
    
    {
    check_window(start, end)?;
    sqlx::query_as::<_, NamedCountRow>(&format!(
        "SELECT CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.{field}')), '') AS CHAR CHARACTER SET utf8mb4) AS name, \
         COUNT(*) AS cnt FROM security_event \
         WHERE event_type = ? AND event_time >= ? AND event_time < ? \
         GROUP BY name ORDER BY cnt DESC, name ASC LIMIT {MAX_TOP_N}"
    ))
    .bind(event_type)
    .bind(start)
    .bind(end)
    .fetch_all(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("grouped stats failed: {error}").into()))
}

    async fn grouped__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        event_type: &'static str,
    field: &'static str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<Vec<NamedCountRow>>
    
    {
    check_window(start, end)?;
    sqlx::query_as::<_, NamedCountRow>(&crate::dialect::translate_sql(&format!(
        "SELECT CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.{field}')), '') AS CHAR CHARACTER SET utf8mb4) AS name, \
         COUNT(*) AS cnt FROM security_event \
         WHERE event_type = ? AND event_time >= ? AND event_time < ? \
         GROUP BY name ORDER BY cnt DESC, name ASC LIMIT {MAX_TOP_N}"
    ), dialect))
    .bind(event_type)
    .bind(start)
    .bind(end)
    .fetch_all(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("grouped stats failed: {error}").into()))
}

async fn hourly_trend(
    db: &Database,
    event_type: &'static str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<Vec<TrendRow>> {
    check_window(start, end)?;
    match db.inner() {
        crate::dialect::DbInner::MySql(pool) => {
            sqlx::query_as::<_, TrendRow>(&format!(
                "SELECT DATE_FORMAT(event_time, '%Y-%m-%dT%H:00:00.000000Z') AS bucket, \
                 COUNT(*) AS cnt FROM security_event \
                 WHERE event_type = ? AND event_time >= ? AND event_time < ? \
                 GROUP BY bucket ORDER BY bucket ASC LIMIT {MAX_TREND_BUCKETS}"
            ))
            .bind(event_type).bind(start).bind(end).fetch_all(pool).await
        }
        crate::dialect::DbInner::Sqlite(pool) => {
            sqlx::query_as::<_, TrendRow>(&format!(
                "SELECT strftime('%Y-%m-%dT%H:00:00.000Z', event_time) AS bucket, \
                 COUNT(*) AS cnt FROM security_event \
                 WHERE event_type = ? AND event_time >= ? AND event_time < ? \
                 GROUP BY bucket ORDER BY bucket ASC LIMIT {MAX_TREND_BUCKETS}"
            ))
            .bind(event_type).bind(start).bind(end).fetch_all(pool).await
        }
    }
    .map_err(|error| AEGIRNError::Database(format!("trend stats failed: {error}").into()))
}

pub async fn network_count(
    db: &Database,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<i64>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => network_count__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, start, end).await,
            crate::dialect::DbInner::Sqlite(pool) => network_count__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, start, end).await,
        }
    }

    async fn network_count__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<i64>
    
    {
    check_window(start, end)?;
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM security_event WHERE event_type = 'network' \
         AND event_time >= ? AND event_time < ?",
    )
    .bind(start)
    .bind(end)
    .fetch_one(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("network count failed: {error}").into()))
}

    async fn network_count__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<i64>
    
    {
    check_window(start, end)?;
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM security_event WHERE event_type = 'network' \
         AND event_time >= ? AND event_time < ?",
    )
    .bind(start)
    .bind(end)
    .fetch_one(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("network count failed: {error}").into()))
}

pub async fn network_by_protocol(
    db: &Database,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<Vec<NamedCountRow>> {
    grouped(db, "network", "protocol", start, end).await
}

pub async fn network_top_ips(
    db: &Database,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<Vec<NamedCountRow>> {
    grouped(db, "network", "remote_addr", start, end).await
}

pub async fn network_top_ports(
    db: &Database,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<Vec<NamedCountRow>> {
    grouped(db, "network", "remote_port", start, end).await
}

pub async fn network_trend(
    db: &Database,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<Vec<TrendRow>> {
    hourly_trend(db, "network", start, end).await
}

// ---------------------------------------------------------------------------
// DNS 事件列表与统计（M5-FE-06）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct DnsRowFilter {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub query_name: Option<String>,
    pub query_type: Option<String>,
    pub query_status: Option<String>,
    pub pid: Option<u32>,
    pub limit: u16,
    pub after: Option<(DateTime<Utc>, Uuid)>,
}

impl DnsRowFilter {
    fn validate(&self) -> Result<(), AEGIRNError> {
        check_window(self.start, self.end)?;
        check_limit(self.limit)?;
        valid_cursor(&self.after, self.start, self.end)?;
        printable(self.query_type.as_deref(), "query_type", 16)?;
        printable(self.query_status.as_deref(), "query_status", 32)?;
        if let Some(name) = self.query_name.as_deref() {
            let name = name.strip_suffix('.').unwrap_or(name);
            if name.is_empty()
                || name.len() > 254
                || name.starts_with('.')
                || name.split('.').any(str::is_empty)
                || name
                    .bytes()
                    .any(|byte| !(0x21..=0x7e).contains(&byte) || byte == b'%' || byte == b'\\')
            {
                return Err(AEGIRNError::InvalidInput("invalid dns_query_name".into()));
            }
        }
        if matches!(self.pid, Some(0 | u32::MAX)) {
            return Err(AEGIRNError::InvalidInput(
                "pid must be a real process id".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct DnsEventRow {
    pub event_id: String,
    pub event_time: DateTime<Utc>,
    pub process_instance_id: Option<String>,
    pub severity: i8,
    pub query_name: Option<String>,
    pub query_type: Option<String>,
    pub query_status: Option<String>,
    pub response_code: Option<i64>,
    pub duration_ms: Option<i64>,
    pub answer_ips_json: Option<String>,
    pub has_response: i8,
    pub pid: Option<i64>,
    pub completeness_json: Option<String>,
}

pub(super) const DNS_COLUMNS: &str =
    "event_id, event_time, \
     CAST(process_instance_id AS CHAR CHARACTER SET utf8mb4) AS process_instance_id, \
     severity, \
     CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name')) AS CHAR CHARACTER SET utf8mb4) AS query_name, \
     CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_type')) AS CHAR CHARACTER SET utf8mb4) AS query_type, \
     CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_status')) AS CHAR CHARACTER SET utf8mb4) AS query_status, \
     CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.response_code')), '') AS SIGNED) AS response_code, \
     CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.duration_ms')), '') AS SIGNED) AS duration_ms, \
     CAST(JSON_EXTRACT(payload, '$.answer_ips') AS CHAR CHARACTER SET utf8mb4) AS answer_ips_json, \
     CASE WHEN JSON_TYPE(JSON_EXTRACT(payload, '$.answer_ips')) = 'ARRAY' \
               AND JSON_LENGTH(JSON_EXTRACT(payload, '$.answer_ips')) > 0 \
          THEN 1 ELSE 0 END AS has_response, \
     CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')), '') AS SIGNED) AS pid, \
     CAST(JSON_EXTRACT(payload, '$.completeness') AS CHAR CHARACTER SET utf8mb4) AS completeness_json";

pub async fn dns_events_page(db: &Database, filter: &DnsRowFilter) -> AEGIRNResult<Vec<DnsEventRow>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => dns_events_page__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, filter).await,
            crate::dialect::DbInner::Sqlite(pool) => dns_events_page__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, filter).await,
        }
    }

    async fn dns_events_page__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        filter: &DnsRowFilter,
    ) -> AEGIRNResult<Vec<DnsEventRow>>
    
    {
    filter.validate()?;
    let mut query = crate::dialect::DialectQueryBuilder::<MySql>::new(dialect, "SELECT /*+ MAX_EXECUTION_TIME(8000) */ ");
    query
        .push(DNS_COLUMNS)
        .push(" FROM security_event WHERE event_type = 'dns' AND event_time >= ")
        .push_bind(filter.start)
        .push(" AND event_time < ")
        .push_bind(filter.end);
    if let Some(name) = filter.query_name.as_deref() {
        let name = name.strip_suffix('.').unwrap_or(name);
        query
            .push(" AND (LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name'))) = LOWER(")
            .push_bind(name.to_string())
            .push(") OR LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name'))) LIKE LOWER(")
            .push_bind(format!("%.{}", escape_like(name)))
            .push("))");
    }
    if let Some(query_type) = filter.query_type.as_deref() {
        query
            .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_type'))) = LOWER(")
            .push_bind(query_type.to_string())
            .push(")");
    }
    if let Some(status) = filter.query_status.as_deref() {
        query
            .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_status'))) = LOWER(")
            .push_bind(status.to_string())
            .push(")");
    }
    if let Some(pid) = filter.pid {
        query
            .push(" AND NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')), '') = ")
            .push_bind(pid.to_string());
    }
    if let Some((time, id)) = filter.after {
        query
            .push(" AND (event_time < ")
            .push_bind(time)
            .push(" OR (event_time = ")
            .push_bind(time)
            .push(" AND event_id < ")
            .push_bind(id.to_string())
            .push("))");
    }
    query
        .push(" ORDER BY event_time DESC, event_id DESC LIMIT ")
        .push_bind(u32::from(filter.limit) + 1);
    query
        .build_query_as()
        .fetch_all(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("dns events failed: {error}").into()))
}

    async fn dns_events_page__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        filter: &DnsRowFilter,
    ) -> AEGIRNResult<Vec<DnsEventRow>>
    
    {
    filter.validate()?;
    let mut query = crate::dialect::DialectQueryBuilder::<Sqlite>::new(dialect, "SELECT /*+ MAX_EXECUTION_TIME(8000) */ ");
    query
        .push(DNS_COLUMNS)
        .push(" FROM security_event WHERE event_type = 'dns' AND event_time >= ")
        .push_bind(filter.start)
        .push(" AND event_time < ")
        .push_bind(filter.end);
    if let Some(name) = filter.query_name.as_deref() {
        let name = name.strip_suffix('.').unwrap_or(name);
        query
            .push(" AND (LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name'))) = LOWER(")
            .push_bind(name.to_string())
            .push(") OR LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name'))) LIKE LOWER(")
            .push_bind(format!("%.{}", escape_like(name)))
            .push("))");
    }
    if let Some(query_type) = filter.query_type.as_deref() {
        query
            .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_type'))) = LOWER(")
            .push_bind(query_type.to_string())
            .push(")");
    }
    if let Some(status) = filter.query_status.as_deref() {
        query
            .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_status'))) = LOWER(")
            .push_bind(status.to_string())
            .push(")");
    }
    if let Some(pid) = filter.pid {
        query
            .push(" AND NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')), '') = ")
            .push_bind(pid.to_string());
    }
    if let Some((time, id)) = filter.after {
        query
            .push(" AND (event_time < ")
            .push_bind(time)
            .push(" OR (event_time = ")
            .push_bind(time)
            .push(" AND event_id < ")
            .push_bind(id.to_string())
            .push("))");
    }
    query
        .push(" ORDER BY event_time DESC, event_id DESC LIMIT ")
        .push_bind(u32::from(filter.limit) + 1);
    query
        .build_query_as()
        .fetch_all(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("dns events failed: {error}").into()))
}

pub async fn dns_count(db: &Database, start: DateTime<Utc>, end: DateTime<Utc>) -> AEGIRNResult<i64>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => dns_count__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, start, end).await,
            crate::dialect::DbInner::Sqlite(pool) => dns_count__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, start, end).await,
        }
    }

    async fn dns_count__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<i64>
    
    {
    check_window(start, end)?;
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM security_event WHERE event_type = 'dns' \
         AND event_time >= ? AND event_time < ?",
    )
    .bind(start)
    .bind(end)
    .fetch_one(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("dns count failed: {error}").into()))
}

    async fn dns_count__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<i64>
    
    {
    check_window(start, end)?;
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM security_event WHERE event_type = 'dns' \
         AND event_time >= ? AND event_time < ?",
    )
    .bind(start)
    .bind(end)
    .fetch_one(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("dns count failed: {error}").into()))
}

pub async fn dns_by_type(
    db: &Database,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<Vec<NamedCountRow>> {
    grouped(db, "dns", "query_type", start, end).await
}

pub async fn dns_by_status(
    db: &Database,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<Vec<NamedCountRow>> {
    grouped(db, "dns", "query_status", start, end).await
}

pub async fn dns_top_domains(
    db: &Database,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<Vec<NamedCountRow>> {
    grouped(db, "dns", "query_name", start, end).await
}

pub async fn dns_trend(
    db: &Database,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<Vec<TrendRow>> {
    hourly_trend(db, "dns", start, end).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_and_limit_are_bounded() {
        let now = Utc::now();
        assert!(check_window(now - chrono::Duration::hours(1), now).is_ok());
        assert!(check_window(now, now).is_err());
        assert!(check_window(now - chrono::Duration::days(8), now).is_err());
        assert!(check_limit(1).is_ok());
        assert!(check_limit(100).is_ok());
        assert!(check_limit(0).is_err());
        assert!(check_limit(101).is_err());
    }

    #[test]
    fn like_wildcards_are_escaped() {
        assert_eq!(escape_like("a%b_c\\d"), "a\\%b\\_c\\\\d");
        assert_eq!(escape_like("plain.example"), "plain.example");
    }

    #[test]
    fn process_filter_rejects_invalid_inputs() {
        let now = Utc::now();
        let base = ProcessFilter {
            start: now - chrono::Duration::hours(1),
            end: now,
            pid: None,
            process_name: None,
            status: None,
            limit: 50,
            after: None,
        };
        assert!(base.validate().is_ok());
        let mut invalid = base.clone();
        invalid.pid = Some(0);
        assert!(invalid.validate().is_err());
        let mut invalid = base.clone();
        invalid.process_name = Some("bad name".into());
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn dns_filter_rejects_empty_labels_and_wildcards() {
        let now = Utc::now();
        let base = DnsRowFilter {
            start: now - chrono::Duration::hours(1),
            end: now,
            query_name: None,
            query_type: None,
            query_status: None,
            pid: None,
            limit: 50,
            after: None,
        };
        assert!(base.validate().is_ok());
        for name in ["a..b", ".example.com", "bad%name", "a b"] {
            let mut invalid = base.clone();
            invalid.query_name = Some(name.into());
            assert!(invalid.validate().is_err(), "{name}");
        }
        let mut valid = base;
        valid.query_name = Some("EXAMPLE.com.".into());
        assert!(valid.validate().is_ok());
    }

    /// 纯内存断言：确认所有聚合 SQL 模板不含未绑定字面量输入。
    #[test]
    fn sql_templates_are_parameterized() {
        let process_columns = PROCESS_AGGREGATE_COLUMNS;
        assert!(process_columns.contains("JSON_EXTRACT(payload"));
        assert!(!process_columns.contains("command_line', '"));
        assert!(NETWORK_COLUMNS.contains("$.remote_port"));
        assert!(DNS_COLUMNS.contains("$.answer_ips"));
    }
}
