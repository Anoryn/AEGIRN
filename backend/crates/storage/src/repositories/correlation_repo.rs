//! 阶段 4 / M6 关联查询只读仓储。
//!
//! 职责边界：
//! - 本模块**只做数据取回与结构化投影**，不做证据判定（判定在 `aegirn-correlation`）。
//! - 所有 SQL 均为只读 `SELECT`，强制带 `event_type` 限定与 `event_time` 窗口，
//!   以命中 `idx_type_time` / `idx_process` 并触发分区裁剪。
//! - 所有用户输入经 `.bind()` / `push_bind()` 绑定；唯一拼接进 SQL 的是
//!   `IN (?, ?, ...)` 的占位符个数与既有常量片段。
//!
//! 实测依据见 `docs/phase4/m6/data-model-audit.md` §7。

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::{FromRow, MySql, QueryBuilder, Sqlite};
use aegirn_app_common::{AEGIRNError, AEGIRNResult};
use uuid::Uuid;

use super::monitor_repo::{check_window, escape_like, printable, valid_cursor};
use crate::database::Database;

/// 单实例事实回看的最大回溯窗口。
///
/// 进程可能在查询窗口之前就已启动，若不回溯会误判为"缺少创建事件"。
/// 回溯有界（7 天），超过则如实报告创建事件缺失，不做推断。
pub const FACTS_LOOKBACK: TimeDelta = TimeDelta::days(7);

/// 批量取事实的最大实例数，防止 `IN` 列表无界增长。
pub const MAX_FACTS_BATCH: usize = 64;

/// 单次关联查询可引用的最大事件 ID 数。
pub const MAX_REFERENCED_IDS: usize = 32;

/// 头部投影公共片段：`idx_process` 的覆盖索引只能提供 event_id/event_time，
/// 其余列需要回表，因此实例维度的查询天然是按实例收敛的少量行。
const TIMELINE_COLUMNS: &str =
    "event_id, event_time, event_type, severity, source, \
     CAST(process_instance_id AS CHAR CHARACTER SET utf8mb4) AS process_instance_id, \
     CAST(correlation_id AS CHAR CHARACTER SET utf8mb4) AS correlation_id, \
     CAST(CASE \
        WHEN event_type = 'network' THEN JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_addr')) \
        WHEN event_type = 'dns' THEN JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name')) \
        WHEN event_type = 'alert' THEN JSON_UNQUOTE(JSON_EXTRACT(payload, '$.rule_id')) \
        ELSE NULL END AS CHAR CHARACTER SET utf8mb4) AS related_entity, \
     CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')), '') AS SIGNED) AS pid, \
     CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_port')), '') AS SIGNED) AS remote_port, \
     CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.protocol')) AS CHAR CHARACTER SET utf8mb4) AS protocol";

/// 进程实例聚合投影。
///
/// 关键点：`parent_pid` 与 `pid` **只从 `start` 事件取**，避免退出事件的空值
/// 覆盖创建事件中的真实父 PID。
const FACTS_COLUMNS: &str =
    "CAST(process_instance_id AS CHAR CHARACTER SET utf8mb4) AS instance_id, \
     CAST(MAX(device_id) AS CHAR CHARACTER SET utf8mb4) AS device_id, \
     CAST(MAX(CASE WHEN event_type = 'process' \
                    AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.action')) = 'start' \
          THEN CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')), '') AS SIGNED) END) AS SIGNED) AS pid, \
     CAST(MAX(CASE WHEN event_type = 'process' \
                    AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.action')) = 'start' \
          THEN CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.parent_pid')), '') AS SIGNED) END) AS SIGNED) AS parent_pid, \
     MIN(CASE WHEN event_type = 'process' \
               AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.action')) = 'start' THEN event_time END) AS create_time, \
     MAX(CASE WHEN event_type = 'process' \
               AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.action')) = 'exit' THEN event_time END) AS exit_time, \
     MAX(event_time) AS last_observed, \
     COUNT(*) AS event_count, \
     COUNT(CASE WHEN event_type = 'process' THEN 1 END) AS process_event_count, \
     CAST(MAX(CASE WHEN event_type = 'process' \
          THEN CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.process_name')) AS CHAR CHARACTER SET utf8mb4) END) \
          AS CHAR CHARACTER SET utf8mb4) AS process_name, \
     CAST(MAX(CASE WHEN event_type = 'process' \
          THEN CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.image_path')) AS CHAR CHARACTER SET utf8mb4) END) \
          AS CHAR CHARACTER SET utf8mb4) AS image_path";

/// 分页游标与上限。
#[derive(Debug, Clone, Copy)]
pub struct CorrPage {
    pub limit: u16,
    pub after: Option<(DateTime<Utc>, Uuid)>,
}

impl CorrPage {
    fn validate(&self, start: DateTime<Utc>, end: DateTime<Utc>) -> AEGIRNResult<()> {
        if !(1..=100).contains(&self.limit) {
            return Err(AEGIRNError::InvalidInput(
                "page limit must be between 1 and 100".into(),
            ));
        }
        valid_cursor(&self.after, start, end)
    }
}

/// 进程实例聚合行。
#[derive(Debug, Clone, FromRow)]
pub struct ProcessFactsRow {
    pub instance_id: String,
    pub device_id: Option<String>,
    pub pid: Option<i64>,
    pub parent_pid: Option<i64>,
    pub create_time: Option<DateTime<Utc>>,
    pub exit_time: Option<DateTime<Utc>>,
    pub last_observed: DateTime<Utc>,
    pub event_count: i64,
    pub process_event_count: i64,
    pub process_name: Option<String>,
    pub image_path: Option<String>,
}

/// 统一时间线行。
#[derive(Debug, Clone, FromRow)]
pub struct TimelineRow {
    pub event_id: String,
    pub event_time: DateTime<Utc>,
    pub event_type: String,
    pub severity: i8,
    pub source: String,
    pub process_instance_id: Option<String>,
    /// 进程谱系关联标识（与 process/file/network/dns 事件共享），用于跨维度跳转。
    pub correlation_id: Option<String>,
    pub related_entity: Option<String>,
    /// 事件自身的进程 PID（network/dns/process 载荷均可能携带）。
    pub pid: Option<i64>,
    /// 远端端口（仅网络事件）。
    pub remote_port: Option<i64>,
    /// 传输层协议（仅网络事件）。
    pub protocol: Option<String>,
}

/// 单事件关联要素投影（供"从事件查关联进程"使用）。
#[derive(Debug, Clone, FromRow)]
pub struct EventFactsRow {
    pub event_id: String,
    pub event_time: DateTime<Utc>,
    pub event_type: String,
    pub device_id: String,
    pub severity: i8,
    pub source: String,
    pub process_instance_id: Option<String>,
    pub pid: Option<i64>,
    pub remote_addr: Option<String>,
    pub remote_port: Option<i64>,
    pub protocol: Option<String>,
    pub local_addr: Option<String>,
    pub local_port: Option<i64>,
    pub query_name: Option<String>,
    pub query_type: Option<String>,
    pub query_status: Option<String>,
    pub answer_ips_json: Option<String>,
    pub conn_id: Option<String>,
    pub collector_attribution: Option<String>,
    pub rule_id: Option<String>,
    pub risk_level: Option<String>,
    pub reason: Option<String>,
    pub confidence: Option<f64>,
}

const EVENT_FACTS_COLUMNS: &str =
    "event_id, event_time, event_type, \
     CAST(device_id AS CHAR CHARACTER SET utf8mb4) AS device_id, \
     severity, source, \
     CAST(process_instance_id AS CHAR CHARACTER SET utf8mb4) AS process_instance_id, \
     CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')), '') AS SIGNED) AS pid, \
     CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_addr')) AS CHAR CHARACTER SET utf8mb4) AS remote_addr, \
     CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_port')), '') AS SIGNED) AS remote_port, \
     CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.protocol')) AS CHAR CHARACTER SET utf8mb4) AS protocol, \
     CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.local_addr')) AS CHAR CHARACTER SET utf8mb4) AS local_addr, \
     CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.local_port')), '') AS SIGNED) AS local_port, \
     CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name')) AS CHAR CHARACTER SET utf8mb4) AS query_name, \
     CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_type')) AS CHAR CHARACTER SET utf8mb4) AS query_type, \
     CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_status')) AS CHAR CHARACTER SET utf8mb4) AS query_status, \
     CAST(JSON_EXTRACT(payload, '$.answer_ips') AS CHAR CHARACTER SET utf8mb4) AS answer_ips_json, \
     CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.collector.conn_id')) AS CHAR CHARACTER SET utf8mb4) AS conn_id, \
     CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.collector.attribution')) AS CHAR CHARACTER SET utf8mb4) AS collector_attribution, \
     CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.rule_id')) AS CHAR CHARACTER SET utf8mb4) AS rule_id, \
     CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.risk_level')) AS CHAR CHARACTER SET utf8mb4) AS risk_level, \
     CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.reason')) AS CHAR CHARACTER SET utf8mb4) AS reason, \
     CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.confidence')), '') AS DOUBLE) AS confidence";

/// 单条事件的关联要素。事件 ID 非唯一（主键为 `event_id + event_time`），
/// 因此必须同时给出 `event_time`；未命中返回 `None`。
pub async fn event_facts(
    db: &Database,
    event_id: Uuid,
    event_time: DateTime<Utc>,
) -> AEGIRNResult<Option<EventFactsRow>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => event_facts__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, event_id, event_time).await,
            crate::dialect::DbInner::Sqlite(pool) => event_facts__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, event_id, event_time).await,
        }
    }

    async fn event_facts__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        event_id: Uuid,
        event_time: DateTime<Utc>,
    ) -> AEGIRNResult<Option<EventFactsRow>>
    
    {
    sqlx::query_as::<_, EventFactsRow>(&format!(
        "SELECT /*+ MAX_EXECUTION_TIME(4000) */ {EVENT_FACTS_COLUMNS} \
         FROM security_event WHERE event_id = ? AND event_time = ?"
    ))
    .bind(event_id.to_string())
    .bind(event_time)
    .fetch_optional(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("event facts failed: {error}").into()))
}

    async fn event_facts__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        event_id: Uuid,
        event_time: DateTime<Utc>,
    ) -> AEGIRNResult<Option<EventFactsRow>>
    
    {
    sqlx::query_as::<_, EventFactsRow>(&crate::dialect::translate_sql(&format!(
        "SELECT /*+ MAX_EXECUTION_TIME(4000) */ {EVENT_FACTS_COLUMNS} \
         FROM security_event WHERE event_id = ? AND event_time = ?"
    ), dialect))
    .bind(event_id.to_string())
    .bind(event_time)
    .fetch_optional(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("event facts failed: {error}").into()))
}

/// 单个进程实例的聚合事实。
///
/// 回看窗口为 `[window_start - FACTS_LOOKBACK, end)`：既保证创建时间不被窗口截断，
/// 又保证扫描有界。
pub async fn process_facts(
    db: &Database,
    instance_id: Uuid,
    window_start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<Option<ProcessFactsRow>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => process_facts__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, instance_id, window_start, end).await,
            crate::dialect::DbInner::Sqlite(pool) => process_facts__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, instance_id, window_start, end).await,
        }
    }

    async fn process_facts__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        instance_id: Uuid,
        window_start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<Option<ProcessFactsRow>>
    
    {
    check_window(window_start, end)?;
    let since = window_start - FACTS_LOOKBACK;
    sqlx::query_as::<_, ProcessFactsRow>(&format!(
        "SELECT /*+ MAX_EXECUTION_TIME(6000) */ {FACTS_COLUMNS} \
         FROM security_event \
         WHERE process_instance_id = ? AND event_time >= ? \
         GROUP BY process_instance_id"
    ))
    .bind(instance_id.to_string())
    .bind(since)
    .fetch_optional(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("process facts failed: {error}").into()))
}

    async fn process_facts__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        instance_id: Uuid,
        window_start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<Option<ProcessFactsRow>>
    
    {
    check_window(window_start, end)?;
    let since = window_start - FACTS_LOOKBACK;
    sqlx::query_as::<_, ProcessFactsRow>(&crate::dialect::translate_sql(&format!(
        "SELECT /*+ MAX_EXECUTION_TIME(6000) */ {FACTS_COLUMNS} \
         FROM security_event \
         WHERE process_instance_id = ? AND event_time >= ? \
         GROUP BY process_instance_id"
    ), dialect))
    .bind(instance_id.to_string())
    .bind(since)
    .fetch_optional(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("process facts failed: {error}").into()))
}

/// 默认设备标识。
///
/// 优先取 `device_registry` 中最近心跳的设备；该表在只启用部分采集器的部署上可能为空
/// （实测为空），此时退化为"最近一条事件的 `device_id`"，走 `idx_event_time_id`
/// 反向单行扫描（毫秒级）。两者都取不到才返回 `None`，由 API 要求显式传参。
pub async fn latest_device_id(db: &Database) -> AEGIRNResult<Option<Uuid>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => latest_device_id__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL).await,
            crate::dialect::DbInner::Sqlite(pool) => latest_device_id__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE).await,
        }
    }

    async fn latest_device_id__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
    ) -> AEGIRNResult<Option<Uuid>>
    
    {
    let registered: Option<(String,)> = sqlx::query_as(
        "SELECT CAST(device_id AS CHAR CHARACTER SET utf8mb4) \
         FROM device_registry ORDER BY last_seen DESC LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("latest device failed: {error}").into()))?;
    if let Some((raw,)) = registered {
        if let Ok(id) = Uuid::parse_str(&raw) {
            return Ok(Some(id));
        }
    }

    let fallback: Option<(String,)> = sqlx::query_as(
        "SELECT CAST(device_id AS CHAR CHARACTER SET utf8mb4) \
         FROM security_event ORDER BY event_time DESC LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("latest event device failed: {error}").into()))?;
    Ok(fallback.and_then(|(raw,)| Uuid::parse_str(&raw).ok()))
}

    async fn latest_device_id__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
    ) -> AEGIRNResult<Option<Uuid>>
    
    {
    let registered: Option<(String,)> = sqlx::query_as(&crate::dialect::translate_sql(
        "SELECT CAST(device_id AS CHAR CHARACTER SET utf8mb4) \
         FROM device_registry ORDER BY last_seen DESC LIMIT 1", dialect))
    .fetch_optional(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("latest device failed: {error}").into()))?;
    if let Some((raw,)) = registered {
        if let Ok(id) = Uuid::parse_str(&raw) {
            return Ok(Some(id));
        }
    }

    let fallback: Option<(String,)> = sqlx::query_as(&crate::dialect::translate_sql(
        "SELECT CAST(device_id AS CHAR CHARACTER SET utf8mb4) \
         FROM security_event ORDER BY event_time DESC LIMIT 1", dialect))
    .fetch_optional(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("latest event device failed: {error}").into()))?;
    Ok(fallback.and_then(|(raw,)| Uuid::parse_str(&raw).ok()))
}

/// 校验批量实例 ID 的规模。空列表合法（表示无需查询），超限则拒绝。
fn validate_facts_batch(instance_ids: &[Uuid]) -> AEGIRNResult<()> {
    if instance_ids.len() > MAX_FACTS_BATCH {
        return Err(AEGIRNError::InvalidInput(
            "too many instance ids in one request".into(),
        ));
    }
    Ok(())
}

/// 批量取多个实例的事实（用于谱系候选解析）。
pub async fn process_facts_many(
    db: &Database,
    instance_ids: &[Uuid],
    window_start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<Vec<ProcessFactsRow>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => process_facts_many__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, instance_ids, window_start, end).await,
            crate::dialect::DbInner::Sqlite(pool) => process_facts_many__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, instance_ids, window_start, end).await,
        }
    }

    async fn process_facts_many__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        instance_ids: &[Uuid],
        window_start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<Vec<ProcessFactsRow>>
    
    {
    check_window(window_start, end)?;
    validate_facts_batch(instance_ids)?;
    if instance_ids.is_empty() {
        return Ok(Vec::new());
    }
    let since = window_start - FACTS_LOOKBACK;
    let mut query = crate::dialect::DialectQueryBuilder::<MySql>::new(dialect, format!(
        "SELECT /*+ MAX_EXECUTION_TIME(6000) */ {FACTS_COLUMNS} \
         FROM security_event WHERE event_time >= "
    ));
    query.push_bind(since).push(" AND process_instance_id IN (");
    let mut separated = query.separated(", ");
    for id in instance_ids {
        separated.push_bind(id.to_string());
    }
    separated.push_unseparated(") GROUP BY process_instance_id");
    query
        .build_query_as::<ProcessFactsRow>()
        .fetch_all(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("process facts batch failed: {error}").into()))
}

    async fn process_facts_many__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        instance_ids: &[Uuid],
        window_start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<Vec<ProcessFactsRow>>
    
    {
    check_window(window_start, end)?;
    validate_facts_batch(instance_ids)?;
    if instance_ids.is_empty() {
        return Ok(Vec::new());
    }
    let since = window_start - FACTS_LOOKBACK;
    let mut query = crate::dialect::DialectQueryBuilder::<Sqlite>::new(dialect, format!(
        "SELECT /*+ MAX_EXECUTION_TIME(6000) */ {FACTS_COLUMNS} \
         FROM security_event WHERE event_time >= "
    ));
    query.push_bind(since).push(" AND process_instance_id IN (");
    let mut separated = query.separated(", ");
    for id in instance_ids {
        separated.push_bind(id.to_string());
    }
    separated.push_unseparated(") GROUP BY process_instance_id");
    query
        .build_query_as::<ProcessFactsRow>()
        .fetch_all(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("process facts batch failed: {error}").into()))
}

/// 同设备、指定 PID 集合的进程实例 ID（轻量投影）。
///
/// **两阶段设计**：先在 `idx_type_time` 上做一次单字段 JSON 提取（每行 1 次），
/// 拿到候选实例 ID；再用 `idx_process` 按实例聚合完整事实。若直接对全部候选行做
/// 12 字段聚合，实测在真实数据集上超过 6 秒（触发查询上限）；两阶段后为百毫秒级。
///
/// `pid_filter` 为空表示不按 PID 过滤（返回设备窗口内全部实例）。
pub async fn instance_ids_by_pid(
    db: &Database,
    device_id: Uuid,
    pid_filter: &[u32],
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    limit: u32,
) -> AEGIRNResult<Vec<Uuid>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => instance_ids_by_pid__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, device_id, pid_filter, start, end, limit).await,
            crate::dialect::DbInner::Sqlite(pool) => instance_ids_by_pid__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, device_id, pid_filter, start, end, limit).await,
        }
    }

    async fn instance_ids_by_pid__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        device_id: Uuid,
        pid_filter: &[u32],
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        limit: u32,
    ) -> AEGIRNResult<Vec<Uuid>>
    
    {
    check_window(start, end)?;
    if !(1..=5000).contains(&limit) {
        return Err(AEGIRNError::InvalidInput(
            "instance limit must be 1..=5000".into(),
        ));
    }
    let mut query = crate::dialect::DialectQueryBuilder::<MySql>::new(dialect, 
        "SELECT DISTINCT CAST(process_instance_id AS CHAR CHARACTER SET utf8mb4) AS instance_id \
         FROM security_event FORCE INDEX (idx_type_time) \
         WHERE event_type = 'process' AND device_id = ",
    );
    query.push_bind(device_id.to_string());
    query
        .push(" AND event_time >= ")
        .push_bind(start)
        .push(" AND event_time < ")
        .push_bind(end)
        .push(" AND process_instance_id IS NOT NULL");
    if !pid_filter.is_empty() {
        query.push(
            " AND CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')), '') AS SIGNED) IN (",
        );
        let mut separated = query.separated(", ");
        for pid in pid_filter {
            separated.push_bind(i64::from(*pid));
        }
        separated.push_unseparated(")");
    }
    query.push(" LIMIT ").push_bind(i64::from(limit));

    let rows: Vec<(Option<String>,)> =
        query
            .build_query_as()
            .fetch_all(pool)
            .await
            .map_err(|error| {
                AEGIRNError::Database(format!("instance ids by pid failed: {error}").into())
            })?;
    Ok(rows
        .into_iter()
        .filter_map(|(raw,)| raw.and_then(|value| Uuid::parse_str(&value).ok()))
        .collect())
}

    async fn instance_ids_by_pid__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        device_id: Uuid,
        pid_filter: &[u32],
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        limit: u32,
    ) -> AEGIRNResult<Vec<Uuid>>
    
    {
    check_window(start, end)?;
    if !(1..=5000).contains(&limit) {
        return Err(AEGIRNError::InvalidInput(
            "instance limit must be 1..=5000".into(),
        ));
    }
    let mut query = crate::dialect::DialectQueryBuilder::<Sqlite>::new(dialect, 
        "SELECT DISTINCT CAST(process_instance_id AS CHAR CHARACTER SET utf8mb4) AS instance_id \
         FROM security_event FORCE INDEX (idx_type_time) \
         WHERE event_type = 'process' AND device_id = ",
    );
    query.push_bind(device_id.to_string());
    query
        .push(" AND event_time >= ")
        .push_bind(start)
        .push(" AND event_time < ")
        .push_bind(end)
        .push(" AND process_instance_id IS NOT NULL");
    if !pid_filter.is_empty() {
        query.push(
            " AND CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')), '') AS SIGNED) IN (",
        );
        let mut separated = query.separated(", ");
        for pid in pid_filter {
            separated.push_bind(i64::from(*pid));
        }
        separated.push_unseparated(")");
    }
    query.push(" LIMIT ").push_bind(i64::from(limit));

    let rows: Vec<(Option<String>,)> =
        query
            .build_query_as()
            .fetch_all(pool)
            .await
            .map_err(|error| {
                AEGIRNError::Database(format!("instance ids by pid failed: {error}").into())
            })?;
    Ok(rows
        .into_iter()
        .filter_map(|(raw,)| raw.and_then(|value| Uuid::parse_str(&value).ok()))
        .collect())
}

/// 以某 PID 为父 PID 的实例 ID（子进程候选）。
pub async fn instance_ids_by_parent_pid(
    db: &Database,
    device_id: Uuid,
    parent_pid: u32,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    limit: u32,
) -> AEGIRNResult<Vec<Uuid>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => instance_ids_by_parent_pid__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, device_id, parent_pid, start, end, limit).await,
            crate::dialect::DbInner::Sqlite(pool) => instance_ids_by_parent_pid__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, device_id, parent_pid, start, end, limit).await,
        }
    }

    async fn instance_ids_by_parent_pid__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        device_id: Uuid,
        parent_pid: u32,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        limit: u32,
    ) -> AEGIRNResult<Vec<Uuid>>
    
    {
    check_window(start, end)?;
    if !(1..=5000).contains(&limit) {
        return Err(AEGIRNError::InvalidInput(
            "instance limit must be 1..=5000".into(),
        ));
    }
    let rows: Vec<(Option<String>,)> = sqlx::query_as(
        "SELECT DISTINCT CAST(process_instance_id AS CHAR CHARACTER SET utf8mb4) AS instance_id \
         FROM security_event FORCE INDEX (idx_type_time) \
         WHERE event_type = 'process' AND device_id = ? AND event_time >= ? AND event_time < ? \
           AND process_instance_id IS NOT NULL \
           AND CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.parent_pid')), '') AS SIGNED) = ? \
         LIMIT ?",
    )
    .bind(device_id.to_string())
    .bind(start)
    .bind(end)
    .bind(i64::from(parent_pid))
    .bind(i64::from(limit))
    .fetch_all(pool)
    .await
    .map_err(|error| {
        AEGIRNError::Database(format!("instance ids by parent pid failed: {error}").into())
    })?;
    Ok(rows
        .into_iter()
        .filter_map(|(raw,)| raw.and_then(|value| Uuid::parse_str(&value).ok()))
        .collect())
}

    async fn instance_ids_by_parent_pid__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        device_id: Uuid,
        parent_pid: u32,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        limit: u32,
    ) -> AEGIRNResult<Vec<Uuid>>
    
    {
    check_window(start, end)?;
    if !(1..=5000).contains(&limit) {
        return Err(AEGIRNError::InvalidInput(
            "instance limit must be 1..=5000".into(),
        ));
    }
    let rows: Vec<(Option<String>,)> = sqlx::query_as(&crate::dialect::translate_sql(
        "SELECT DISTINCT CAST(process_instance_id AS CHAR CHARACTER SET utf8mb4) AS instance_id \
         FROM security_event FORCE INDEX (idx_type_time) \
         WHERE event_type = 'process' AND device_id = ? AND event_time >= ? AND event_time < ? \
           AND process_instance_id IS NOT NULL \
           AND CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.parent_pid')), '') AS SIGNED) = ? \
         LIMIT ?", dialect))
    .bind(device_id.to_string())
    .bind(start)
    .bind(end)
    .bind(i64::from(parent_pid))
    .bind(i64::from(limit))
    .fetch_all(pool)
    .await
    .map_err(|error| {
        AEGIRNError::Database(format!("instance ids by parent pid failed: {error}").into())
    })?;
    Ok(rows
        .into_iter()
        .filter_map(|(raw,)| raw.and_then(|value| Uuid::parse_str(&value).ok()))
        .collect())
}

/// 同设备同 PID 的实例事实（两阶段：ID 投影 + 按实例聚合）。
pub async fn instances_with_pid(
    db: &Database,
    device_id: Uuid,
    pid: u32,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<Vec<ProcessFactsRow>> {
    let ids = instance_ids_by_pid(db, device_id, &[pid], start, end, 256).await?;
    process_facts_many(db, &ids, start, end).await
}

/// 以某 PID 为父 PID 的实例事实。
pub async fn instances_with_parent_pid(
    db: &Database,
    device_id: Uuid,
    parent_pid: u32,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<Vec<ProcessFactsRow>> {
    let ids = instance_ids_by_parent_pid(db, device_id, parent_pid, start, end, 256).await?;
    process_facts_many(db, &ids, start, end).await
}

/// 某设备在窗口内的进程实例事实（供 IP/域名聚合使用）。
pub async fn instances_for_device(
    db: &Database,
    device_id: Uuid,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    limit: u32,
) -> AEGIRNResult<Vec<ProcessFactsRow>> {
    let ids = instance_ids_by_pid(db, device_id, &[], start, end, limit).await?;
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    // 分批聚合，避免单条 SQL 的 IN 列表超过上限。
    let mut rows = Vec::new();
    for chunk in ids.chunks(MAX_FACTS_BATCH) {
        rows.extend(process_facts_many(db, chunk, start, end).await?);
    }
    Ok(rows)
}

const CORRELATABLE_TYPES: &str = "'process', 'network', 'dns', 'alert'";

/// 谱系（`correlation_id`）时间线允许的事件类型 —— **独立白名单**。
///
/// 与 [`CORRELATABLE_TYPES`] 刻意分离：实例/告警维度的既有白名单不含 `file`，
/// 而谱系时间线需要覆盖进程链路上的文件事件。两者语义不同，互不影响。
pub const CORRELATION_TIMELINE_TYPES: [&str; 5] = ["process", "file", "network", "dns", "alert"];

/// 校验并规范化谱系时间线的事件类型过滤。
///
/// `None` 表示不额外收窄（等价于覆盖全部五种类型）。`Some` 时拒绝：空列表、
/// 空字符串项、重复项、不在白名单内的类型。
///
/// 校验严格区分大小写并允许首尾空白（`" dns "` 归一为 `"dns"`），
/// 避免同义输入产生不同的 SQL 绑定值。
pub fn normalize_timeline_types(raw: Option<&[String]>) -> AEGIRNResult<Vec<&'static str>> {
    let Some(items) = raw else {
        return Ok(CORRELATION_TIMELINE_TYPES.to_vec());
    };
    if items.is_empty() {
        return Err(AEGIRNError::InvalidInput("types must not be empty".into()));
    }
    if items.len() > CORRELATION_TIMELINE_TYPES.len() {
        return Err(AEGIRNError::InvalidInput(
            "types must contain at most five event types".into(),
        ));
    }
    let mut normalized: Vec<&'static str> = Vec::with_capacity(items.len());
    for item in items {
        let candidate = item.trim();
        if candidate.is_empty() {
            return Err(AEGIRNError::InvalidInput(
                "types must not contain empty values".into(),
            ));
        }
        let Some(known) = CORRELATION_TIMELINE_TYPES
            .iter()
            .copied()
            .find(|known| *known == candidate)
        else {
            return Err(AEGIRNError::InvalidInput(
                "types must be one of process, file, network, dns, alert".into(),
            ));
        };
        if normalized.contains(&known) {
            return Err(AEGIRNError::InvalidInput("types must not repeat".into()));
        }
        normalized.push(known);
    }
    Ok(normalized)
}

/// 实例时间线（精确关联 + 可选的 PID 推断关联）。
///
/// `pid_scope` 为 `Some((device_id, pid, lower, upper))` 时，额外并入
/// "未携带实例标识、但设备与 PID 相同且落在实例存活窗口内"的网络/DNS 事件；
/// 这些条目在响应中会被标注为推断关联，不与精确关联混为一谈。
pub async fn instance_timeline(
    db: &Database,
    instance_id: Uuid,
    pid_scope: Option<(Uuid, u32, DateTime<Utc>, DateTime<Utc>)>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    page: CorrPage,
) -> AEGIRNResult<Vec<TimelineRow>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => instance_timeline__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, instance_id, pid_scope, start, end, page).await,
            crate::dialect::DbInner::Sqlite(pool) => instance_timeline__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, instance_id, pid_scope, start, end, page).await,
        }
    }

    async fn instance_timeline__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        instance_id: Uuid,
        pid_scope: Option<(Uuid, u32, DateTime<Utc>, DateTime<Utc>)>,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        page: CorrPage,
    ) -> AEGIRNResult<Vec<TimelineRow>>
    
    {
    check_window(start, end)?;
    page.validate(start, end)?;
    let limit = i64::from(page.limit) + 1;

    let mut query = crate::dialect::DialectQueryBuilder::<MySql>::new(dialect, "SELECT * FROM ( ");
    query
        .push(format!(
            "SELECT /*+ MAX_EXECUTION_TIME(8000) */ {TIMELINE_COLUMNS} \
             FROM security_event \
             WHERE process_instance_id = "
        ))
        .push_bind(instance_id.to_string())
        .push(" AND event_type IN (")
        .push(CORRELATABLE_TYPES)
        .push(")");
    query
        .push(" AND event_time >= ")
        .push_bind(start)
        .push(" AND event_time < ")
        .push_bind(end);
    push_cursor(&mut query, page.after, "event_time", "event_id", "DESC");

    if let Some((device_id, pid, lower, upper)) = pid_scope {
        query
            .push(" UNION ALL SELECT /*+ MAX_EXECUTION_TIME(8000) */ ")
            .push(TIMELINE_COLUMNS)
            .push(
                " FROM security_event FORCE INDEX (idx_type_time) \
                   WHERE process_instance_id IS NULL AND event_type IN ('network','dns') \
                   AND device_id = ",
            )
            .push_bind(device_id.to_string())
            .push(
                " AND CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')), '') AS SIGNED) = ",
            )
            .push_bind(i64::from(pid))
            .push(" AND event_time >= ")
            .push_bind(lower.max(start))
            .push(" AND event_time < ")
            .push_bind(upper.min(end));
        push_cursor(&mut query, page.after, "event_time", "event_id", "DESC");
    }

    query
        .push(") t ORDER BY event_time DESC, event_id DESC LIMIT ")
        .push_bind(limit);
    query
        .build_query_as::<TimelineRow>()
        .fetch_all(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("instance timeline failed: {error}").into()))
}

    async fn instance_timeline__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        instance_id: Uuid,
        pid_scope: Option<(Uuid, u32, DateTime<Utc>, DateTime<Utc>)>,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        page: CorrPage,
    ) -> AEGIRNResult<Vec<TimelineRow>>
    
    {
    check_window(start, end)?;
    page.validate(start, end)?;
    let limit = i64::from(page.limit) + 1;

    let mut query = crate::dialect::DialectQueryBuilder::<Sqlite>::new(dialect, "SELECT * FROM ( ");
    query
        .push(format!(
            "SELECT /*+ MAX_EXECUTION_TIME(8000) */ {TIMELINE_COLUMNS} \
             FROM security_event \
             WHERE process_instance_id = "
        ))
        .push_bind(instance_id.to_string())
        .push(" AND event_type IN (")
        .push(CORRELATABLE_TYPES)
        .push(")");
    query
        .push(" AND event_time >= ")
        .push_bind(start)
        .push(" AND event_time < ")
        .push_bind(end);
    push_cursor_sqlite(&mut query, page.after, "event_time", "event_id", "DESC");

    if let Some((device_id, pid, lower, upper)) = pid_scope {
        query
            .push(" UNION ALL SELECT /*+ MAX_EXECUTION_TIME(8000) */ ")
            .push(TIMELINE_COLUMNS)
            .push(
                " FROM security_event FORCE INDEX (idx_type_time) \
                   WHERE process_instance_id IS NULL AND event_type IN ('network','dns') \
                   AND device_id = ",
            )
            .push_bind(device_id.to_string())
            .push(
                " AND CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')), '') AS SIGNED) = ",
            )
            .push_bind(i64::from(pid))
            .push(" AND event_time >= ")
            .push_bind(lower.max(start))
            .push(" AND event_time < ")
            .push_bind(upper.min(end));
        push_cursor_sqlite(&mut query, page.after, "event_time", "event_id", "DESC");
    }

    query
        .push(") t ORDER BY event_time DESC, event_id DESC LIMIT ")
        .push_bind(limit);
    query
        .build_query_as::<TimelineRow>()
        .fetch_all(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("instance timeline failed: {error}").into()))
}

/// 以 IP 为中心的时间线：命中该 IP 的网络事件 + 响应中含该 IP 的 DNS 查询。
pub async fn ip_timeline(
    db: &Database,
    device_id: Option<Uuid>,
    ip: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    page: CorrPage,
) -> AEGIRNResult<Vec<TimelineRow>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => ip_timeline__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, device_id, ip, start, end, page).await,
            crate::dialect::DbInner::Sqlite(pool) => ip_timeline__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, device_id, ip, start, end, page).await,
        }
    }

    async fn ip_timeline__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        device_id: Option<Uuid>,
        ip: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        page: CorrPage,
    ) -> AEGIRNResult<Vec<TimelineRow>>
    
    {
    check_window(start, end)?;
    page.validate(start, end)?;
    printable(Some(ip), "ip", 64)?;
    let limit = i64::from(page.limit) + 1;

    let mut query = crate::dialect::DialectQueryBuilder::<MySql>::new(dialect, "SELECT * FROM ( ");
    query
        .push(format!(
            "SELECT /*+ MAX_EXECUTION_TIME(8000) */ {TIMELINE_COLUMNS} \
             FROM security_event FORCE INDEX (idx_type_time) WHERE event_type = 'network'"
        ))
        .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_addr'))) = LOWER(")
        .push_bind(ip.to_string())
        .push(")");
    push_device(&mut query, device_id);
    query
        .push(" AND event_time >= ")
        .push_bind(start)
        .push(" AND event_time < ")
        .push_bind(end);
    push_cursor(&mut query, page.after, "event_time", "event_id", "DESC");

    query
        .push(" UNION ALL SELECT /*+ MAX_EXECUTION_TIME(8000) */ ")
        .push(TIMELINE_COLUMNS)
        .push(" FROM security_event FORCE INDEX (idx_type_time) WHERE event_type = 'dns'")
        .push(" AND JSON_CONTAINS(JSON_EXTRACT(payload, '$.answer_ips'), JSON_QUOTE(")
        .push_bind(ip.to_string())
        .push("))");
    push_device(&mut query, device_id);
    query
        .push(" AND event_time >= ")
        .push_bind(start)
        .push(" AND event_time < ")
        .push_bind(end);
    push_cursor(&mut query, page.after, "event_time", "event_id", "DESC");

    query
        .push(") t ORDER BY event_time DESC, event_id DESC LIMIT ")
        .push_bind(limit);
    query
        .build_query_as::<TimelineRow>()
        .fetch_all(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("ip timeline failed: {error}").into()))
}

    async fn ip_timeline__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        device_id: Option<Uuid>,
        ip: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        page: CorrPage,
    ) -> AEGIRNResult<Vec<TimelineRow>>
    
    {
    check_window(start, end)?;
    page.validate(start, end)?;
    printable(Some(ip), "ip", 64)?;
    let limit = i64::from(page.limit) + 1;

    let mut query = crate::dialect::DialectQueryBuilder::<Sqlite>::new(dialect, "SELECT * FROM ( ");
    query
        .push(format!(
            "SELECT /*+ MAX_EXECUTION_TIME(8000) */ {TIMELINE_COLUMNS} \
             FROM security_event FORCE INDEX (idx_type_time) WHERE event_type = 'network'"
        ))
        .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_addr'))) = LOWER(")
        .push_bind(ip.to_string())
        .push(")");
    push_device_sqlite(&mut query, device_id);
    query
        .push(" AND event_time >= ")
        .push_bind(start)
        .push(" AND event_time < ")
        .push_bind(end);
    push_cursor_sqlite(&mut query, page.after, "event_time", "event_id", "DESC");

    query
        .push(" UNION ALL SELECT /*+ MAX_EXECUTION_TIME(8000) */ ")
        .push(TIMELINE_COLUMNS)
        .push(" FROM security_event FORCE INDEX (idx_type_time) WHERE event_type = 'dns'")
        .push(" AND JSON_CONTAINS(JSON_EXTRACT(payload, '$.answer_ips'), JSON_QUOTE(")
        .push_bind(ip.to_string())
        .push("))");
    push_device_sqlite(&mut query, device_id);
    query
        .push(" AND event_time >= ")
        .push_bind(start)
        .push(" AND event_time < ")
        .push_bind(end);
    push_cursor_sqlite(&mut query, page.after, "event_time", "event_id", "DESC");

    query
        .push(") t ORDER BY event_time DESC, event_id DESC LIMIT ")
        .push_bind(limit);
    query
        .build_query_as::<TimelineRow>()
        .fetch_all(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("ip timeline failed: {error}").into()))
}

/// 以域名（已规范化）为中心的时间线：该域名及其子域的 DNS 查询。
pub async fn domain_timeline(
    db: &Database,
    device_id: Option<Uuid>,
    domain: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    page: CorrPage,
) -> AEGIRNResult<Vec<TimelineRow>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => domain_timeline__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, device_id, domain, start, end, page).await,
            crate::dialect::DbInner::Sqlite(pool) => domain_timeline__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, device_id, domain, start, end, page).await,
        }
    }

    async fn domain_timeline__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        device_id: Option<Uuid>,
        domain: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        page: CorrPage,
    ) -> AEGIRNResult<Vec<TimelineRow>>
    
    {
    check_window(start, end)?;
    page.validate(start, end)?;
    let name = domain.strip_suffix('.').unwrap_or(domain);
    if name.is_empty()
        || name.len() > 254
        || name.starts_with('.')
        || name.split('.').any(str::is_empty)
        || name
            .bytes()
            .any(|byte| !(0x21..=0x7e).contains(&byte) || byte == b'%' || byte == b'\\')
    {
        return Err(AEGIRNError::InvalidInput("invalid domain".into()));
    }
    let limit = i64::from(page.limit) + 1;

    let mut query = crate::dialect::DialectQueryBuilder::<MySql>::new(dialect, format!(
        "SELECT /*+ MAX_EXECUTION_TIME(8000) */ {TIMELINE_COLUMNS} \
         FROM security_event FORCE INDEX (idx_type_time) WHERE event_type = 'dns'"
    ));
    push_device(&mut query, device_id);
    // 采集侧原样保留查询名（可能带尾点），比较前必须统一去尾点，
    // 否则 "example.com" 无法匹配存储中的 "Example.COM."。
    query
        .push(
            " AND (LOWER(TRIM(TRAILING '.' FROM JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name')))) = LOWER(",
        )
        .push_bind(name.to_string())
        .push(
            ") OR LOWER(TRIM(TRAILING '.' FROM JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name')))) LIKE LOWER(",
        )
        .push_bind(format!("%.{}", escape_like(name)))
        .push("))");
    query
        .push(" AND event_time >= ")
        .push_bind(start)
        .push(" AND event_time < ")
        .push_bind(end);
    push_cursor(&mut query, page.after, "event_time", "event_id", "DESC");
    query
        .push(" ORDER BY event_time DESC, event_id DESC LIMIT ")
        .push_bind(limit);
    query
        .build_query_as::<TimelineRow>()
        .fetch_all(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("domain timeline failed: {error}").into()))
}

    async fn domain_timeline__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        device_id: Option<Uuid>,
        domain: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        page: CorrPage,
    ) -> AEGIRNResult<Vec<TimelineRow>>
    
    {
    check_window(start, end)?;
    page.validate(start, end)?;
    let name = domain.strip_suffix('.').unwrap_or(domain);
    if name.is_empty()
        || name.len() > 254
        || name.starts_with('.')
        || name.split('.').any(str::is_empty)
        || name
            .bytes()
            .any(|byte| !(0x21..=0x7e).contains(&byte) || byte == b'%' || byte == b'\\')
    {
        return Err(AEGIRNError::InvalidInput("invalid domain".into()));
    }
    let limit = i64::from(page.limit) + 1;

    let mut query = crate::dialect::DialectQueryBuilder::<Sqlite>::new(dialect, format!(
        "SELECT /*+ MAX_EXECUTION_TIME(8000) */ {TIMELINE_COLUMNS} \
         FROM security_event FORCE INDEX (idx_type_time) WHERE event_type = 'dns'"
    ));
    push_device_sqlite(&mut query, device_id);
    // 采集侧原样保留查询名（可能带尾点），比较前必须统一去尾点，
    // 否则 "example.com" 无法匹配存储中的 "Example.COM."。
    query
        .push(
            " AND (LOWER(TRIM(TRAILING '.' FROM JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name')))) = LOWER(",
        )
        .push_bind(name.to_string())
        .push(
            ") OR LOWER(TRIM(TRAILING '.' FROM JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name')))) LIKE LOWER(",
        )
        .push_bind(format!("%.{}", escape_like(name)))
        .push("))");
    query
        .push(" AND event_time >= ")
        .push_bind(start)
        .push(" AND event_time < ")
        .push_bind(end);
    push_cursor_sqlite(&mut query, page.after, "event_time", "event_id", "DESC");
    query
        .push(" ORDER BY event_time DESC, event_id DESC LIMIT ")
        .push_bind(limit);
    query
        .build_query_as::<TimelineRow>()
        .fetch_all(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("domain timeline failed: {error}").into()))
}

/// 以风险事件为中心的时间线：告警自身 + 其 `payload.source_event_ids` 引用的事件。
///
/// 关联依据是**告警显式引用的事件 ID**，属唯一标识级证据；不做时间近似匹配。
pub async fn alert_timeline(
    db: &Database,
    alert_event_id: Uuid,
    device_id: Option<Uuid>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    page: CorrPage,
) -> AEGIRNResult<Vec<TimelineRow>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => alert_timeline__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, alert_event_id, device_id, start, end, page).await,
            crate::dialect::DbInner::Sqlite(pool) => alert_timeline__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, alert_event_id, device_id, start, end, page).await,
        }
    }

    async fn alert_timeline__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        alert_event_id: Uuid,
        device_id: Option<Uuid>,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        page: CorrPage,
    ) -> AEGIRNResult<Vec<TimelineRow>>
    
    {
    check_window(start, end)?;
    page.validate(start, end)?;
    let referenced = referenced_event_ids(db, alert_event_id, device_id, start, end).await?;
    let limit = i64::from(page.limit) + 1;

    let mut query = crate::dialect::DialectQueryBuilder::<MySql>::new(dialect, "SELECT * FROM ( ");
    query
        .push(format!(
            "SELECT /*+ MAX_EXECUTION_TIME(8000) */ {TIMELINE_COLUMNS} \
             FROM security_event WHERE event_id = "
        ))
        .push_bind(alert_event_id.to_string());
    push_device(&mut query, device_id);
    query
        .push(" AND event_time >= ")
        .push_bind(start)
        .push(" AND event_time < ")
        .push_bind(end);
    push_cursor(&mut query, page.after, "event_time", "event_id", "DESC");

    if !referenced.is_empty() {
        query
            .push(" UNION ALL SELECT /*+ MAX_EXECUTION_TIME(8000) */ ")
            .push(TIMELINE_COLUMNS)
            .push(" FROM security_event FORCE INDEX (idx_type_time) WHERE event_type IN (")
            .push(CORRELATABLE_TYPES)
            .push(")");
        push_device(&mut query, device_id);
        query.push(" AND event_id IN (");
        let mut separated = query.separated(", ");
        for id in &referenced {
            separated.push_bind(id.clone());
        }
        separated.push_unseparated(")");
        query
            .push(" AND event_time >= ")
            .push_bind(start)
            .push(" AND event_time < ")
            .push_bind(end);
        push_cursor(&mut query, page.after, "event_time", "event_id", "DESC");
    }

    query
        .push(") t ORDER BY event_time DESC, event_id DESC LIMIT ")
        .push_bind(limit);
    query
        .build_query_as::<TimelineRow>()
        .fetch_all(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("alert timeline failed: {error}").into()))
}

    async fn alert_timeline__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        alert_event_id: Uuid,
        device_id: Option<Uuid>,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        page: CorrPage,
    ) -> AEGIRNResult<Vec<TimelineRow>>
    
    {
    check_window(start, end)?;
    page.validate(start, end)?;
    let referenced = referenced_event_ids(db, alert_event_id, device_id, start, end).await?;
    let limit = i64::from(page.limit) + 1;

    let mut query = crate::dialect::DialectQueryBuilder::<Sqlite>::new(dialect, "SELECT * FROM ( ");
    query
        .push(format!(
            "SELECT /*+ MAX_EXECUTION_TIME(8000) */ {TIMELINE_COLUMNS} \
             FROM security_event WHERE event_id = "
        ))
        .push_bind(alert_event_id.to_string());
    push_device_sqlite(&mut query, device_id);
    query
        .push(" AND event_time >= ")
        .push_bind(start)
        .push(" AND event_time < ")
        .push_bind(end);
    push_cursor_sqlite(&mut query, page.after, "event_time", "event_id", "DESC");

    if !referenced.is_empty() {
        query
            .push(" UNION ALL SELECT /*+ MAX_EXECUTION_TIME(8000) */ ")
            .push(TIMELINE_COLUMNS)
            .push(" FROM security_event FORCE INDEX (idx_type_time) WHERE event_type IN (")
            .push(CORRELATABLE_TYPES)
            .push(")");
        push_device_sqlite(&mut query, device_id);
        query.push(" AND event_id IN (");
        let mut separated = query.separated(", ");
        for id in &referenced {
            separated.push_bind(id.clone());
        }
        separated.push_unseparated(")");
        query
            .push(" AND event_time >= ")
            .push_bind(start)
            .push(" AND event_time < ")
            .push_bind(end);
        push_cursor_sqlite(&mut query, page.after, "event_time", "event_id", "DESC");
    }

    query
        .push(") t ORDER BY event_time DESC, event_id DESC LIMIT ")
        .push_bind(limit);
    query
        .build_query_as::<TimelineRow>()
        .fetch_all(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("alert timeline failed: {error}").into()))
}

/// 以 **谱系（`correlation_id`）** 为中心的时间线。
///
/// 关联依据是 `security_event.correlation_id` 的**等值匹配**：同一进程谱系内的
/// 进程、文件、网络、DNS 与告警事件共享该标识，因此一次查询即可回溯整条链路。
/// 不使用时间近似、不做 PID 推断 —— 未携带 `correlation_id` 的事件一律排除
/// （`= ?` 对 `NULL` 不成立），这正是谱系隔离的语义要求。
///
/// 事件类型取 [`CORRELATION_TIMELINE_TYPES`] 的独立白名单；`types` 为 `None`
/// 时覆盖全部五类，`Some` 时只保留给定子集（顺序不参与语义，仅决定 `IN` 绑定数）。
///
/// 索引：`idx_correlation (correlation_id, event_time)` 可同时服务于等值筛选、
/// 时间窗口与 `ORDER BY event_time DESC`，因此不追加 `FORCE INDEX`。
pub async fn correlation_timeline(
    db: &Database,
    correlation_id: Uuid,
    device_id: Option<Uuid>,
    types: Option<&[String]>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    page: CorrPage,
) -> AEGIRNResult<Vec<TimelineRow>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => correlation_timeline__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, correlation_id, device_id, types, start, end, page).await,
            crate::dialect::DbInner::Sqlite(pool) => correlation_timeline__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, correlation_id, device_id, types, start, end, page).await,
        }
    }

    async fn correlation_timeline__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        correlation_id: Uuid,
        device_id: Option<Uuid>,
        types: Option<&[String]>,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        page: CorrPage,
    ) -> AEGIRNResult<Vec<TimelineRow>>
    
    {
    check_window(start, end)?;
    page.validate(start, end)?;
    let allowed = normalize_timeline_types(types)?;
    let limit = i64::from(page.limit) + 1;

    let mut query = crate::dialect::DialectQueryBuilder::<MySql>::new(dialect, format!(
        "SELECT /*+ MAX_EXECUTION_TIME(8000) */ {TIMELINE_COLUMNS} \
         FROM security_event WHERE correlation_id = "
    ));
    query.push_bind(correlation_id.to_string());
    query.push(" AND event_type IN (");
    let mut separated = query.separated(", ");
    for event_type in &allowed {
        separated.push_bind((*event_type).to_string());
    }
    separated.push_unseparated(")");
    push_device(&mut query, device_id);
    query
        .push(" AND event_time >= ")
        .push_bind(start)
        .push(" AND event_time < ")
        .push_bind(end);
    push_cursor(&mut query, page.after, "event_time", "event_id", "DESC");
    query
        .push(" ORDER BY event_time DESC, event_id DESC LIMIT ")
        .push_bind(limit);
    query
        .build_query_as::<TimelineRow>()
        .fetch_all(pool)
        .await
        .map_err(|error| {
            AEGIRNError::Database(format!("correlation timeline failed: {error}").into())
        })
}

    async fn correlation_timeline__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        correlation_id: Uuid,
        device_id: Option<Uuid>,
        types: Option<&[String]>,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        page: CorrPage,
    ) -> AEGIRNResult<Vec<TimelineRow>>
    
    {
    check_window(start, end)?;
    page.validate(start, end)?;
    let allowed = normalize_timeline_types(types)?;
    let limit = i64::from(page.limit) + 1;

    let mut query = crate::dialect::DialectQueryBuilder::<Sqlite>::new(dialect, format!(
        "SELECT /*+ MAX_EXECUTION_TIME(8000) */ {TIMELINE_COLUMNS} \
         FROM security_event WHERE correlation_id = "
    ));
    query.push_bind(correlation_id.to_string());
    query.push(" AND event_type IN (");
    let mut separated = query.separated(", ");
    for event_type in &allowed {
        separated.push_bind((*event_type).to_string());
    }
    separated.push_unseparated(")");
    push_device_sqlite(&mut query, device_id);
    query
        .push(" AND event_time >= ")
        .push_bind(start)
        .push(" AND event_time < ")
        .push_bind(end);
    push_cursor_sqlite(&mut query, page.after, "event_time", "event_id", "DESC");
    query
        .push(" ORDER BY event_time DESC, event_id DESC LIMIT ")
        .push_bind(limit);
    query
        .build_query_as::<TimelineRow>()
        .fetch_all(pool)
        .await
        .map_err(|error| {
            AEGIRNError::Database(format!("correlation timeline failed: {error}").into())
        })
}

/// 告警事件概要（供告警调查包展示与存在性校验）。
#[derive(Debug, Clone, FromRow)]
pub struct AlertBriefRow {
    pub event_time: DateTime<Utc>,
    pub severity: i8,
    pub rule_id: Option<String>,
    pub risk_level: Option<String>,
    pub reason: Option<String>,
    pub confidence: Option<f64>,
    pub risk_level_from_severity: Option<String>,
}

/// 读取告警事件概要。未命中返回 `None`（调用方据此返回 404）。
pub async fn alert_brief(
    db: &Database,
    alert_event_id: Uuid,
    device_id: Option<Uuid>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<Option<AlertBriefRow>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => alert_brief__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, alert_event_id, device_id, start, end).await,
            crate::dialect::DbInner::Sqlite(pool) => alert_brief__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, alert_event_id, device_id, start, end).await,
        }
    }

    async fn alert_brief__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        alert_event_id: Uuid,
        device_id: Option<Uuid>,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<Option<AlertBriefRow>>
    
    {
    check_window(start, end)?;
    sqlx::query_as::<_, AlertBriefRow>(
        "SELECT event_time, severity, \
         CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.rule_id')) AS CHAR CHARACTER SET utf8mb4) AS rule_id, \
         CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.risk_level')) AS CHAR CHARACTER SET utf8mb4) AS risk_level, \
         CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.reason')) AS CHAR CHARACTER SET utf8mb4) AS reason, \
         CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.confidence')), '') AS DOUBLE) AS confidence, \
         CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.risk_level')) AS CHAR CHARACTER SET utf8mb4) AS risk_level_from_severity \
         FROM security_event WHERE event_id = ? AND event_type = 'alert' \
           AND (? IS NULL OR device_id = ?) \
           AND event_time >= ? AND event_time < ? ORDER BY event_time LIMIT 1",
    )
    .bind(alert_event_id.to_string())
    .bind(device_id.map(|v| v.to_string()))
    .bind(device_id.map(|v| v.to_string()))
    .bind(start)
    .bind(end)
    .fetch_optional(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("alert brief failed: {error}").into()))
}

    async fn alert_brief__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        alert_event_id: Uuid,
        device_id: Option<Uuid>,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<Option<AlertBriefRow>>
    
    {
    check_window(start, end)?;
    sqlx::query_as::<_, AlertBriefRow>(&crate::dialect::translate_sql(
        "SELECT event_time, severity, \
         CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.rule_id')) AS CHAR CHARACTER SET utf8mb4) AS rule_id, \
         CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.risk_level')) AS CHAR CHARACTER SET utf8mb4) AS risk_level, \
         CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.reason')) AS CHAR CHARACTER SET utf8mb4) AS reason, \
         CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.confidence')), '') AS DOUBLE) AS confidence, \
         CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.risk_level')) AS CHAR CHARACTER SET utf8mb4) AS risk_level_from_severity \
         FROM security_event WHERE event_id = ? AND event_type = 'alert' \
           AND (? IS NULL OR device_id = ?) \
           AND event_time >= ? AND event_time < ? ORDER BY event_time LIMIT 1", dialect))
    .bind(alert_event_id.to_string())
    .bind(device_id.map(|v| v.to_string()))
    .bind(device_id.map(|v| v.to_string()))
    .bind(start)
    .bind(end)
    .fetch_optional(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("alert brief failed: {error}").into()))
}

/// 读取告警 payload 中显式引用的原始事件 ID（有界）。
pub async fn referenced_event_ids(
    db: &Database,
    alert_event_id: Uuid,
    device_id: Option<Uuid>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> AEGIRNResult<Vec<String>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => referenced_event_ids__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, alert_event_id, device_id, start, end).await,
            crate::dialect::DbInner::Sqlite(pool) => referenced_event_ids__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, alert_event_id, device_id, start, end).await,
        }
    }

    async fn referenced_event_ids__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        alert_event_id: Uuid,
        device_id: Option<Uuid>,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<Vec<String>>
    
    {
    check_window(start, end)?;
    let row: Option<(Option<String>,)> = sqlx::query_as(
        "SELECT CAST(JSON_EXTRACT(payload, '$.source_event_ids') AS CHAR CHARACTER SET utf8mb4) \
         FROM security_event WHERE event_id = ? AND event_type = 'alert' \
           AND (? IS NULL OR device_id = ?) \
           AND event_time >= ? AND event_time < ? ORDER BY event_time LIMIT 1",
    )
    .bind(alert_event_id.to_string())
    .bind(device_id.map(|v| v.to_string()))
    .bind(device_id.map(|v| v.to_string()))
    .bind(start)
    .bind(end)
    .fetch_optional(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("alert references failed: {error}").into()))?;

    let Some((Some(raw),)) = row else {
        return Ok(Vec::new());
    };
    let mut ids: Vec<String> = serde_json::from_str::<Vec<String>>(&raw).unwrap_or_default();
    // 只接受合法 UUID 且去重，避免把畸形载荷当作关联依据。
    ids.retain(|id| Uuid::parse_str(id).is_ok());
    ids.sort();
    ids.dedup();
    ids.truncate(MAX_REFERENCED_IDS);
    Ok(ids)
}

    async fn referenced_event_ids__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        alert_event_id: Uuid,
        device_id: Option<Uuid>,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AEGIRNResult<Vec<String>>
    
    {
    check_window(start, end)?;
    let row: Option<(Option<String>,)> = sqlx::query_as(&crate::dialect::translate_sql(
        "SELECT CAST(JSON_EXTRACT(payload, '$.source_event_ids') AS CHAR CHARACTER SET utf8mb4) \
         FROM security_event WHERE event_id = ? AND event_type = 'alert' \
           AND (? IS NULL OR device_id = ?) \
           AND event_time >= ? AND event_time < ? ORDER BY event_time LIMIT 1", dialect))
    .bind(alert_event_id.to_string())
    .bind(device_id.map(|v| v.to_string()))
    .bind(device_id.map(|v| v.to_string()))
    .bind(start)
    .bind(end)
    .fetch_optional(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("alert references failed: {error}").into()))?;

    let Some((Some(raw),)) = row else {
        return Ok(Vec::new());
    };
    let mut ids: Vec<String> = serde_json::from_str::<Vec<String>>(&raw).unwrap_or_default();
    // 只接受合法 UUID 且去重，避免把畸形载荷当作关联依据。
    ids.retain(|id| Uuid::parse_str(id).is_ok());
    ids.sort();
    ids.dedup();
    ids.truncate(MAX_REFERENCED_IDS);
    Ok(ids)
}

/// 查找**显式引用**了给定事件 ID 的告警（用于"该进程产生了哪些告警"）。
///
/// 依据是 `payload.source_event_ids` 中的唯一 ID，不使用时间近似。
pub async fn alerts_referencing(
    db: &Database,
    device_id: Option<Uuid>,
    event_ids: &[String],
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    limit: u16,
) -> AEGIRNResult<Vec<TimelineRow>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => alerts_referencing__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, device_id, event_ids, start, end, limit).await,
            crate::dialect::DbInner::Sqlite(pool) => alerts_referencing__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, device_id, event_ids, start, end, limit).await,
        }
    }

    async fn alerts_referencing__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        device_id: Option<Uuid>,
        event_ids: &[String],
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        limit: u16,
    ) -> AEGIRNResult<Vec<TimelineRow>>
    
    {
    check_window(start, end)?;
    if event_ids.is_empty() {
        return Ok(Vec::new());
    }
    if event_ids.len() > MAX_REFERENCED_IDS {
        return Err(AEGIRNError::InvalidInput(
            "too many referenced event ids".into(),
        ));
    }
    let mut query = crate::dialect::DialectQueryBuilder::<MySql>::new(dialect, format!(
        "SELECT /*+ MAX_EXECUTION_TIME(8000) */ {TIMELINE_COLUMNS} \
         FROM security_event FORCE INDEX (idx_type_time) WHERE event_type = 'alert'"
    ));
    push_device(&mut query, device_id);
    query
        .push(" AND event_time >= ")
        .push_bind(start)
        .push(" AND event_time < ")
        .push_bind(end)
        .push(" AND (");
    // 显式构造 OR 链：每个事件 ID 一个 JSON_CONTAINS，全部使用绑定参数。
    for (index, id) in event_ids.iter().enumerate() {
        if index > 0 {
            query.push(" OR ");
        }
        query
            .push("JSON_CONTAINS(JSON_EXTRACT(payload, '$.source_event_ids'), JSON_QUOTE(")
            .push_bind(id.clone())
            .push("))");
    }
    query
        .push(") ORDER BY event_time DESC, event_id DESC LIMIT ")
        .push_bind(i64::from(limit));
    query
        .build_query_as::<TimelineRow>()
        .fetch_all(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("alerts referencing failed: {error}").into()))
}

    async fn alerts_referencing__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        device_id: Option<Uuid>,
        event_ids: &[String],
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        limit: u16,
    ) -> AEGIRNResult<Vec<TimelineRow>>
    
    {
    check_window(start, end)?;
    if event_ids.is_empty() {
        return Ok(Vec::new());
    }
    if event_ids.len() > MAX_REFERENCED_IDS {
        return Err(AEGIRNError::InvalidInput(
            "too many referenced event ids".into(),
        ));
    }
    let mut query = crate::dialect::DialectQueryBuilder::<Sqlite>::new(dialect, format!(
        "SELECT /*+ MAX_EXECUTION_TIME(8000) */ {TIMELINE_COLUMNS} \
         FROM security_event FORCE INDEX (idx_type_time) WHERE event_type = 'alert'"
    ));
    push_device_sqlite(&mut query, device_id);
    query
        .push(" AND event_time >= ")
        .push_bind(start)
        .push(" AND event_time < ")
        .push_bind(end)
        .push(" AND (");
    // 显式构造 OR 链：每个事件 ID 一个 JSON_CONTAINS，全部使用绑定参数。
    for (index, id) in event_ids.iter().enumerate() {
        if index > 0 {
            query.push(" OR ");
        }
        query
            .push("JSON_CONTAINS(JSON_EXTRACT(payload, '$.source_event_ids'), JSON_QUOTE(")
            .push_bind(id.clone())
            .push("))");
    }
    query
        .push(") ORDER BY event_time DESC, event_id DESC LIMIT ")
        .push_bind(i64::from(limit));
    query
        .build_query_as::<TimelineRow>()
        .fetch_all(pool)
        .await
        .map_err(|error| AEGIRNError::Database(format!("alerts referencing failed: {error}").into()))
}

/// 追加可选的设备条件。未指定设备时不加谓词：
/// 本机单机部署下 `device_id` 只是安装标识，重装或分阶段采集会产生多个值，
/// 若强制单设备会把真实实体隔离在外。显式指定时才收窄。
fn push_device(query: &mut crate::dialect::DialectQueryBuilder<MySql>, device_id: Option<Uuid>) {
    if let Some(device) = device_id {
        query
            .push(" AND device_id = ")
            .push_bind(device.to_string());
    }
}

fn push_device_sqlite(query: &mut crate::dialect::DialectQueryBuilder<Sqlite>, device_id: Option<Uuid>) {
    if let Some(device) = device_id {
        query
            .push(" AND device_id = ")
            .push_bind(device.to_string());
    }
}

/// 追加实例范围条件：精确实例 / 仅未归因事件（二者互斥，同时给出视为非法）。
fn push_instance_scope(
    query: &mut crate::dialect::DialectQueryBuilder<MySql>,
    process_instance: Option<Uuid>,
    without_instance: bool,
) {
    match (process_instance, without_instance) {
        (Some(id), false) => {
            query
                .push(" AND process_instance_id = ")
                .push_bind(id.to_string());
        }
        (None, true) => {
            query.push(" AND process_instance_id IS NULL");
        }
        // (None, false) 表示不限制；(Some, true) 由 validate 拒绝。
        _ => {}
    }
}

fn push_instance_scope_sqlite(
    query: &mut crate::dialect::DialectQueryBuilder<Sqlite>,
    process_instance: Option<Uuid>,
    without_instance: bool,
) {
    match (process_instance, without_instance) {
        (Some(id), false) => {
            query
                .push(" AND process_instance_id = ")
                .push_bind(id.to_string());
        }
        (None, true) => {
            query.push(" AND process_instance_id IS NULL");
        }
        // (None, false) 表示不限制；(Some, true) 由 validate 拒绝。
        _ => {}
    }
}

/// 追加 keyset 游标条件。
///
/// 相同 `event_time` 下用 `event_id` 作为确定性次级排序，保证分页不漏行不重复。
fn push_cursor(
    query: &mut crate::dialect::DialectQueryBuilder<MySql>,
    after: Option<(DateTime<Utc>, Uuid)>,
    time_column: &'static str,
    id_column: &'static str,
    direction: &'static str,
) {
    let Some((time, id)) = after else {
        return;
    };
    let cmp = if direction == "ASC" { ">" } else { "<" };
    query
        .push(" AND (")
        .push(time_column)
        .push(" ")
        .push(cmp)
        .push(" ")
        .push_bind(time)
        .push(" OR (")
        .push(time_column)
        .push(" = ")
        .push_bind(time)
        .push(" AND ")
        .push(id_column)
        .push(" ")
        .push(cmp)
        .push(" ")
        .push_bind(id.to_string())
        .push("))");
}

fn push_cursor_sqlite(
    query: &mut crate::dialect::DialectQueryBuilder<Sqlite>,
    after: Option<(DateTime<Utc>, Uuid)>,
    time_column: &'static str,
    id_column: &'static str,
    direction: &'static str,
) {
    let Some((time, id)) = after else {
        return;
    };
    let cmp = if direction == "ASC" { ">" } else { "<" };
    query
        .push(" AND (")
        .push(time_column)
        .push(" ")
        .push(cmp)
        .push(" ")
        .push_bind(time)
        .push(" OR (")
        .push(time_column)
        .push(" = ")
        .push_bind(time)
        .push(" AND ")
        .push(id_column)
        .push(" ")
        .push(cmp)
        .push(" ")
        .push_bind(id.to_string())
        .push("))");
}

/// 网络事件查询过滤器（关联场景专用：按 PID / 远端 IP 收窄）。
#[derive(Debug, Clone)]
pub struct CorrNetworkFilter {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub device_id: Option<Uuid>,
    pub pid: Option<u32>,
    pub remote_addr: Option<String>,
    pub protocol: Option<String>,
    /// 仅返回该进程实例的事件（精确关联）。
    pub process_instance: Option<Uuid>,
    /// 仅返回**未携带**实例标识的事件（用于 PID 推断关联，避免与精确关联重复）。
    pub without_instance: bool,
    pub page: CorrPage,
}

impl CorrNetworkFilter {
    fn validate(&self) -> AEGIRNResult<()> {
        check_window(self.start, self.end)?;
        self.page.validate(self.start, self.end)?;
        printable(self.remote_addr.as_deref(), "remote_addr", 64)?;
        printable(self.protocol.as_deref(), "protocol", 16)?;
        if matches!(self.pid, Some(0 | u32::MAX)) {
            return Err(AEGIRNError::InvalidInput(
                "pid must be a real process id".into(),
            ));
        }
        if self.process_instance.is_some() && self.without_instance {
            return Err(AEGIRNError::InvalidInput(
                "process_instance and without_instance are mutually exclusive".into(),
            ));
        }
        Ok(())
    }
}

/// 关联场景的网络事件分页（`idx_type_time` + 设备/时间窗收窄）。
pub async fn network_events_for_correlation(
    db: &Database,
    filter: &CorrNetworkFilter,
) -> AEGIRNResult<Vec<super::monitor_repo::NetworkEventRow>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => network_events_for_correlation__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, filter).await,
            crate::dialect::DbInner::Sqlite(pool) => network_events_for_correlation__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, filter).await,
        }
    }

    async fn network_events_for_correlation__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        filter: &CorrNetworkFilter,
    ) -> AEGIRNResult<Vec<super::monitor_repo::NetworkEventRow>>
    
    {
    filter.validate()?;
    let mut query = crate::dialect::DialectQueryBuilder::<MySql>::new(dialect, "SELECT /*+ MAX_EXECUTION_TIME(8000) */ ");
    query
        .push(super::monitor_repo::NETWORK_COLUMNS)
        .push(" FROM security_event FORCE INDEX (idx_type_time) WHERE event_type = 'network'")
        .push(" AND event_time >= ")
        .push_bind(filter.start)
        .push(" AND event_time < ")
        .push_bind(filter.end);
    if let Some(device) = filter.device_id {
        query
            .push(" AND device_id = ")
            .push_bind(device.to_string());
    }
    push_instance_scope(&mut query, filter.process_instance, filter.without_instance);
    if let Some(pid) = filter.pid {
        query
            .push(
                " AND CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')), '') AS SIGNED) = ",
            )
            .push_bind(i64::from(pid));
    }
    if let Some(address) = filter.remote_addr.as_deref() {
        query
            .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_addr'))) = LOWER(")
            .push_bind(address.to_string())
            .push(")");
    }
    if let Some(protocol) = filter.protocol.as_deref() {
        query
            .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.protocol'))) = LOWER(")
            .push_bind(protocol.to_string())
            .push(")");
    }
    push_cursor(
        &mut query,
        filter.page.after,
        "event_time",
        "event_id",
        "DESC",
    );
    query
        .push(" ORDER BY event_time DESC, event_id DESC LIMIT ")
        .push_bind(i64::from(filter.page.limit) + 1);
    query
        .build_query_as()
        .fetch_all(pool)
        .await
        .map_err(|error| {
            AEGIRNError::Database(format!("correlation network query failed: {error}").into())
        })
}

    async fn network_events_for_correlation__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        filter: &CorrNetworkFilter,
    ) -> AEGIRNResult<Vec<super::monitor_repo::NetworkEventRow>>
    
    {
    filter.validate()?;
    let mut query = crate::dialect::DialectQueryBuilder::<Sqlite>::new(dialect, "SELECT /*+ MAX_EXECUTION_TIME(8000) */ ");
    query
        .push(super::monitor_repo::NETWORK_COLUMNS)
        .push(" FROM security_event FORCE INDEX (idx_type_time) WHERE event_type = 'network'")
        .push(" AND event_time >= ")
        .push_bind(filter.start)
        .push(" AND event_time < ")
        .push_bind(filter.end);
    if let Some(device) = filter.device_id {
        query
            .push(" AND device_id = ")
            .push_bind(device.to_string());
    }
    push_instance_scope_sqlite(&mut query, filter.process_instance, filter.without_instance);
    if let Some(pid) = filter.pid {
        query
            .push(
                " AND CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')), '') AS SIGNED) = ",
            )
            .push_bind(i64::from(pid));
    }
    if let Some(address) = filter.remote_addr.as_deref() {
        query
            .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_addr'))) = LOWER(")
            .push_bind(address.to_string())
            .push(")");
    }
    if let Some(protocol) = filter.protocol.as_deref() {
        query
            .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.protocol'))) = LOWER(")
            .push_bind(protocol.to_string())
            .push(")");
    }
    push_cursor_sqlite(
        &mut query,
        filter.page.after,
        "event_time",
        "event_id",
        "DESC",
    );
    query
        .push(" ORDER BY event_time DESC, event_id DESC LIMIT ")
        .push_bind(i64::from(filter.page.limit) + 1);
    query
        .build_query_as()
        .fetch_all(pool)
        .await
        .map_err(|error| {
            AEGIRNError::Database(format!("correlation network query failed: {error}").into())
        })
}

/// DNS 事件查询过滤器（关联场景专用）。
#[derive(Debug, Clone)]
pub struct CorrDnsFilter {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub device_id: Option<Uuid>,
    pub pid: Option<u32>,
    pub domain: Option<String>,
    pub query_status: Option<String>,
    /// 仅返回该进程实例的事件（精确关联）。
    pub process_instance: Option<Uuid>,
    /// 仅返回**未携带**实例标识的事件。
    pub without_instance: bool,
    /// 仅返回存在真实响应 IP 的事件（用于 DNS→连接 关联）。
    pub with_answer_only: bool,
    pub page: CorrPage,
}

impl CorrDnsFilter {
    fn validate(&self) -> AEGIRNResult<()> {
        check_window(self.start, self.end)?;
        self.page.validate(self.start, self.end)?;
        printable(self.query_status.as_deref(), "query_status", 32)?;
        if let Some(name) = self.domain.as_deref() {
            let name = name.strip_suffix('.').unwrap_or(name);
            if name.is_empty()
                || name.len() > 254
                || name.starts_with('.')
                || name.split('.').any(str::is_empty)
                || name
                    .bytes()
                    .any(|byte| !(0x21..=0x7e).contains(&byte) || byte == b'%' || byte == b'\\')
            {
                return Err(AEGIRNError::InvalidInput("invalid domain".into()));
            }
        }
        if matches!(self.pid, Some(0 | u32::MAX)) {
            return Err(AEGIRNError::InvalidInput(
                "pid must be a real process id".into(),
            ));
        }
        if self.process_instance.is_some() && self.without_instance {
            return Err(AEGIRNError::InvalidInput(
                "process_instance and without_instance are mutually exclusive".into(),
            ));
        }
        Ok(())
    }
}

/// 关联场景的 DNS 事件分页。
pub async fn dns_events_for_correlation(
    db: &Database,
    filter: &CorrDnsFilter,
) -> AEGIRNResult<Vec<super::monitor_repo::DnsEventRow>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => dns_events_for_correlation__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, filter).await,
            crate::dialect::DbInner::Sqlite(pool) => dns_events_for_correlation__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, filter).await,
        }
    }

    async fn dns_events_for_correlation__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        filter: &CorrDnsFilter,
    ) -> AEGIRNResult<Vec<super::monitor_repo::DnsEventRow>>
    
    {
    filter.validate()?;
    let mut query = crate::dialect::DialectQueryBuilder::<MySql>::new(dialect, "SELECT /*+ MAX_EXECUTION_TIME(8000) */ ");
    query
        .push(super::monitor_repo::DNS_COLUMNS)
        .push(" FROM security_event FORCE INDEX (idx_type_time) WHERE event_type = 'dns'")
        .push(" AND event_time >= ")
        .push_bind(filter.start)
        .push(" AND event_time < ")
        .push_bind(filter.end);
    if let Some(device) = filter.device_id {
        query
            .push(" AND device_id = ")
            .push_bind(device.to_string());
    }
    push_instance_scope(&mut query, filter.process_instance, filter.without_instance);
    if filter.with_answer_only {
        query.push(
            " AND JSON_TYPE(JSON_EXTRACT(payload, '$.answer_ips')) = 'ARRAY' \
             AND JSON_LENGTH(JSON_EXTRACT(payload, '$.answer_ips')) > 0",
        );
    }
    if let Some(pid) = filter.pid {
        query
            .push(
                " AND CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')), '') AS SIGNED) = ",
            )
            .push_bind(i64::from(pid));
    }
    if let Some(name) = filter.domain.as_deref() {
        let name = name.strip_suffix('.').unwrap_or(name);
        query
            .push(
                " AND (LOWER(TRIM(TRAILING '.' FROM JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name')))) = LOWER(",
            )
            .push_bind(name.to_string())
            .push(
                ") OR LOWER(TRIM(TRAILING '.' FROM JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name')))) LIKE LOWER(",
            )
            .push_bind(format!("%.{}", escape_like(name)))
            .push("))");
    }
    if let Some(status) = filter.query_status.as_deref() {
        query
            .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_status'))) = LOWER(")
            .push_bind(status.to_string())
            .push(")");
    }
    push_cursor(
        &mut query,
        filter.page.after,
        "event_time",
        "event_id",
        "DESC",
    );
    query
        .push(" ORDER BY event_time DESC, event_id DESC LIMIT ")
        .push_bind(i64::from(filter.page.limit) + 1);
    query
        .build_query_as()
        .fetch_all(pool)
        .await
        .map_err(|error| {
            AEGIRNError::Database(format!("correlation dns query failed: {error}").into())
        })
}

    async fn dns_events_for_correlation__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        filter: &CorrDnsFilter,
    ) -> AEGIRNResult<Vec<super::monitor_repo::DnsEventRow>>
    
    {
    filter.validate()?;
    let mut query = crate::dialect::DialectQueryBuilder::<Sqlite>::new(dialect, "SELECT /*+ MAX_EXECUTION_TIME(8000) */ ");
    query
        .push(super::monitor_repo::DNS_COLUMNS)
        .push(" FROM security_event FORCE INDEX (idx_type_time) WHERE event_type = 'dns'")
        .push(" AND event_time >= ")
        .push_bind(filter.start)
        .push(" AND event_time < ")
        .push_bind(filter.end);
    if let Some(device) = filter.device_id {
        query
            .push(" AND device_id = ")
            .push_bind(device.to_string());
    }
    push_instance_scope_sqlite(&mut query, filter.process_instance, filter.without_instance);
    if filter.with_answer_only {
        query.push(
            " AND JSON_TYPE(JSON_EXTRACT(payload, '$.answer_ips')) = 'ARRAY' \
             AND JSON_LENGTH(JSON_EXTRACT(payload, '$.answer_ips')) > 0",
        );
    }
    if let Some(pid) = filter.pid {
        query
            .push(
                " AND CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')), '') AS SIGNED) = ",
            )
            .push_bind(i64::from(pid));
    }
    if let Some(name) = filter.domain.as_deref() {
        let name = name.strip_suffix('.').unwrap_or(name);
        query
            .push(
                " AND (LOWER(TRIM(TRAILING '.' FROM JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name')))) = LOWER(",
            )
            .push_bind(name.to_string())
            .push(
                ") OR LOWER(TRIM(TRAILING '.' FROM JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name')))) LIKE LOWER(",
            )
            .push_bind(format!("%.{}", escape_like(name)))
            .push("))");
    }
    if let Some(status) = filter.query_status.as_deref() {
        query
            .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_status'))) = LOWER(")
            .push_bind(status.to_string())
            .push(")");
    }
    push_cursor_sqlite(
        &mut query,
        filter.page.after,
        "event_time",
        "event_id",
        "DESC",
    );
    query
        .push(" ORDER BY event_time DESC, event_id DESC LIMIT ")
        .push_bind(i64::from(filter.page.limit) + 1);
    query
        .build_query_as()
        .fetch_all(pool)
        .await
        .map_err(|error| {
            AEGIRNError::Database(format!("correlation dns query failed: {error}").into())
        })
}

/// 某实例事件 ID 集合（用于反查告警），有界并只取最近的。
pub async fn instance_event_ids(
    db: &Database,
    instance_id: Uuid,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    limit: u16,
) -> AEGIRNResult<Vec<String>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => instance_event_ids__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, instance_id, start, end, limit).await,
            crate::dialect::DbInner::Sqlite(pool) => instance_event_ids__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, instance_id, start, end, limit).await,
        }
    }

    async fn instance_event_ids__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        instance_id: Uuid,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        limit: u16,
    ) -> AEGIRNResult<Vec<String>>
    
    {
    check_window(start, end)?;
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT event_id FROM security_event \
         WHERE process_instance_id = ? AND event_time >= ? AND event_time < ? \
         ORDER BY event_time DESC, event_id DESC LIMIT ?",
    )
    .bind(instance_id.to_string())
    .bind(start)
    .bind(end)
    .bind(i64::from(limit.min(MAX_REFERENCED_IDS as u16)))
    .fetch_all(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("instance event ids failed: {error}").into()))?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

    async fn instance_event_ids__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        instance_id: Uuid,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        limit: u16,
    ) -> AEGIRNResult<Vec<String>>
    
    {
    check_window(start, end)?;
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT event_id FROM security_event \
         WHERE process_instance_id = ? AND event_time >= ? AND event_time < ? \
         ORDER BY event_time DESC, event_id DESC LIMIT ?",
    )
    .bind(instance_id.to_string())
    .bind(start)
    .bind(end)
    .bind(i64::from(limit.min(MAX_REFERENCED_IDS as u16)))
    .fetch_all(pool)
    .await
    .map_err(|error| AEGIRNError::Database(format!("instance event ids failed: {error}").into()))?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn t(seconds: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(seconds, 0).unwrap()
    }

    fn page(limit: u16) -> CorrPage {
        CorrPage { limit, after: None }
    }

    #[test]
    fn page_limits_are_bounded() {
        let start = t(0);
        let end = t(3600);
        assert!(page(1).validate(start, end).is_ok());
        assert!(page(100).validate(start, end).is_ok());
        assert!(page(0).validate(start, end).is_err());
        assert!(page(101).validate(start, end).is_err());
    }

    #[test]
    fn cursor_must_fall_inside_window() {
        let start = t(0);
        let end = t(3600);
        let inside = CorrPage {
            limit: 10,
            after: Some((t(1800), Uuid::nil())),
        };
        assert!(inside.validate(start, end).is_ok());
        let outside = CorrPage {
            limit: 10,
            after: Some((t(7200), Uuid::nil())),
        };
        assert!(outside.validate(start, end).is_err());
    }

    #[test]
    fn correlation_timeline_types_whitelist_is_independent() {
        // P1.1 的谱系白名单必须覆盖 file，且不得反过来改动实例/告警维度的既有白名单。
        assert_eq!(
            CORRELATION_TIMELINE_TYPES,
            ["process", "file", "network", "dns", "alert"]
        );
        assert!(CORRELATION_TIMELINE_TYPES.contains(&"file"));
        assert_eq!(CORRELATABLE_TYPES, "'process', 'network', 'dns', 'alert'");
        assert!(!CORRELATABLE_TYPES.contains("'file'"));
    }

    #[test]
    fn timeline_types_default_to_all_five() {
        let all = normalize_timeline_types(None).unwrap();
        assert_eq!(all, CORRELATION_TIMELINE_TYPES.to_vec());

        let subset = vec!["dns".to_string(), " dns ".to_string()];
        // 首尾空白归一化后与已有项重复 → 拒绝，而不是两份 'dns' 绑定。
        assert!(normalize_timeline_types(Some(&subset)).is_err());

        let subset = vec!["dns".to_string(), "file".to_string()];
        assert_eq!(
            normalize_timeline_types(Some(&subset)).unwrap(),
            vec!["dns", "file"]
        );
    }

    #[test]
    fn timeline_types_reject_empty_unknown_and_duplicate_values() {
        let empty: Vec<String> = Vec::new();
        assert!(normalize_timeline_types(Some(&empty)).is_err());

        for bad in [
            vec![String::new()],
            vec!["   ".to_string()],
            vec!["system".to_string()],
            vec!["dns,".to_string()],
            vec!["DNS".to_string()],
            vec!["process".to_string(), "process".to_string()],
        ] {
            assert!(
                normalize_timeline_types(Some(&bad)).is_err(),
                "{bad:?} must be rejected"
            );
        }

        // 超过五种的输入不可能同时全部合法，必须在长度或白名单处拒绝。
        let too_many: Vec<String> = vec!["process".to_string(); 6];
        assert!(normalize_timeline_types(Some(&too_many)).is_err());
    }

    #[test]
    fn correlation_timeline_rejects_bad_window_and_limit() {
        // 仅校验纯参数路径（不触库）：窗口与分页上限必须与既有查询一致。
        let start = t(0);
        let end = t(3600);
        assert!(check_window(start, end).is_ok());
        assert!(check_window(end, start).is_err());
        assert!(check_window(t(0), t(7 * 86_401)).is_err());
        assert!(page(100).validate(start, end).is_ok());
        assert!(page(101).validate(start, end).is_err());
    }

    #[test]
    fn sql_templates_are_parameterized_and_typed() {
        // 每个对外输出的字符串列都必须显式带字符集，否则 MySQL 8.4 会返回 LONGBLOB。
        for (template, aliases) in [
            (
                TIMELINE_COLUMNS,
                vec!["AS process_instance_id", "AS related_entity"],
            ),
            (
                FACTS_COLUMNS,
                vec![
                    "AS instance_id",
                    "AS device_id",
                    "AS process_name",
                    "AS image_path",
                ],
            ),
            (
                EVENT_FACTS_COLUMNS,
                vec![
                    "AS device_id",
                    "AS process_instance_id",
                    "AS remote_addr",
                    "AS protocol",
                    "AS local_addr",
                    "AS query_name",
                    "AS query_type",
                    "AS query_status",
                    "AS answer_ips_json",
                    "AS conn_id",
                    "AS collector_attribution",
                ],
            ),
        ] {
            for alias in aliases {
                let needle = format!("AS CHAR CHARACTER SET utf8mb4) {alias}");
                assert!(
                    template.contains(&needle),
                    "missing charset cast for {alias}"
                );
            }
        }

        // 聚合计数与 JSON 标量转数值必须 CAST 为 SIGNED（DECIMAL 陷阱）。
        assert!(FACTS_COLUMNS.contains("AS SIGNED"));
        assert!(EVENT_FACTS_COLUMNS.contains("AS SIGNED"));

        // 模板内不得出现运行时拼接的用户输入。
        for template in [TIMELINE_COLUMNS, FACTS_COLUMNS, EVENT_FACTS_COLUMNS] {
            assert!(!template.contains('{'));
            assert!(!template.contains('?'));
        }
    }

    #[test]
    fn facts_lookback_is_bounded() {
        assert_eq!(FACTS_LOOKBACK, TimeDelta::days(7));
        assert!(FACTS_LOOKBACK > TimeDelta::zero());
    }

    #[test]
    fn batch_and_reference_caps_are_finite() {
        const _: () = assert!(MAX_FACTS_BATCH > 0 && MAX_FACTS_BATCH <= 128);
        const _: () = assert!(MAX_REFERENCED_IDS > 0 && MAX_REFERENCED_IDS <= 64);
    }

    #[test]
    fn facts_batch_rejects_oversized_input() {
        assert!(validate_facts_batch(&[]).is_ok());
        let ok: Vec<Uuid> = (0..MAX_FACTS_BATCH).map(|_| Uuid::new_v4()).collect();
        assert!(validate_facts_batch(&ok).is_ok());
        let too_many: Vec<Uuid> = (0..=MAX_FACTS_BATCH).map(|_| Uuid::new_v4()).collect();
        assert!(validate_facts_batch(&too_many).is_err());
    }

    #[test]
    fn network_filter_rejects_invalid_pid_and_window() {
        let start = t(0);
        let end = t(3600);
        let base = CorrNetworkFilter {
            start,
            end,
            device_id: Some(Uuid::nil()),
            pid: None,
            remote_addr: None,
            protocol: None,
            process_instance: None,
            without_instance: true,
            page: page(10),
        };
        assert!(base.validate().is_ok());

        let mut invalid = base.clone();
        invalid.pid = Some(0);
        assert!(invalid.validate().is_err());

        let mut invalid = base.clone();
        invalid.pid = Some(u32::MAX);
        assert!(invalid.validate().is_err());

        let mut invalid = base.clone();
        invalid.remote_addr = Some("bad addr".into());
        assert!(invalid.validate().is_err());

        let mut invalid = base;
        invalid.end = start;
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn dns_filter_rejects_malformed_domain() {
        let start = t(0);
        let end = t(3600);
        let base = CorrDnsFilter {
            start,
            end,
            device_id: Some(Uuid::nil()),
            pid: None,
            domain: None,
            query_status: None,
            process_instance: Some(uuid::Uuid::nil()),
            without_instance: false,
            with_answer_only: true,
            page: page(10),
        };
        assert!(base.validate().is_ok());
        for bad in ["a..b", ".example.com", "bad%name", "a b"] {
            let mut invalid = base.clone();
            invalid.domain = Some(bad.into());
            assert!(invalid.validate().is_err(), "{bad}");
        }
        let mut ok = base;
        ok.domain = Some("Example.COM.".into());
        assert!(ok.validate().is_ok());
    }
}
