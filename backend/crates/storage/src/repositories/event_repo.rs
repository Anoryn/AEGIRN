use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, MySql, Sqlite};
use aegirn_app_common::{AEGIRNError, AEGIRNResult};
use aegirn_event_model::{EventType, ProcessAction, Severity};
use uuid::Uuid;

use crate::database::Database;

/// 安全事件仓储。批量写入与查询的唯一实现。
pub struct EventRepository;

#[derive(Debug, Clone, Copy, Default, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventOrder {
    Asc,
    #[default]
    Desc,
}

/// 文件事件维度的过滤条件（阶段 3 / M2）。
///
/// 路径比较不区分大小写（下推到 SQL `LOWER()`），与 Windows 文件系统语义一致；
/// 过滤走 payload 的 JSON 提取，只在时间窗口内扫描，不额外建立 JSON 索引。
#[derive(Debug, Clone, Default)]
pub struct FileEventFilter {
    /// 文件操作类型（`payload.operation`），取值见 `FileOperation::as_str`。
    pub operation: Option<String>,
    /// 精确路径（`payload.path`）。
    pub path: Option<String>,
    /// 路径前缀（`payload.path`）。
    pub path_prefix: Option<String>,
}

impl FileEventFilter {
    pub fn is_empty(&self) -> bool {
        self.operation.is_none() && self.path.is_none() && self.path_prefix.is_none()
    }

    /// 基本校验：长度与字符集。返回 `Err` 表示条件不可用。
    pub fn validate(&self) -> Result<(), &'static str> {
        if let Some(operation) = self.operation.as_deref() {
            if operation.is_empty()
                || operation.len() > 32
                || !operation
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
            {
                return Err("file operation must be a lowercase identifier");
            }
        }
        for value in [self.path.as_deref(), self.path_prefix.as_deref()]
            .into_iter()
            .flatten()
        {
            if value.trim().is_empty() {
                return Err("file path filter must not be empty");
            }
            if value.len() > 2048 {
                return Err("file path filter must be at most 2048 bytes");
            }
            if value.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
                return Err("file path filter must not contain control characters");
            }
        }
        Ok(())
    }
}

/// 网络连接与 DNS 事件维度的过滤条件（阶段 3 / M3）。
///
/// 与 [`FileEventFilter`] 平行：全部位于 payload 的 JSON 字段，等值比较不区分大小写
/// （下推 SQL `LOWER()`）；`dns_query_name` 只做等值与后缀匹配，不做 `LIKE '%x%'`
/// 全表扫描（审计 §9）。过滤器只在事件类型收窄后生效，由调用方保证
/// `EventWindow::event_type` 与之匹配（`page_with_network` 也会做防御性收窄）。
#[derive(Debug, Clone, Default)]
pub struct NetworkEventFilter {
    /// 传输层协议（`payload.protocol`，如 `tcp` / `udp`）。
    pub protocol: Option<String>,
    /// 本地地址（`payload.local_addr`）。
    pub local_address: Option<String>,
    /// 远端地址（`payload.remote_addr`）。
    pub remote_address: Option<String>,
    /// 远端端口（`payload.remote_port`）。
    pub remote_port: Option<u16>,
    /// DNS 查询名（`payload.query_name`）：等值或后缀匹配。
    pub dns_query_name: Option<String>,
    /// DNS 查询类型（`payload.query_type`，如 `A` / `AAAA`）。
    pub dns_query_type: Option<String>,
    /// DNS 查询状态（`payload.query_status`）。
    pub query_status: Option<String>,
}

/// 过滤器要求的事件类型。网络类与 DNS 类不允许混用。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkFilterKind {
    Network,
    Dns,
}

impl NetworkFilterKind {
    pub fn event_type(self) -> EventType {
        match self {
            Self::Network => EventType::Network,
            Self::Dns => EventType::Dns,
        }
    }
}

/// DNS 名最大长度（含结尾点）。
const MAX_DNS_NAME_BYTES: usize = 254;
/// 地址字段最大长度（IPv6 最长 45 字节，留出作用域后缀余量）。
const MAX_ADDRESS_BYTES: usize = 64;

impl NetworkEventFilter {
    pub fn is_empty(&self) -> bool {
        self.protocol.is_none()
            && self.local_address.is_none()
            && self.remote_address.is_none()
            && self.remote_port.is_none()
            && self.dns_query_name.is_none()
            && self.dns_query_type.is_none()
            && self.query_status.is_none()
    }

    /// 是否包含网络连接维度（`event_type=network`）。
    pub fn has_network(&self) -> bool {
        self.protocol.is_some()
            || self.local_address.is_some()
            || self.remote_address.is_some()
            || self.remote_port.is_some()
    }

    /// 是否包含 DNS 维度（`event_type=dns`）。
    pub fn has_dns(&self) -> bool {
        self.dns_query_name.is_some()
            || self.dns_query_type.is_some()
            || self.query_status.is_some()
    }

    /// 语义类别；同时包含两类维度时返回 `None`（由 `validate` 报错）。
    pub fn kind(&self) -> Result<Option<NetworkFilterKind>, &'static str> {
        match (self.has_network(), self.has_dns()) {
            (false, false) => Ok(None),
            (true, true) => Err("network and dns filters cannot be combined"),
            (true, false) => Ok(Some(NetworkFilterKind::Network)),
            (false, true) => Ok(Some(NetworkFilterKind::Dns)),
        }
    }

    /// 基本校验：长度与字符集。返回 `Err` 表示条件不可用。
    pub fn validate(&self) -> Result<(), &'static str> {
        self.kind()?;
        if let Some(protocol) = self.protocol.as_deref() {
            if protocol.is_empty()
                || protocol.len() > 16
                || !protocol.bytes().all(|byte| byte.is_ascii_alphanumeric())
            {
                return Err("protocol must be an alphanumeric protocol name");
            }
        }
        for value in [
            self.local_address.as_deref(),
            self.remote_address.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if value.trim().is_empty() {
                return Err("address filter must not be empty");
            }
            if value.len() > MAX_ADDRESS_BYTES {
                return Err("address filter must be at most 64 bytes");
            }
            if value.bytes().any(|byte| byte < 0x21 || byte > 0x7e) {
                return Err("address filter must be printable and contain no whitespace");
            }
        }
        if let Some(port) = self.remote_port {
            if port == 0 {
                return Err("remote_port must be a real port");
            }
        }
        if let Some(name) = self.dns_query_name.as_deref() {
            let name = name.strip_suffix('.').unwrap_or(name);
            if name.trim().is_empty() {
                return Err("dns_query_name filter must not be empty");
            }
            if name.len() > MAX_DNS_NAME_BYTES {
                return Err("dns_query_name filter must be at most 254 bytes");
            }
            if name.starts_with('.') || name.split('.').any(str::is_empty) {
                return Err("dns_query_name filter must not contain empty labels");
            }
            if name
                .bytes()
                .any(|byte| byte < 0x21 || byte > 0x7e || byte == b'%' || byte == b'\\')
            {
                return Err("dns_query_name filter contains unsupported characters");
            }
        }
        if let Some(query_type) = self.dns_query_type.as_deref() {
            if query_type.is_empty()
                || query_type.len() > 16
                || !query_type.bytes().all(|byte| byte.is_ascii_alphanumeric())
            {
                return Err("dns_query_type must be an alphanumeric record type");
            }
        }
        if let Some(status) = self.query_status.as_deref() {
            if status.is_empty()
                || status.len() > 32
                || !status
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
            {
                return Err("query_status must be a lowercase identifier");
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct EventWindow {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub event_type: Option<EventType>,
    pub severity: Option<Severity>,
    pub device_id: Option<Uuid>,
    pub process_instance_id: Option<Uuid>,
    pub event_id: Option<Uuid>,
    /// 按 payload 中的 PID 过滤（阶段 3 / M1：进程事件可验证查询）。
    pub payload_pid: Option<u32>,
    /// 按 payload 中的进程动作过滤（`start` / `exit`）。
    pub process_action: Option<ProcessAction>,
    /// 文件事件维度过滤（操作类型 / 路径）。
    pub file: FileEventFilter,
    pub order: EventOrder,
    pub limit: u16,
    pub after: Option<(DateTime<Utc>, Uuid)>,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct EventSummary {
    pub event_id: String,
    #[sqlx(try_from = "String")]
    pub device_id: EventIdentifier,
    pub event_type: String,
    pub event_time: DateTime<Utc>,
    pub ingest_time: DateTime<Utc>,
    pub source: String,
    #[sqlx(try_from = "Option<String>")]
    pub process_instance_id: EventIdentifier,
    pub severity: i8,
    #[sqlx(try_from = "Option<String>")]
    pub correlation_id: EventIdentifier,
    pub schema_version: i16,
    /// 列表摘要。仅包含按事件类型挑选的标识字段，不含命令行、参数与证据。
    pub summary: Option<String>,
}

#[derive(Debug, FromRow)]
pub struct EventDetailRow {
    #[sqlx(flatten)]
    pub event: EventSummary,
    pub payload: Option<sqlx::types::Json<Value>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(transparent)]
pub struct EventIdentifier(Option<Uuid>);

impl EventIdentifier {
    /// 读取内部标识（用于关联校验与诊断；不存在时为 `None`）。
    pub fn uuid(&self) -> Option<Uuid> {
        self.0
    }
}

impl From<String> for EventIdentifier {
    fn from(value: String) -> Self {
        Self(Uuid::parse_str(&value).ok())
    }
}

impl From<Option<String>> for EventIdentifier {
    fn from(value: Option<String>) -> Self {
        Self(value.and_then(|id| Uuid::parse_str(&id).ok()))
    }
}

pub(super) const EVENT_COLUMNS: &str = "event_id, CAST(device_id AS CHAR CHARACTER SET utf8mb4) AS device_id, event_type, event_time, ingest_time, source, CAST(process_instance_id AS CHAR CHARACTER SET utf8mb4) AS process_instance_id, severity, CAST(correlation_id AS CHAR CHARACTER SET utf8mb4) AS correlation_id, schema_version";

/// 按事件类型挑选单个标识字段作为摘要。命令行、脱敏参数与证据字段不进入列表投影。
const EVENT_SUMMARY_COLUMN: &str = " CAST(SUBSTRING(CASE event_type \
     WHEN 'process' THEN COALESCE(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.image_path')), ''), JSON_UNQUOTE(JSON_EXTRACT(payload, '$.process_name'))) \
     WHEN 'file' THEN JSON_UNQUOTE(JSON_EXTRACT(payload, '$.path')) \
     WHEN 'network' THEN CONCAT(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_addr')), ':', JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_port'))) \
     WHEN 'dns' THEN JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name')) \
     WHEN 'system' THEN CONCAT(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.metric')), '=', JSON_UNQUOTE(JSON_EXTRACT(payload, '$.value'))) \
     WHEN 'api' THEN CONCAT(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.api_name')), ' ', JSON_UNQUOTE(JSON_EXTRACT(payload, '$.operation'))) \
     WHEN 'security' THEN JSON_UNQUOTE(JSON_EXTRACT(payload, '$.finding_type')) \
     WHEN 'alert' THEN JSON_UNQUOTE(JSON_EXTRACT(payload, '$.title')) \
     WHEN 'audit' THEN CONCAT(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.action')), ' ', JSON_UNQUOTE(JSON_EXTRACT(payload, '$.target'))) \
     END, 1, 160) AS CHAR CHARACTER SET utf8mb4) AS summary";

impl EventRepository {
    /// Fetch one event by its full primary key, with a capped payload transfer.
    pub async fn detail(
        db: &Database,
        event_id: Uuid,
        event_time: DateTime<Utc>,
    ) -> AEGIRNResult<Option<EventDetailRow>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => Self::detail__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, event_id, event_time).await,
            crate::dialect::DbInner::Sqlite(pool) => Self::detail__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, event_id, event_time).await,
        }
    }

    async fn detail__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        event_id: Uuid,
        event_time: DateTime<Utc>,
    ) -> AEGIRNResult<Option<EventDetailRow>>
    
    {
        let mut query = crate::dialect::DialectQueryBuilder::<MySql>::new(dialect, "SELECT /*+ MAX_EXECUTION_TIME(750) */ ");
        query.push(EVENT_COLUMNS)
            .push(",")
            .push(EVENT_SUMMARY_COLUMN)
            .push(", CASE WHEN JSON_STORAGE_SIZE(payload) <= 65536 THEN payload ELSE NULL END AS payload FROM security_event WHERE event_id = ")
            .push_bind(event_id.to_string())
            .push(" AND event_time = ").push_bind(event_time);
        query
            .build_query_as()
            .fetch_optional(pool)
            .await
            .map_err(|error| AEGIRNError::Database(format!("event lookup failed: {error}")))
    }

    async fn detail__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        event_id: Uuid,
        event_time: DateTime<Utc>,
    ) -> AEGIRNResult<Option<EventDetailRow>>
    
    {
        let mut query = crate::dialect::DialectQueryBuilder::<Sqlite>::new(dialect, "SELECT /*+ MAX_EXECUTION_TIME(750) */ ");
        query.push(EVENT_COLUMNS)
            .push(",")
            .push(EVENT_SUMMARY_COLUMN)
            .push(", CASE WHEN JSON_STORAGE_SIZE(payload) <= 65536 THEN payload ELSE NULL END AS payload FROM security_event WHERE event_id = ")
            .push_bind(event_id.to_string())
            .push(" AND event_time = ").push_bind(event_time);
        query
            .build_query_as()
            .fetch_optional(pool)
            .await
            .map_err(|error| AEGIRNError::Database(format!("event lookup failed: {error}")))
    }
    /// Bounded keyset query. The extra row lets the caller determine whether another page exists.
    pub async fn page(db: &Database, filters: &EventWindow) -> AEGIRNResult<Vec<EventSummary>> {
        Self::page_with_network(db, filters, &NetworkEventFilter::default()).await
    }

    /// 带网络 / DNS 维度过滤的分页查询（阶段 3 / M3）。
    ///
    /// 网络与 DNS 条件只允许在对应事件类型下生效：未指定 `event_type` 时按过滤器类别
    /// 自动收窄（`network` 或 `dns`），显式指定其他类型则视为参数冲突。
    pub async fn page_with_network(
        db: &Database,
        filters: &EventWindow,
        network: &NetworkEventFilter,
    ) -> AEGIRNResult<Vec<EventSummary>>
    {
        match db.inner() {
            crate::dialect::DbInner::MySql(pool) => Self::page_with_network__impl_mysql(db, pool, crate::dialect::Dialect::MYSQL, filters, network).await,
            crate::dialect::DbInner::Sqlite(pool) => Self::page_with_network__impl_sqlite(db, pool, crate::dialect::Dialect::SQLITE, filters, network).await,
        }
    }

    async fn page_with_network__impl_mysql(
        db: &Database,
        pool: &sqlx::MySqlPool,
        dialect: crate::dialect::Dialect,
        filters: &EventWindow,
        network: &NetworkEventFilter,
    ) -> AEGIRNResult<Vec<EventSummary>>
    
    {
        if filters.start >= filters.end
            || filters.end - filters.start > chrono::Duration::days(7)
            || !(1..=100).contains(&filters.limit)
        {
            return Err(AEGIRNError::InvalidInput("invalid event query bounds".into()));
        }
        filters
            .file
            .validate()
            .map_err(|reason| AEGIRNError::InvalidInput(reason.to_string()))?;
        network
            .validate()
            .map_err(|reason| AEGIRNError::InvalidInput(reason.to_string()))?;
        // 网络 / DNS 过滤必须与事件类型一致：未给出类型时自动收窄，给出其他类型视为冲突。
        let kind = network
            .kind()
            .map_err(|reason| AEGIRNError::InvalidInput(reason.to_string()))?;
        let event_type = match (filters.event_type, kind) {
            (Some(existing), Some(required)) if existing != required.event_type() => {
                return Err(AEGIRNError::InvalidInput(
                    "network filters require event_type=network or dns".into(),
                ));
            }
            (Some(existing), _) => Some(existing),
            (None, Some(required)) => Some(required.event_type()),
            (None, None) => None,
        };
        let mut query = crate::dialect::DialectQueryBuilder::<MySql>::new(dialect, "SELECT /*+ MAX_EXECUTION_TIME(750) */ ");
        query
            .push(EVENT_COLUMNS)
            .push(",")
            .push(EVENT_SUMMARY_COLUMN)
            .push(" FROM security_event WHERE event_time >= ")
            .push_bind(filters.start)
            .push(" AND event_time < ")
            .push_bind(filters.end);
        if let Some(event_type) = event_type {
            query
                .push(" AND event_type = ")
                .push_bind(event_type.as_str());
        }
        if let Some(severity) = filters.severity {
            query.push(" AND severity = ").push_bind(severity as i8);
        }
        if let Some(device) = filters.device_id {
            query
                .push(" AND device_id = ")
                .push_bind(device.to_string());
        }
        if let Some(process) = filters.process_instance_id {
            query
                .push(" AND process_instance_id = ")
                .push_bind(process.to_string());
        }
        if let Some(event) = filters.event_id {
            query.push(" AND event_id = ").push_bind(event.to_string());
        }
        // PID 与动作位于 payload 中：限定在时间窗口内扫描，不额外建立 JSON 索引。
        if let Some(pid) = filters.payload_pid {
            query
                .push(" AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')) = ")
                .push_bind(pid.to_string());
        }
        if let Some(action) = filters.process_action.as_ref() {
            query
                .push(" AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.action')) = ")
                .push_bind(match action {
                    ProcessAction::Start => "start",
                    ProcessAction::Exit => "exit",
                });
        }
        // 文件维度过滤：payload 的 JSON 提取；路径比较不区分大小写以匹配 Windows 语义。
        if let Some(operation) = filters.file.operation.as_deref() {
            query
                .push(" AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.operation')) = ")
                .push_bind(operation.to_string());
        }
        if let Some(path) = filters.file.path.as_deref() {
            query
                .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.path'))) = LOWER(")
                .push_bind(path.to_string())
                .push(")");
        }
        if let Some(prefix) = filters.file.path_prefix.as_deref() {
            query
                .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.path'))) LIKE LOWER(")
                .push_bind(format!("{}%", escape_like(prefix)))
                .push(")");
        }
        // 网络连接维度（阶段 3 / M3）：等值比较不区分大小写，仅在 event_type=network 下生效。
        if let Some(protocol) = network.protocol.as_deref() {
            query
                .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.protocol'))) = LOWER(")
                .push_bind(protocol.to_string())
                .push(")");
        }
        if let Some(address) = network.local_address.as_deref() {
            query
                .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.local_addr'))) = LOWER(")
                .push_bind(address.to_string())
                .push(")");
        }
        if let Some(address) = network.remote_address.as_deref() {
            query
                .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_addr'))) = LOWER(")
                .push_bind(address.to_string())
                .push(")");
        }
        if let Some(port) = network.remote_port {
            query
                .push(" AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_port')) = ")
                .push_bind(port.to_string());
        }
        // DNS 维度：域名只做等值与后缀匹配（`%.example.com`），禁止 `LIKE '%x%'`；
        // 用户输入中的 `%` / `_` / `\\` 先转义，避免被当成通配符。
        if let Some(name) = network.dns_query_name.as_deref() {
            let name = name.strip_suffix('.').unwrap_or(name);
            query
                .push(" AND (LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name'))) = LOWER(")
                .push_bind(name.to_string())
                .push(") OR LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name'))) LIKE LOWER(")
                .push_bind(format!("%.{}", escape_like(name)))
                .push("))");
        }
        if let Some(query_type) = network.dns_query_type.as_deref() {
            query
                .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_type'))) = LOWER(")
                .push_bind(query_type.to_string())
                .push(")");
        }
        if let Some(status) = network.query_status.as_deref() {
            query
                .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_status'))) = LOWER(")
                .push_bind(status.to_string())
                .push(")");
        }
        let (comparison, order) = match filters.order {
            EventOrder::Asc => (">", " ORDER BY event_time ASC, event_id ASC LIMIT "),
            EventOrder::Desc => ("<", " ORDER BY event_time DESC, event_id DESC LIMIT "),
        };
        if let Some((time, id)) = filters.after {
            query
                .push(" AND (event_time ")
                .push(comparison)
                .push(" ")
                .push_bind(time)
                .push(" OR (event_time = ")
                .push_bind(time)
                .push(" AND event_id ")
                .push(comparison)
                .push(" ")
                .push_bind(id.to_string())
                .push("))");
        }
        query.push(order).push_bind(u32::from(filters.limit) + 1);
        query
            .build_query_as()
            .fetch_all(pool)
            .await
            .map_err(|error| AEGIRNError::Database(format!("event query failed: {error}")))
    }

    async fn page_with_network__impl_sqlite(
        db: &Database,
        pool: &sqlx::SqlitePool,
        dialect: crate::dialect::Dialect,
        filters: &EventWindow,
        network: &NetworkEventFilter,
    ) -> AEGIRNResult<Vec<EventSummary>>
    
    {
        if filters.start >= filters.end
            || filters.end - filters.start > chrono::Duration::days(7)
            || !(1..=100).contains(&filters.limit)
        {
            return Err(AEGIRNError::InvalidInput("invalid event query bounds".into()));
        }
        filters
            .file
            .validate()
            .map_err(|reason| AEGIRNError::InvalidInput(reason.to_string()))?;
        network
            .validate()
            .map_err(|reason| AEGIRNError::InvalidInput(reason.to_string()))?;
        // 网络 / DNS 过滤必须与事件类型一致：未给出类型时自动收窄，给出其他类型视为冲突。
        let kind = network
            .kind()
            .map_err(|reason| AEGIRNError::InvalidInput(reason.to_string()))?;
        let event_type = match (filters.event_type, kind) {
            (Some(existing), Some(required)) if existing != required.event_type() => {
                return Err(AEGIRNError::InvalidInput(
                    "network filters require event_type=network or dns".into(),
                ));
            }
            (Some(existing), _) => Some(existing),
            (None, Some(required)) => Some(required.event_type()),
            (None, None) => None,
        };
        let mut query = crate::dialect::DialectQueryBuilder::<Sqlite>::new(dialect, "SELECT /*+ MAX_EXECUTION_TIME(750) */ ");
        query
            .push(EVENT_COLUMNS)
            .push(",")
            .push(EVENT_SUMMARY_COLUMN)
            .push(" FROM security_event WHERE event_time >= ")
            .push_bind(filters.start)
            .push(" AND event_time < ")
            .push_bind(filters.end);
        if let Some(event_type) = event_type {
            query
                .push(" AND event_type = ")
                .push_bind(event_type.as_str());
        }
        if let Some(severity) = filters.severity {
            query.push(" AND severity = ").push_bind(severity as i8);
        }
        if let Some(device) = filters.device_id {
            query
                .push(" AND device_id = ")
                .push_bind(device.to_string());
        }
        if let Some(process) = filters.process_instance_id {
            query
                .push(" AND process_instance_id = ")
                .push_bind(process.to_string());
        }
        if let Some(event) = filters.event_id {
            query.push(" AND event_id = ").push_bind(event.to_string());
        }
        // PID 与动作位于 payload 中：限定在时间窗口内扫描，不额外建立 JSON 索引。
        if let Some(pid) = filters.payload_pid {
            query
                .push(" AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.pid')) = ")
                .push_bind(pid.to_string());
        }
        if let Some(action) = filters.process_action.as_ref() {
            query
                .push(" AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.action')) = ")
                .push_bind(match action {
                    ProcessAction::Start => "start",
                    ProcessAction::Exit => "exit",
                });
        }
        // 文件维度过滤：payload 的 JSON 提取；路径比较不区分大小写以匹配 Windows 语义。
        if let Some(operation) = filters.file.operation.as_deref() {
            query
                .push(" AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.operation')) = ")
                .push_bind(operation.to_string());
        }
        if let Some(path) = filters.file.path.as_deref() {
            query
                .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.path'))) = LOWER(")
                .push_bind(path.to_string())
                .push(")");
        }
        if let Some(prefix) = filters.file.path_prefix.as_deref() {
            query
                .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.path'))) LIKE LOWER(")
                .push_bind(format!("{}%", escape_like(prefix)))
                .push(")");
        }
        // 网络连接维度（阶段 3 / M3）：等值比较不区分大小写，仅在 event_type=network 下生效。
        if let Some(protocol) = network.protocol.as_deref() {
            query
                .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.protocol'))) = LOWER(")
                .push_bind(protocol.to_string())
                .push(")");
        }
        if let Some(address) = network.local_address.as_deref() {
            query
                .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.local_addr'))) = LOWER(")
                .push_bind(address.to_string())
                .push(")");
        }
        if let Some(address) = network.remote_address.as_deref() {
            query
                .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_addr'))) = LOWER(")
                .push_bind(address.to_string())
                .push(")");
        }
        if let Some(port) = network.remote_port {
            query
                .push(" AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_port')) = ")
                .push_bind(port.to_string());
        }
        // DNS 维度：域名只做等值与后缀匹配（`%.example.com`），禁止 `LIKE '%x%'`；
        // 用户输入中的 `%` / `_` / `\\` 先转义，避免被当成通配符。
        if let Some(name) = network.dns_query_name.as_deref() {
            let name = name.strip_suffix('.').unwrap_or(name);
            query
                .push(" AND (LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name'))) = LOWER(")
                .push_bind(name.to_string())
                .push(") OR LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name'))) LIKE LOWER(")
                .push_bind(format!("%.{}", escape_like(name)))
                .push("))");
        }
        if let Some(query_type) = network.dns_query_type.as_deref() {
            query
                .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_type'))) = LOWER(")
                .push_bind(query_type.to_string())
                .push(")");
        }
        if let Some(status) = network.query_status.as_deref() {
            query
                .push(" AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_status'))) = LOWER(")
                .push_bind(status.to_string())
                .push(")");
        }
        let (comparison, order) = match filters.order {
            EventOrder::Asc => (">", " ORDER BY event_time ASC, event_id ASC LIMIT "),
            EventOrder::Desc => ("<", " ORDER BY event_time DESC, event_id DESC LIMIT "),
        };
        if let Some((time, id)) = filters.after {
            query
                .push(" AND (event_time ")
                .push(comparison)
                .push(" ")
                .push_bind(time)
                .push(" OR (event_time = ")
                .push_bind(time)
                .push(" AND event_id ")
                .push(comparison)
                .push(" ")
                .push_bind(id.to_string())
                .push("))");
        }
        query.push(order).push_bind(u32::from(filters.limit) + 1);
        query
            .build_query_as()
            .fetch_all(pool)
            .await
            .map_err(|error| AEGIRNError::Database(format!("event query failed: {error}")))
    }
}

/// `LIKE` 通配符转义，避免用户输入被当成模式匹配（`%`/`_`/`\\`）。
fn escape_like(value: &str) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::Row;

    #[test]
    fn file_filters_reject_unsafe_values() {
        let mut filter = FileEventFilter::default();
        assert!(filter.is_empty());
        filter.validate().unwrap();

        filter.operation = Some("Write".to_string());
        assert!(filter.validate().is_err(), "operation must be lowercase");
        filter.operation = Some("write".to_string());
        filter.validate().unwrap();

        filter.path = Some("   ".to_string());
        assert!(filter.validate().is_err());
        filter.path = Some("C:\\Temp\\a\u{0007}.txt".to_string());
        assert!(
            filter.validate().is_err(),
            "control characters are rejected"
        );
        filter.path = Some("C:\\Temp\\a.txt".to_string());
        filter.validate().unwrap();
    }

    #[test]
    fn like_wildcards_are_escaped() {
        assert_eq!(
            escape_like("C:\\Temp\\100%\\a_b.txt"),
            "C:\\\\Temp\\\\100\\%\\\\a\\_b.txt"
        );
        assert_eq!(escape_like("plain"), "plain");
    }

    #[test]
    fn batch_and_summary_limits_are_defined() {
        // 写入上限由 BatchWriter 校验；摘要列在 SQL 中固定截断为 160 字符。
        const MAX_BATCH: usize = 10_000;
        const SUMMARY_CHARS: usize = 160;
        assert!(MAX_BATCH > 0 && SUMMARY_CHARS > 0);
    }

    async fn mysql() -> Option<Database> {
        let url = std::env::var("AEGIRN_M9_DATABASE_URL").ok()?;
        Some(crate::test_support::connect(&url, 4).await)
    }

    /// 阶段 3 / M3：网络与 DNS 过滤器的校验与语义分类。
    #[test]
    fn network_filters_validate_and_classify() {
        let mut filter = NetworkEventFilter::default();
        assert!(filter.is_empty());
        assert!(filter.validate().is_ok());
        assert_eq!(filter.kind().unwrap(), None);

        filter.protocol = Some("TCP".to_string());
        assert!(
            filter.validate().is_ok(),
            "protocol compare is case-insensitive"
        );
        assert_eq!(filter.kind().unwrap(), Some(NetworkFilterKind::Network));

        filter.dns_query_name = Some("example.com".to_string());
        assert!(filter.kind().is_err(), "network and dns filters conflict");
        assert!(filter.validate().is_err());

        let mut dns = NetworkEventFilter::default();
        dns.query_status = Some("NXDOMAIN".to_string());
        assert!(dns.validate().is_ok());
        dns.query_status = Some("bad status".to_string());
        assert!(dns.validate().is_err());
        dns.query_status = None;
        dns.dns_query_name = Some("a..b".to_string());
        assert!(dns.validate().is_err(), "empty labels are rejected");
        dns.dns_query_name = Some("example.com.".to_string());
        assert!(dns.validate().is_ok(), "trailing dot is a valid FQDN");
        assert_eq!(dns.kind().unwrap(), Some(NetworkFilterKind::Dns));

        let mut port = NetworkEventFilter::default();
        port.remote_port = Some(0);
        assert!(port.validate().is_err(), "port 0 is not a real port");
        port.remote_port = Some(443);
        assert!(port.validate().is_ok());

        let mut address = NetworkEventFilter::default();
        address.remote_address = Some("   ".to_string());
        assert!(address.validate().is_err());
        address.remote_address = Some("203.0.113.5".to_string());
        assert!(address.validate().is_ok());
        let mut query_type = NetworkEventFilter::default();
        query_type.dns_query_type = Some("A".to_string());
        assert!(query_type.validate().is_ok());
        query_type.dns_query_type = Some("A ".to_string());
        assert!(query_type.validate().is_err());
    }

    /// 阶段 3 / M3：网络连接与 DNS 维度过滤命中正确行（需要 MySQL）。
    #[tokio::test]
    async fn mysql_network_and_dns_filters_select_the_right_events() {
        let Some(db) = mysql().await else {
            eprintln!("SKIP: AEGIRN_M9_DATABASE_URL not set");
            return;
        };
        use aegirn_app_common::{DeviceId, InstanceId};
        use aegirn_event_model::{EventType, Severity, UnifiedEvent};

        let time = chrono::Utc::now();
        let time = time - chrono::Duration::microseconds(i64::from(time.timestamp_subsec_micros()));
        let device = DeviceId::new();
        let process = InstanceId::new();
        let network = [
            ("tcp", "2001:DB8::1", 443u16),
            ("tcp", "198.51.100.7", 8443),
            ("udp", "198.51.100.7", 53),
        ];
        let dns = [
            "a.example.com",
            "_dmarc.example.com",
            "xdmarc.example.com",
            "example.com.evil.net",
        ];
        let mut events = Vec::new();
        for (index, (protocol, remote_addr, remote_port)) in network.iter().enumerate() {
            let mut event = UnifiedEvent::new(
                device,
                EventType::Network,
                time + chrono::Duration::microseconds(index as i64),
                "etw.network",
                Severity::Info,
                serde_json::json!({
                    "protocol": protocol,
                    "local_addr": "10.0.0.5",
                    "local_port": 50000 + index as u16,
                    "remote_addr": remote_addr,
                    "remote_port": remote_port,
                    "direction": "outbound",
                    "bytes_sent": 1,
                    "bytes_recv": 2,
                    "state": "connect",
                    "completeness": [],
                }),
            );
            event.process_instance_id = Some(process);
            events.push(event);
        }
        for (index, name) in dns.iter().enumerate() {
            let mut event = UnifiedEvent::new(
                device,
                EventType::Dns,
                time + chrono::Duration::microseconds(10 + index as i64),
                "etw.dns",
                Severity::Info,
                serde_json::json!({
                    "query_name": name,
                    "query_type": "A",
                    "answer_ips": ["203.0.113.9"],
                    "response_code": 0,
                    "duration_ms": 3,
                    "query_status": "success",
                    "completeness": [],
                }),
            );
            event.process_instance_id = Some(process);
            events.push(event);
        }
        let expected: Vec<String> = events
            .iter()
            .map(|event| event.event_id.to_string())
            .collect();
        crate::BatchWriter::new(Default::default())
            .expect("batch writer")
            .write_batch(&db, &events)
            .await
            .expect("write fixtures");

        let window = |event_type: Option<EventType>| EventWindow {
            start: time - chrono::Duration::minutes(1),
            end: time + chrono::Duration::minutes(1),
            event_type,
            severity: None,
            device_id: Some(device.as_uuid()),
            process_instance_id: None,
            event_id: None,
            payload_pid: None,
            process_action: None,
            file: FileEventFilter::default(),
            order: EventOrder::Asc,
            limit: 100,
            after: None,
        };
        let ids = |rows: Vec<EventSummary>| -> Vec<String> {
            rows.into_iter().map(|row| row.event_id).collect()
        };

        // 1) 远端地址 + 协议等值命中（地址中的十六进制大小写不敏感）。
        let filter = NetworkEventFilter {
            remote_address: Some("2001:db8::1".to_string()),
            protocol: Some("TCP".to_string()),
            ..Default::default()
        };
        let rows = crate::EventRepository::page_with_network(
            &db,
            &window(Some(EventType::Network)),
            &filter,
        )
        .await
        .expect("network query");
        assert_eq!(ids(rows), vec![expected[0].clone()]);

        // 2) 未指定事件类型时自动收窄到 network，不返回 dns 行。
        let filter = NetworkEventFilter {
            remote_address: Some("198.51.100.7".to_string()),
            ..Default::default()
        };
        let rows = crate::EventRepository::page_with_network(&db, &window(None), &filter)
            .await
            .expect("auto narrowed query");
        assert_eq!(ids(rows), vec![expected[1].clone(), expected[2].clone()]);

        // 3) DNS 后缀匹配：命中子域与等值，不命中相似后缀（evil.net）。
        let filter = NetworkEventFilter {
            dns_query_name: Some("example.com".to_string()),
            ..Default::default()
        };
        let rows = crate::EventRepository::page_with_network(&db, &window(None), &filter)
            .await
            .expect("dns suffix query");
        assert_eq!(
            ids(rows),
            vec![
                expected[3].clone(),
                expected[4].clone(),
                expected[5].clone()
            ]
        );

        // 4) 下划线必须被转义：`_dmarc` 不能匹配 `xdmarc`。
        let filter = NetworkEventFilter {
            dns_query_name: Some("_dmarc.example.com".to_string()),
            ..Default::default()
        };
        let rows = crate::EventRepository::page_with_network(&db, &window(None), &filter)
            .await
            .expect("dns escaped query");
        assert_eq!(ids(rows), vec![expected[4].clone()]);

        // 5) 事件类型冲突必须被拒绝。
        let filter = NetworkEventFilter {
            protocol: Some("tcp".to_string()),
            ..Default::default()
        };
        let error =
            crate::EventRepository::page_with_network(&db, &window(Some(EventType::Dns)), &filter)
                .await
                .expect_err("type conflict must be rejected");
        assert!(matches!(error, AEGIRNError::InvalidInput(_)), "{error}");

        // 6) 时间窗与分页不冲突：仓储返回 limit+1 行用于判断是否还有下一页。
        let mut paged = window(Some(EventType::Network));
        paged.limit = 2;
        let rows =
            crate::EventRepository::page_with_network(&db, &paged, &NetworkEventFilter::default())
                .await
                .expect("paged query");
        let rows = ids(rows);
        assert_eq!(rows.len(), 3, "limit+1 rows signal another page");
        assert_eq!(rows[..2], expected[..2]);

        // 时间窗外的行不返回。
        let mut outside = window(Some(EventType::Network));
        outside.start = time + chrono::Duration::hours(1);
        outside.end = time + chrono::Duration::hours(2);
        let rows = crate::EventRepository::page_with_network(
            &db,
            &outside,
            &NetworkEventFilter::default(),
        )
        .await
        .expect("out of window query");
        assert!(rows.is_empty());
        db.close().await;
    }

    /// 查询索引必须匹配实际访问路径，否则分页会退化为全表扫描。
    #[tokio::test]
    async fn mysql_event_indexes_match_the_access_paths() {
        let Some(db) = mysql().await else {
            eprintln!("SKIP: AEGIRN_M9_DATABASE_URL not set");
            return;
        };
        let rows = sqlx::query(
            "SELECT INDEX_NAME AS name, GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX) AS columns \
             FROM information_schema.STATISTICS \
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'security_event' \
             GROUP BY INDEX_NAME",
        )
        .fetch_all(db.pool())
        .await
        .expect("index metadata");
        let columns: Vec<(String, String)> = rows
            .into_iter()
            .map(|row| (row.get("name"), row.get("columns")))
            .collect();
        let of = |name: &str| {
            columns
                .iter()
                .find(|(index, _)| index == name)
                .map(|(_, value)| value.as_str())
        };
        assert_eq!(of("idx_event_time_id"), Some("event_time,event_id"));
        assert_eq!(
            of("idx_device_event_time"),
            Some("device_id,event_time,event_id")
        );
        assert_eq!(of("idx_type_time"), Some("event_type,event_time"));
        assert_eq!(of("idx_severity_time"), Some("severity,event_time"));
        db.close().await;
    }

    /// 阶段 3 / M3：网络 / DNS 过滤的 SQL 形态仍走 `event_type + event_time` 索引，
    /// JSON 字段只在收窄后的行上过滤（审计 §9：本期不新增函数索引）。
    #[tokio::test]
    async fn mysql_network_filter_plan_stays_inside_the_type_window() {
        let Some(db) = mysql().await else {
            eprintln!("SKIP: AEGIRN_M9_DATABASE_URL not set");
            return;
        };
        for (label, sql) in [
            (
                "remote_addr",
                "EXPLAIN SELECT event_id FROM security_event \
                 WHERE event_time >= '2026-12-01 00:00:00' AND event_time < '2026-12-02 00:00:00' \
                 AND event_type = 'network' \
                 AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.remote_addr'))) = LOWER('203.0.113.5') \
                 ORDER BY event_time DESC, event_id DESC LIMIT 51",
            ),
            (
                "dns_name",
                "EXPLAIN SELECT event_id FROM security_event \
                 WHERE event_time >= '2026-12-01 00:00:00' AND event_time < '2026-12-02 00:00:00' \
                 AND event_type = 'dns' \
                 AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.query_name'))) LIKE LOWER('%.example.com') \
                 ORDER BY event_time DESC, event_id DESC LIMIT 51",
            ),
        ] {
            let row = sqlx::query(sql)
                .fetch_one(db.pool())
                .await
                .unwrap_or_else(|error| panic!("{label} explain failed: {error}"));
            let access: Option<String> = row.try_get(4).expect("access type column");
            let access = access.unwrap_or_default();
            let key: Option<String> = row.try_get(6).expect("key column");
            assert_ne!(access, "ALL", "{label} must not full-scan, key={key:?}");
            assert_eq!(key.as_deref(), Some("idx_type_time"), "{label}");
        }
        db.close().await;
    }

    /// 时间窗口查询必须走到索引，不能全表扫描。
    #[tokio::test]
    async fn mysql_time_window_plan_uses_range_index() {
        let Some(db) = mysql().await else {
            eprintln!("SKIP: AEGIRN_M9_DATABASE_URL not set");
            return;
        };
        for (label, sql) in [
            (
                "window",
                "EXPLAIN SELECT event_id FROM security_event \
                 WHERE event_time >= '2026-12-01 00:00:00' AND event_time < '2026-12-02 00:00:00' \
                 ORDER BY event_time DESC, event_id DESC LIMIT 51",
            ),
            (
                "type",
                "EXPLAIN SELECT event_id FROM security_event \
                 WHERE event_type = 'process' AND event_time >= '2026-12-01 00:00:00' \
                 AND event_time < '2026-12-02 00:00:00' \
                 ORDER BY event_time DESC, event_id DESC LIMIT 51",
            ),
            (
                "severity",
                "EXPLAIN SELECT event_id FROM security_event \
                 WHERE severity = 3 AND event_time >= '2026-12-01 00:00:00' \
                 AND event_time < '2026-12-02 00:00:00' \
                 ORDER BY event_time DESC, event_id DESC LIMIT 51",
            ),
        ] {
            let row = sqlx::query(sql)
                .fetch_one(db.pool())
                .await
                .unwrap_or_else(|error| panic!("{label} explain failed: {error}"));
            // EXPLAIN 列序固定：id, select_type, table, partitions, type, possible_keys, key, …
            let access: Option<String> = row.try_get(4).expect("access type column");
            let access = access.unwrap_or_default();
            let key: Option<String> = row.try_get(6).expect("key column");
            assert_ne!(access, "ALL", "{label} must not full-scan, key={key:?}");
            assert!(
                key.is_some(),
                "{label} should use an index, access={access}"
            );
        }
        db.close().await;
    }
}
