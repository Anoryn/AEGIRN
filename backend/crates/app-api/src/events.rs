use std::time::Duration;

use axum::extract::{rejection::QueryRejection, Query, State};
use axum::Json;
use chrono::{DateTime, Datelike, TimeDelta, Timelike, Utc};
use serde::{Deserialize, Serialize};
use aegirn_event_model::{EventType, FileOperation, ProcessAction, Severity};
use aegirn_storage::repositories::{
    EventOrder, EventSummary, EventWindow, FileEventFilter, NetworkEventFilter,
};
use aegirn_storage::{Database, EventRepository};
use uuid::Uuid;

use crate::state::AppState;

const QUERY_DEADLINE: Duration = Duration::from_secs(2);

use crate::error::{ApiFailure, ErrorCode};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ListParams {
    start: Option<DateTime<Utc>>,
    end: Option<DateTime<Utc>>,
    event_type: Option<EventType>,
    #[serde(default, deserialize_with = "de_severity")]
    severity: Option<Severity>,
    device_id: Option<Uuid>,
    process_instance_id: Option<Uuid>,
    event_id: Option<Uuid>,
    /// 进程 PID（payload.pid）。
    pid: Option<u32>,
    /// 进程动作：`start` / `exit`。
    action: Option<String>,
    /// 文件操作类型（`payload.operation`）。要求同时给出 `event_type=file`。
    operation: Option<String>,
    /// 文件路径精确匹配（`payload.path`，不区分大小写）。
    path: Option<String>,
    /// 文件路径前缀匹配（`payload.path`，不区分大小写）。
    path_prefix: Option<String>,
    /// 传输层协议（`payload.protocol`，不区分大小写）。仅网络事件。
    protocol: Option<String>,
    /// 本地地址（`payload.local_addr`，不区分大小写）。仅网络事件。
    local_address: Option<String>,
    /// 远端地址（`payload.remote_addr`，不区分大小写）。仅网络事件。
    remote_address: Option<String>,
    /// 远端端口（`payload.remote_port`，精确匹配）。仅网络事件。
    remote_port: Option<u16>,
    /// DNS 查询名（`payload.query_name`）：等值或后缀匹配。仅 DNS 事件。
    dns_query_name: Option<String>,
    /// DNS 查询类型（`payload.query_type`，不区分大小写）。仅 DNS 事件。
    dns_query_type: Option<String>,
    /// DNS 查询状态（`payload.query_status`，不区分大小写）。仅 DNS 事件。
    query_status: Option<String>,
    page_size: Option<u16>,
    order: Option<EventOrder>,
    cursor: Option<String>,
}

/// 事件响应中的严重程度是数值，筛选参数同时接受数值与名称，避免同一字段两种口径。
fn de_severity<'de, D>(deserializer: D) -> Result<Option<Severity>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error;
    match Option::<String>::deserialize(deserializer)? {
        None => Ok(None),
        Some(text) => parse_severity(&text).map(Some).ok_or_else(|| {
            D::Error::custom("severity must be one of 0-4 or info/low/medium/high/critical")
        }),
    }
}

fn parse_severity(text: &str) -> Option<Severity> {
    match text {
        "0" | "info" => Some(Severity::Info),
        "1" | "low" => Some(Severity::Low),
        "2" | "medium" => Some(Severity::Medium),
        "3" | "high" => Some(Severity::High),
        "4" | "critical" => Some(Severity::Critical),
        _ => None,
    }
}

#[derive(Serialize)]
pub(crate) struct EventPage {
    items: Vec<EventSummary>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    page_size: u16,
    next_cursor: Option<String>,
}

pub(crate) fn valid_time(time: DateTime<Utc>) -> bool {
    (1000..=9999).contains(&time.year())
        && time.nanosecond() < 1_000_000_000
        && time.nanosecond() % 1000 == 0
}

impl ListParams {
    fn bounds(self, now: DateTime<Utc>) -> Result<(EventWindow, NetworkEventFilter), ApiFailure> {
        let cursor = self.cursor.as_deref().map(Cursor::parse).transpose()?;
        let now = now
            .with_nanosecond(now.nanosecond() / 1000 * 1000)
            .unwrap_or(now);
        let end = self
            .end
            .or_else(|| cursor.as_ref().map(|cursor| cursor.end))
            .unwrap_or(now);
        let start = match self
            .start
            .or_else(|| cursor.as_ref().map(|cursor| cursor.start))
        {
            Some(start) => start,
            None => end
                .checked_sub_signed(TimeDelta::hours(1))
                .ok_or_else(|| ApiFailure::invalid("invalid time window"))?,
        };
        let limit = self.page_size.unwrap_or(50);
        let process_action = match self.action.as_deref() {
            None => None,
            Some("start") => Some(ProcessAction::Start),
            Some("exit") => Some(ProcessAction::Exit),
            Some(_) => {
                return Err(ApiFailure::invalid("action must be 'start' or 'exit'"));
            }
        };
        if let Some(pid) = self.pid {
            if pid == 0 || pid == u32::MAX {
                return Err(ApiFailure::invalid("pid must be a real process id"));
            }
        }
        let file = FileEventFilter {
            operation: self.operation.clone(),
            path: self.path.clone(),
            path_prefix: self.path_prefix.clone(),
        };
        if !file.is_empty() && self.event_type != Some(EventType::File) {
            // 显式要求：不做"自动改成 file"的隐式改写，避免用户以为在查全部类型。
            return Err(ApiFailure::invalid(
                "file filters (operation/path/path_prefix) require event_type=file",
            ));
        }
        file.validate().map_err(ApiFailure::invalid)?;
        if let Some(operation) = file.operation.as_deref() {
            if FileOperation::parse(operation).is_none() {
                return Err(ApiFailure::invalid(
                    "operation must be one of create/open/read/write/close/rename/delete/move/access/modify/attribute_change",
                ));
            }
        }
        // 网络连接与 DNS 维度（阶段 3 / M3）：只在对应事件类型下生效。
        let network = NetworkEventFilter {
            protocol: self.protocol.clone(),
            local_address: self.local_address.clone(),
            remote_address: self.remote_address.clone(),
            remote_port: self.remote_port,
            dns_query_name: self.dns_query_name.clone(),
            dns_query_type: self.dns_query_type.clone(),
            query_status: self.query_status.clone(),
        };
        network.validate().map_err(ApiFailure::invalid)?;
        let network_kind = network.kind().map_err(ApiFailure::invalid)?;
        let event_type = match (self.event_type, network_kind) {
            (Some(existing), Some(required)) if existing != required.event_type() => {
                return Err(ApiFailure::invalid(
                    "network filters require event_type=network and dns filters require event_type=dns",
                ));
            }
            (Some(existing), _) => Some(existing),
            (None, Some(required)) => Some(required.event_type()),
            (None, None) => None,
        };
        let order = self
            .order
            .or_else(|| cursor.as_ref().map(|cursor| cursor.order))
            .unwrap_or_default();
        if !valid_time(start)
            || !valid_time(end)
            || start >= end
            || end - start > TimeDelta::days(7)
        {
            return Err(ApiFailure::invalid(
                "time window must be increasing, at most seven days, and microsecond-aligned",
            ));
        }
        if !(1..=100).contains(&limit) {
            return Err(ApiFailure::invalid("page_size must be between 1 and 100"));
        }
        if cursor.as_ref().is_some_and(|cursor| {
            cursor.start != start
                || cursor.end != end
                || cursor.time < start
                || cursor.time >= end
                || sort_name(cursor.order) != sort_name(order)
        }) {
            return Err(ApiFailure::invalid(
                "cursor does not match the time window or sort order",
            ));
        }
        Ok((
            EventWindow {
                start,
                end,
                event_type,
                severity: self.severity,
                device_id: self.device_id,
                process_instance_id: self.process_instance_id,
                event_id: self.event_id,
                payload_pid: self.pid,
                process_action,
                file,
                limit,
                order,
                after: cursor.map(|cursor| (cursor.time, cursor.id)),
            },
            network,
        ))
    }
}

struct Cursor {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    time: DateTime<Utc>,
    id: Uuid,
    order: EventOrder,
}

fn sort_name(order: EventOrder) -> &'static str {
    match order {
        EventOrder::Asc => "asc",
        EventOrder::Desc => "desc",
    }
}

impl Cursor {
    fn parse(value: &str) -> Result<Self, ApiFailure> {
        let error = || ApiFailure::invalid("invalid event cursor");
        if value.len() > 160 {
            return Err(error());
        }
        let mut fields = value.split('|');
        let time = |value: Option<&str>| {
            value
                .and_then(|value| value.parse().ok())
                .filter(|time| valid_time(*time))
                .ok_or_else(error)
        };
        let start = time(fields.next())?;
        let end = time(fields.next())?;
        let time = time(fields.next())?;
        let id = fields
            .next()
            .and_then(|value| Uuid::parse_str(value).ok())
            .ok_or_else(error)?;
        let order = match fields.next() {
            Some("asc") => EventOrder::Asc,
            Some("desc") => EventOrder::Desc,
            _ => return Err(error()),
        };
        if fields.next().is_some() {
            return Err(error());
        }
        Ok(Self {
            start,
            end,
            time,
            id,
            order,
        })
    }
}

pub(crate) async fn event_query<'a, T, F>(
    state: &'a AppState,
    query: impl FnOnce(&'a Database) -> F,
) -> Result<T, ApiFailure>
where
    F: std::future::Future<Output = aegirn_app_common::AEGIRNResult<T>>,
{
    let deadline = QUERY_DEADLINE.min(state.request_timeout / 2);
    event_query_with_deadline(state, deadline, query).await
}

/// 与 [`event_query`] 相同的错误映射，但使用调用方给定的查询截止时间。
///
/// 用于监控聚合：其 JOIN/GROUP BY 在真实大库上可能超过事件列表的 2 秒预算，
/// 但仍是受请求整体超时约束的低频只读查询，不应被列表级短截止时间误伤。
///
/// 并发由 sqlx 连接池自行排队；不引入额外 Semaphore 以免产生虚假 503。
/// 双层超时：外层 10 秒兜底防止整个 handler 挂起；内层 `deadline` 控制 SQL 执行。
pub(crate) async fn event_query_with_deadline<'a, T, F>(
    state: &'a AppState,
    deadline: std::time::Duration,
    query: impl FnOnce(&'a Database) -> F,
) -> Result<T, ApiFailure>
where
    F: std::future::Future<Output = aegirn_app_common::AEGIRNResult<T>>,
{
    // 外层兜底：无论 SQL 执行耗时多久，10 秒后强制返回，释放所有资源。
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        async move {
            let database = state
                .database
                .as_ref()
                .ok_or_else(|| ApiFailure::unavailable(ErrorCode::Database, "event database unavailable"))?;
            // 内层 SQL 执行超时：超时后 future 被 drop，连接归还连接池。
            match tokio::time::timeout(deadline, query(database)).await {
                Ok(Ok(result)) => Ok(result),
                Ok(Err(error)) => {
                    // 详情只进日志（经脱敏），响应体只给静态文案：
                    // 之前 `{error:?}` 会把 SQL/表结构/账户信息原样推给前端。
                    tracing::error!(code = error.code(), %error, "event query failed");
                    Err(ApiFailure::unavailable(
                        ErrorCode::Database,
                        "event query failed",
                    ))
                }
                Err(_) => Err(ApiFailure::new(ErrorCode::QueryTimeout, "event query timed out")),
            }
        },
    )
    .await
    .unwrap_or_else(|_| Err(ApiFailure::new(ErrorCode::QueryTimeout, "event query timed out")))
}

pub(crate) async fn list(
    State(state): State<AppState>,
    params: Result<Query<ListParams>, QueryRejection>,
) -> Result<Json<EventPage>, ApiFailure> {
    let Query(params) =
        params.map_err(|_| ApiFailure::invalid("invalid event query parameters"))?;
    let (filters, network) = params.bounds(Utc::now())?;
    let mut items = event_query(&state, |db| {
        EventRepository::page_with_network(db, &filters, &network)
    })
    .await?;
    let has_more = items.len() > filters.limit.into();
    items.truncate(filters.limit.into());
    let next_cursor = if has_more {
        items.last().map(|row| {
            format!(
                "{}|{}|{}|{}|{}",
                filters.start.to_rfc3339(),
                filters.end.to_rfc3339(),
                row.event_time.to_rfc3339(),
                row.event_id,
                sort_name(filters.order)
            )
        })
    } else {
        None
    };
    Ok(Json(EventPage {
        items,
        start: filters.start,
        end: filters.end,
        page_size: filters.limit,
        next_cursor,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CountParams {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
}

pub(crate) async fn counts(
    State(state): State<AppState>,
    params: Result<Query<CountParams>, QueryRejection>,
) -> Result<Json<aegirn_storage::repositories::EventCounts>, ApiFailure> {
    let Query(CountParams { start, end }) =
        params.map_err(|_| ApiFailure::invalid("invalid event count query parameters"))?;
    if !valid_time(start)
        || !valid_time(end)
        || start >= end
        || end - start > TimeDelta::days(7)
    {
        return Err(ApiFailure::invalid(
            "event count window must be increasing, at most seven days, and microsecond-aligned",
        ));
    }
    let counts = event_query(&state, |db| EventRepository::counts(db, start, end)).await?;
    Ok(Json(counts))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use axum::http::StatusCode;

    use axum::{
        body::{to_bytes, Body},
        http::Request,
        Router,
    };
    use serde_json::Value;
    use tower::ServiceExt;
    use aegirn_auth::{Role, TokenVerifier};
    use aegirn_diagnostics::HealthAggregator;

    use super::*;

    pub const TOKEN: &str = "m9-test-token";

    pub fn state(db: Option<Database>) -> AppState {
        AppState::new(
            TokenVerifier::from_token(TOKEN),
            Arc::new(HealthAggregator::new()),
            db,
            Role::Observer,
            Duration::from_secs(5),
        )
    }

    pub async fn request(router: &Router, uri: &str, authorized: bool) -> (StatusCode, Value) {
        let mut req = Request::builder().uri(uri);
        if authorized {
            req = req.header("authorization", format!("Bearer {TOKEN}"));
        }
        let response = router
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 512 * 1024).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn rejects_bad_bounds_and_missing_permission_token() {
        let router = crate::routes::build_router(state(None));
        let (status, _) = request(&router, "/api/v1/events", false).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        for query in [
            "page_size=101",
            "page_size=0",
            "page_size=bad",
            "severity=unknown",
            "device_id=some-untyped-input",
            "order=invalid",
            "cursor=garbage",
            "start=2026-12-01T00:00:00Z&end=2026-12-10T00:00:00Z",
            "start=2026-12-05T00:00:00Z&end=2026-12-04T00:00:00Z",
            "start=2026-12-05T00:00:00.0000001Z&end=2026-12-06T00:00:00Z",
            "event_type=process%20%27%3B%20arbitrary",
            "keyword=unindexed",
            "action=explode",
            "action=START",
            "pid=0",
            "pid=4294967295",
            "pid=not-a-number",
        ] {
            let (status, body) = request(&router, &format!("/api/v1/events?{query}"), true).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
            assert_eq!(body["code"], "E_INVALID_INPUT");
        }
        let (status, body) = request(&router, "/api/v1/events", true).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["code"], "E_DATABASE");
    }

    #[tokio::test]
    async fn severity_filter_accepts_levels_and_names() {
        let router = crate::routes::build_router(state(None));
        for value in ["0", "1", "2", "3", "4", "info", "low", "medium", "high", "critical"] {
            let (status, body) =
                request(&router, &format!("/api/v1/events?severity={value}"), true).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{value}: {body}");
            assert_eq!(body["code"], "E_DATABASE");
        }
        for value in ["5", "severe", "HIGH"] {
            let (status, body) =
                request(&router, &format!("/api/v1/events?severity={value}"), true).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
            assert_eq!(body["code"], "E_INVALID_INPUT");
        }
    }
}
