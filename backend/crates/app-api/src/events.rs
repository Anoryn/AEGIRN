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

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use axum::http::StatusCode;
    use serde_json::json;

    use axum::{
        body::{to_bytes, Body},
        http::Request,
        Router,
    };
    use serde_json::Value;
    use tower::ServiceExt;
    use aegirn_app_common::{DeviceId, InstanceId};
    use aegirn_auth::{Role, TokenVerifier};
    use aegirn_diagnostics::HealthAggregator;
    use aegirn_event_model::UnifiedEvent;
    use aegirn_storage::BatchWriter;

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

    pub async fn database() -> Option<Database> {
        let url = std::env::var("AEGIRN_M9_DATABASE_URL").ok()?;
        let db = Database::connect(&url, 4, Duration::from_secs(5))
            .await
            .unwrap();
        aegirn_storage::run_migrations(&db).await.unwrap();
        Some(db)
    }

    pub fn test_time() -> DateTime<Utc> {
        let now = Utc::now();
        now.with_nanosecond(now.nanosecond() / 1000 * 1000).unwrap()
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
    async fn mysql_keyset_pages_are_stable_in_both_directions() {
        let Some(db) = database().await else { return };
        let time = test_time();
        let device = DeviceId::new();
        let process = InstanceId::new();
        let types = [
            EventType::System,
            EventType::System,
            EventType::System,
            EventType::File,
            EventType::System,
            EventType::System,
        ];
        let events: Vec<_> = types
            .into_iter()
            .enumerate()
            .map(|(index, kind)| {
                let mut event = UnifiedEvent::new(
                    device,
                    kind,
                    if index == 5 {
                        time - TimeDelta::hours(2)
                    } else {
                        time
                    },
                    "m9-fixture",
                    if index == 4 {
                        Severity::Low
                    } else {
                        Severity::High
                    },
                    json!({"sensitive": "excluded"}),
                );
                event.process_instance_id = Some(process);
                event
            })
            .collect();
        let writer = BatchWriter::new(Default::default()).unwrap();
        writer.write_batch(&db, &events).await.unwrap();
        let start =
            (time - TimeDelta::minutes(1)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        let end =
            (time + TimeDelta::minutes(1)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        let base = format!("/api/v1/events?start={start}&end={end}&page_size=2&event_type=system&severity=high&device_id={device}&process_instance_id={process}");
        let router = crate::routes::build_router(state(Some(db.clone())));
        let mut expected: Vec<_> = events[..3]
            .iter()
            .map(|event| event.event_id.to_string())
            .collect();
        expected.sort();
        for order in ["asc", "desc"] {
            if order == "desc" {
                expected.reverse();
            }
            let (status, page) = request(&router, &format!("{base}&order={order}"), true).await;
            assert_eq!(status, StatusCode::OK, "{page}");
            let rows = page["items"].as_array().unwrap();
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0]["event_id"], expected[0]);
            assert_eq!(rows[1]["event_id"], expected[1]);
            assert!(rows[0].get("payload").is_none());
            let cursor: String = url_encode(page["next_cursor"].as_str().unwrap());
            let (status, page) = request(&router, &format!("{base}&cursor={cursor}"), true).await;
            assert_eq!(status, StatusCode::OK, "{page}");
            assert_eq!(page["items"][0]["event_id"], expected[2]);
            assert!(page["next_cursor"].is_null());
        }
        let (_, empty) = request(
            &router,
            &format!("{base}&event_id={}", Uuid::new_v4()),
            true,
        )
        .await;
        assert_eq!(empty["items"], json!([]));
        db.close().await;
        let (status, _) = request(&router, &base, true).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// 阶段 3 / M1：按 PID 与动作检索真实进程事件（需要 MySQL）。
    #[tokio::test]
    async fn mysql_pid_and_action_filters_select_the_right_process_events() {
        let Some(db) = database().await else { return };
        let time = test_time();
        let device = DeviceId::new();
        let mut events = Vec::new();
        for (index, (pid, action)) in [(4242u32, "start"), (4242, "exit"), (4343, "start")]
            .into_iter()
            .enumerate()
        {
            let mut event = UnifiedEvent::new(
                device,
                EventType::Process,
                time + TimeDelta::microseconds(index as i64),
                "etw.kernel_process",
                Severity::Info,
                json!({
                    "action": action,
                    "pid": pid,
                    "parent_pid": 4,
                    "image_path": format!("C:////Windows////System32////{pid}.exe"),
                    "process_name": format!("{pid}.exe"),
                    "completeness": ["command_line"]
                }),
            );
            event.process_instance_id = Some(InstanceId::new());
            events.push(event);
        }
        BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &events)
            .await
            .unwrap();
        let start =
            (time - TimeDelta::minutes(1)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        let end =
            (time + TimeDelta::minutes(1)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        let base = format!("/api/v1/events?start={start}&end={end}&event_type=process&device_id={device}&order=asc");
        let router = crate::routes::build_router(state(Some(db.clone())));

        let (status, page) = request(&router, &format!("{base}&pid=4242"), true).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let rows = page["items"].as_array().unwrap();
        assert_eq!(rows.len(), 2, "same pid must return both start and exit");
        assert_eq!(rows[0]["summary"], "C:////Windows////System32////4242.exe");

        let (status, page) = request(&router, &format!("{base}&pid=4242&action=exit"), true).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let rows = page["items"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["summary"], "C:////Windows////System32////4242.exe");

        let (status, page) = request(&router, &format!("{base}&action=start"), true).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["items"].as_array().unwrap().len(), 2);

        let (status, page) = request(&router, &format!("{base}&pid=9999"), true).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(page["items"], json!([]));
        db.close().await;
    }

    /// 阶段 3 / M2：按文件操作类型、精确路径与前缀检索真实文件事件（需要 MySQL）。
    #[tokio::test]
    async fn mysql_file_filters_select_the_right_events() {
        let Some(db) = database().await else { return };
        let time = test_time();
        let device = DeviceId::new();
        let process = InstanceId::new();
        let fixtures = [
            ("create", r"C:\Temp\AegirnFileFilters\a.txt"),
            ("write", r"C:\Temp\AegirnFileFilters\a.txt"),
            ("rename", r"C:\Temp\AegirnFileFilters\b.txt"),
            ("delete", r"C:\Temp\AegirnFileFilters\b.txt"),
        ];
        let mut events = Vec::new();
        for (index, (operation, path)) in fixtures.iter().enumerate() {
            let mut event = UnifiedEvent::new(
                device,
                EventType::File,
                time + TimeDelta::microseconds(index as i64),
                "etw.kernel_file",
                Severity::Info,
                json!({
                    "operation": operation,
                    "path": path,
                    "raw_path": path.replace("C:\\", "\\Device\\HarddiskVolume3\\"),
                    "completeness": ["size", "file_attributes"],
                    "collector": {"provider": "Microsoft-Windows-Kernel-File", "provider_event_id": 16,
                                  "provider_event_version": 1, "recorded_at": time.to_rfc3339(),
                                  "process_attribution": "live_instance", "path_source": "file_object"}
                }),
            );
            event.process_instance_id = Some(process);
            events.push(event);
        }
        BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &events)
            .await
            .unwrap();
        let start =
            (time - TimeDelta::minutes(1)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        let end =
            (time + TimeDelta::minutes(1)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        let base = format!(
            "/api/v1/events?start={start}&end={end}&event_type=file&device_id={device}&order=asc"
        );
        let router = crate::routes::build_router(state(Some(db.clone())));

        let (status, page) = request(&router, &format!("{base}&operation=write"), true).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["items"].as_array().unwrap().len(), 1);
        assert_eq!(page["items"][0]["event_type"], "file");

        let (status, page) = request(
            &router,
            &format!("{base}&path={}", url_encode(r"C:\Temp\AegirnFileFilters\a.txt")),
            true,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["items"].as_array().unwrap().len(), 2);

        // 路径比较不区分大小写，与 Windows 语义一致。
        let (status, page) = request(
            &router,
            &format!("{base}&path={}", url_encode(r"c:\temp\aegirnfilefilters\A.TXT")),
            true,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["items"].as_array().unwrap().len(), 2);

        let (status, page) = request(
            &router,
            &format!("{base}&path_prefix={}", url_encode(r"C:\Temp\AegirnFileFilters\b")),
            true,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["items"].as_array().unwrap().len(), 2);

        // 前缀中的 LIKE 通配符必须被转义，不能匹配到别的路径。
        let (status, page) = request(
            &router,
            &format!("{base}&path_prefix={}", url_encode(r"C:\Temp\AegirnFileFilters\%")),
            true,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["items"], json!([]));

        // 文件过滤必须显式声明 event_type=file。
        let (status, body) = request(
            &router,
            &format!(
                "/api/v1/events?start={start}&end={end}&event_type=process&operation=write"
            ),
            true,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], "E_INVALID_INPUT");

        for query in ["operation=explode", "operation=WRITE", "path=", "path=%00"] {
            let (status, body) = request(&router, &format!("{base}&{query}"), true).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
            assert_eq!(body["code"], "E_INVALID_INPUT");
        }
        db.close().await;
    }

    /// 阶段 3 / M3：按协议、远端地址与 DNS 后缀检索真实网络 / DNS 事件（需要 MySQL）。
    #[tokio::test]
    async fn mysql_network_and_dns_filters_select_the_right_events() {
        let Some(db) = database().await else { return };
        let time = test_time();
        let device = DeviceId::new();
        let process = InstanceId::new();
        let network = [("tcp", "2001:DB8::1", 443u16), ("udp", "198.51.100.7", 53)];
        let dns = ["a.example.com", "_dmarc.example.com", "xdmarc.example.com"];
        let mut events = Vec::new();
        for (index, (protocol, remote_addr, remote_port)) in network.iter().enumerate() {
            let mut event = UnifiedEvent::new(
                device,
                EventType::Network,
                time + TimeDelta::microseconds(index as i64),
                "etw.network",
                Severity::Info,
                json!({
                    "protocol": protocol,
                    "local_addr": "10.0.0.5",
                    "local_port": 50000,
                    "remote_addr": remote_addr,
                    "remote_port": remote_port,
                    "direction": "outbound",
                    "bytes_sent": 1,
                    "bytes_recv": 2,
                    "state": "connect",
                    "completeness": []
                }),
            );
            event.process_instance_id = Some(process);
            events.push(event);
        }
        for (index, name) in dns.iter().enumerate() {
            let mut event = UnifiedEvent::new(
                device,
                EventType::Dns,
                time + TimeDelta::microseconds(10 + index as i64),
                "etw.dns",
                Severity::Info,
                json!({
                    "query_name": name,
                    "query_type": "a",
                    "answer_ips": ["203.0.113.9"],
                    "response_code": 0,
                    "duration_ms": 3,
                    "query_status": "success",
                    "collector": {"provider": "Microsoft-Windows-DNS-Client", "event_id": 3008}
                }),
            );
            event.process_instance_id = Some(process);
            events.push(event);
        }
        let expected: Vec<String> = events.iter().map(|event| event.event_id.to_string()).collect();
        BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &events)
            .await
            .unwrap();
        let start =
            (time - TimeDelta::minutes(1)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        let end =
            (time + TimeDelta::minutes(1)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        let router = crate::routes::build_router(state(Some(db.clone())));
        let base = format!("/api/v1/events?start={start}&end={end}&order=asc&device_id={device}");

        // 远端地址 + 协议等值命中，且不区分大小写。
        let (status, page) = request(
            &router,
            &format!(
                "{base}&protocol=TCP&remote_address={}",
                url_encode("2001:db8::1")
            ),
            true,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let rows = page["items"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["event_id"], expected[0]);
        assert_eq!(rows[0]["event_type"], "network");

        // 只传网络参数时自动收窄为 event_type=network，不返回 dns 行。
        let (status, page) = request(&router, &format!("{base}&remote_port=53"), true).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let rows = page["items"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["event_id"], expected[1]);
        assert_eq!(rows[0]["event_type"], "network");

        // DNS 后缀匹配命中子域（含下划线域），且不命中相似后缀。
        let (status, page) = request(
            &router,
            &format!("{base}&dns_query_name={}", url_encode("example.com")),
            true,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let rows = page["items"].as_array().unwrap();
        assert_eq!(rows.len(), 3, "{page}");
        assert!(rows.iter().all(|row| row["event_type"] == "dns"));

        // `_` 必须被转义：只命中 _dmarc.example.com，不能命中 xdmarc.example.com。
        let (status, page) = request(
            &router,
            &format!("{base}&dns_query_name={}", url_encode("_dmarc.example.com")),
            true,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let rows = page["items"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["event_id"], expected[3]);

        // 网络与 DNS 参数同时出现属语义冲突。
        let (status, body) = request(
            &router,
            &format!("{base}&protocol=tcp&dns_query_name={}", url_encode("example.com")),
            true,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], "E_INVALID_INPUT");

        // 显式事件类型与过滤器不匹配时同样拒绝。
        for query in [
            "event_type=dns&protocol=tcp".to_string(),
            "event_type=network&dns_query_type=A".to_string(),
            "remote_port=0".to_string(),
            "remote_port=70000".to_string(),
            "protocol=".to_string(),
            format!("remote_address={}", url_encode(" ")),
            format!("dns_query_name={}", url_encode("a..b")),
        ] {
            let (status, body) = request(&router, &format!("{base}&{query}"), true).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
            assert_eq!(body["code"], "E_INVALID_INPUT", "{query}");
        }
        db.close().await;
    }

    #[tokio::test]
    async fn severity_filter_accepts_levels_and_names() {        let router = crate::routes::build_router(state(None));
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

    #[tokio::test]
    async fn mysql_summary_exposes_identifiers_only() {
        let Some(db) = database().await else { return };
        let time = test_time();
        let device = DeviceId::new();
        let fixtures = [
            (
                EventType::Process,
                json!({"action": "start", "image_path": "C:\\Windows\\System32\\cmd.exe", "command_line": "cmd.exe /c secret-token"}),
                "C:\\Windows\\System32\\cmd.exe",
            ),
            (EventType::File, json!({"path": "C:\\Temp\\a.txt"}), "C:\\Temp\\a.txt"),
            (
                EventType::Alert,
                json!({"title": "Suspicious PowerShell", "evidence": {"raw": "hidden"}}),
                "Suspicious PowerShell",
            ),
        ];
        let mut events = Vec::new();
        for (index, (kind, payload, _)) in fixtures.iter().enumerate() {
            let mut event = UnifiedEvent::new(
                device,
                *kind,
                time + TimeDelta::microseconds(index as i64),
                "m9-summary",
                Severity::High,
                payload.clone(),
            );
            event.severity = Severity::High;
            events.push(event);
        }
        BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &events)
            .await
            .unwrap();
        let start =
            (time - TimeDelta::minutes(1)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        let end =
            (time + TimeDelta::minutes(1)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        let router = crate::routes::build_router(state(Some(db.clone())));
        let (status, page) = request(
            &router,
            &format!("/api/v1/events?start={start}&end={end}&order=asc&device_id={device}"),
            true,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let rows = page["items"].as_array().unwrap();
        assert_eq!(rows.len(), fixtures.len());
        for (row, (kind, _, expected)) in rows.iter().zip(fixtures.iter()) {
            assert_eq!(row["event_type"], kind.as_str());
            assert_eq!(row["summary"], *expected);
            assert!(
                !serde_json::to_string(row).unwrap().contains("secret-token"),
                "list projection must not expose command lines: {row}"
            );
        }
        db.close().await;
    }

    pub fn url_encode(value: &str) -> String {
        value.bytes().map(|byte| format!("%{byte:02X}")).collect()
    }
}
