//! 阶段 4 / M5-FE 监控展示查询端点（只读）。
//!
//! 只做协议转换：解析/校验参数 → 调用 `aegirn_storage` 仓储 → 映射为稳定的 JSON 响应。
//! 所有查询经 `events::event_query` 复用并发闸门与超时；认证/RBAC/审计由路由中间件统一负责。

use axum::extract::{rejection::QueryRejection, Path, Query, State};
use axum::Json;
use chrono::{DateTime, TimeDelta, Timelike, Utc};
use serde::{Deserialize, Serialize};
use aegirn_storage::repositories::{
    alert_breakdown, alert_count, dns_by_status, dns_by_type, dns_count, dns_events_page,
    dns_top_domains, dns_trend, network_by_protocol, network_count, network_events_page,
    network_top_ips, network_top_ports, network_trend, process_instance, process_timeline,
    processes_page, DnsEventRow, DnsRowFilter, NamedCountRow, NetworkEventRow, NetworkRowFilter,
    ProcessFilter, ProcessInstanceRow, ProcessRepository, ProcessStatus, ProcessTimelineRow,
    TrendRow,
};
use uuid::Uuid;

use crate::error::{ApiFailure, ErrorCode};
use crate::events::{event_query_with_deadline, valid_time};
use crate::state::AppState;

/// 监控聚合的查询截止时间：接近请求整体超时（留 0.5s 余量），但至少 3 秒。
///
/// 真实大库上 `GROUP BY JSON 路径` 无索引，单次分组可达数秒；这些是用户主动触发的
/// 低频只读统计，不应被事件列表的 2 秒预算误伤，但仍受 `request_timeout` 整体约束。
fn monitor_deadline(state: &AppState) -> std::time::Duration {
    state
        .request_timeout
        .saturating_sub(std::time::Duration::from_millis(500))
        .max(std::time::Duration::from_secs(3))
}

async fn monitor_query<'a, T, F>(
    state: &'a AppState,
    query: impl FnOnce(&'a aegirn_storage::Database) -> F,
) -> Result<T, ApiFailure>
where
    F: std::future::Future<Output = aegirn_app_common::AEGIRNResult<T>>,
{
    event_query_with_deadline(state, monitor_deadline(state), query).await
}

const DEFAULT_WINDOW: TimeDelta = TimeDelta::hours(24);
const MAX_WINDOW: TimeDelta = TimeDelta::days(7);
const MAX_FILTER_BYTES: usize = 256;

// ---- 通用参数 ----

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WindowParams {
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
}

fn resolve_window(
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
) -> Result<(DateTime<Utc>, DateTime<Utc>), ApiFailure> {
    let now = Utc::now()
        .with_nanosecond(Utc::now().nanosecond() / 1000 * 1000)
        .unwrap_or_else(Utc::now);
    let end = to.unwrap_or(now);
    let start = from.unwrap_or_else(|| end - DEFAULT_WINDOW);
    if !valid_time(start) || !valid_time(end) || start >= end || end - start > MAX_WINDOW {
        return Err(ApiFailure::invalid(
            "time window must be increasing, microsecond-aligned, and at most seven days",
        ));
    }
    Ok((start, end))
}

/// UTC 当日零点；若 end 早于当日零点（极少见）返回 end 使今日计数为 0。
fn utc_day_start(end: DateTime<Utc>) -> DateTime<Utc> {
    end.date_naive()
        .and_hms_opt(0, 0, 0)
        .map(|naive| DateTime::from_naive_utc_and_offset(naive, Utc))
        .unwrap_or(end)
}

fn printable(value: Option<&str>) -> Result<(), ApiFailure> {
    if let Some(value) = value {
        if value.trim().is_empty()
            || value.len() > MAX_FILTER_BYTES
            || value.bytes().any(|byte| byte < 0x21 || byte > 0x7e)
        {
            return Err(ApiFailure::invalid("filter must be a printable value"));
        }
    }
    Ok(())
}

/// DNS 查询名校验：与 storage 口径一致，禁止空 label、前导点、通配符与控制字符。
fn validate_dns_name(value: Option<&str>) -> Result<(), ApiFailure> {
    if let Some(value) = value {
        let name = value.strip_suffix('.').unwrap_or(value);
        if name.is_empty()
            || name.len() > 254
            || name.starts_with('.')
            || name.split('.').any(str::is_empty)
            || name
                .bytes()
                .any(|byte| !(0x21..=0x7e).contains(&byte) || byte == b'%' || byte == b'\\')
        {
            return Err(ApiFailure::invalid("invalid dns_query_name"));
        }
    }
    Ok(())
}

fn parse_cursor(value: Option<&str>) -> Result<Option<(DateTime<Utc>, Uuid)>, ApiFailure> {
    let Some(value) = value else {
        return Ok(None);
    };
    let error = || ApiFailure::invalid("cursor must be '<RFC3339 event_time>|<uuid>'");
    if value.len() > 160 {
        return Err(error());
    }
    let mut fields = value.split('|');
    let time: DateTime<Utc> = fields
        .next()
        .and_then(|v| v.parse().ok())
        .filter(|t| valid_time(*t))
        .ok_or_else(error)?;
    let id = fields
        .next()
        .and_then(|v| Uuid::parse_str(v).ok())
        .ok_or_else(error)?;
    if fields.next().is_some() {
        return Err(error());
    }
    Ok(Some((time, id)))
}

fn format_cursor(time: DateTime<Utc>, id: &str) -> String {
    format!("{}|{}", time.to_rfc3339(), id)
}

fn parse_limit(value: Option<u16>) -> Result<u16, ApiFailure> {
    let limit = value.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(ApiFailure::invalid("limit must be between 1 and 100"));
    }
    Ok(limit)
}

// ---- JSON 响应映射 ----

fn named(counts: Vec<NamedCountRow>) -> Vec<NamedCount> {
    counts
        .into_iter()
        .filter_map(|row| {
            row.name.map(|name| NamedCount {
                name,
                count: row.cnt,
            })
        })
        .collect()
}

fn trend(rows: Vec<TrendRow>) -> Vec<TrendBucket> {
    rows.into_iter()
        .map(|row| TrendBucket {
            bucket: row.bucket,
            count: row.cnt,
        })
        .collect()
}

#[derive(Debug, Serialize)]
pub(crate) struct NamedCount {
    name: String,
    count: i64,
}

#[derive(Debug, Serialize)]
pub(crate) struct TrendBucket {
    bucket: String,
    count: i64,
}

// ---- 2.1 告警统计 ----

#[derive(Debug, Serialize)]
pub(crate) struct RiskStatsResponse {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    total: i64,
    by_level: ByLevel,
    today_new: i64,
    /// 恒为 null：无真实数据源，禁止前端显示为 0。
    unhandled: Option<i64>,
    unhandled_source: &'static str,
    generated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ByLevel {
    low: i64,
    medium: i64,
    high: i64,
    critical: i64,
}

fn level_of(severity: i8) -> Option<&'static str> {
    match severity {
        1 => Some("low"),
        2 => Some("medium"),
        3 => Some("high"),
        4 => Some("critical"),
        _ => None,
    }
}

pub(crate) async fn risk_stats(
    State(state): State<AppState>,
    params: Result<Query<WindowParams>, QueryRejection>,
) -> Result<Json<RiskStatsResponse>, ApiFailure> {
    let Query(params) =
        params.map_err(|_| ApiFailure::invalid("invalid risk stats query parameters"))?;
    let (start, end) = resolve_window(params.from, params.to)?;
    let today_start = utc_day_start(end);
    let (breakdown, total, today_new) = monitor_query(&state, |db| async move {
        let (breakdown, total, today_new) = tokio::join!(
            alert_breakdown(db, start, end),
            alert_count(db, start, end),
            async {
                if today_start < end {
                    alert_count(db, today_start, end).await
                } else {
                    Ok(0)
                }
            },
        );
        Ok((breakdown?, total?, today_new?))
    })
    .await?;

    let mut by_level = ByLevel {
        low: 0,
        medium: 0,
        high: 0,
        critical: 0,
    };
    for row in breakdown {
        match level_of(row.severity) {
            Some("low") => by_level.low = row.cnt,
            Some("medium") => by_level.medium = row.cnt,
            Some("high") => by_level.high = row.cnt,
            Some("critical") => by_level.critical = row.cnt,
            _ => {}
        }
    }

    Ok(Json(RiskStatsResponse {
        start,
        end,
        total,
        by_level,
        today_new,
        unhandled: None,
        unhandled_source: "not_implemented",
        generated_at: Utc::now(),
    }))
}

// ---- 2.2/2.3 进程 ----

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProcessListParams {
    start: Option<DateTime<Utc>>,
    end: Option<DateTime<Utc>>,
    pid: Option<u32>,
    process_name: Option<String>,
    status: Option<String>,
    limit: Option<u16>,
    after: Option<String>,
}

fn parse_process_status(value: Option<&str>) -> Result<Option<ProcessStatus>, ApiFailure> {
    match value {
        None => Ok(None),
        Some("running") => Ok(Some(ProcessStatus::Running)),
        Some("exited") => Ok(Some(ProcessStatus::Exited)),
        Some(_) => Err(ApiFailure::invalid("status must be running or exited")),
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct ProcessSummaryResponse {
    instance_id: String,
    device_id: Option<String>,
    pid: i64,
    process_name: String,
    image_path: Option<String>,
    parent_pid: Option<i64>,
    parent_instance_id: Option<String>,
    create_time: Option<DateTime<Utc>>,
    exit_time: Option<DateTime<Utc>>,
    last_event_time: DateTime<Utc>,
    event_count: i64,
    status: &'static str,
    command_line_available: bool,
    completeness: Vec<String>,
}

fn completeness_of(raw: Option<String>) -> Vec<String> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<String>>(&raw).unwrap_or_default()
}

fn process_summary(row: &ProcessInstanceRow) -> ProcessSummaryResponse {
    let name = row
        .process_name
        .clone()
        .filter(|v| !v.is_empty())
        .or_else(|| {
            row.image_path
                .as_deref()
                .and_then(|p| p.rsplit(['\\', '/']).next())
                .map(str::to_string)
        })
        .unwrap_or_default();
    ProcessSummaryResponse {
        instance_id: row.instance_id.clone(),
        // device_id 不参与实例聚合投影；契约允许为 null，不伪造。
        device_id: None,
        pid: row.pid.unwrap_or_default(),
        process_name: name,
        image_path: row.image_path.clone().filter(|v| !v.is_empty()),
        parent_pid: row.parent_pid,
        parent_instance_id: None,
        create_time: row.create_time,
        exit_time: row.exit_time,
        last_event_time: row.last_event_time,
        event_count: row.event_count,
        status: if row.exit_time.is_some() {
            "exited"
        } else {
            "running"
        },
        command_line_available: row.command_line_available == 1,
        completeness: completeness_of(row.completeness_json.clone()),
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct ProcessPageResponse {
    items: Vec<ProcessSummaryResponse>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    limit: u16,
    next_cursor: Option<String>,
}

pub(crate) async fn process_list(
    State(state): State<AppState>,
    params: Result<Query<ProcessListParams>, QueryRejection>,
) -> Result<Json<ProcessPageResponse>, ApiFailure> {
    let Query(params) =
        params.map_err(|_| ApiFailure::invalid("invalid process query parameters"))?;
    let (start, end) = resolve_window(params.start, params.end)?;
    let limit = parse_limit(params.limit)?;
    printable(params.process_name.as_deref())?;
    let status = parse_process_status(params.status.as_deref())?;
    let after = parse_cursor(params.after.as_deref())?;
    if after.is_some_and(|(time, _)| time < start || time >= end) {
        return Err(ApiFailure::invalid(
            "cursor must fall inside the time window",
        ));
    }

    let filter = ProcessFilter {
        start,
        end,
        pid: params.pid,
        process_name: params.process_name.clone(),
        status,
        limit,
        after,
    };
    let mut rows = monitor_query(&state, |db| processes_page(db, &filter)).await?;
    let has_more = rows.len() > usize::from(limit);
    rows.truncate(usize::from(limit));
    let next_cursor = if has_more {
        rows.last().and_then(|row| {
            Uuid::parse_str(&row.instance_id)
                .ok()
                .map(|id| format_cursor(row.last_event_time, &id.to_string()))
        })
    } else {
        None
    };
    let items = rows.iter().map(process_summary).collect();
    Ok(Json(ProcessPageResponse {
        items,
        start,
        end,
        limit,
        next_cursor,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProcessDetailParams {
    start: Option<DateTime<Utc>>,
    end: Option<DateTime<Utc>>,
    /// 可选：一并返回有界子孙进程树（默认关闭，保持既有响应不变）。
    tree: Option<bool>,
    /// 可选：最大递归深度（默认 6，硬上限 16）。
    tree_depth: Option<u32>,
    /// 可选：最大返回节点数（默认 100，硬上限 500）。
    tree_limit: Option<u32>,
}

#[derive(Debug, Serialize)]
pub(crate) struct TimelineEntry {
    event_id: String,
    event_time: DateTime<Utc>,
    action: String,
    source: String,
}

fn timeline_entry(row: &ProcessTimelineRow) -> TimelineEntry {
    TimelineEntry {
        event_id: row.event_id.clone(),
        event_time: row.event_time,
        action: row.action.clone().unwrap_or_default(),
        source: row.source.clone(),
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct ProcessTreeNodeResponse {
    instance_id: String,
    parent_instance_id: Option<String>,
    pid: i64,
    process_name: String,
    image_path: Option<String>,
    create_time: DateTime<Utc>,
    exit_time: Option<DateTime<Utc>>,
    depth: u32,
}

#[derive(Debug, Serialize)]
pub(crate) struct ProcessDetailResponse {
    #[serde(flatten)]
    summary: ProcessSummaryResponse,
    timeline: Vec<TimelineEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tree: Option<Vec<ProcessTreeNodeResponse>>,
}

pub(crate) async fn process_detail(
    State(state): State<AppState>,
    id: Result<Path<Uuid>, axum::extract::rejection::PathRejection>,
    params: Result<Query<ProcessDetailParams>, QueryRejection>,
) -> Result<Json<ProcessDetailResponse>, ApiFailure> {
    let Path(instance_id) = id.map_err(|_| ApiFailure::invalid("instance_id must be a UUID"))?;
    let Query(params) =
        params.map_err(|_| ApiFailure::invalid("invalid process detail parameters"))?;
    let (start, end) = resolve_window(params.start, params.end)?;
    let include_tree = params.tree.unwrap_or(false);
    let depth = params
        .tree_depth
        .unwrap_or(6)
        .min(aegirn_storage::repositories::MAX_TREE_DEPTH);
    let limit = params
        .tree_limit
        .unwrap_or(100)
        .min(aegirn_storage::repositories::MAX_TREE_NODES as u32);
    let (row, timeline, tree) = monitor_query(&state, |db| async move {
        let row = process_instance(db, instance_id, start, end).await?;
        let timeline = process_timeline(db, instance_id, start, end).await?;
        let tree = if include_tree {
            ProcessRepository::descendants(
                db,
                aegirn_app_common::InstanceId::from_uuid(instance_id),
                depth,
                limit as usize,
            )
            .await?
        } else {
            Vec::new()
        };
        Ok((row, timeline, tree))
    })
    .await?;
    let row =
        row.ok_or_else(|| ApiFailure::new(ErrorCode::EventNotFound, "process instance not found"))?;
    Ok(Json(ProcessDetailResponse {
        summary: process_summary(&row),
        timeline: timeline.iter().map(timeline_entry).collect(),
        tree: include_tree.then(|| {
            tree.into_iter()
                .map(|node| ProcessTreeNodeResponse {
                    instance_id: node.instance_id,
                    parent_instance_id: node.parent_instance_id,
                    pid: node.pid as i64,
                    process_name: node.process_name,
                    image_path: node.image_path,
                    create_time: node.create_time,
                    exit_time: node.exit_time,
                    depth: node.depth,
                })
                .collect()
        }),
    }))
}

// ---- 2.4/2.5 网络 ----

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NetworkListParams {
    start: Option<DateTime<Utc>>,
    end: Option<DateTime<Utc>>,
    protocol: Option<String>,
    local_address: Option<String>,
    remote_address: Option<String>,
    remote_port: Option<u16>,
    pid: Option<u32>,
    limit: Option<u16>,
    after: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct NetworkEventResponse {
    event_id: String,
    event_time: DateTime<Utc>,
    process_instance_id: Option<String>,
    severity: i8,
    protocol: String,
    local_addr: String,
    local_port: u16,
    remote_addr: String,
    remote_port: u16,
    direction: String,
    state: String,
    pid: Option<u32>,
    completeness: Vec<String>,
}

fn network_row(row: &NetworkEventRow) -> NetworkEventResponse {
    NetworkEventResponse {
        event_id: row.event_id.clone(),
        event_time: row.event_time,
        process_instance_id: row.process_instance_id.clone().filter(|v| !v.is_empty()),
        severity: row.severity,
        protocol: row.protocol.clone().unwrap_or_default(),
        local_addr: row.local_addr.clone().unwrap_or_default(),
        local_port: row.local_port.unwrap_or_default().clamp(0, u16::MAX as i64) as u16,
        remote_addr: row.remote_addr.clone().unwrap_or_default(),
        remote_port: row
            .remote_port
            .unwrap_or_default()
            .clamp(0, u16::MAX as i64) as u16,
        direction: row.direction.clone().unwrap_or_default(),
        state: row.state.clone().unwrap_or_default(),
        pid: row.pid.and_then(|v| u32::try_from(v).ok()),
        completeness: completeness_of(row.completeness_json.clone()),
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct NetworkEventPageResponse {
    items: Vec<NetworkEventResponse>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    limit: u16,
    next_cursor: Option<String>,
}

pub(crate) async fn network_events(
    State(state): State<AppState>,
    params: Result<Query<NetworkListParams>, QueryRejection>,
) -> Result<Json<NetworkEventPageResponse>, ApiFailure> {
    let Query(params) =
        params.map_err(|_| ApiFailure::invalid("invalid network query parameters"))?;
    let (start, end) = resolve_window(params.start, params.end)?;
    let limit = parse_limit(params.limit)?;
    printable(params.protocol.as_deref())?;
    printable(params.local_address.as_deref())?;
    printable(params.remote_address.as_deref())?;
    if matches!(params.pid, Some(0 | u32::MAX)) {
        return Err(ApiFailure::invalid("pid must be a real process id"));
    }
    let after = parse_cursor(params.after.as_deref())?;
    if after.is_some_and(|(time, _)| time < start || time >= end) {
        return Err(ApiFailure::invalid(
            "cursor must fall inside the time window",
        ));
    }
    let filter = NetworkRowFilter {
        start,
        end,
        protocol: params.protocol.clone(),
        local_address: params.local_address.clone(),
        remote_address: params.remote_address.clone(),
        remote_port: params.remote_port,
        pid: params.pid,
        limit,
        after,
    };
    let mut rows = monitor_query(&state, |db| network_events_page(db, &filter)).await?;
    let has_more = rows.len() > usize::from(limit);
    rows.truncate(usize::from(limit));
    let next_cursor = if has_more {
        rows.last()
            .map(|row| format_cursor(row.event_time, &row.event_id))
    } else {
        None
    };
    Ok(Json(NetworkEventPageResponse {
        items: rows.iter().map(network_row).collect(),
        start,
        end,
        limit,
        next_cursor,
    }))
}

#[derive(Debug, Serialize)]
pub(crate) struct NetworkStatsResponse {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    total: i64,
    by_protocol: Vec<NamedCount>,
    top_remote_ips: Vec<NamedCount>,
    top_remote_ports: Vec<NamedCount>,
    trend: Vec<TrendBucket>,
}

pub(crate) async fn network_stats(
    State(state): State<AppState>,
    params: Result<Query<WindowParams>, QueryRejection>,
) -> Result<Json<NetworkStatsResponse>, ApiFailure> {
    let Query(params) =
        params.map_err(|_| ApiFailure::invalid("invalid network stats parameters"))?;
    let (start, end) = resolve_window(params.from, params.to)?;
    let (total, by_protocol, ips, ports, trend_rows) = monitor_query(&state, |db| async move {
        // 三个 JSON 分组无索引、各自可达数秒；并发执行把墙钟压到最慢单项。
        let (total, by_protocol, ips, ports, trend) = tokio::join!(
            network_count(db, start, end),
            network_by_protocol(db, start, end),
            network_top_ips(db, start, end),
            network_top_ports(db, start, end),
            network_trend(db, start, end),
        );
        Ok((total?, by_protocol?, ips?, ports?, trend?))
    })
    .await?;
    Ok(Json(NetworkStatsResponse {
        start,
        end,
        total,
        by_protocol: named(by_protocol),
        top_remote_ips: named(ips),
        top_remote_ports: named(ports),
        trend: trend(trend_rows),
    }))
}

// ---- 2.6/2.7 DNS ----

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DnsListParams {
    start: Option<DateTime<Utc>>,
    end: Option<DateTime<Utc>>,
    dns_query_name: Option<String>,
    dns_query_type: Option<String>,
    query_status: Option<String>,
    pid: Option<u32>,
    limit: Option<u16>,
    after: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct DnsEventResponse {
    event_id: String,
    event_time: DateTime<Utc>,
    process_instance_id: Option<String>,
    severity: i8,
    query_name: String,
    query_type: String,
    query_status: String,
    response_code: u16,
    duration_ms: u64,
    answer_ips: Vec<String>,
    has_response: bool,
    pid: Option<u32>,
    completeness: Vec<String>,
}

fn answer_ips_of(raw: Option<String>) -> Vec<String> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<String>>(&raw).unwrap_or_default()
}

fn dns_row(row: &DnsEventRow) -> DnsEventResponse {
    let answer_ips = answer_ips_of(row.answer_ips_json.clone());
    DnsEventResponse {
        event_id: row.event_id.clone(),
        event_time: row.event_time,
        process_instance_id: row.process_instance_id.clone().filter(|v| !v.is_empty()),
        severity: row.severity,
        query_name: row.query_name.clone().unwrap_or_default(),
        query_type: row.query_type.clone().unwrap_or_default(),
        query_status: row.query_status.clone().unwrap_or_default(),
        response_code: row
            .response_code
            .unwrap_or_default()
            .clamp(0, u16::MAX as i64) as u16,
        duration_ms: row.duration_ms.unwrap_or_default().max(0) as u64,
        has_response: row.has_response == 1 && !answer_ips.is_empty(),
        answer_ips,
        pid: row.pid.and_then(|v| u32::try_from(v).ok()),
        completeness: completeness_of(row.completeness_json.clone()),
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct DnsEventPageResponse {
    items: Vec<DnsEventResponse>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    limit: u16,
    next_cursor: Option<String>,
}

pub(crate) async fn dns_events(
    State(state): State<AppState>,
    params: Result<Query<DnsListParams>, QueryRejection>,
) -> Result<Json<DnsEventPageResponse>, ApiFailure> {
    let Query(params) = params.map_err(|_| ApiFailure::invalid("invalid dns query parameters"))?;
    let (start, end) = resolve_window(params.start, params.end)?;
    let limit = parse_limit(params.limit)?;
    validate_dns_name(params.dns_query_name.as_deref())?;
    printable(params.dns_query_type.as_deref())?;
    printable(params.query_status.as_deref())?;
    if matches!(params.pid, Some(0 | u32::MAX)) {
        return Err(ApiFailure::invalid("pid must be a real process id"));
    }
    let after = parse_cursor(params.after.as_deref())?;
    if after.is_some_and(|(time, _)| time < start || time >= end) {
        return Err(ApiFailure::invalid(
            "cursor must fall inside the time window",
        ));
    }
    let filter = DnsRowFilter {
        start,
        end,
        query_name: params.dns_query_name.clone(),
        query_type: params.dns_query_type.clone(),
        query_status: params.query_status.clone(),
        pid: params.pid,
        limit,
        after,
    };
    let mut rows = monitor_query(&state, |db| dns_events_page(db, &filter)).await?;
    let has_more = rows.len() > usize::from(limit);
    rows.truncate(usize::from(limit));
    let next_cursor = if has_more {
        rows.last()
            .map(|row| format_cursor(row.event_time, &row.event_id))
    } else {
        None
    };
    Ok(Json(DnsEventPageResponse {
        items: rows.iter().map(dns_row).collect(),
        start,
        end,
        limit,
        next_cursor,
    }))
}

#[derive(Debug, Serialize)]
pub(crate) struct DnsStatsResponse {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    total: i64,
    by_query_type: Vec<NamedCount>,
    by_status: Vec<NamedCount>,
    top_domains: Vec<NamedCount>,
    trend: Vec<TrendBucket>,
}

pub(crate) async fn dns_stats(
    State(state): State<AppState>,
    params: Result<Query<WindowParams>, QueryRejection>,
) -> Result<Json<DnsStatsResponse>, ApiFailure> {
    let Query(params) = params.map_err(|_| ApiFailure::invalid("invalid dns stats parameters"))?;
    let (start, end) = resolve_window(params.from, params.to)?;
    let (total, by_type, by_status, domains, trend_rows) = monitor_query(&state, |db| async move {
        let (total, by_type, by_status, domains, trend) = tokio::join!(
            dns_count(db, start, end),
            dns_by_type(db, start, end),
            dns_by_status(db, start, end),
            dns_top_domains(db, start, end),
            dns_trend(db, start, end),
        );
        Ok((total?, by_type?, by_status?, domains?, trend?))
    })
    .await?;
    Ok(Json(DnsStatsResponse {
        start,
        end,
        total,
        by_query_type: named(by_type),
        by_status: named(by_status),
        top_domains: named(domains),
        trend: trend(trend_rows),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_resolve_defaults_and_reject_overlong() {
        let (start, end) = resolve_window(None, None).expect("default window");
        assert_eq!(end - start, DEFAULT_WINDOW);
        let now = Utc::now();
        assert!(resolve_window(Some(now - TimeDelta::days(8)), Some(now)).is_err());
        assert!(resolve_window(Some(now), Some(now)).is_err());
    }

    #[test]
    fn level_mapping_matches_storage_projection() {
        assert_eq!(level_of(1), Some("low"));
        assert_eq!(level_of(2), Some("medium"));
        assert_eq!(level_of(3), Some("high"));
        assert_eq!(level_of(4), Some("critical"));
        assert_eq!(level_of(0), None);
    }

    #[test]
    fn cursor_and_limit_validation() {
        assert_eq!(parse_limit(None).unwrap(), 50);
        assert!(parse_limit(Some(0)).is_err());
        assert!(parse_cursor(Some("garbage")).is_err());
        // 游标时间必须微秒对齐（与 valid_time 口径一致）。
        let now = Utc::now()
            .with_nanosecond(Utc::now().nanosecond() / 1000 * 1000)
            .unwrap()
            .to_rfc3339();
        let id = Uuid::new_v4();
        let parsed = parse_cursor(Some(&format!("{now}|{id}"))).unwrap();
        assert!(parsed.is_some());
    }

    #[test]
    fn answer_ips_empty_means_no_response() {
        let row = DnsEventRow {
            event_id: "e".into(),
            event_time: Utc::now(),
            process_instance_id: None,
            severity: 0,
            query_name: Some("a.example.com".into()),
            query_type: Some("A".into()),
            query_status: Some("no_records".into()),
            response_code: Some(0),
            duration_ms: Some(3),
            answer_ips_json: Some("[]".into()),
            has_response: 0,
            pid: None,
            completeness_json: None,
        };
        let mapped = dns_row(&row);
        assert!(!mapped.has_response);
        assert!(mapped.answer_ips.is_empty());
        assert_eq!(mapped.query_status, "no_records");
    }

    #[test]
    fn timeouts_and_alignment_are_enforced() {
        let now = Utc::now();
        let aligned = now.with_nanosecond(now.nanosecond() / 1000 * 1000).unwrap();
        assert!(valid_time(aligned));
        let misaligned = aligned.with_nanosecond(1).unwrap();
        assert!(!valid_time(misaligned));
    }
}
