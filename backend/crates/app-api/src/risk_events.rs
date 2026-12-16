//! 阶段 4 / M5-E：风险事件查询 API（只读）。
//!
//! 风险事件就是 `event_type = 'alert'` 的标准 `UnifiedEvent`，其 payload 为
//! [`RiskEventPayload`]。列表查询的过滤条件下推到 [`RiskEventRepository`]：
//! `event_type`、时间窗、`severity`、`process_instance_id`、`payload.rule_id` 以及
//! payload 字符串叶子上的 IP / 域名匹配全部在 SQL 中完成，命中既有
//! `idx_type_time` 等索引；不再把候选行整行加载后逐条过滤。
//!
//! IP / 域名仍保留一次应用层精确校验：SQL 侧用大小写折叠 + 包含匹配做粗筛（覆盖等值、
//! 子域后缀与末尾点等旧语义的并集），反序列化后再按旧 `json_contains` 口径判定，
//! 保证结果与下推前完全一致。详见 `docs/phase4/m5h/api-storage-optimization.md`。

use axum::extract::{
    rejection::{PathRejection, QueryRejection},
    Extension, Path, Query, State,
};
use axum::Json;
use chrono::{DateTime, TimeDelta, Timelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use aegirn_event_model::{EventType, RiskEventPayload, Severity};
use aegirn_storage::repositories::{EventOrder, RiskEventFilter, RiskEventRepository, RiskEventRow};
use aegirn_storage::EventRepository;
use uuid::Uuid;

use crate::audit::{begin, finish, finish_failure, RequestId};
use crate::error::{ApiFailure, ErrorCode};
use crate::events::{event_query, valid_time};
use crate::state::AppState;

/// 未指定 from/to 时的默认回溯窗口（有界，避免全表扫描）。
const DEFAULT_WINDOW: TimeDelta = TimeDelta::hours(24);
/// 契约规定的最大时间窗。
const MAX_WINDOW: TimeDelta = TimeDelta::days(7);
/// 文本过滤条件的最大长度（防止异常输入放大查询）。
const MAX_FILTER_BYTES: usize = 256;
/// `after` keyset 的最大长度：RFC3339 时间 + `|` + UUID。
const MAX_AFTER_BYTES: usize = 160;
/// 默认分页大小（与 `/api/v1/events` 一致）。
const DEFAULT_LIMIT: u16 = 50;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RiskListParams {
    level: Option<String>,
    rule_id: Option<String>,
    process_instance_id: Option<Uuid>,
    ip: Option<String>,
    domain: Option<String>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    limit: Option<u16>,
    /// keyset：`<RFC3339 event_time>|<event_id>`，按 (event_time, event_id) 倒序。
    after: Option<String>,
}

/// 列表响应摘要：契约要求字段全部具备，另附 `event_time` 供 keyset 续页使用。
#[derive(Debug, Serialize)]
pub(crate) struct RiskEventSummary {
    event_id: String,
    event_time: DateTime<Utc>,
    rule_id: String,
    rule_version: String,
    risk_level: String,
    reason: String,
    confidence: f64,
    source_event_time: DateTime<Utc>,
    detected_at: DateTime<Utc>,
    process_instance_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct RiskEventPage {
    items: Vec<RiskEventSummary>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    limit: u16,
    next_cursor: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct RiskEventDetail {
    #[serde(flatten)]
    summary: RiskEventSummary,
    device_id: serde_json::Value,
    source: String,
    severity: i8,
    evidence: Value,
    source_event_ids: Vec<String>,
    /// 证据完整性（P3）：引用事件是否仍可查询。
    /// `null` 表示本次核对不可用（数据库错误时如实缺省，不伪造结论）。
    evidence_integrity: Option<EvidenceIntegrityResponse>,
}

/// 证据完整性响应体。
#[derive(Debug, Serialize)]
pub(crate) struct EvidenceIntegrityResponse {
    /// `complete` / `partial` / `missing` / `unknown`。
    status: &'static str,
    referenced: usize,
    found: usize,
    missing: usize,
    declared: usize,
    references_truncated: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct EvidenceResponse {
    event_id: String,
    rule_id: String,
    evidence: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TimeParam {
    pub(crate) event_time: DateTime<Utc>,
}

/// 规则元数据（与契约 §3 `RuleMeta` 的对外字段一致）。
/// 数据来自 `aegirn_detection::default_rules()` 中每条规则的 `meta()`，只读映射。
#[derive(Debug, Serialize)]
pub(crate) struct RuleMetaResponse {
    id: String,
    name: String,
    version: String,
    risk_level: &'static str,
    enabled: bool,
    event_types: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
pub(crate) struct RulesResponse {
    pub(crate) source: &'static str,
    pub(crate) rules: Vec<RuleMetaResponse>,
}

/// SQL 粗筛之后的精确校验维度。
///
/// `rule_id` / `severity` / 时间窗 / 进程实例已完全下推，不需要应用层再判断。
#[derive(Debug, Clone, Copy)]
struct RefineFilters<'a> {
    ip: Option<&'a str>,
    domain: Option<&'a str>,
}

impl<'a> From<&'a RiskListParams> for RefineFilters<'a> {
    fn from(params: &'a RiskListParams) -> Self {
        Self {
            ip: params.ip.as_deref(),
            domain: params.domain.as_deref(),
        }
    }
}

fn parse_level(text: &str) -> Option<Severity> {
    match text {
        "low" => Some(Severity::Low),
        "medium" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        "critical" => Some(Severity::Critical),
        _ => None,
    }
}

fn validate_text(value: Option<&str>, label: &'static str) -> Result<(), ApiFailure> {
    if let Some(value) = value {
        if value.trim().is_empty()
            || value.len() > MAX_FILTER_BYTES
            || value.bytes().any(|byte| byte < 0x21 || byte > 0x7e)
        {
            return Err(ApiFailure::invalid(label));
        }
    }
    Ok(())
}

/// 域名校验：不允许空 label（如 `a..b`）、前导点或 `%`/`\` 等通配符字符。
/// 与 storage `NetworkEventFilter::validate` 的 DNS 口径保持一致。
fn validate_domain(value: Option<&str>) -> Result<(), ApiFailure> {
    let error = || ApiFailure::invalid("domain must be a printable name without empty labels");
    if let Some(value) = value {
        validate_text(Some(value), "domain must be a printable name")?;
        let name = value.strip_suffix('.').unwrap_or(value);
        if name.trim().is_empty()
            || name.starts_with('.')
            || name.split('.').any(str::is_empty)
            || value.bytes().any(|byte| byte == b'%' || byte == b'\\')
        {
            return Err(error());
        }
    }
    Ok(())
}

fn parse_after(value: &str) -> Result<(DateTime<Utc>, Uuid), ApiFailure> {
    let error = || ApiFailure::invalid("after must be '<RFC3339 event_time>|<uuid>'");
    if value.len() > MAX_AFTER_BYTES {
        return Err(error());
    }
    let mut fields = value.split('|');
    let time: DateTime<Utc> = fields
        .next()
        .and_then(|value| value.parse().ok())
        .filter(|time| valid_time(*time))
        .ok_or_else(error)?;
    let id = fields
        .next()
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or_else(error)?;
    if fields.next().is_some() {
        return Err(error());
    }
    Ok((time, id))
}

fn format_after(time: DateTime<Utc>, id: &str) -> String {
    format!("{}|{}", time.to_rfc3339(), id)
}

/// 纯函数：构造下推到 `RiskEventRepository` 的过滤器。参数校验全部在此完成。
fn build_filter(
    params: &RiskListParams,
    now: DateTime<Utc>,
) -> Result<RiskEventFilter, ApiFailure> {
    let now = now
        .with_nanosecond(now.nanosecond() / 1000 * 1000)
        .unwrap_or(now);
    let end = params.to.unwrap_or(now);
    let start = match params.from {
        Some(start) => start,
        None => end
            .checked_sub_signed(DEFAULT_WINDOW)
            .ok_or_else(|| ApiFailure::invalid("invalid time window"))?,
    };
    if !valid_time(start) || !valid_time(end) || start >= end || end - start > MAX_WINDOW {
        return Err(ApiFailure::invalid(
            "time window must be increasing, microsecond-aligned, and at most seven days",
        ));
    }
    let severity = match params.level.as_deref() {
        None => None,
        Some(text) => Some(
            parse_level(text)
                .ok_or_else(|| ApiFailure::invalid("level must be low/medium/high/critical"))?,
        ),
    };
    let limit = params.limit.unwrap_or(DEFAULT_LIMIT);
    if !(1..=100).contains(&limit) {
        return Err(ApiFailure::invalid("limit must be between 1 and 100"));
    }
    validate_text(
        params.rule_id.as_deref(),
        "rule_id must be a printable identifier",
    )?;
    validate_text(params.ip.as_deref(), "ip must be a printable address")?;
    validate_domain(params.domain.as_deref())?;
    let after = params.after.as_deref().map(parse_after).transpose()?;
    if after.is_some_and(|(time, _)| time < start || time >= end) {
        return Err(ApiFailure::invalid(
            "after must fall inside the requested time window",
        ));
    }
    Ok(RiskEventFilter {
        start,
        end,
        // 风险事件固定 event_type='alert'，该条件走 idx_type_time，绝不扫描其他事件类型。
        rule_id: params.rule_id.clone(),
        severity,
        process_instance_id: params.process_instance_id,
        ip: params.ip.clone(),
        domain: params.domain.clone(),
        order: EventOrder::Desc,
        limit,
        after,
    })
}

/// 在 payload（含 evidence）的所有字符串叶子上做 IP 等值 / 域名等值或子域后缀匹配。
/// 域名比较忽略大小写与末尾点，与 `NetworkEventFilter` 的 DNS 口径一致。
fn json_contains(value: &Value, needle: &str, domain: bool) -> bool {
    let needle = needle.trim_end_matches('.');
    let lowered = needle.to_ascii_lowercase();
    let suffix = format!(".{lowered}");
    match value {
        Value::String(text) => {
            let text = text.trim_end_matches('.');
            if domain {
                text.eq_ignore_ascii_case(needle) || text.to_ascii_lowercase().ends_with(&suffix)
            } else {
                text.eq_ignore_ascii_case(needle)
            }
        }
        Value::Array(items) => items.iter().any(|item| json_contains(item, needle, domain)),
        Value::Object(fields) => fields
            .values()
            .any(|item| json_contains(item, needle, domain)),
        _ => false,
    }
}

/// SQL 粗筛后的精确判定：在 payload（含 evidence）所有字符串叶子上做 IP 等值 /
/// 域名等值或子域后缀匹配。域名比较忽略大小写与末尾点，与 `NetworkEventFilter` 的
/// DNS 口径一致。未指定 ip/domain 时直接通过。
fn refine_ip_domain(payload: &RiskEventPayload, filters: &RefineFilters<'_>) -> bool {
    if filters.ip.is_none() && filters.domain.is_none() {
        return true;
    }
    let full = serde_json::to_value(payload).unwrap_or(Value::Null);
    if let Some(ip) = filters.ip {
        if !json_contains(&full, ip, false) {
            return false;
        }
    }
    if let Some(domain) = filters.domain {
        if !json_contains(&full, domain, true) {
            return false;
        }
    }
    true
}

fn to_summary(
    event_id: &str,
    event_time: DateTime<Utc>,
    process_instance_id: Option<Uuid>,
    payload: &RiskEventPayload,
) -> RiskEventSummary {
    RiskEventSummary {
        event_id: event_id.to_string(),
        event_time,
        rule_id: payload.rule_id.clone(),
        rule_version: payload.rule_version.clone(),
        risk_level: payload.risk_level.clone(),
        reason: payload.reason.clone(),
        confidence: payload.confidence,
        source_event_time: payload.source_event_time,
        detected_at: payload.detected_at,
        process_instance_id: process_instance_id.map(|id| id.to_string()),
    }
}

/// 从下推查询返回的行构造摘要。
fn risk_row_summary(row: &RiskEventRow, payload: &RiskEventPayload) -> RiskEventSummary {
    to_summary(
        &row.event_id,
        row.event_time,
        row.process_instance_id.uuid(),
        payload,
    )
}

async fn load_risk_event(
    state: &AppState,
    event_id: Uuid,
    event_time: DateTime<Utc>,
) -> Result<(aegirn_storage::repositories::EventDetailRow, RiskEventPayload), ApiFailure> {
    let row = event_query(state, |db| {
        EventRepository::detail(db, event_id, event_time)
    })
    .await?
    .ok_or_else(|| ApiFailure::new(ErrorCode::EventNotFound, "risk event not found"))?;
    if row.event.event_type != EventType::Alert.as_str() {
        return Err(ApiFailure::new(
            ErrorCode::EventNotFound,
            "risk event not found",
        ));
    }
    let payload: RiskEventPayload = row
        .payload
        .as_ref()
        .and_then(|payload| serde_json::from_value(payload.0.clone()).ok())
        .ok_or_else(|| {
            ApiFailure::new(ErrorCode::EventNotFound, "risk event payload unavailable")
        })?;
    Ok((row, payload))
}

pub(crate) async fn list(
    State(state): State<AppState>,
    params: Result<Query<RiskListParams>, QueryRejection>,
) -> Result<Json<RiskEventPage>, ApiFailure> {
    let Query(params) =
        params.map_err(|_| ApiFailure::invalid("invalid risk event query parameters"))?;
    let filter = build_filter(&params, Utc::now())?;
    let limit = filter.limit;
    let start = filter.start;
    let end = filter.end;
    let refine = RefineFilters::from(&params);

    let page = event_query(&state, |db| async move {
        // 过滤全部在 SQL 完成；page() 返回 limit+1 行用于判断是否还有下一页。
        let rows = RiskEventRepository::page(db, &filter).await?;
        let mut summaries = Vec::new();
        let mut last_raw: Option<(DateTime<Utc>, String)> = None;
        for row in &rows {
            last_raw = Some((row.event_time, row.event_id.clone()));
            let Some(payload) = row
                .payload_json()
                .and_then(|value| serde_json::from_value::<RiskEventPayload>(value.clone()).ok())
            else {
                // 旧版 alert payload 不是 RiskEventPayload，或载荷超过传输上限：
                // 不暴露为风险事件（与详情端点一致）。
                continue;
            };
            // SQL 已按 rule_id / severity / 时间窗 / 进程实例收窄；ip/domain 的粗筛
            // 再在此做精确判定，保证与下推前的 json_contains 结果一致。
            if refine_ip_domain(&payload, &refine) {
                summaries.push(risk_row_summary(row, &payload));
            }
        }
        let has_more = rows.len() > usize::from(limit);
        summaries.truncate(usize::from(limit));
        let next_cursor = if has_more {
            summaries
                .last()
                .map(|item| format_after(item.event_time, &item.event_id))
                .or_else(|| last_raw.map(|(time, id)| format_after(time, &id)))
        } else {
            None
        };
        Ok(RiskEventPage {
            items: summaries,
            start,
            end,
            limit,
            next_cursor,
        })
    })
    .await?;
    Ok(Json(page))
}

pub(crate) async fn detail(
    State(state): State<AppState>,
    id: Result<Path<Uuid>, PathRejection>,
    params: Result<Query<TimeParam>, QueryRejection>,
) -> Result<Json<RiskEventDetail>, ApiFailure> {
    let Path(event_id) = id.map_err(|_| ApiFailure::invalid("event_id must be a UUID"))?;
    let Query(params) = params.map_err(|_| ApiFailure::invalid("event_time is required"))?;
    if !valid_time(params.event_time) {
        return Err(ApiFailure::invalid(
            "event_time must be microsecond-aligned",
        ));
    }
    let (row, payload) = load_risk_event(&state, event_id, params.event_time).await?;
    // P3：证据完整性在读取时实时核对 —— 写入时的结论会随后续清理/丢弃而过期。
    // 核对失败不影响详情返回，但必须如实置空而不是默认「完整」。
    let evidence_integrity = match state.database.as_ref() {
        Some(db) => {
            let payload_value = serde_json::to_value(&payload).unwrap_or(Value::Null);
            match aegirn_storage::check_alerts(db, &[(event_id.to_string(), payload_value)]).await {
                Ok(mut verdicts) => verdicts.pop().map(|verdict| EvidenceIntegrityResponse {
                    status: evidence_status_text(verdict.status),
                    referenced: verdict.referenced,
                    found: verdict.found,
                    missing: verdict.missing,
                    declared: verdict.declared,
                    references_truncated: verdict.references_truncated,
                }),
                Err(error) => {
                    tracing::warn!(%error, "evidence integrity check failed");
                    None
                }
            }
        }
        None => None,
    };
    Ok(Json(RiskEventDetail {
        summary: to_summary(
            &row.event.event_id,
            row.event.event_time,
            row.event.process_instance_id.uuid(),
            &payload,
        ),
        device_id: serde_json::to_value(&row.event.device_id).unwrap_or(Value::Null),
        source: row.event.source,
        severity: row.event.severity,
        evidence: payload.evidence,
        source_event_ids: payload.source_event_ids,
        evidence_integrity,
    }))
}

/// 证据状态文本（与 `aegirn_storage::EvidenceStatus` 的序列化口径一致）。
fn evidence_status_text(status: aegirn_storage::EvidenceStatus) -> &'static str {
    match status {
        aegirn_storage::EvidenceStatus::Complete => "complete",
        aegirn_storage::EvidenceStatus::Partial => "partial",
        aegirn_storage::EvidenceStatus::Missing => "missing",
        aegirn_storage::EvidenceStatus::Unknown => "unknown",
    }
}

pub(crate) async fn evidence(
    State(state): State<AppState>,
    id: Result<Path<Uuid>, PathRejection>,
    params: Result<Query<TimeParam>, QueryRejection>,
) -> Result<Json<EvidenceResponse>, ApiFailure> {
    let Path(event_id) = id.map_err(|_| ApiFailure::invalid("event_id must be a UUID"))?;
    let Query(params) = params.map_err(|_| ApiFailure::invalid("event_time is required"))?;
    if !valid_time(params.event_time) {
        return Err(ApiFailure::invalid(
            "event_time must be microsecond-aligned",
        ));
    }
    let (_, payload) = load_risk_event(&state, event_id, params.event_time).await?;
    Ok(Json(EvidenceResponse {
        event_id: event_id.to_string(),
        rule_id: payload.rule_id,
        evidence: payload.evidence,
    }))
}

#[derive(Debug, Serialize)]
pub(crate) struct DeleteAlertResponse {
    alert_id: String,
    deleted: bool,
    already_deleted: bool,
    evidence_refs_removed: u64,
}

/// DELETE /api/v1/risk-events/{event_id}
///
/// 手动删除一条告警：单事务写墓碑、清理调用方/证据引用并重算引用计数；
/// 重复删除幂等返回 `deleted=false, already_deleted=true`；删除后重放被墓碑拒绝。
pub(crate) async fn delete_alert(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Path(event_id): Path<String>,
) -> Result<Json<DeleteAlertResponse>, ApiFailure> {
    let alert_id = Uuid::parse_str(event_id.trim())
        .map_err(|_| ApiFailure::invalid("event_id must be a UUID"))?
        .to_string();
    let db = state
        .database
        .as_ref()
        .ok_or_else(|| ApiFailure::new(ErrorCode::Database, "database unavailable"))?;
    begin(&state, &request_id.0, "alert.delete", &alert_id).await?;
    match aegirn_storage::delete_alert(db, &alert_id).await {
        Ok(outcome) => {
            let result = if outcome.deleted { "deleted" } else { "already_deleted" };
            if let Err(error) = finish(&state, &request_id.0, "alert.delete", &alert_id, result).await {
                finish_failure(&state, &request_id.0, "alert.delete", &alert_id, "audit_failed").await;
                return Err(error);
            }
            Ok(Json(DeleteAlertResponse {
                alert_id: outcome.alert_id,
                deleted: outcome.deleted,
                already_deleted: outcome.already_deleted,
                evidence_refs_removed: outcome.evidence_refs_removed,
            }))
        }
        Err(error) => {
            finish_failure(&state, &request_id.0, "alert.delete", &alert_id, "failed").await;
            tracing::error!(code = error.code(), alert_id = %alert_id, "manual alert delete failed");
            Err(ApiFailure::new(ErrorCode::Database, "alert delete failed"))
        }
    }
}

pub(crate) async fn rules() -> Json<RulesResponse> {
    let rules = aegirn_detection::default_rules()
        .into_iter()
        .map(|rule| {
            let meta = rule.meta();
            RuleMetaResponse {
                id: meta.id.clone(),
                name: meta.name.clone(),
                version: meta.version.clone(),
                risk_level: meta.risk_level.as_str(),
                enabled: meta.enabled,
                event_types: meta.event_types.iter().map(|kind| kind.as_str()).collect(),
            }
        })
        .collect();
    Json(RulesResponse {
        source: "aegirn-detection::default_rules",
        rules,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn params(query: &str) -> RiskListParams {
        // RFC3339 中的 `+` 会被 form_urlencoded 当成空格，测试侧先做百分号编码。
        let encoded = query.replace('+', "%2B").replace('|', "%7C");
        let uri: axum::http::Uri = format!("http://localhost/api/v1/risk-events?{encoded}")
            .parse()
            .unwrap();
        let Query(params) = Query::<RiskListParams>::try_from_uri(&uri).expect("valid test query");
        params
    }

    fn payload() -> RiskEventPayload {
        RiskEventPayload {
            rule_id: "dns.abnormal_query.v1".to_string(),
            rule_version: "1.0.0".to_string(),
            risk_level: "medium".to_string(),
            reason: "异常 DNS 查询".to_string(),
            confidence: 0.8,
            evidence: json!({
                "target_ips": ["203.0.113.9"],
                "domains": ["a.example.com", "b.example.com"]
            }),
            source_event_ids: vec![Uuid::new_v4().to_string()],
            detected_at: Utc::now(),
            source_event_time: Utc::now(),
        }
    }

    /// 超时限制说明：纯内存断言，无 I/O，单项远小于 15 秒。
    #[test]
    fn level_only_accepts_contract_values() {
        assert_eq!(parse_level("low"), Some(Severity::Low));
        assert_eq!(parse_level("medium"), Some(Severity::Medium));
        assert_eq!(parse_level("high"), Some(Severity::High));
        assert_eq!(parse_level("critical"), Some(Severity::Critical));
        for invalid in ["info", "LOW", "5", "severe", ""] {
            assert_eq!(parse_level(invalid), None, "{invalid}");
        }
    }

    /// 超时限制说明：纯内存断言，无 I/O，单项远小于 15 秒。
    #[test]
    fn filter_is_bounded_aligned_and_pushes_alert_dimensions() {
        let now = Utc::now();
        let now = now.with_nanosecond(now.nanosecond() / 1000 * 1000).unwrap();
        let filter = match build_filter(&params("level=high&limit=10"), now) {
            Ok(filter) => filter,
            Err(_) => panic!("valid parameters must build a filter"),
        };
        assert_eq!(filter.severity, Some(Severity::High));
        assert_eq!(filter.limit, 10);
        assert!(matches!(filter.order, EventOrder::Desc));
        assert_eq!(filter.end - filter.start, DEFAULT_WINDOW);

        let long = format!(
            "from={}&to={}",
            (now - TimeDelta::days(8)).to_rfc3339(),
            now.to_rfc3339()
        );
        assert!(build_filter(&params(&long), now).is_err());
        for query in [
            "level=info",
            "level=HIGH",
            "limit=0",
            "limit=101",
            "rule_id=%20",
            "ip=bad%20addr",
            "domain=a..b",
            // 未知字段由 serde(deny_unknown_fields) 在 Query 层拒绝，见集成测试。
            "from=2026-12-10T00:00:00Z&to=2026-12-01T00:00:00Z",
            "from=2026-12-01T00:00:00.0000001Z&to=2026-12-02T00:00:00Z",
        ] {
            assert!(build_filter(&params(query), now).is_err(), "{query}");
        }
    }

    /// 超时限制说明：纯内存断言，无 I/O，单项远小于 15 秒。
    #[test]
    fn filter_maps_rule_process_and_payload_dimensions() {
        let now = Utc::now();
        let now = now.with_nanosecond(now.nanosecond() / 1000 * 1000).unwrap();
        let id = Uuid::new_v4();
        let query = format!(
            "rule_id=dns.abnormal_query.v1&process_instance_id={id}&ip=203.0.113.9&domain=EXAMPLE.com"
        );
        let filter = match build_filter(&params(&query), now) {
            Ok(filter) => filter,
            Err(_) => panic!("valid parameters must build a filter"),
        };
        assert_eq!(filter.rule_id.as_deref(), Some("dns.abnormal_query.v1"));
        assert_eq!(filter.process_instance_id, Some(id));
        assert_eq!(filter.ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(filter.domain.as_deref(), Some("EXAMPLE.com"));
    }

    /// 超时限制说明：纯内存断言，无 I/O，单项远小于 15 秒。
    #[test]
    fn after_is_a_bounded_keyset_inside_the_window() {
        let now = Utc::now();
        let now = now.with_nanosecond(now.nanosecond() / 1000 * 1000).unwrap();
        let end = now;
        let start = now - TimeDelta::hours(1);
        let id = Uuid::new_v4();
        let good = format_after(start + TimeDelta::minutes(1), &id.to_string());
        let parsed = match parse_after(&good) {
            Ok(parsed) => parsed,
            Err(_) => panic!("valid after cursor must parse"),
        };
        assert_eq!(parsed.1, id);

        for bad in [
            "garbage",
            "2026-12-01T00:00:00Z",
            "2026-12-01T00:00:00Z|not-a-uuid",
            &format!("{}|{}|extra", end.to_rfc3339(), id),
        ] {
            assert!(parse_after(bad).is_err(), "{bad}");
        }
        let outside = format!(
            "after={}",
            format_after(start - TimeDelta::minutes(1), &id.to_string())
        );
        let query = format!(
            "from={}&to={}&{}",
            start.to_rfc3339(),
            end.to_rfc3339(),
            outside
        );
        assert!(build_filter(&params(&query), now).is_err());
    }

    /// 超时限制说明：纯内存断言，无 I/O，单项远小于 15 秒。
    #[test]
    fn json_filters_match_evidence_ip_and_domain() {
        let value = json!({"evidence": payload().evidence, "rule_id": "dns.abnormal_query.v1"});
        assert!(json_contains(&value, "203.0.113.9", false));
        assert!(json_contains(&value, "203.0.113.10", false) == false);
        assert!(json_contains(&value, "EXAMPLE.com", true));
        // 子域后缀匹配：域名 `a.example.com` 命中 `x.a.example.com` 形态的值。
        let nested = json!({"domains": ["x.a.example.com"]});
        assert!(json_contains(&nested, "a.example.com", true));
        assert!(json_contains(&value, "example.org", true) == false);
    }

    /// 超时限制说明：纯内存断言，无 I/O，单项远小于 15 秒。
    #[test]
    fn refine_checks_ip_and_domain_after_sql_pushdown() {
        let payload = payload();
        let all = RefineFilters {
            ip: Some("203.0.113.9"),
            domain: Some("a.example.com"),
        };
        assert!(refine_ip_domain(&payload, &all));
        // 未指定 ip/domain 时不再做任何应用层过滤（rule_id / severity 已完全下推）。
        assert!(refine_ip_domain(
            &payload,
            &RefineFilters {
                ip: None,
                domain: None
            }
        ));
        let wrong_ip = RefineFilters {
            ip: Some("203.0.113.8"),
            ..all
        };
        assert!(!refine_ip_domain(&payload, &wrong_ip));
        let wrong_domain = RefineFilters {
            domain: Some("example.org"),
            ..all
        };
        assert!(!refine_ip_domain(&payload, &wrong_domain));
        // SQL 侧 `%.example.com%` 粗筛会命中 `x.a.example.com`；精确判定同样应命中。
        let nested = RiskEventPayload {
            evidence: json!({"sample_domains": ["x.a.example.com"]}),
            ..payload.clone()
        };
        assert!(refine_ip_domain(
            &nested,
            &RefineFilters {
                ip: None,
                domain: Some("A.EXAMPLE.COM.")
            }
        ));
    }

    /// 超时限制说明：纯内存映射 aegirn-detection 规则元数据，无 I/O，单项远小于 15 秒。
    #[test]
    fn rules_reflect_detection_metadata() {
        let source = aegirn_detection::default_rules();
        assert!(!source.is_empty(), "detection must expose default rules");
        let mut ids = std::collections::BTreeSet::new();
        for rule in source {
            let meta = rule.meta();
            assert!(!meta.id.is_empty());
            assert!(!meta.name.is_empty());
            assert!(!meta.version.is_empty());
            assert!(ids.insert(meta.id.clone()), "rule ids must be unique");
            assert!(parse_level(meta.risk_level.as_str()).is_some());
        }
    }
}
