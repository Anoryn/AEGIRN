//! 阶段 4 / M6-E 统一关联调查 API（只读）。
//!
//! 端点族 `/api/v1/correlation/*`，统一认证 + RBAC（`ReadCorrelation`）+ 访问审计，
//! 与既有监控端点共享同一并发闸门与查询截止时间。
//!
//! 设计约束（见 `docs/phase4/m6/api-contracts.md`）：
//! 1. **证据等级由 `aegirn-correlation` 推导**，本层不参与判定，也不得提升等级。
//! 2. 每条关联都携带 `evidence_level` 与 `evidence_basis`，弱关联必须可被前端识别。
//! 3. 缺失数据以 `gaps` 显式返回，绝不返回占位值或"疑似恶意"结论。
//! 4. 所有查询经 Storage API；本层不持有 SQLx。

use std::collections::BTreeMap;

use axum::extract::{rejection::QueryRejection, Path, Query, State};
use axum::Json;
use chrono::{DateTime, TimeDelta, Timelike, Utc};
use serde::{Deserialize, Serialize};
use aegirn_app_common::AEGIRNResult;
use aegirn_correlation::{
    attribute_by_pid, link_dns_to_connection, resolve_children, resolve_parent, Attribution,
    ChildrenResolution, CorrelationKind, CorrelationReason, DnsConnectionInput, EvidenceLevel,
    InstanceCompleteness, InstanceFacts, ParentResolution, WindowPolicy,
};
use aegirn_storage::repositories::{
    alerts_referencing, correlation_timeline, dns_events_for_correlation, domain_timeline,
    event_facts, instance_event_ids, instance_timeline, instances_with_parent_pid,
    instances_with_pid, ip_timeline, network_events_for_correlation, process_facts,
    process_facts_many, CorrDnsFilter, CorrNetworkFilter, CorrPage, DnsEventRow, NetworkEventRow,
    ProcessFactsRow, TimelineRow, CORRELATION_TIMELINE_TYPES,
};
use uuid::Uuid;

use crate::error::{ApiFailure, ErrorCode};
use crate::events::{event_query_with_deadline, valid_time};
use crate::state::AppState;

const DEFAULT_WINDOW: TimeDelta = TimeDelta::hours(24);
const MAX_WINDOW: TimeDelta = TimeDelta::days(7);
const DEFAULT_LIMIT: u16 = 50;
const MAX_LIMIT: u16 = 100;
const MAX_FILTER_BYTES: usize = 256;
/// 关联面板聚合时单个集合的最大抓取量（分页仍以 `limit` 为准）。
const LINK_SAMPLE_LIMIT: u16 = 100;

fn policy() -> WindowPolicy {
    WindowPolicy::DEFAULT
}

fn correlation_deadline(state: &AppState) -> std::time::Duration {
    state
        .request_timeout
        .saturating_sub(std::time::Duration::from_millis(500))
        .max(std::time::Duration::from_secs(3))
}

async fn correlate<'a, T, F>(
    state: &'a AppState,
    query: impl FnOnce(&'a aegirn_storage::Database) -> F,
) -> Result<T, ApiFailure>
where
    F: std::future::Future<Output = AEGIRNResult<T>>,
{
    event_query_with_deadline(state, correlation_deadline(state), query).await
}

// ---------------------------------------------------------------------------
// 参数
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WindowParams {
    start: Option<DateTime<Utc>>,
    end: Option<DateTime<Utc>>,
    device_id: Option<Uuid>,
    limit: Option<u16>,
    after: Option<String>,
}

pub(crate) struct ResolvedQuery {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    device_id: Option<Uuid>,
    page: CorrPage,
}

fn resolve_window(
    start: Option<DateTime<Utc>>,
    end: Option<DateTime<Utc>>,
) -> Result<(DateTime<Utc>, DateTime<Utc>), ApiFailure> {
    let now = Utc::now();
    let now = now
        .with_nanosecond(now.nanosecond() / 1000 * 1000)
        .unwrap_or(now);
    let end = end.unwrap_or(now);
    let start = start.unwrap_or_else(|| end - DEFAULT_WINDOW);
    if !valid_time(start) || !valid_time(end) || start >= end || end - start > MAX_WINDOW {
        return Err(ApiFailure::invalid(
            "time window must be increasing, microsecond-aligned, and at most seven days",
        ));
    }
    Ok((start, end))
}

fn parse_page(limit: Option<u16>, after: Option<&str>) -> Result<CorrPage, ApiFailure> {
    let limit = limit.unwrap_or(DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(ApiFailure::invalid("limit must be between 1 and 100"));
    }
    let after = match after {
        None => None,
        Some(value) => {
            if value.len() > 160 {
                return Err(ApiFailure::invalid(
                    "after must be '<RFC3339 event_time>|<uuid>'",
                ));
            }
            let mut parts = value.split('|');
            let time: DateTime<Utc> = parts
                .next()
                .and_then(|v| v.parse().ok())
                .filter(|t| valid_time(*t))
                .ok_or_else(|| {
                    ApiFailure::invalid("after must be '<RFC3339 event_time>|<uuid>'")
                })?;
            let id = parts
                .next()
                .and_then(|v| Uuid::parse_str(v).ok())
                .ok_or_else(|| {
                    ApiFailure::invalid("after must be '<RFC3339 event_time>|<uuid>'")
                })?;
            if parts.next().is_some() {
                return Err(ApiFailure::invalid(
                    "after must be '<RFC3339 event_time>|<uuid>'",
                ));
            }
            Some((time, id))
        }
    };
    Ok(CorrPage { limit, after })
}

/// 解析 `types` 过滤（仅 `entity=correlation` 支持）。
///
/// 逗号分隔、严格按白名单校验：空串、任一项为空、重复项、未知类型、超过五种
/// 全部返回 400。返回 `None` 表示未给出，仓储层据此覆盖全部五种类型。
fn parse_timeline_types(raw: Option<&str>) -> Result<Option<Vec<String>>, ApiFailure> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.len() > 64 {
        return Err(ApiFailure::invalid("types is too long"));
    }
    let mut types: Vec<String> = Vec::new();
    for item in raw.split(',') {
        let candidate = item.trim();
        if candidate.is_empty() {
            return Err(ApiFailure::invalid("types must not contain empty values"));
        }
        if !CORRELATION_TIMELINE_TYPES.contains(&candidate) {
            return Err(ApiFailure::invalid(
                "types must be one of process, file, network, dns, alert",
            ));
        }
        if types.iter().any(|known| known == candidate) {
            return Err(ApiFailure::invalid("types must not repeat"));
        }
        types.push(candidate.to_string());
    }
    if types.is_empty() {
        return Err(ApiFailure::invalid("types must not be empty"));
    }
    Ok(Some(types))
}

/// 解析谱系实体标识：必须是合法 UUID，空白或畸形值一律 400。
fn parse_entity_uuid(raw: &str, entity: &'static str) -> Result<Uuid, ApiFailure> {
    Uuid::parse_str(raw).map_err(|_| {
        ApiFailure::invalid(match entity {
            "correlation" => "entity_id must be a UUID for entity=correlation",
            _ => "entity_id must be a UUID",
        })
    })
}

impl ResolvedQuery {
    fn from_params(params: &WindowParams) -> Result<Self, ApiFailure> {
        let (start, end) = resolve_window(params.start, params.end)?;
        let page = parse_page(params.limit, params.after.as_deref())?;
        if let Some((time, _)) = page.after {
            if time < start || time >= end {
                return Err(ApiFailure::invalid(
                    "after must fall inside the time window",
                ));
            }
        }
        Ok(Self {
            start,
            end,
            device_id: params.device_id,
            page,
        })
    }
}

// ---------------------------------------------------------------------------
// DTO
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub(crate) struct WindowDto {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub(crate) struct EntityDto {
    #[serde(rename = "type")]
    kind: &'static str,
    id: String,
    label: Option<String>,
}

#[derive(Debug, Serialize, Clone)]
pub(crate) struct GapDto {
    code: &'static str,
    message: &'static str,
}

#[derive(Debug, Serialize, Clone)]
pub(crate) struct EvidenceDto {
    level: &'static str,
    basis: Vec<&'static str>,
    summary: String,
    algorithm_version: String,
    /// 该关联是否可作为确定事实展示。
    conclusive: bool,
    /// 是否为推测性关联（前端必须显式标注）。
    speculative: bool,
}

impl EvidenceDto {
    fn from_reason(reason: &CorrelationReason) -> Self {
        let level = reason.level();
        Self {
            level: level.as_str(),
            basis: reason.basis_ids(),
            summary: reason.summary().to_string(),
            algorithm_version: reason.algorithm().to_string(),
            conclusive: level.is_conclusive(),
            speculative: level.is_speculative(),
        }
    }

    fn unconfirmed(kind: CorrelationKind, message: &str) -> Self {
        Self::from_reason(&CorrelationReason::unconfirmed(kind, message))
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct TimelineEntryDto {
    event_id: String,
    event_time: DateTime<Utc>,
    event_type: String,
    severity: i8,
    source: String,
    process_instance_id: Option<String>,
    /// 进程谱系标识：同一谱系的进程/文件/网络/DNS 事件共享，可从任意维度回溯整条链。
    correlation_id: Option<String>,
    related_entity: Option<String>,
    evidence: EvidenceDto,
}

#[derive(Debug, Serialize)]
pub(crate) struct TimelinePageDto {
    items: Vec<TimelineEntryDto>,
    limit: u16,
    next_cursor: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct LinkDto {
    relation: &'static str,
    target_type: &'static str,
    target_id: String,
    label: Option<String>,
    evidence: EvidenceDto,
    occurrence_count: i64,
    first_seen: Option<DateTime<Utc>>,
    last_seen: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ProcessDto {
    instance_id: String,
    pid: Option<u32>,
    process_name: Option<String>,
    image_path: Option<String>,
    create_time: Option<DateTime<Utc>>,
    exit_time: Option<DateTime<Utc>>,
    last_observed: DateTime<Utc>,
    /// `exited` = 观测到退出事件；`unclosed` = 未观测到退出（**不代表仍在运行**）。
    status: &'static str,
    completeness: &'static str,
    event_count: i64,
    process_event_count: i64,
}

#[derive(Debug, Serialize)]
pub(crate) struct LineageDto {
    state: &'static str,
    evidence: EvidenceDto,
    candidates: Vec<ProcessRefDto>,
}

#[derive(Debug, Serialize, Clone)]
pub(crate) struct ProcessRefDto {
    instance_id: String,
    pid: Option<u32>,
    process_name: Option<String>,
    create_time: Option<DateTime<Utc>>,
    exit_time: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ProcessBundleDto {
    entity: EntityDto,
    device_id: Option<String>,
    window: WindowDto,
    process: ProcessDto,
    parent: LineageDto,
    children: LineageDto,
    links: Vec<LinkDto>,
    timeline: TimelinePageDto,
    gaps: Vec<GapDto>,
    generated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub(crate) struct IpBundleDto {
    entity: EntityDto,
    device_id: Option<String>,
    window: WindowDto,
    summary: IpSummaryDto,
    processes: Vec<ProcessRefDto>,
    dns_evidence: Vec<LinkDto>,
    timeline: TimelinePageDto,
    gaps: Vec<GapDto>,
    generated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub(crate) struct IpSummaryDto {
    network_event_count: i64,
    dns_query_count: i64,
    distinct_process_instances: i64,
    protocols: Vec<CountDto>,
    remote_ports: Vec<CountDto>,
}

#[derive(Debug, Serialize)]
pub(crate) struct CountDto {
    name: String,
    count: i64,
}

#[derive(Debug, Serialize)]
pub(crate) struct DomainBundleDto {
    entity: EntityDto,
    device_id: Option<String>,
    window: WindowDto,
    summary: DomainSummaryDto,
    processes: Vec<ProcessRefDto>,
    ips: Vec<LinkDto>,
    timeline: TimelinePageDto,
    gaps: Vec<GapDto>,
    generated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub(crate) struct DomainSummaryDto {
    dns_query_count: i64,
    status_breakdown: BTreeMap<String, i64>,
    answer_ips: Vec<String>,
    queries_with_response: i64,
}

#[derive(Debug, Serialize)]
pub(crate) struct AlertBundleDto {
    entity: EntityDto,
    device_id: Option<String>,
    window: WindowDto,
    alert: AlertDto,
    processes: Vec<ProcessRefDto>,
    referenced_events: Vec<TimelineEntryDto>,
    timeline: TimelinePageDto,
    gaps: Vec<GapDto>,
    generated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub(crate) struct AlertDto {
    rule_id: Option<String>,
    risk_level: Option<String>,
    reason: Option<String>,
    confidence: Option<f64>,
    severity: i8,
    evidence_event_count: i64,
}

// ---------------------------------------------------------------------------
// 公共转换
// ---------------------------------------------------------------------------

fn facts_from_row(row: &ProcessFactsRow) -> Option<InstanceFacts> {
    let instance_id = Uuid::parse_str(&row.instance_id).ok()?;
    let device_id = row
        .device_id
        .as_deref()
        .and_then(|raw| Uuid::parse_str(raw).ok())?;
    let pid = u32::try_from(row.pid?).ok()?;
    Some(InstanceFacts {
        instance_id,
        device_id,
        pid,
        parent_pid: row.parent_pid.and_then(|value| u32::try_from(value).ok()),
        create_time: row.create_time,
        exit_time: row.exit_time,
        last_observed: row.last_observed,
    })
}

fn process_ref(row: &ProcessFactsRow) -> ProcessRefDto {
    ProcessRefDto {
        instance_id: row.instance_id.clone(),
        pid: row.pid.and_then(|v| u32::try_from(v).ok()),
        process_name: row.process_name.clone(),
        create_time: row.create_time,
        exit_time: row.exit_time,
    }
}

fn process_ref_from_facts(facts: &InstanceFacts) -> ProcessRefDto {
    ProcessRefDto {
        instance_id: facts.instance_id.to_string(),
        pid: Some(facts.pid),
        process_name: None,
        create_time: facts.create_time,
        exit_time: facts.exit_time,
    }
}

fn completeness_str(value: InstanceCompleteness) -> &'static str {
    match value {
        InstanceCompleteness::Complete => "complete",
        InstanceCompleteness::MissingCreate => "missing_create",
        InstanceCompleteness::MissingExit => "missing_exit",
        InstanceCompleteness::MissingBoth => "missing_both",
    }
}

/// 由聚合行直接判定生命周期完整性，避免因缺少 PID 就无法展示基础信息。
fn completeness_of_row(row: &ProcessFactsRow) -> InstanceCompleteness {
    match (row.create_time, row.exit_time) {
        (Some(_), Some(_)) => InstanceCompleteness::Complete,
        (None, Some(_)) => InstanceCompleteness::MissingCreate,
        (Some(_), None) => InstanceCompleteness::MissingExit,
        (None, None) => InstanceCompleteness::MissingBoth,
    }
}

fn process_dto(row: &ProcessFactsRow) -> ProcessDto {
    let completeness = completeness_of_row(row);
    ProcessDto {
        instance_id: row.instance_id.clone(),
        pid: row.pid.and_then(|v| u32::try_from(v).ok()),
        process_name: row.process_name.clone(),
        image_path: row.image_path.clone().filter(|v| !v.is_empty()),
        create_time: row.create_time,
        exit_time: row.exit_time,
        last_observed: row.last_observed,
        status: if row.exit_time.is_some() {
            "exited"
        } else {
            "unclosed"
        },
        completeness: completeness_str(completeness),
        event_count: row.event_count,
        process_event_count: row.process_event_count,
    }
}

fn lineage_parent(resolution: &ParentResolution) -> LineageDto {
    match resolution {
        ParentResolution::Resolved { parent, reason } => LineageDto {
            state: "resolved",
            evidence: EvidenceDto::from_reason(reason),
            candidates: vec![process_ref_from_facts(parent)],
        },
        ParentResolution::Ambiguous { candidates, reason } => LineageDto {
            state: "ambiguous",
            evidence: EvidenceDto::from_reason(reason),
            candidates: candidates.iter().map(process_ref_from_facts).collect(),
        },
        ParentResolution::Missing { reason, .. } => LineageDto {
            state: "missing",
            evidence: EvidenceDto::from_reason(reason),
            candidates: Vec::new(),
        },
        ParentResolution::Unresolved { reason } => LineageDto {
            state: "unresolved",
            evidence: EvidenceDto::from_reason(reason),
            candidates: Vec::new(),
        },
    }
}

fn lineage_children(resolution: &ChildrenResolution) -> (LineageDto, Vec<ProcessRefDto>) {
    match resolution {
        ChildrenResolution::Resolved { children, reason } => (
            LineageDto {
                state: "resolved",
                evidence: EvidenceDto::from_reason(reason),
                candidates: children.iter().map(process_ref_from_facts).collect(),
            },
            children.iter().map(process_ref_from_facts).collect(),
        ),
        ChildrenResolution::Ambiguous { reason } => (
            LineageDto {
                state: "ambiguous",
                evidence: EvidenceDto::from_reason(reason),
                candidates: Vec::new(),
            },
            Vec::new(),
        ),
        ChildrenResolution::Unresolved { reason } => (
            LineageDto {
                state: "unresolved",
                evidence: EvidenceDto::from_reason(reason),
                candidates: Vec::new(),
            },
            Vec::new(),
        ),
    }
}

fn format_cursor(row: &TimelineRow) -> Option<String> {
    Uuid::parse_str(&row.event_id)
        .ok()
        .map(|id| format!("{}|{}", row.event_time.to_rfc3339(), id))
}

fn timeline_page(rows: Vec<TimelineRow>, page: CorrPage) -> TimelinePageDto {
    paged(rows, page, |row| annotate(row, None))
}

/// 谱系时间线分页：条目证据固定为 `correlation_id` 等值匹配（ID 级确定事实）。
fn lineage_page(rows: Vec<TimelineRow>, page: CorrPage) -> TimelinePageDto {
    paged(rows, page, annotate_lineage)
}

/// 分页收尾：截断到 `limit`，仅当确实还有更多时才给游标。
fn paged(
    rows: Vec<TimelineRow>,
    page: CorrPage,
    annotate_row: fn(&TimelineRow) -> TimelineEntryDto,
) -> TimelinePageDto {
    let limit = usize::from(page.limit);
    let has_more = rows.len() > limit;
    let mut rows = rows;
    rows.truncate(limit);
    let next_cursor = if has_more {
        rows.last().and_then(format_cursor)
    } else {
        None
    };
    TimelinePageDto {
        items: rows.iter().map(annotate_row).collect(),
        limit: page.limit,
        next_cursor,
    }
}

/// 谱系条目标注：`correlation_id` 完全一致属 ID 级确定关联，不做任何推测。
fn annotate_lineage(row: &TimelineRow) -> TimelineEntryDto {
    TimelineEntryDto {
        event_id: row.event_id.clone(),
        event_time: row.event_time,
        event_type: row.event_type.clone(),
        severity: row.severity,
        source: row.source.clone(),
        process_instance_id: row.process_instance_id.clone(),
        correlation_id: row.correlation_id.clone(),
        related_entity: row.related_entity.clone(),
        evidence: EvidenceDto {
            level: EvidenceLevel::Exact.as_str(),
            basis: vec!["correlation_id_match"],
            summary: "确定：事件与目标共享同一 correlation_id（进程谱系）".to_string(),
            algorithm_version: aegirn_correlation::ALGORITHM_VERSION.to_string(),
            conclusive: true,
            speculative: false,
        },
    }
}

/// 给时间线条目标注关联证据。
///
/// `attributed` 为该实体对应的进程实例事实：若事件携带同一实例标识 → 精确；
/// 否则该事件来自 PID 推断分支，必须重新计算证据等级（可能是 Weak/Unconfirmed）。
fn annotate(row: &TimelineRow, attributed: Option<&InstanceFacts>) -> TimelineEntryDto {
    let evidence = match attributed {
        None => EvidenceDto::from_reason(&CorrelationReason::new(
            CorrelationKind::IpNetworkEvent,
            vec![aegirn_correlation::CorrelationBasis::EntityFieldMatch],
        )),
        Some(facts) => match row.process_instance_id.as_deref() {
            Some(raw) if raw == facts.instance_id.to_string() => EvidenceDto {
                level: EvidenceLevel::Exact.as_str(),
                basis: vec!["instance_id_match"],
                summary: "确定：进程实例标识完全一致".to_string(),
                algorithm_version: aegirn_correlation::ALGORITHM_VERSION.to_string(),
                conclusive: true,
                speculative: false,
            },
            _ => {
                let kind = if row.event_type == "dns" {
                    CorrelationKind::ProcessDns
                } else {
                    CorrelationKind::ProcessNetwork
                };
                EvidenceDto::from_reason(&CorrelationReason::new(
                    kind,
                    vec![
                        aegirn_correlation::CorrelationBasis::SameDevice,
                        aegirn_correlation::CorrelationBasis::SamePid,
                        aegirn_correlation::CorrelationBasis::WithinProcessLifetime,
                    ],
                ))
            }
        },
    };
    TimelineEntryDto {
        event_id: row.event_id.clone(),
        event_time: row.event_time,
        event_type: row.event_type.clone(),
        severity: row.severity,
        source: row.source.clone(),
        process_instance_id: row.process_instance_id.clone(),
        correlation_id: row.correlation_id.clone(),
        related_entity: row.related_entity.clone(),
        evidence,
    }
}

/// 时间线按实例归属逐条计算证据（用于实例调查，PID 推断条目必须降级）。
fn annotated_instance_timeline(
    rows: Vec<TimelineRow>,
    facts: &InstanceFacts,
    same_pid: &[InstanceFacts],
    page: CorrPage,
) -> TimelinePageDto {
    let limit = usize::from(page.limit);
    let has_more = rows.len() > limit;
    let mut rows = rows;
    rows.truncate(limit);
    let next_cursor = if has_more {
        rows.last().and_then(format_cursor)
    } else {
        None
    };
    let policy = policy();
    let items = rows
        .iter()
        .map(|row| {
            let mut dto = annotate(row, Some(facts));
            if row.process_instance_id.as_deref() != Some(facts.instance_id.to_string().as_str()) {
                let kind = if row.event_type == "dns" {
                    CorrelationKind::ProcessDns
                } else {
                    CorrelationKind::ProcessNetwork
                };
                let attribution = attribute_by_pid(
                    kind,
                    facts.device_id,
                    Some(facts.pid),
                    row.event_time,
                    facts,
                    same_pid,
                    &policy,
                );
                dto.evidence = EvidenceDto::from_reason(attribution.reason());
            }
            dto
        })
        .collect();
    TimelinePageDto {
        items,
        limit: page.limit,
        next_cursor,
    }
}

// ---------------------------------------------------------------------------
// 1. 进程实例调查包
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProcessParams {
    start: Option<DateTime<Utc>>,
    end: Option<DateTime<Utc>>,
    limit: Option<u16>,
    after: Option<String>,
}

pub(crate) async fn process_bundle(
    State(state): State<AppState>,
    id: Result<Path<Uuid>, axum::extract::rejection::PathRejection>,
    params: Result<Query<ProcessParams>, QueryRejection>,
) -> Result<Json<ProcessBundleDto>, ApiFailure> {
    let Path(instance_id) = id.map_err(|_| ApiFailure::invalid("instance_id must be a UUID"))?;
    let Query(params) =
        params.map_err(|_| ApiFailure::invalid("invalid correlation query parameters"))?;
    let (start, end) = resolve_window(params.start, params.end)?;
    let page = parse_page(params.limit, params.after.as_deref())?;
    if let Some((time, _)) = page.after {
        if time < start || time >= end {
            return Err(ApiFailure::invalid(
                "after must fall inside the time window",
            ));
        }
    }
    let window = policy();

    let bundle = correlate(&state, move |db| async move {
        let Some(row) = process_facts(db, instance_id, start, end).await? else {
            return Ok(None);
        };
        // PID 缺失（实测 0.09%）时不做任何基于 PID 的推断，但基础信息仍必须展示。
        let facts = facts_from_row(&row);

        let (same_pid_facts, parent, children, child_refs) = match facts.as_ref() {
            Some(facts) => {
                let same_pid =
                    instances_with_pid(db, facts.device_id, facts.pid, start, end).await?;
                let same_pid_facts: Vec<InstanceFacts> =
                    same_pid.iter().filter_map(facts_from_row).collect();

                let parent = match facts.parent_pid {
                    Some(parent_pid) => {
                        let candidates =
                            instances_with_pid(db, facts.device_id, parent_pid, start, end).await?;
                        let candidate_facts: Vec<InstanceFacts> =
                            candidates.iter().filter_map(facts_from_row).collect();
                        resolve_parent(facts, &candidate_facts, &window)
                    }
                    None => resolve_parent(facts, &[], &window),
                };

                let child_rows =
                    instances_with_parent_pid(db, facts.device_id, facts.pid, start, end).await?;
                let child_facts: Vec<InstanceFacts> =
                    child_rows.iter().filter_map(facts_from_row).collect();
                let children = resolve_children(facts, &child_facts, &same_pid_facts, &window);

                (same_pid_facts, parent, children, child_rows)
            }
            None => (
                Vec::new(),
                ParentResolution::Unresolved {
                    reason: CorrelationReason::unconfirmed(
                        CorrelationKind::ProcessParent,
                        "该实例的进程事件未记录 PID，无法解析父子关系",
                    ),
                },
                ChildrenResolution::Unresolved {
                    reason: CorrelationReason::unconfirmed(
                        CorrelationKind::ProcessChild,
                        "该实例的进程事件未记录 PID，无法解析子进程",
                    ),
                },
                Vec::new(),
            ),
        };
        let _ = &child_refs;

        // 关联事件：精确（实例标识）+ 推断（设备 + PID + 存活窗口），
        // 两者必须分开统计，证据等级不同，前端不得混为一谈。
        let sample_page = CorrPage {
            limit: LINK_SAMPLE_LIMIT,
            after: None,
        };

        // 精确实例关联不依赖 PID 事实：即使实例缺少进程事件也必须查询。
        let exact_network = network_events_for_correlation(
            db,
            &CorrNetworkFilter {
                start,
                end,
                device_id: facts.as_ref().map(|f| f.device_id),
                pid: None,
                remote_addr: None,
                protocol: None,
                process_instance: Some(instance_id),
                without_instance: false,
                page: sample_page,
            },
        )
        .await?;

        let exact_dns = dns_events_for_correlation(
            db,
            &CorrDnsFilter {
                start,
                end,
                device_id: facts.as_ref().map(|f| f.device_id),
                pid: None,
                domain: None,
                query_status: None,
                process_instance: Some(instance_id),
                without_instance: false,
                with_answer_only: false,
                page: sample_page,
            },
        )
        .await?;

        let (inferred_network, inferred_dns) = match facts
            .as_ref()
            .and_then(|facts| facts.lifetime(&window).map(|bounds| (facts, bounds)))
        {
            Some((facts, (lower, upper))) => {
                let network = network_events_for_correlation(
                    db,
                    &CorrNetworkFilter {
                        start,
                        end,
                        device_id: Some(facts.device_id),
                        pid: Some(facts.pid),
                        remote_addr: None,
                        protocol: None,
                        process_instance: None,
                        without_instance: true,
                        page: sample_page,
                    },
                )
                .await?;
                let network: Vec<NetworkEventRow> = network
                    .into_iter()
                    .filter(|row| row.event_time >= lower && row.event_time <= upper)
                    .collect();

                let dns = dns_events_for_correlation(
                    db,
                    &CorrDnsFilter {
                        start,
                        end,
                        device_id: Some(facts.device_id),
                        pid: Some(facts.pid),
                        domain: None,
                        query_status: None,
                        process_instance: None,
                        without_instance: true,
                        with_answer_only: false,
                        page: sample_page,
                    },
                )
                .await?;
                let dns: Vec<DnsEventRow> = dns
                    .into_iter()
                    .filter(|row| row.event_time >= lower && row.event_time <= upper)
                    .collect();
                (network, dns)
            }
            None => (Vec::new(), Vec::new()),
        };

        let timeline_rows = instance_timeline(
            db,
            instance_id,
            facts.as_ref().and_then(|facts| {
                facts
                    .lifetime(&window)
                    .map(|(lo, hi)| (facts.device_id, facts.pid, lo, hi))
            }),
            start,
            end,
            page,
        )
        .await?;

        // 告警：只跟随显式引用的事件 ID，不做时间近似
        let event_ids = instance_event_ids(db, instance_id, start, end, 32).await?;
        let alerts = match facts.as_ref() {
            Some(facts) => {
                alerts_referencing(db, Some(facts.device_id), &event_ids, start, end, 20).await?
            }
            None => Vec::new(),
        };

        Ok(Some((
            row,
            facts,
            same_pid_facts,
            parent,
            children,
            exact_network,
            inferred_network,
            exact_dns,
            inferred_dns,
            timeline_rows,
            alerts,
        )))
    })
    .await?;

    let Some((
        row,
        facts,
        same_pid_facts,
        parent,
        children,
        exact_network,
        inferred_network,
        exact_dns,
        inferred_dns,
        timeline_rows,
        alerts,
    )) = bundle
    else {
        return Err(ApiFailure::new(
            ErrorCode::EventNotFound,
            "process instance not found in the time window",
        ));
    };

    let (children_dto, child_list) = lineage_children(&children);
    let mut links: Vec<LinkDto> = Vec::new();

    let exact_evidence = EvidenceDto {
        level: EvidenceLevel::Exact.as_str(),
        basis: vec!["instance_id_match"],
        summary: "确定：事件携带同一进程实例标识".to_string(),
        algorithm_version: aegirn_correlation::ALGORITHM_VERSION.to_string(),
        conclusive: true,
        speculative: false,
    };
    let inferred_evidence = EvidenceDto::from_reason(&CorrelationReason::new(
        CorrelationKind::ProcessNetwork,
        vec![
            aegirn_correlation::CorrelationBasis::SameDevice,
            aegirn_correlation::CorrelationBasis::SamePid,
            aegirn_correlation::CorrelationBasis::WithinProcessLifetime,
        ],
    ));

    // 网络关联按 (远端地址, 远端端口, 协议) 聚合为关系图边
    let mut network_groups: BTreeMap<String, (i64, DateTime<Utc>, DateTime<Utc>, bool)> =
        BTreeMap::new();
    let mut push_network =
        |row_addr: Option<String>,
         row_port: Option<i64>,
         row_protocol: Option<String>,
         time: DateTime<Utc>,
         exact: bool,
         groups: &mut BTreeMap<String, (i64, DateTime<Utc>, DateTime<Utc>, bool)>| {
            let key = format!(
                "{}:{}:{}",
                row_addr.unwrap_or_default(),
                row_port.unwrap_or_default(),
                row_protocol.unwrap_or_default()
            );
            groups
                .entry(key)
                .and_modify(|entry| {
                    entry.0 += 1;
                    entry.1 = entry.1.min(time);
                    entry.2 = entry.2.max(time);
                    entry.3 = entry.3 && exact;
                })
                .or_insert((1, time, time, exact));
        };
    for row in &exact_network {
        push_network(
            row.remote_addr.clone(),
            row.remote_port,
            row.protocol.clone(),
            row.event_time,
            true,
            &mut network_groups,
        );
    }
    for row in &inferred_network {
        push_network(
            row.remote_addr.clone(),
            row.remote_port,
            row.protocol.clone(),
            row.event_time,
            false,
            &mut network_groups,
        );
    }
    for (key, (count, first, last, exact)) in network_groups {
        let mut parts = key.splitn(3, ':');
        let address = parts.next().unwrap_or_default().to_string();
        let port = parts.next().unwrap_or_default().to_string();
        let protocol = parts.next().unwrap_or_default().to_string();
        if address.is_empty() {
            continue;
        }
        links.push(LinkDto {
            relation: CorrelationKind::NetworkRemoteIp.as_str(),
            target_type: "ip",
            target_id: address.clone(),
            label: Some(format!("{address}:{port}/{protocol}")),
            evidence: if exact {
                exact_evidence.clone()
            } else {
                inferred_evidence.clone()
            },
            occurrence_count: count,
            first_seen: Some(first),
            last_seen: Some(last),
        });
    }

    // DNS 关联按规范化域名聚合
    let exact_dns_ids: Vec<&str> = exact_dns.iter().map(|row| row.event_id.as_str()).collect();
    let mut dns_groups: BTreeMap<String, (i64, DateTime<Utc>, DateTime<Utc>, bool)> =
        BTreeMap::new();
    for row in exact_dns.iter().chain(inferred_dns.iter()) {
        let raw = row.query_name.clone().unwrap_or_default();
        if raw.is_empty() {
            continue;
        }
        let exact = exact_dns_ids.contains(&row.event_id.as_str());
        dns_groups
            .entry(aegirn_correlation::temporal::normalize_domain(&raw))
            .and_modify(|entry| {
                entry.0 += 1;
                entry.1 = entry.1.min(row.event_time);
                entry.2 = entry.2.max(row.event_time);
                entry.3 = entry.3 && exact;
            })
            .or_insert((1, row.event_time, row.event_time, exact));
    }
    for (domain, (count, first, last, exact)) in dns_groups {
        links.push(LinkDto {
            relation: CorrelationKind::DomainDnsHistory.as_str(),
            target_type: "domain",
            target_id: domain.clone(),
            label: Some(domain),
            evidence: if exact {
                exact_evidence.clone()
            } else {
                inferred_evidence.clone()
            },
            occurrence_count: count,
            first_seen: Some(first),
            last_seen: Some(last),
        });
    }

    if let ParentResolution::Resolved { parent, reason } = &parent {
        links.push(LinkDto {
            relation: CorrelationKind::ProcessParent.as_str(),
            target_type: "process_instance",
            target_id: parent.instance_id.to_string(),
            label: row.process_name.clone(),
            evidence: EvidenceDto::from_reason(reason),
            occurrence_count: 1,
            first_seen: parent.create_time,
            last_seen: parent.exit_time,
        });
    }
    for child in &child_list {
        links.push(LinkDto {
            relation: CorrelationKind::ProcessChild.as_str(),
            target_type: "process_instance",
            target_id: child.instance_id.clone(),
            label: child.process_name.clone(),
            evidence: children_dto.evidence.clone(),
            occurrence_count: 1,
            first_seen: child.create_time,
            last_seen: child.exit_time,
        });
    }
    for alert in &alerts {
        links.push(LinkDto {
            relation: CorrelationKind::AlertToEvent.as_str(),
            target_type: "alert",
            target_id: alert.event_id.clone(),
            label: alert.related_entity.clone(),
            evidence: EvidenceDto {
                level: EvidenceLevel::Exact.as_str(),
                basis: vec!["alert_references_event"],
                summary: "确定：风险事件显式引用了该实例的事件 ID".to_string(),
                algorithm_version: aegirn_correlation::ALGORITHM_VERSION.to_string(),
                conclusive: true,
                speculative: false,
            },
            occurrence_count: 1,
            first_seen: Some(alert.event_time),
            last_seen: Some(alert.event_time),
        });
    }

    let mut gaps = vec![
        GapDto {
            code: "network_instance_attribution",
            message: "网络事件普遍未携带进程实例标识，设备+PID+时间窗推断为强证据但不是唯一标识，已逐条标注等级",
        },
        GapDto {
            code: "dns_ttl_unavailable",
            message: "未采集 DNS TTL，域名与连接的因果关联采用固定 5 分钟保守窗口",
        },
    ];
    if completeness_of_row(&row) != InstanceCompleteness::Complete {
        gaps.push(GapDto {
            code: "incomplete_process_lifecycle",
            message: "该实例缺少创建或退出事件；未观测到退出不代表进程仍在运行",
        });
    }
    if facts.is_none() {
        gaps.push(GapDto {
            code: "missing_pid",
            message: "该实例的进程事件未记录 PID，所有基于 PID 的关联均未建立",
        });
    }
    if same_pid_facts.len() > 1 {
        gaps.push(GapDto {
            code: "pid_reuse_detected",
            message: "同一设备存在多个相同 PID 的实例，基于 PID 的推断已降级或拒绝",
        });
    }
    if exact_network.is_empty() {
        gaps.push(GapDto {
            code: "no_exact_network_link",
            message: "该实例没有任何携带实例标识的网络事件，网络关联全部为 PID 推断",
        });
    }

    let timeline = match facts.as_ref() {
        Some(facts) => annotated_instance_timeline(timeline_rows, facts, &same_pid_facts, page),
        None => timeline_page(timeline_rows, page),
    };

    Ok(Json(ProcessBundleDto {
        entity: EntityDto {
            kind: "process_instance",
            id: row.instance_id.clone(),
            label: row.process_name.clone(),
        },
        device_id: row.device_id.clone(),
        window: WindowDto { start, end },
        process: process_dto(&row),
        parent: lineage_parent(&parent),
        children: children_dto,
        links,
        timeline,
        gaps,
        generated_at: Utc::now(),
    }))
}

// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PidHistoryParams {
    device_id: Option<Uuid>,
    pid: u32,
    start: Option<DateTime<Utc>>,
    end: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
pub(crate) struct PidHistoryDto {
    device_id: Option<String>,
    pid: u32,
    window: WindowDto,
    instances: Vec<ProcessRefDto>,
    gaps: Vec<GapDto>,
    generated_at: DateTime<Utc>,
}

pub(crate) async fn pid_history(
    State(state): State<AppState>,
    params: Result<Query<PidHistoryParams>, QueryRejection>,
) -> Result<Json<PidHistoryDto>, ApiFailure> {
    let Query(params) =
        params.map_err(|_| ApiFailure::invalid("invalid pid history query parameters"))?;
    if matches!(params.pid, 0 | u32::MAX) {
        return Err(ApiFailure::invalid("pid must be a real process id"));
    }
    let (start, end) = resolve_window(params.start, params.end)?;

    let requested_device = params.device_id;
    let (device, rows) = correlate(&state, move |db| async move {
        let Some(device) = requested_device else {
            return Ok((None, Vec::new()));
        };
        let rows = instances_with_pid(db, device, params.pid, start, end).await?;
        Ok((Some(device), rows))
    })
    .await?;

    // PID 历史必须指定设备：PID 只在单个设备的命名空间内有意义。
    let Some(device) = device else {
        return Err(ApiFailure::invalid(
            "device_id is required for pid history (PID is device-scoped)",
        ));
    };

    let mut gaps = Vec::new();
    if rows.len() > 1 {
        gaps.push(GapDto {
            code: "pid_reuse_detected",
            message: "同一 PID 对应多个进程实例；PID 不能作为唯一标识，必须使用 instance_id",
        });
    }
    if rows.is_empty() {
        gaps.push(GapDto {
            code: "no_instance_in_window",
            message: "该时间窗内没有记录到该 PID 的进程实例",
        });
    }

    Ok(Json(PidHistoryDto {
        device_id: Some(device.to_string()),
        pid: params.pid,
        window: WindowDto { start, end },
        instances: rows.iter().map(process_ref).collect(),
        gaps,
        generated_at: Utc::now(),
    }))
}

// ---------------------------------------------------------------------------
// 3. 事件 → 关联进程实例
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EventParams {
    event_time: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub(crate) struct EventProcessDto {
    event: EventFactsDto,
    attribution: &'static str,
    evidence: EvidenceDto,
    candidates: Vec<ProcessRefDto>,
    connections: Vec<LinkDto>,
    gaps: Vec<GapDto>,
    generated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub(crate) struct EventFactsDto {
    event_id: String,
    event_time: DateTime<Utc>,
    event_type: String,
    device_id: String,
    severity: i8,
    source: String,
    pid: Option<u32>,
    process_instance_id: Option<String>,
    remote_addr: Option<String>,
    remote_port: Option<u16>,
    protocol: Option<String>,
    local_addr: Option<String>,
    local_port: Option<u16>,
    query_name: Option<String>,
    query_type: Option<String>,
    query_status: Option<String>,
    answer_ips: Vec<String>,
    conn_id: Option<String>,
    collector_attribution: Option<String>,
}

pub(crate) async fn event_process(
    State(state): State<AppState>,
    id: Result<Path<Uuid>, axum::extract::rejection::PathRejection>,
    params: Result<Query<EventParams>, QueryRejection>,
) -> Result<Json<EventProcessDto>, ApiFailure> {
    let Path(event_id) = id.map_err(|_| ApiFailure::invalid("event_id must be a UUID"))?;
    let Query(params) =
        params.map_err(|_| ApiFailure::invalid("event_time is required and must be RFC3339"))?;
    if !valid_time(params.event_time) {
        return Err(ApiFailure::invalid(
            "event_time must be microsecond-aligned",
        ));
    }
    let event_time = params.event_time;
    let policy = policy();
    let start = event_time - TimeDelta::hours(12);
    let end = event_time + TimeDelta::hours(1);

    let result = correlate(&state, move |db| async move {
        let Some(event) = event_facts(db, event_id, event_time).await? else {
            return Ok(None);
        };
        let device = Uuid::parse_str(&event.device_id).ok();
        let Some(device) = device else {
            return Ok(None);
        };

        // 已携带实例标识 → 精确
        if let Some(raw) = event.process_instance_id.as_deref() {
            if let Ok(instance_id) = Uuid::parse_str(raw) {
                if let Some(row) = process_facts(db, instance_id, start, end).await? {
                    let candidates = vec![process_ref(&row)];
                    return Ok(Some((
                        event,
                        Attribution::Exact {
                            reason: CorrelationReason::new(
                                CorrelationKind::ProcessNetwork,
                                vec![aegirn_correlation::CorrelationBasis::InstanceIdMatch],
                            ),
                        },
                        candidates,
                        Vec::new(),
                    )));
                }
            }
        }

        let Some(pid) = event.pid.and_then(|v| u32::try_from(v).ok()) else {
            return Ok(Some((
                event,
                Attribution::Unattributable {
                    reason: CorrelationReason::unconfirmed(
                        CorrelationKind::ProcessNetwork,
                        "事件未记录进程 PID，无法归因到进程实例",
                    ),
                },
                Vec::new(),
                Vec::new(),
            )));
        };

        let rows = instances_with_pid(db, device, pid, start, end).await?;
        let candidates_facts: Vec<InstanceFacts> = rows.iter().filter_map(facts_from_row).collect();
        // 选一个"覆盖事件时间"的实例做归属；若多个覆盖 → 交由 attribute_by_pid 判定歧义
        let covering: Vec<&InstanceFacts> = candidates_facts
            .iter()
            .filter(|facts| facts.covers(event_time, &policy))
            .collect();
        let attribution = match covering.first() {
            Some(target) => attribute_by_pid(
                CorrelationKind::ProcessNetwork,
                device,
                Some(pid),
                event_time,
                target,
                &candidates_facts,
                &policy,
            ),
            None => Attribution::Unattributable {
                reason: CorrelationReason::unconfirmed(
                    CorrelationKind::ProcessNetwork,
                    "事件时间不落在任何同 PID 实例的存活窗口内",
                ),
            },
        };

        // 网络事件 → 可能解释它的 DNS 查询（DNS→连接 证据链）
        let mut connections = Vec::new();
        if event.event_type == "network" {
            if let Some(remote) = event.remote_addr.as_deref() {
                let dns_rows = dns_events_for_correlation(
                    db,
                    &CorrDnsFilter {
                        start: event_time - TimeDelta::minutes(10),
                        end: event_time + TimeDelta::minutes(1),
                        device_id: Some(device),
                        pid: None,
                        domain: None,
                        query_status: None,
                        process_instance: None,
                        without_instance: false,
                        with_answer_only: true,
                        page: CorrPage {
                            limit: 50,
                            after: None,
                        },
                    },
                )
                .await?;
                for row in dns_rows {
                    let answers: Vec<String> = row
                        .answer_ips_json
                        .as_deref()
                        .and_then(|raw| serde_json::from_str(raw).ok())
                        .unwrap_or_default();
                    let instance = row
                        .process_instance_id
                        .as_deref()
                        .and_then(|raw| Uuid::parse_str(raw).ok());
                    if let Some(reason) = link_dns_to_connection(
                        &DnsConnectionInput {
                            dns_time: row.event_time,
                            dns_answer_ips: &answers,
                            dns_instance: instance,
                            dns_pid: row.pid.and_then(|v| u32::try_from(v).ok()),
                            dns_device: device,
                            connection_time: event_time,
                            connection_remote: remote,
                            connection_device: device,
                            connection_instance: event
                                .process_instance_id
                                .as_deref()
                                .and_then(|raw| Uuid::parse_str(raw).ok()),
                            connection_pid: event.pid.and_then(|v| u32::try_from(v).ok()),
                        },
                        &policy,
                    ) {
                        connections.push(LinkDto {
                            relation: CorrelationKind::DnsAnswerToConnection.as_str(),
                            target_type: "domain",
                            target_id: aegirn_correlation::temporal::normalize_domain(
                                row.query_name.as_deref().unwrap_or_default(),
                            ),
                            label: row.query_name.clone(),
                            evidence: EvidenceDto::from_reason(&reason),
                            occurrence_count: 1,
                            first_seen: Some(row.event_time),
                            last_seen: Some(row.event_time),
                        });
                    }
                }
            }
        }

        Ok(Some((
            event,
            attribution,
            rows.iter().map(process_ref).collect(),
            connections,
        )))
    })
    .await?;

    let Some((event, attribution, candidates, connections)) = result else {
        return Err(ApiFailure::new(
            ErrorCode::EventNotFound,
            "event not found for the given event_time",
        ));
    };

    let state_label = match &attribution {
        Attribution::Exact { .. } => "exact",
        Attribution::Attributed { .. } => "attributed",
        Attribution::Ambiguous { .. } => "ambiguous",
        Attribution::Unattributable { .. } => "unattributable",
    };

    let mut gaps = vec![GapDto {
        code: "pid_based_attribution",
        message: "网络/DNS 事件普遍未携带实例标识，归属依据设备+PID+存活时间窗",
    }];
    if matches!(attribution, Attribution::Unattributable { .. }) {
        gaps.push(GapDto {
            code: "no_reliable_process",
            message: "证据不足，未建立到任何进程实例的关联",
        });
    }
    if let Some(collector) = event.collector_attribution.as_deref() {
        if collector == "unmatched" {
            gaps.push(GapDto {
                code: "collector_unmatched",
                message: "采集器在该时刻未匹配到存活进程实例（原始归因状态为 unmatched）",
            });
        }
    }

    Ok(Json(EventProcessDto {
        event: EventFactsDto {
            event_id: event.event_id.clone(),
            event_time: event.event_time,
            event_type: event.event_type.clone(),
            device_id: event.device_id.clone(),
            severity: event.severity,
            source: event.source.clone(),
            pid: event.pid.and_then(|v| u32::try_from(v).ok()),
            process_instance_id: event.process_instance_id.clone(),
            remote_addr: event.remote_addr.clone(),
            remote_port: event.remote_port.and_then(|v| u16::try_from(v).ok()),
            protocol: event.protocol.clone(),
            local_addr: event.local_addr.clone(),
            local_port: event.local_port.and_then(|v| u16::try_from(v).ok()),
            query_name: event.query_name.clone(),
            query_type: event.query_type.clone(),
            query_status: event.query_status.clone(),
            answer_ips: event
                .answer_ips_json
                .as_deref()
                .and_then(|raw| serde_json::from_str(raw).ok())
                .unwrap_or_default(),
            conn_id: event.conn_id.clone(),
            collector_attribution: event.collector_attribution.clone(),
        },
        attribution: state_label,
        evidence: EvidenceDto::from_reason(attribution.reason()),
        candidates,
        connections,
        gaps,
        generated_at: Utc::now(),
    }))
}

// ---------------------------------------------------------------------------
// 4. IP 调查包
// ---------------------------------------------------------------------------

pub(crate) async fn ip_bundle(
    State(state): State<AppState>,
    Path(address): Path<String>,
    params: Result<Query<WindowParams>, QueryRejection>,
) -> Result<Json<IpBundleDto>, ApiFailure> {
    let Query(params) =
        params.map_err(|_| ApiFailure::invalid("invalid ip correlation parameters"))?;
    if address.trim().is_empty()
        || address.len() > 64
        || address.bytes().any(|byte| !(0x21..=0x7e).contains(&byte))
    {
        return Err(ApiFailure::invalid(
            "address must be printable and at most 64 bytes",
        ));
    }
    let query = ResolvedQuery::from_params(&params)?;
    let ResolvedQuery {
        start,
        end,
        device_id,
        page,
    } = query;
    let policy = policy();
    let address_owned = address.clone();

    // 两次查询并发执行：时间线（含事件密码学要素）+ DNS 应答（用于证据链）。
    // 串行执行在采集高负载下会超出请求预算。
    let dns_filter = CorrDnsFilter {
        start,
        end,
        device_id,
        pid: None,
        domain: None,
        query_status: None,
        process_instance: None,
        without_instance: false,
        with_answer_only: true,
        page: CorrPage {
            limit: LINK_SAMPLE_LIMIT,
            after: None,
        },
    };
    let (rows, dns_rows) = correlate(&state, move |db| async move {
        let (rows, dns_rows) = tokio::join!(
            ip_timeline(db, device_id, &address_owned, start, end, page),
            dns_events_for_correlation(db, &dns_filter)
        );
        Ok((rows?, dns_rows?))
    })
    .await?;

    // 进程归属：对每个网络事件用 device+pid+时间窗判定
    let mut processes: BTreeMap<String, ProcessRefDto> = BTreeMap::new();
    let mut ports: BTreeMap<String, i64> = BTreeMap::new();
    let mut protocols: BTreeMap<String, i64> = BTreeMap::new();
    let mut instance_ids: BTreeMap<Uuid, ()> = BTreeMap::new();
    let mut network_count = 0i64;
    for row in rows.iter().filter(|row| row.event_type == "network") {
        network_count += 1;
        if let Some(port) = row.remote_port {
            *ports.entry(port.to_string()).or_insert(0) += 1;
        }
        if let Some(protocol) = row.protocol.clone() {
            *protocols.entry(protocol).or_insert(0) += 1;
        }
        if let Some(instance) = row
            .process_instance_id
            .as_deref()
            .and_then(|raw| Uuid::parse_str(raw).ok())
        {
            instance_ids.insert(instance, ());
        }
    }
    // 事件自带的实例标识：直接取事实（不依赖设备参数）
    if !instance_ids.is_empty() {
        let ids: Vec<Uuid> = instance_ids.keys().copied().collect();
        let facts = correlate(&state, move |db| async move {
            let mut all = Vec::new();
            for chunk in ids.chunks(aegirn_storage::repositories::MAX_FACTS_BATCH) {
                all.extend(process_facts_many(db, chunk, start, end).await?);
            }
            Ok(all)
        })
        .await?;
        for row in facts {
            processes.insert(
                row.instance_id.clone(),
                ProcessRefDto {
                    instance_id: row.instance_id.clone(),
                    pid: row.pid.and_then(|v| u32::try_from(v).ok()),
                    process_name: row.process_name.clone(),
                    create_time: row.create_time,
                    exit_time: row.exit_time,
                },
            );
        }
    }

    // 通过 PID 归因补充进程（每个不同 PID 只查一次）
    let mut pid_cache: BTreeMap<u32, Vec<ProcessFactsRow>> = BTreeMap::new();
    for row in rows.iter().filter(|row| row.event_type == "network") {
        if device_id.is_none() {
            break;
        }
        let Some(pid) = row.pid.and_then(|v| u32::try_from(v).ok()) else {
            continue;
        };
        let cached = correlate(&state, move |db| async move {
            let Some(device) = device_id else {
                return Ok(Vec::new());
            };
            instances_with_pid(db, device, pid, start, end).await
        })
        .await?;
        let facts: Vec<InstanceFacts> = cached.iter().filter_map(facts_from_row).collect();
        for fact in &facts {
            if fact.covers(row.event_time, &policy) {
                instance_ids.insert(fact.instance_id, ());
                processes.insert(
                    fact.instance_id.to_string(),
                    ProcessRefDto {
                        instance_id: fact.instance_id.to_string(),
                        pid: Some(fact.pid),
                        process_name: cached
                            .iter()
                            .find(|candidate| candidate.instance_id == fact.instance_id.to_string())
                            .and_then(|candidate| candidate.process_name.clone()),
                        create_time: fact.create_time,
                        exit_time: fact.exit_time,
                    },
                );
            }
        }
        pid_cache.insert(pid, cached);
    }

    // DNS 证据链：应答含该 IP 且查询早于连接
    let mut dns_evidence: Vec<LinkDto> = Vec::new();
    for dns in &dns_rows {
        let answers: Vec<String> = dns
            .answer_ips_json
            .as_deref()
            .and_then(|raw| serde_json::from_str(raw).ok())
            .unwrap_or_default();
        let domain = aegirn_correlation::temporal::normalize_domain(
            dns.query_name.as_deref().unwrap_or_default(),
        );
        if domain.is_empty() {
            continue;
        }
        // DNS→连接 的证据链需要确定设备（跨设备不建立关联），未指定设备时保守跳过。
        let Some(scope_device) = device_id else {
            continue;
        };
        for connection in rows.iter().filter(|row| row.event_type == "network") {
            let Some(remote) = connection.related_entity.as_deref() else {
                continue;
            };
            if let Some(reason) = link_dns_to_connection(
                &DnsConnectionInput {
                    dns_time: dns.event_time,
                    dns_answer_ips: &answers,
                    dns_instance: dns
                        .process_instance_id
                        .as_deref()
                        .and_then(|raw| Uuid::parse_str(raw).ok()),
                    dns_pid: dns.pid.and_then(|v| u32::try_from(v).ok()),
                    dns_device: scope_device,
                    connection_time: connection.event_time,
                    connection_remote: remote,
                    connection_device: scope_device,
                    connection_instance: connection
                        .process_instance_id
                        .as_deref()
                        .and_then(|raw| Uuid::parse_str(raw).ok()),
                    connection_pid: connection.pid.and_then(|v| u32::try_from(v).ok()),
                },
                &policy,
            ) {
                dns_evidence.push(LinkDto {
                    relation: CorrelationKind::DnsAnswerToConnection.as_str(),
                    target_type: "domain",
                    target_id: domain.clone(),
                    label: dns.query_name.clone(),
                    evidence: EvidenceDto::from_reason(&reason),
                    occurrence_count: 1,
                    first_seen: Some(dns.event_time),
                    last_seen: Some(dns.event_time),
                });
                break;
            }
        }
    }

    let mut gaps = vec![GapDto {
        code: "ip_sharing",
        message: "同一 IP 可被多个域名或进程共用（CDN/负载均衡），IP 相同不足以断定同一实体",
    }];
    if network_count == 0 {
        gaps.push(GapDto {
            code: "no_network_events",
            message: "该时间窗内没有命中该 IP 的网络事件",
        });
    }
    if processes.is_empty() {
        gaps.push(GapDto {
            code: "no_process_attribution",
            message: "未能把该 IP 的连接事件可靠归因到进程实例",
        });
    }

    Ok(Json(IpBundleDto {
        entity: EntityDto {
            kind: "ip",
            id: address,
            label: None,
        },
        device_id: device_id.map(|v| v.to_string()),
        window: WindowDto { start, end },
        summary: IpSummaryDto {
            network_event_count: network_count,
            dns_query_count: rows.iter().filter(|row| row.event_type == "dns").count() as i64,
            distinct_process_instances: instance_ids.len() as i64,
            protocols: ports_to_counts(protocols),
            remote_ports: ports_to_counts(ports),
        },
        processes: processes.into_values().collect(),
        dns_evidence,
        timeline: timeline_page(rows, page),
        gaps,
        generated_at: Utc::now(),
    }))
}

fn ports_to_counts(map: BTreeMap<String, i64>) -> Vec<CountDto> {
    let mut items: Vec<CountDto> = map
        .into_iter()
        .map(|(name, count)| CountDto { name, count })
        .collect();
    items.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    items.truncate(10);
    items
}

// ---------------------------------------------------------------------------
// 5. 域名调查包
// ---------------------------------------------------------------------------

pub(crate) async fn domain_bundle(
    State(state): State<AppState>,
    Path(domain): Path<String>,
    params: Result<Query<WindowParams>, QueryRejection>,
) -> Result<Json<DomainBundleDto>, ApiFailure> {
    let Query(params) =
        params.map_err(|_| ApiFailure::invalid("invalid domain correlation parameters"))?;
    if domain.len() > 254 {
        return Err(ApiFailure::invalid("domain is too long"));
    }
    let query = ResolvedQuery::from_params(&params)?;
    let ResolvedQuery {
        start,
        end,
        device_id,
        page,
    } = query;
    let normalized = aegirn_correlation::temporal::normalize_domain(&domain);
    if normalized.is_empty() || normalized.split('.').any(str::is_empty) {
        return Err(ApiFailure::invalid("invalid domain"));
    }
    let domain_owned = normalized.clone();

    let (rows, dns_rows) = correlate(&state, move |db| async move {
        let rows = domain_timeline(db, device_id, &domain_owned, start, end, page).await?;
        let dns_rows = dns_events_for_correlation(
            db,
            &CorrDnsFilter {
                start,
                end,
                device_id,
                pid: None,
                domain: Some(domain_owned.clone()),
                query_status: None,
                process_instance: None,
                without_instance: false,
                with_answer_only: false,
                page: CorrPage {
                    limit: LINK_SAMPLE_LIMIT,
                    after: None,
                },
            },
        )
        .await?;
        Ok((rows, dns_rows))
    })
    .await?;

    let mut status: BTreeMap<String, i64> = BTreeMap::new();
    let mut answers: BTreeMap<String, i64> = BTreeMap::new();
    let mut processes: BTreeMap<String, ProcessRefDto> = BTreeMap::new();
    let mut with_response = 0i64;

    for row in &dns_rows {
        let state_label = row
            .query_status
            .clone()
            .unwrap_or_else(|| "unknown".to_string());
        *status.entry(state_label).or_insert(0) += 1;
        let ips: Vec<String> = row
            .answer_ips_json
            .as_deref()
            .and_then(|raw| serde_json::from_str(raw).ok())
            .unwrap_or_default();
        if !ips.is_empty() {
            with_response += 1;
        }
        for ip in ips {
            *answers.entry(ip).or_insert(0) += 1;
        }
        if let Some(instance) = row
            .process_instance_id
            .as_deref()
            .and_then(|raw| Uuid::parse_str(raw).ok())
        {
            processes
                .entry(instance.to_string())
                .or_insert(ProcessRefDto {
                    instance_id: instance.to_string(),
                    pid: row.pid.and_then(|v| u32::try_from(v).ok()),
                    process_name: None,
                    create_time: None,
                    exit_time: None,
                });
        }
    }

    // IP 关联：以 DNS 响应为证据，结合同窗口网络事件给出等级
    let mut ip_links: Vec<LinkDto> = Vec::new();
    for (ip, count) in &answers {
        let network_rows = correlate(&state, {
            let ip = ip.clone();
            move |db| async move {
                network_events_for_correlation(
                    db,
                    &CorrNetworkFilter {
                        start,
                        end,
                        device_id,
                        pid: None,
                        remote_addr: Some(ip),
                        protocol: None,
                        process_instance: None,
                        without_instance: false,
                        page: CorrPage {
                            limit: 20,
                            after: None,
                        },
                    },
                )
                .await
            }
        })
        .await?;

        let reason = if network_rows.is_empty() {
            CorrelationReason::new_capped(
                CorrelationKind::NetworkRemoteIp,
                vec![aegirn_correlation::CorrelationBasis::DnsAnswerContainsRemote],
                EvidenceLevel::Weak,
            )
        } else {
            CorrelationReason::new_capped(
                CorrelationKind::NetworkRemoteIp,
                vec![
                    aegirn_correlation::CorrelationBasis::DnsAnswerContainsRemote,
                    aegirn_correlation::CorrelationBasis::DnsPrecedesConnection,
                ],
                EvidenceLevel::Probable,
            )
        };
        ip_links.push(LinkDto {
            relation: CorrelationKind::NetworkRemoteIp.as_str(),
            target_type: "ip",
            target_id: ip.clone(),
            label: None,
            evidence: EvidenceDto::from_reason(&reason),
            occurrence_count: *count,
            first_seen: None,
            last_seen: None,
        });
    }
    ip_links.sort_by(|a, b| b.occurrence_count.cmp(&a.occurrence_count));

    let mut gaps = vec![GapDto {
        code: "dns_cache_and_cdn",
        message:
            "DNS 缓存、CDN、共享 IP 与负载均衡使域名与连接的对应关系不可完全证明，已按证据等级标注",
    }];
    if with_response == 0 {
        gaps.push(GapDto {
            code: "no_dns_answer",
            message: "该域名在窗口内没有采集到真实响应地址，无法建立 DNS→IP 关联",
        });
    }
    if status.contains_key("timeout") || status.contains_key("failure") {
        gaps.push(GapDto {
            code: "dns_status_mixed",
            message: "存在失败/超时查询；四态语义已保留，不得合并为单一失败结论",
        });
    }
    if processes.is_empty() {
        gaps.push(GapDto {
            code: "no_process_attribution",
            message: "该域名的查询事件未携带可用的进程实例标识",
        });
    }

    Ok(Json(DomainBundleDto {
        entity: EntityDto {
            kind: "domain",
            id: normalized,
            label: None,
        },
        device_id: device_id.map(|v| v.to_string()),
        window: WindowDto { start, end },
        summary: DomainSummaryDto {
            dns_query_count: dns_rows.len() as i64,
            status_breakdown: status,
            answer_ips: answers.keys().cloned().collect(),
            queries_with_response: with_response,
        },
        processes: processes.into_values().collect(),
        ips: ip_links,
        timeline: timeline_page(rows, page),
        gaps,
        generated_at: Utc::now(),
    }))
}

// ---------------------------------------------------------------------------
// 6. 告警调查包
// ---------------------------------------------------------------------------

pub(crate) async fn alert_bundle(
    State(state): State<AppState>,
    id: Result<Path<Uuid>, axum::extract::rejection::PathRejection>,
    params: Result<Query<WindowParams>, QueryRejection>,
) -> Result<Json<AlertBundleDto>, ApiFailure> {
    let Path(alert_event_id) = id.map_err(|_| ApiFailure::invalid("event_id must be a UUID"))?;
    let Query(params) =
        params.map_err(|_| ApiFailure::invalid("invalid alert correlation parameters"))?;
    let query = ResolvedQuery::from_params(&params)?;
    let ResolvedQuery {
        start,
        end,
        device_id,
        page,
    } = query;

    let (brief, alert, rows) = correlate(&state, move |db| async move {
        let brief =
            aegirn_storage::repositories::alert_brief(db, alert_event_id, device_id, start, end)
                .await?;
        if brief.is_none() {
            return Ok((None, None, Vec::new()));
        }
        let alert = aegirn_storage::repositories::referenced_event_ids(
            db,
            alert_event_id,
            device_id,
            start,
            end,
        )
        .await?;
        let rows = aegirn_storage::repositories::alert_timeline(
            db,
            alert_event_id,
            device_id,
            start,
            end,
            page,
        )
        .await?;
        Ok((brief, Some(alert), rows))
    })
    .await?;

    let Some(brief) = brief else {
        return Err(ApiFailure::new(
            ErrorCode::EventNotFound,
            "alert event not found in the time window",
        ));
    };
    let Some(referenced_ids) = alert else {
        return Err(ApiFailure::new(
            ErrorCode::EventNotFound,
            "alert references unavailable",
        ));
    };

    let mut processes: BTreeMap<String, ProcessRefDto> = BTreeMap::new();
    for row in &rows {
        if row.event_type == "alert" {
            continue;
        }
        if let Some(instance) = row
            .process_instance_id
            .as_deref()
            .and_then(|raw| Uuid::parse_str(raw).ok())
        {
            processes
                .entry(instance.to_string())
                .or_insert(ProcessRefDto {
                    instance_id: instance.to_string(),
                    pid: None,
                    process_name: None,
                    create_time: None,
                    exit_time: None,
                });
        }
    }

    let mut gaps = vec![GapDto {
        code: "alert_link_is_explicit_only",
        message: "告警与事件的关联仅依据告警 payload 中显式引用的事件 ID，不使用时间近似",
    }];
    if referenced_ids.is_empty() {
        gaps.push(GapDto {
            code: "no_referenced_events",
            message: "该告警未记录被引用的原始事件 ID，无法建立事件级关联",
        });
    }

    let referenced_events: Vec<TimelineEntryDto> = rows
        .iter()
        .filter(|row| referenced_ids.iter().any(|id| id == &row.event_id))
        .map(|row| annotate_for_alert(row))
        .collect();

    Ok(Json(AlertBundleDto {
        entity: EntityDto {
            kind: "alert",
            id: alert_event_id.to_string(),
            label: None,
        },
        device_id: device_id.map(|v| v.to_string()),
        window: WindowDto { start, end },
        alert: AlertDto {
            rule_id: brief.rule_id.clone(),
            risk_level: brief.risk_level.clone(),
            reason: brief.reason.clone(),
            confidence: brief.confidence,
            severity: brief.severity,
            evidence_event_count: referenced_ids.len() as i64,
        },
        processes: processes.into_values().collect(),
        referenced_events,
        timeline: timeline_page(rows.clone(), page),
        gaps,
        generated_at: Utc::now(),
    }))
}

fn annotate_for_alert(row: &TimelineRow) -> TimelineEntryDto {
    let deterministic = row.process_instance_id.is_some();
    TimelineEntryDto {
        event_id: row.event_id.clone(),
        event_time: row.event_time,
        event_type: row.event_type.clone(),
        severity: row.severity,
        source: row.source.clone(),
        process_instance_id: row.process_instance_id.clone(),
        correlation_id: row.correlation_id.clone(),
        related_entity: row.related_entity.clone(),
        evidence: EvidenceDto {
            level: if deterministic {
                EvidenceLevel::Exact.as_str()
            } else {
                EvidenceLevel::Probable.as_str()
            },
            basis: if deterministic {
                vec!["alert_references_event", "instance_id_match"]
            } else {
                vec!["alert_references_event"]
            },
            summary: "确定：告警 payload 显式引用了该事件 ID".to_string(),
            algorithm_version: aegirn_correlation::ALGORITHM_VERSION.to_string(),
            conclusive: deterministic,
            speculative: !deterministic,
        },
    }
}

// ---------------------------------------------------------------------------
// 7. 统一时间线
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TimelineParams {
    entity: String,
    entity_id: String,
    device_id: Option<Uuid>,
    start: Option<DateTime<Utc>>,
    end: Option<DateTime<Utc>>,
    limit: Option<u16>,
    after: Option<String>,
    /// 仅 `entity=correlation` 可用：`process,file,network,dns,alert` 的子集。
    types: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct UnifiedTimelineDto {
    entity: EntityDto,
    device_id: Option<String>,
    window: WindowDto,
    timeline: TimelinePageDto,
    gaps: Vec<GapDto>,
    generated_at: DateTime<Utc>,
}

pub(crate) async fn unified_timeline(
    State(state): State<AppState>,
    params: Result<Query<TimelineParams>, QueryRejection>,
) -> Result<Json<UnifiedTimelineDto>, ApiFailure> {
    let Query(params) = params.map_err(|_| ApiFailure::invalid("invalid timeline parameters"))?;
    if params.entity_id.len() > MAX_FILTER_BYTES {
        return Err(ApiFailure::invalid("entity_id is too long"));
    }
    let types = parse_timeline_types(params.types.as_deref())?;
    if types.is_some() && params.entity != "correlation" {
        return Err(ApiFailure::invalid(
            "types is only supported for entity=correlation",
        ));
    }
    // 谱系分支在进入查询前就校验标识，缺失/空白/畸形都返回 400 而不是 404。
    if params.entity == "correlation" {
        parse_entity_uuid(&params.entity_id, "correlation")?;
    }
    let (start, end) = resolve_window(params.start, params.end)?;
    let page = parse_page(params.limit, params.after.as_deref())?;
    if let Some((time, _)) = page.after {
        if time < start || time >= end {
            return Err(ApiFailure::invalid(
                "after must fall inside the time window",
            ));
        }
    }
    let device_hint = params.device_id;
    let entity_id = params.entity_id.clone();
    let entity_for_branch = entity_id.clone();

    let (label, kind, device, rows) = match params.entity.as_str() {
        "process" => {
            let instance_id = Uuid::parse_str(&entity_id)
                .map_err(|_| ApiFailure::invalid("entity_id must be a UUID for entity=process"))?;
            let outcome = correlate(&state, move |db| async move {
                let Some(row) = process_facts(db, instance_id, start, end).await? else {
                    return Ok(None);
                };
                let facts = facts_from_row(&row);
                let scope = facts.as_ref().and_then(|facts| {
                    facts
                        .lifetime(&policy())
                        .map(|(lo, hi)| (facts.device_id, facts.pid, lo, hi))
                });
                let rows = instance_timeline(db, instance_id, scope, start, end, page).await?;
                let device = row.device_id.clone();
                Ok(Some((row.process_name.clone(), device, rows)))
            })
            .await?;
            let Some((label, device, rows)) = outcome else {
                return Err(ApiFailure::new(
                    ErrorCode::EventNotFound,
                    "process instance not found in the time window",
                ));
            };
            (
                label,
                "process_instance",
                device.and_then(|raw| Uuid::parse_str(&raw).ok()),
                rows,
            )
        }
        "ip" => {
            let address = entity_for_branch.clone();
            let rows = correlate(&state, move |db| async move {
                ip_timeline(db, device_hint, &address, start, end, page).await
            })
            .await?;
            (None, "ip", device_hint, rows)
        }
        "domain" => {
            let domain = entity_for_branch.clone();
            let rows = correlate(&state, move |db| async move {
                domain_timeline(db, device_hint, &domain, start, end, page).await
            })
            .await?;
            (None, "domain", device_hint, rows)
        }
        "alert" => {
            let alert_event_id = Uuid::parse_str(&entity_id)
                .map_err(|_| ApiFailure::invalid("entity_id must be a UUID for entity=alert"))?;
            let rows = correlate(&state, move |db| async move {
                aegirn_storage::repositories::alert_timeline(
                    db,
                    alert_event_id,
                    device_hint,
                    start,
                    end,
                    page,
                )
                .await
            })
            .await?;
            (None, "alert", device_hint, rows)
        }
        "correlation" => {
            let correlation_id = parse_entity_uuid(&entity_id, "correlation")?;
            let rows = correlate(&state, move |db| async move {
                correlation_timeline(
                    db,
                    correlation_id,
                    device_hint,
                    types.as_deref(),
                    start,
                    end,
                    page,
                )
                .await
            })
            .await?;
            (None, "correlation", device_hint, rows)
        }
        _ => {
            return Err(ApiFailure::invalid(
                "entity must be one of process, ip, domain, alert, correlation",
            ))
        }
    };

    let mut gaps = Vec::new();
    if rows.is_empty() {
        gaps.push(GapDto {
            code: "empty_timeline",
            message: "该时间窗内没有与该实体关联的事件",
        });
    }

    Ok(Json(UnifiedTimelineDto {
        entity: EntityDto {
            kind,
            id: entity_id,
            label,
        },
        device_id: device.map(|value| value.to_string()),
        window: WindowDto { start, end },
        timeline: if kind == "correlation" {
            lineage_page(rows, page)
        } else {
            timeline_page(rows, page)
        },
        gaps,
        generated_at: Utc::now(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use tower::util::ServiceExt;
    use aegirn_auth::Permission;

    #[test]
    fn window_and_limit_validation() {
        let (start, end) = resolve_window(None, None).unwrap();
        assert_eq!(end - start, DEFAULT_WINDOW);
        let now = Utc::now();
        assert!(resolve_window(Some(now - TimeDelta::days(8)), Some(now)).is_err());
        assert!(resolve_window(Some(now), Some(now)).is_err());
        assert!(parse_page(Some(0), None).is_err());
        assert!(parse_page(Some(101), None).is_err());
        assert!(parse_page(Some(50), Some("garbage")).is_err());
    }

    #[test]
    fn timeline_row_carries_correlation_id() {
        let row = TimelineRow {
            event_id: "00000000-0000-0000-0000-000000000001".to_string(),
            event_time: Utc::now(),
            event_type: "file".to_string(),
            severity: 1,
            source: "etw.kernel_file".to_string(),
            process_instance_id: Some("00000000-0000-0000-0000-000000000002".to_string()),
            correlation_id: Some("00000000-0000-0000-0000-000000000003".to_string()),
            related_entity: None,
            pid: Some(4242),
            remote_port: None,
            protocol: None,
        };
        let dto = annotate(&row, None);
        assert_eq!(
            dto.correlation_id.as_deref(),
            Some("00000000-0000-0000-0000-000000000003"),
            "跨维度时间线必须带出谱系标识"
        );
        let json = serde_json::to_value(&dto).unwrap();
        assert!(json.get("correlation_id").is_some());
    }

    #[test]
    fn cursor_roundtrip_and_window_bounds() {
        let now = Utc::now();
        let aligned = now.with_nanosecond(now.nanosecond() / 1000 * 1000).unwrap();
        let id = Uuid::new_v4();
        let page = parse_page(Some(10), Some(&format!("{}|{}", aligned.to_rfc3339(), id))).unwrap();
        assert!(page.after.is_some());
        let params = WindowParams {
            start: Some(aligned - TimeDelta::hours(1)),
            end: Some(aligned + TimeDelta::hours(1)),
            device_id: None,
            limit: Some(10),
            after: Some(format!(
                "{}|{}",
                (aligned + TimeDelta::hours(5)).to_rfc3339(),
                id
            )),
        };
        assert!(
            ResolvedQuery::from_params(&params).is_err(),
            "cursor outside window"
        );
    }

    #[test]
    fn correlation_endpoints_require_auth_and_new_permission() {
        use crate::routes::required_permission;
        for path in [
            "/api/v1/correlation/processes/00000000-0000-0000-0000-000000000000",
            "/api/v1/correlation/processes",
            "/api/v1/correlation/events/00000000-0000-0000-0000-000000000000",
            "/api/v1/correlation/ip/1.1.1.1",
            "/api/v1/correlation/domains/example.com",
            "/api/v1/correlation/alerts/00000000-0000-0000-0000-000000000000",
            "/api/v1/correlation/timeline",
        ] {
            assert_eq!(
                required_permission(&Method::GET, path),
                Some(Permission::ReadCorrelation),
                "{path}"
            );
        }
        // 写方法默认拒绝
        assert_eq!(
            required_permission(&Method::POST, "/api/v1/correlation/timeline"),
            None
        );
    }

    #[tokio::test]
    async fn correlation_requires_token_and_loopback_route() {
        use crate::routes::build_router;
        use aegirn_app_core::ModuleHealth;
        use aegirn_auth::TokenVerifier;
        use aegirn_diagnostics::HealthAggregator;

        let health = HealthAggregator::new();
        health.update(ModuleHealth::healthy("test")).unwrap();
        let state = AppState::new(
            TokenVerifier::from_token("secret-token"),
            std::sync::Arc::new(health),
            None,
            aegirn_auth::Role::Administrator,
            std::time::Duration::from_secs(5),
        );
        let router = build_router(state);
        let response = router
            .oneshot(
                Request::builder()
                    .uri("/api/v1/correlation/timeline?entity=ip&entity_id=1.1.1.1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn process_dto_never_claims_running_without_exit_event() {
        let facts = InstanceFacts {
            instance_id: Uuid::new_v4(),
            device_id: Uuid::nil(),
            pid: 10,
            parent_pid: None,
            create_time: Some(Utc::now()),
            exit_time: None,
            last_observed: Utc::now(),
        };
        let row = ProcessFactsRow {
            instance_id: facts.instance_id.to_string(),
            device_id: Some(Uuid::nil().to_string()),
            pid: Some(10),
            parent_pid: None,
            create_time: facts.create_time,
            exit_time: None,
            last_observed: facts.last_observed,
            event_count: 1,
            process_event_count: 1,
            process_name: Some("demo.exe".into()),
            image_path: None,
        };
        let dto = process_dto(&row);
        assert_eq!(dto.status, "unclosed");
        assert_ne!(dto.status, "running");
        assert_eq!(dto.completeness, "missing_exit");
    }

    fn row(event_type: &str, correlation_id: Option<&str>, minutes: i64) -> TimelineRow {
        TimelineRow {
            event_id: Uuid::new_v4().to_string(),
            event_time: Utc::now() - TimeDelta::minutes(minutes),
            event_type: event_type.to_string(),
            severity: 2,
            source: "etw.test".to_string(),
            process_instance_id: Some(Uuid::new_v4().to_string()),
            correlation_id: correlation_id.map(str::to_string),
            related_entity: None,
            pid: Some(4242),
            remote_port: None,
            protocol: None,
        }
    }

    fn state_without_db() -> AppState {
        use aegirn_app_core::ModuleHealth;
        use aegirn_auth::TokenVerifier;
        use aegirn_diagnostics::HealthAggregator;

        let health = HealthAggregator::new();
        health.update(ModuleHealth::healthy("test")).unwrap();
        AppState::new(
            TokenVerifier::from_token("timeline-token"),
            std::sync::Arc::new(health),
            None,
            aegirn_auth::Role::Administrator,
            std::time::Duration::from_secs(5),
        )
    }

    async fn timeline_status(uri: &str) -> StatusCode {
        let router = crate::routes::build_router(state_without_db());
        router
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header("authorization", "Bearer timeline-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    }

    #[test]
    fn correlation_types_param_is_strictly_validated() {
        assert_eq!(parse_timeline_types(None).unwrap(), None);
        assert_eq!(
            parse_timeline_types(Some("process,file,network,dns,alert")).unwrap(),
            Some(vec![
                "process".to_string(),
                "file".to_string(),
                "network".to_string(),
                "dns".to_string(),
                "alert".to_string(),
            ])
        );
        assert_eq!(
            parse_timeline_types(Some(" dns ")).unwrap(),
            Some(vec!["dns".to_string()])
        );
        for bad in [
            "",           // 空值
            "   ",        // 全空白
            ",",          // 只有分隔符
            "process,",   // 尾部空项
            ",dns",       // 首部空项
            "process,,dns",
            "system", // 未知类型
            "DNS",    // 大小写不符白名单
            "process,process",
        ] {
            assert!(parse_timeline_types(Some(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn correlation_entity_id_must_be_uuid() {
        assert!(parse_entity_uuid(&Uuid::nil().to_string(), "correlation").is_ok());
        for bad in ["", "   ", "not-a-uuid", "82bae3b3-ca40-5210"] {
            assert!(
                parse_entity_uuid(bad, "correlation").is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn correlation_timeline_parameter_errors_are_400() {
        let uuid = Uuid::nil().to_string();
        for uri in [
            "/api/v1/correlation/timeline?entity=correlation&entity_id=".to_string(),
            // 完全缺失 entity_id
            "/api/v1/correlation/timeline?entity=correlation".to_string(),
            "/api/v1/correlation/timeline?entity=correlation&entity_id=%20%20".to_string(),
            "/api/v1/correlation/timeline?entity=correlation&entity_id=not-a-uuid".to_string(),
            format!("/api/v1/correlation/timeline?entity=correlation&entity_id={uuid}&types="),
            format!("/api/v1/correlation/timeline?entity=correlation&entity_id={uuid}&types=%20"),
            format!("/api/v1/correlation/timeline?entity=correlation&entity_id={uuid}&types=system"),
            format!(
                "/api/v1/correlation/timeline?entity=correlation&entity_id={uuid}&types=process,process"
            ),
            format!(
                "/api/v1/correlation/timeline?entity=correlation&entity_id={uuid}&types=process,"
            ),
            // types 只对 correlation 生效
            "/api/v1/correlation/timeline?entity=ip&entity_id=1.1.1.1&types=dns".to_string(),
        ] {
            assert_eq!(
                timeline_status(&uri).await,
                StatusCode::BAD_REQUEST,
                "{uri} must be 400"
            );
        }
    }

    #[tokio::test]
    async fn correlation_timeline_passes_validation_then_needs_database() {
        // 合法 UUID + 合法类型必须穿过参数校验，在没有数据库的状态下停在 503，
        // 以此证明校验分支没有过度拒绝。
        let uuid = Uuid::nil().to_string();
        let uri = format!(
            "/api/v1/correlation/timeline?entity=correlation&entity_id={uuid}&types=process,file"
        );
        assert_eq!(
            timeline_status(&uri).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[test]
    fn lineage_entries_are_exact_and_paginated() {
        let rows = vec![
            row("process", Some("00000000-0000-0000-0000-00000000000a"), 0),
            row("file", Some("00000000-0000-0000-0000-00000000000a"), 1),
            row("alert", Some("00000000-0000-0000-0000-00000000000a"), 2),
        ];
        let page = lineage_page(rows, CorrPage { limit: 2, after: None });
        assert_eq!(page.items.len(), 2);
        assert!(page.next_cursor.is_some(), "more rows must yield a cursor");
        for item in &page.items {
            assert_eq!(item.evidence.level, "exact");
            assert!(item.evidence.conclusive);
            assert!(!item.evidence.speculative);
            assert_eq!(item.evidence.basis, vec!["correlation_id_match"]);
            assert_eq!(
                item.correlation_id.as_deref(),
                Some("00000000-0000-0000-0000-00000000000a")
            );
        }

        let rows = vec![
            row("process", Some("00000000-0000-0000-0000-00000000000a"), 0),
            row("file", Some("00000000-0000-0000-0000-00000000000a"), 1),
        ];
        let page = lineage_page(rows, CorrPage { limit: 2, after: None });
        assert_eq!(page.items.len(), 2);
        assert!(page.next_cursor.is_none(), "exact fit must not paginate");
    }

    #[test]
    fn evidence_dto_marks_speculative_links() {
        let weak = EvidenceDto::from_reason(&CorrelationReason::new(
            CorrelationKind::NetworkRemoteIp,
            vec![aegirn_correlation::CorrelationBasis::SameTuple],
        ));
        assert!(!weak.conclusive);
        assert!(weak.speculative);
        assert_eq!(weak.level, "weak");

        let exact = EvidenceDto::from_reason(&CorrelationReason::new(
            CorrelationKind::ProcessNetwork,
            vec![aegirn_correlation::CorrelationBasis::InstanceIdMatch],
        ));
        assert!(exact.conclusive);
        assert!(!exact.speculative);
    }
}
