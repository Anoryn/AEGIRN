export type OverallStatus = 'healthy' | 'degraded' | 'unhealthy';
export type RuntimeStatus = 'healthy' | 'degraded' | 'failed' | 'recovering' | 'stopping';
export type WalStatus = RuntimeStatus;

export interface ModuleHealth {
  name: string;
  status: string;
  message: string | null;
}

export interface HealthResponse {
  status: OverallStatus;
  generated_at: string;
  modules: ModuleHealth[];
  database_ok: boolean;
  pipeline: PipelineHealthSnapshot | null;
  version: VersionResponse;
}

export interface PipelineHealthSnapshot {
  status: RuntimeStatus;
  sampled_at: string;
  queue: RuntimeStatus | null;
  backpressure: RuntimeStatus | null;
  wal: RuntimeStatus | null;
  mysql: RuntimeStatus | null;
  batch_writer: RuntimeStatus | null;
  last_persisted_at: string | null;
  last_error_at: string | null;
  degradation_reasons: string[];
  critical_faults: string[];
}

export interface LatencySnapshot {
  count: number;
  min_us: number;
  max_us: number;
  average_us: number;
  p50_us: number;
  p95_us: number;
  p99_us: number;
}

export interface ConsumerSnapshot {
  configured: number;
  alive: number;
  busy: number;
  backing_off: number;
}

export interface PipelineHealth {
  received: number;
  enqueued: number;
  queue_full: number;
  consumed: number;
  consumer_errors: number;
  consumer_restarts: number;
  consumers: ConsumerSnapshot;
  dropped: number;
  protection_failures: number;
  queue_len: number;
  queue_capacity: number;
  utilization_pct: number;
  watermark: string;
  ingress_latency: LatencySnapshot | null;
}

export interface DropTotals {
  by_reason: Record<string, number>;
  by_severity: Record<string, number>;
}

export interface ProcessingMetrics {
  event_filtered: number;
  event_deduplicated: number;
  filter_latency: LatencySnapshot | null;
  normalize_latency: LatencySnapshot | null;
  dedup_latency: LatencySnapshot | null;
}

export interface WalSpaceUsage {
  wal_bytes: number;
  quota_bytes: number;
  disk_free_bytes: number;
  segments: number;
  current_segment_bytes: number;
  available_quota_bytes: number;
  quota_warning: boolean;
  disk_space_low: boolean;
}

export interface WalMetrics {
  status: WalStatus;
  recovery_status: WalStatus;
  recovered_tails: number;
  space: WalSpaceUsage | null;
  unacked_events: number;
  acked_events: number;
  acked_sequence: number;
  write_attempts: number;
  write_failures: number;
  sync_attempts: number;
  sync_failures: number;
  appended_events: number;
  synced_on_append_events: number;
  last_error_at: string | null;
  append_latency: LatencySnapshot | null;
  sync_latency: LatencySnapshot | null;
}

export interface DatabaseMetrics {
  connected: boolean | null;
  pool_connections: number | null;
  idle_connections: number | null;
  active_connections: number | null;
}

export interface BatchMetrics {
  event_persisted: number;
  event_persist_failed: number;
  event_retry: number;
  duplicate_rows: number;
  batches_submitted: number;
  batches_succeeded: number;
  batches_failed: number;
  events_submitted: number;
  average_batch_size: number | null;
  last_success_at: string | null;
  last_error_at: string | null;
  write_latency: LatencySnapshot | null;
}

export interface PersistenceMetrics {
  event_replay: number;
  event_replay_failed: number;
  /** 因不可重试错误被隔离到死信的事件数。 */
  event_quarantined: number;
  event_processing_latency: LatencySnapshot | null;
}

/** GET /api/v1/pipeline/metrics 的容量治理快照（后端 CapacityMetrics）。 */
export interface CapacityMetrics {
  /** normal / warning / protect / recovery。 */
  state: 'normal' | 'warning' | 'protect' | 'recovery';
  /** 应用层预算字节数；0 表示未启用上限。 */
  capacity_bytes: number;
  /** 实测 data + index 占用字节数。 */
  used_bytes: number;
  /** 预算未启用时为 null，不填 0。 */
  percent_used: number | null;
  dropped_ordinary: number;
  dropped_process: number;
  dropped_file: number;
  dropped_network: number;
  dropped_dns: number;
  transitions: number;
  protect_entries: number;
  last_change_at: string | null;
  disk_pressure: boolean;
  binlog_pressure: boolean;
  protecting: boolean;
  binlog_bytes: number | null;
}

export interface PipelineMetrics {
  sampled_at: string;
  event_received_per_second: number | null;
  queue: PipelineHealth | null;
  drops: DropTotals | null;
  processing: ProcessingMetrics | null;
  wal: WalMetrics | null;
  database: DatabaseMetrics;
  batch_writer: BatchMetrics | null;
  persistence: PersistenceMetrics | null;
  /** 容量治理快照；旧后端或采样缺失时缺省或为 null。 */
  capacity?: CapacityMetrics | null;
}

export interface MetricHistoryPoint {
  sampled_at: string;
  event_received_per_second: number | null;
  queue_length: number | null;
  wal_bytes_used: number | null;
  event_persisted: number | null;
}

export interface MonitoringSnapshot {
  health: PipelineHealthSnapshot;
  metrics: PipelineMetrics;
  history: MetricHistoryPoint[];
}

/** GET /api/v1/pipeline/status */
export interface PipelineStatusResponse {
  health: PipelineHealthSnapshot;
  queue: PipelineHealth | null;
  consumers: (ConsumerSnapshot & { state: string }) | null;
  database_connected: boolean | null;
}

export interface EventSummary {
  event_id: string;
  device_id: string | null;
  event_type: string;
  event_time: string;
  ingest_time: string;
  source: string;
  process_instance_id: string | null;
  severity: number;
  correlation_id: string | null;
  schema_version: number;
  summary: string | null;
}

export interface EventPage {
  items: EventSummary[];
  start: string;
  end: string;
  page_size: number;
  next_cursor: string | null;
}

export interface EventDetail extends EventSummary {
  processing_status: string;
  payload_status: string;
  payload: Record<string, unknown> | null;
}

export interface SystemStatusResponse {
  uptime_seconds: number;
  server_time: string;
  database_connected: boolean;
  capture_enabled: boolean;
  network_block_enabled: boolean;
}

export interface VersionResponse {
  product: string;
  version: string;
  build: string;
  schema_version: number;
}

// ---- M5-F 风险事件（只读，来自 /api/v1/risk-events 与 /api/v1/detection/rules）----

/** 与后端 RiskLevel::as_str 一致，不做前端重排。 */
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

/**
 * GET /api/v1/risk-events 的单条摘要，与后端 RiskEventSummary 一一对应。
 *
 * `event_time` 是后端响应中的既有字段（复合主键 `(event_id, event_time)` 与 keyset 所需），
 * 详情/证据端点必须携带它才能命中主键。此处声明为可选：既有测试 fixture 未包含该字段，
 * 前端在缺失时明确提示“无法按复合主键读取详情”，不猜测时间。
 */
export interface RiskEventSummary {
  event_id: string;
  event_time?: string;
  rule_id: string;
  rule_version: string;
  risk_level: RiskLevel;
  reason: string;
  confidence: number;
  source_event_time: string;
  detected_at: string;
  process_instance_id: string | null;
}

/** GET /api/v1/risk-events 的游标分页响应（limit + after）。 */
export interface RiskEventPage {
  items: RiskEventSummary[];
  next_cursor: string | null;
  limit: number;
}

/** GET /api/v1/detection/rules 的单条规则元数据。 */
export interface DetectionRule {
  id: string;
  name: string;
  version: string;
  risk_level: RiskLevel;
  enabled: boolean;
  event_types: string[];
}

/**
 * GET /api/v1/risk-events/:event_id/evidence?event_time=… 的响应。
 * 契约见 `backend/crates/app-api/src/risk_events.rs` 的 `EvidenceResponse`。
 */
export interface RiskEventEvidence {
  event_id: string;
  rule_id: string;
  evidence: Record<string, unknown>;
}

/** 证据完整性：引用事件当前是否仍可查询（后端 `EvidenceIntegrityResponse`）。 */
export type EvidenceIntegrityStatus = 'complete' | 'partial' | 'missing' | 'unknown';

export interface EvidenceIntegrity {
  status: EvidenceIntegrityStatus;
  referenced: number;
  found: number;
  missing: number;
  declared: number;
  references_truncated: boolean;
}

/**
 * GET /api/v1/risk-events/:event_id?event_time=... 的详情响应。
 * 后端为摘要字段 + `device_id` / `source` / `severity` / `evidence` / `source_event_ids` 的扁平结构
 * （见 `backend/crates/app-api/src/risk_events.rs` 的 `RiskEventDetail`）。
 */
export interface RiskEventDetail extends RiskEventSummary {
  device_id?: string | null;
  source?: string;
  severity?: number;
  evidence: Record<string, unknown>;
  source_event_ids: string[];
  /** 证据完整性核对结果；`null` 表示本次核对不可用（数据库错误时后端如实缺省）。 */
  evidence_integrity?: EvidenceIntegrity | null;
}

// ---- M5-FE 阶段 4：告警统计 / 进程 / 网络 / DNS 只读展示 ----

/**
 * GET /api/v1/risk-events/stats
 * `unhandled` 恒为 null（无真实数据源），必须配合 `unhandled_source` 判定，
 * 前端显示"暂不可用"，不得当作 0。
 */
export interface RiskStatsResponse {
  start: string;
  end: string;
  total: number;
  by_level: Record<RiskLevel, number>;
  today_new: number;
  unhandled: number | null;
  unhandled_source: 'not_implemented' | string;
  generated_at: string;
}

export type ProcessRuntimeStatus = 'running' | 'exited';

/** GET /api/v1/processes 的单条实例（以 instance_id 标识，PID 仅属性）。 */
export interface ProcessSummary {
  instance_id: string;
  device_id: string;
  pid: number;
  process_name: string;
  image_path: string | null;
  parent_pid: number | null;
  parent_instance_id: string | null;
  create_time: string | null;
  exit_time: string | null;
  last_event_time: string;
  event_count: number;
  status: ProcessRuntimeStatus;
  /** 是否存在非空命令行；命令行明文永不返回前端。 */
  command_line_available: boolean;
  completeness: string[];
}

export interface ProcessPage {
  items: ProcessSummary[];
  start: string;
  end: string;
  limit: number;
  next_cursor: string | null;
}

export interface ProcessTimelineEntry {
  event_id: string;
  event_time: string;
  action: 'start' | 'exit' | string;
  source: string;
}

/** GET /api/v1/processes/{instance_id} */
export interface ProcessDetail extends ProcessSummary {
  timeline: ProcessTimelineEntry[];
}

/** GET /api/v1/network/events */
export interface NetworkEventRow {
  event_id: string;
  event_time: string;
  process_instance_id: string | null;
  severity: number;
  protocol: string;
  local_addr: string;
  local_port: number;
  remote_addr: string;
  remote_port: number;
  direction: string;
  state: string;
  pid: number | null;
  completeness: string[];
}

export interface NetworkEventPage {
  items: NetworkEventRow[];
  start: string;
  end: string;
  limit: number;
  next_cursor: string | null;
}

/** 分布统计中的具名计数项（协议 / IP / 端口 / 域名 / 查询类型 / 状态）。 */
export interface NamedCount {
  name: string;
  count: number;
}

/** 趋势时间桶。 */
export interface TrendBucket {
  bucket: string;
  count: number;
}

/** GET /api/v1/network/stats */
export interface NetworkStatsResponse {
  start: string;
  end: string;
  total: number;
  by_protocol: NamedCount[];
  top_remote_ips: NamedCount[];
  top_remote_ports: NamedCount[];
  trend: TrendBucket[];
}

/**
 * GET /api/v1/dns/events
 * `query_status` 四态透传：success / no_records / failure / timeout。
 * `has_response = answer_ips.length > 0`；空数组显示"未采集到应答"。
 */
export interface DnsEventRow {
  event_id: string;
  event_time: string;
  process_instance_id: string | null;
  severity: number;
  query_name: string;
  query_type: string;
  query_status: string;
  response_code: number;
  duration_ms: number;
  answer_ips: string[];
  has_response: boolean;
  pid: number | null;
  completeness: string[];
}

export interface DnsEventPage {
  items: DnsEventRow[];
  start: string;
  end: string;
  limit: number;
  next_cursor: string | null;
}

/** GET /api/v1/dns/stats */
export interface DnsStatsResponse {
  start: string;
  end: string;
  total: number;
  by_query_type: NamedCount[];
  by_status: NamedCount[];
  top_domains: NamedCount[];
  trend: TrendBucket[];
}

// ---------------------------------------------------------------------------
// 阶段 4 / M6 关联调查（/api/v1/correlation/*）
// ---------------------------------------------------------------------------

/** 证据等级。exact/strong 可作为确定事实；probable/weak 必须标注为推测。 */
export type EvidenceLevel = 'exact' | 'strong' | 'probable' | 'weak' | 'unconfirmed';

export interface CorrelationEvidence {
  level: EvidenceLevel;
  basis: string[];
  summary: string;
  algorithm_version: string;
  /** 服务端判定：是否可作为确定事实展示。前端不得自行改写。 */
  conclusive: boolean;
  /** 服务端判定：是否属推测性关联。 */
  speculative: boolean;
}

export interface CorrelationWindow {
  start: string;
  end: string;
}

export interface CorrelationGap {
  code: string;
  message: string;
}

export interface CorrelationEntity {
  type: 'process_instance' | 'ip' | 'domain' | 'alert';
  id: string;
  label: string | null;
}

export interface CorrelationLink {
  relation: string;
  target_type: string;
  target_id: string;
  label: string | null;
  evidence: CorrelationEvidence;
  occurrence_count: number;
  first_seen: string | null;
  last_seen: string | null;
}

export interface CorrelationTimelineEntry {
  event_id: string;
  event_time: string;
  event_type: string;
  severity: number;
  source: string;
  process_instance_id: string | null;
  related_entity: string | null;
  evidence: CorrelationEvidence;
}

export interface CorrelationTimelinePage {
  items: CorrelationTimelineEntry[];
  limit: number;
  next_cursor: string | null;
}

export interface CorrelationProcessRef {
  instance_id: string;
  pid: number | null;
  process_name: string | null;
  create_time: string | null;
  exit_time: string | null;
}

export interface CorrelationProcessFacts {
  instance_id: string;
  pid: number | null;
  process_name: string | null;
  image_path: string | null;
  create_time: string | null;
  exit_time: string | null;
  last_observed: string;
  /** exited=观测到退出；unclosed=未观测到退出（**不代表仍在运行**）。 */
  status: 'exited' | 'unclosed';
  completeness: 'complete' | 'missing_create' | 'missing_exit' | 'missing_both';
  event_count: number;
  process_event_count: number;
}

export interface CorrelationLineage {
  state: 'resolved' | 'ambiguous' | 'missing' | 'unresolved';
  evidence: CorrelationEvidence;
  candidates: CorrelationProcessRef[];
}

/** GET /api/v1/correlation/processes/{instance_id} */
export interface CorrelationProcessBundle {
  entity: CorrelationEntity;
  device_id: string | null;
  window: CorrelationWindow;
  process: CorrelationProcessFacts;
  parent: CorrelationLineage;
  children: CorrelationLineage;
  links: CorrelationLink[];
  timeline: CorrelationTimelinePage;
  gaps: CorrelationGap[];
  generated_at: string;
}

export interface PidHistoryResponse {
  device_id: string | null;
  pid: number;
  window: CorrelationWindow;
  instances: CorrelationProcessRef[];
  gaps: CorrelationGap[];
  generated_at: string;
}

export interface CorrelationEventFacts {
  event_id: string;
  event_time: string;
  event_type: string;
  device_id: string;
  severity: number;
  source: string;
  pid: number | null;
  process_instance_id: string | null;
  remote_addr: string | null;
  remote_port: number | null;
  protocol: string | null;
  local_addr: string | null;
  local_port: number | null;
  query_name: string | null;
  query_type: string | null;
  query_status: string | null;
  answer_ips: string[];
  conn_id: string | null;
  collector_attribution: string | null;
}

/** GET /api/v1/correlation/events/{event_id}?event_time= */
export interface CorrelationEventProcess {
  event: CorrelationEventFacts;
  attribution: 'exact' | 'attributed' | 'ambiguous' | 'unattributable';
  evidence: CorrelationEvidence;
  candidates: CorrelationProcessRef[];
  connections: CorrelationLink[];
  gaps: CorrelationGap[];
  generated_at: string;
}

export interface CorrelationIpSummary {
  network_event_count: number;
  dns_query_count: number;
  distinct_process_instances: number;
  protocols: NamedCount[];
  remote_ports: NamedCount[];
}

/** GET /api/v1/correlation/ip/{address} */
export interface CorrelationIpBundle {
  entity: CorrelationEntity;
  device_id: string | null;
  window: CorrelationWindow;
  summary: CorrelationIpSummary;
  processes: CorrelationProcessRef[];
  dns_evidence: CorrelationLink[];
  timeline: CorrelationTimelinePage;
  gaps: CorrelationGap[];
  generated_at: string;
}

export interface CorrelationDomainSummary {
  dns_query_count: number;
  status_breakdown: Record<string, number>;
  answer_ips: string[];
  queries_with_response: number;
}

/** GET /api/v1/correlation/domains/{domain} */
export interface CorrelationDomainBundle {
  entity: CorrelationEntity;
  device_id: string | null;
  window: CorrelationWindow;
  summary: CorrelationDomainSummary;
  processes: CorrelationProcessRef[];
  ips: CorrelationLink[];
  timeline: CorrelationTimelinePage;
  gaps: CorrelationGap[];
  generated_at: string;
}

export interface CorrelationAlertDetail {
  rule_id: string | null;
  risk_level: string | null;
  reason: string | null;
  confidence: number | null;
  severity: number;
  evidence_event_count: number;
}

/** GET /api/v1/correlation/alerts/{event_id} */
export interface CorrelationAlertBundle {
  entity: CorrelationEntity;
  device_id: string | null;
  window: CorrelationWindow;
  alert: CorrelationAlertDetail;
  processes: CorrelationProcessRef[];
  referenced_events: CorrelationTimelineEntry[];
  timeline: CorrelationTimelinePage;
  gaps: CorrelationGap[];
  generated_at: string;
}

/** GET /api/v1/correlation/timeline */
export interface CorrelationUnifiedTimeline {
  entity: CorrelationEntity;
  device_id: string | null;
  window: CorrelationWindow;
  timeline: CorrelationTimelinePage;
  gaps: CorrelationGap[];
  generated_at: string;
}

// ---------------------------------------------------------------------------
// 本地 LLM 研判（/api/v1/llm/status、/api/v1/llm/analyze）
// ---------------------------------------------------------------------------

/** GET/PUT /api/v1/protection/policy 的防护策略开关（PATCH 全量语义：PUT 必须携带全部 5 个布尔字段）。 */
export interface ProtectionPolicy {
  paused: boolean;
  behavior_correlation: boolean;
  malicious_file_drop: boolean;
  persistence_monitoring: boolean;
  large_file_monitoring: boolean;
}

/** GET /api/v1/llm/status 的推理服务状态。 */
export interface LlmStatus {
  enabled: boolean;
  configured: boolean;
  model: string;
  endpoint_host: string;
  available: boolean;
  detail: string;
}

/** POST /api/v1/llm/analyze 的单条证据，字段与后端 EvidenceInput 一致。 */
export interface LlmEvidenceInput {
  event_id: string;
  event_type: string;
  summary: string;
  process_path?: string | null;
  command_line?: string | null;
  identity?: string | null;
  domain?: string | null;
}

/** POST /api/v1/llm/analyze 请求体。 */
export interface LlmAnalyzeRequest {
  alert_id: string;
  evidence: LlmEvidenceInput[];
  profile_note?: string | null;
}

/** 模型裁决的风险等级，仅四值，与后端 RiskLevel 一致。 */
export type LlmRiskLevel = 'high' | 'medium' | 'low' | 'info';

/** 复核标记，与后端 ReviewFlag 的 snake_case 序列化一致。 */
export type LlmReviewFlag =
  | 'low_confidence'
  | 'fabricated_evidence_ref'
  | 'contradictory'
  | 'suspected_injection';

export interface LlmVerdict {
  risk_level: LlmRiskLevel;
  reasons: string[];
  suggested_actions: string[];
  /** 0.0 ~ 1.0。 */
  confidence: number;
  evidence_refs: string[];
}

export interface LlmAnalyzeResponse {
  request_id: string;
  alert_id: string;
  verdict: LlmVerdict;
  needs_review: boolean;
  review_flags: LlmReviewFlag[];
  model: string;
  duration_ms: number;
}

/** GET /api/v1/llm/history?limit=20 的单条研判历史（已落库摘要，非完整裁决）。 */
export interface AnalysisHistoryItem {
  request_id: string;
  alert_id: string;
  model: string;
  risk_level: LlmRiskLevel;
  /** 0.0 ~ 1.0。 */
  confidence: number;
  /** 后端已按字符数截断的理由摘要。 */
  reasons_summary: string;
  evidence_refs: string[];
  needs_review: boolean;
  review_flags: LlmReviewFlag[];
  duration_ms: number;
  /** RFC3339 UTC。 */
  created_at: string;
}
