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
 * GET /api/v1/risk-events/:event_id/evidence 的证据载荷。
 * process_context / network_context 为可选：接口未返回时前端明确标注未实现，不伪造。
 */
export interface RiskEventEvidence {
  event_id?: string;
  evidence: Record<string, unknown>;
  source_event_ids?: string[];
  process_context?: Record<string, unknown> | null;
  network_context?: Record<string, unknown> | null;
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
}
