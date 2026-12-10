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
