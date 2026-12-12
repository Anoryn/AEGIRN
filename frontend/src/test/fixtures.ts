import type {
  DetectionRule,
  EventDetail,
  EventPage,
  EventSummary,
  LatencySnapshot,
  MonitoringSnapshot,
  PipelineMetrics,
  PipelineStatusResponse,
  RiskEventEvidence,
  RiskEventPage,
  RiskEventSummary,
} from '../types/api';

const NOW = '2026-12-10T12:00:00.000000Z';

const latency: LatencySnapshot = {
  count: 12,
  min_us: 80,
  max_us: 9000,
  average_us: 640,
  p50_us: 500,
  p95_us: 2400,
  p99_us: 8000,
};

export function pipelineMetrics(overrides: Partial<PipelineMetrics> = {}): PipelineMetrics {
  return {
    sampled_at: NOW,
    event_received_per_second: 12.5,
    queue: {
      received: 1200,
      enqueued: 1180,
      queue_full: 0,
      consumed: 1190,
      consumer_errors: 0,
      consumer_restarts: 0,
      consumers: { configured: 2, alive: 2, busy: 1, backing_off: 0 },
      dropped: 6,
      protection_failures: 0,
      queue_len: 42,
      queue_capacity: 1000,
      utilization_pct: 4.2,
      watermark: 'normal',
      ingress_latency: latency,
    },
    drops: { by_reason: { queue_full: 6 }, by_severity: { low: 6 } },
    processing: {
      event_filtered: 30,
      event_deduplicated: 12,
      filter_latency: latency,
      normalize_latency: latency,
      dedup_latency: latency,
    },
    wal: {
      status: 'healthy',
      recovery_status: 'healthy',
      recovered_tails: 0,
      space: {
        wal_bytes: 4 * 1024 * 1024,
        quota_bytes: 512 * 1024 * 1024,
        disk_free_bytes: 80 * 1024 * 1024 * 1024,
        segments: 3,
        current_segment_bytes: 1024 * 1024,
        available_quota_bytes: 508 * 1024 * 1024,
        quota_warning: false,
        disk_space_low: false,
      },
      unacked_events: 4,
      acked_events: 1150,
      acked_sequence: 1150,
      write_attempts: 1200,
      write_failures: 0,
      sync_attempts: 1200,
      sync_failures: 0,
      appended_events: 1195,
      synced_on_append_events: 1195,
      last_error_at: null,
      append_latency: latency,
      sync_latency: latency,
    },
    database: { connected: true, pool_connections: 9, idle_connections: 6, active_connections: 2 },
    batch_writer: {
      event_persisted: 1150,
      event_persist_failed: 2,
      event_retry: 1,
      duplicate_rows: 3,
      batches_submitted: 40,
      batches_succeeded: 39,
      batches_failed: 1,
      events_submitted: 1160,
      average_batch_size: 29,
      last_success_at: NOW,
      last_error_at: null,
      write_latency: latency,
    },
    persistence: {
      event_replay: 120,
      event_replay_failed: 0,
      event_quarantined: 0,
      event_processing_latency: latency,
    },
    ...overrides,
  };
}

export function monitoringSnapshot(options: { status?: 'healthy' | 'degraded' | 'failed' } = {}): MonitoringSnapshot {
  const status = options.status ?? 'healthy';
  const metrics = pipelineMetrics();
  return {
    health: {
      status,
      sampled_at: NOW,
      queue: 'healthy',
      backpressure: 'healthy',
      wal: 'healthy',
      mysql: 'healthy',
      batch_writer: 'healthy',
      last_persisted_at: NOW,
      last_error_at: null,
      degradation_reasons: status === 'degraded' ? ['queue_backpressure'] : [],
      critical_faults: status === 'failed' ? ['wal_io_failure'] : [],
    },
    metrics,
    history: [
      {
        sampled_at: '2026-12-10T11:59:55.000000Z',
        event_received_per_second: 10,
        queue_length: 30,
        wal_bytes_used: 3 * 1024 * 1024,
        event_persisted: 1000,
      },
      {
        sampled_at: NOW,
        event_received_per_second: 12.5,
        queue_length: 42,
        wal_bytes_used: 4 * 1024 * 1024,
        event_persisted: 1150,
      },
    ],
  };
}

export function pipelineStatus(): PipelineStatusResponse {
  return {
    health: monitoringSnapshot().health,
    queue: pipelineMetrics().queue,
    consumers: { state: 'running', configured: 2, alive: 2, busy: 1, backing_off: 0 },
    database_connected: true,
  };
}

export function eventSummary(overrides: Partial<EventSummary> = {}): EventSummary {
  return {
    event_id: '11111111-1111-1111-1111-111111111111',
    device_id: '22222222-2222-2222-2222-222222222222',
    event_type: 'process',
    event_time: '2026-12-10T11:30:00.000000Z',
    ingest_time: '2026-12-10T11:30:01.000000Z',
    source: 'collector-windows',
    process_instance_id: '33333333-3333-3333-3333-333333333333',
    severity: 3,
    correlation_id: null,
    schema_version: 1,
    summary: 'C:\\Windows\\System32\\cmd.exe',
    ...overrides,
  };
}

export function eventPage(items: EventSummary[], nextCursor: string | null = null): EventPage {
  return {
    items,
    start: '2026-12-10T11:00:00.000000Z',
    end: '2026-12-10T12:00:00.000000Z',
    page_size: 25,
    next_cursor: nextCursor,
  };
}

export function eventDetail(overrides: Partial<EventDetail> = {}): EventDetail {
  return {
    ...eventSummary(),
    processing_status: 'persisted',
    payload_status: 'available',
    payload: { action: 'start', pid: 1234 },
    ...overrides,
  };
}

export const LAST_ERROR_SNAPSHOT: MonitoringSnapshot = {
  ...monitoringSnapshot({ status: 'degraded' }),
  health: {
    ...monitoringSnapshot().health,
    status: 'degraded',
    last_error_at: NOW,
    degradation_reasons: ['mysql_unavailable'],
    mysql: 'degraded',
  },
};

// ---- M5-F 风险事件测试 fixture ----
// 以下均为确定性测试数据（非真实告警），仅用于组件测试，不代表任何真实事件。

/** 测试 fixture：一条高风险事件摘要。 */
export function riskEventSummary(overrides: Partial<RiskEventSummary> = {}): RiskEventSummary {
  return {
    event_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
    rule_id: 'net.high_conn_rate.v1',
    rule_version: '1.0.0',
    risk_level: 'high',
    reason: '60 秒内连接数 321 超过阈值 200（fixture 测试数据）',
    confidence: 0.82,
    source_event_time: '2026-12-10T11:30:00.000000Z',
    detected_at: '2026-12-10T11:30:05.000000Z',
    process_instance_id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
    ...overrides,
  };
}

/** 测试 fixture：风险事件游标分页响应。 */
export function riskEventPage(items: RiskEventSummary[], nextCursor: string | null = null): RiskEventPage {
  return { items, next_cursor: nextCursor, limit: 25 };
}

/** 测试 fixture：证据详情，含结构化证据、原始事件 ID 与上下文。 */
export function riskEvidence(overrides: Partial<RiskEventEvidence> = {}): RiskEventEvidence {
  return {
    event_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
    evidence: {
      window_seconds: 60,
      connection_count: 321,
      threshold: 200,
      distinct_dst_ports: 18,
    },
    source_event_ids: [
      'cccccccc-cccc-cccc-cccc-cccccccccccc',
      'dddddddd-dddd-dddd-dddd-dddddddddddd',
    ],
    process_context: {
      process_path: 'C:\\Windows\\System32\\svchost.exe',
      pid: 2180,
    },
    network_context: {
      dst_ip: '203.0.113.7',
      dst_port: 443,
      protocol: 'tcp',
    },
    ...overrides,
  };
}

/** 测试 fixture：规则清单（含启用/停用）。 */
export function detectionRules(): DetectionRule[] {
  return [
    {
      id: 'net.high_conn_rate.v1',
      name: '高频连接检测',
      version: '1.0.0',
      risk_level: 'high',
      enabled: true,
      event_types: ['network'],
    },
    {
      id: 'dns.tunnel.v1',
      name: 'DNS 隧道检测',
      version: '0.9.1',
      risk_level: 'critical',
      enabled: false,
      event_types: ['dns'],
    },
  ];
}
