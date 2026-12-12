import type {
  HealthResponse,
  MonitoringSnapshot,
  PipelineStatusResponse,
} from '../../types/api';
import type { CollectorHealth, HealthSnapshotWithCollectors } from './types';

/** 确定性测试数据，不代表任何真实事件。 */
const NOW = '2026-12-12T12:00:00.000000Z';

export function collector(overrides: Partial<CollectorHealth> = {}): CollectorHealth {
  return {
    lane: 'process',
    status: 'healthy',
    depth: 10,
    capacity: 100,
    utilization_pct: 10,
    watermark: 'normal',
    dropped: 0,
    protection_failures: 0,
    persist_failures: 0,
    persist_p99_ms: 12,
    ...overrides,
  };
}

export function healthSnapshot(
  overrides: Partial<HealthSnapshotWithCollectors> = {},
): HealthSnapshotWithCollectors {
  return {
    status: 'healthy',
    sampled_at: NOW,
    queue: 'healthy',
    backpressure: 'healthy',
    wal: 'healthy',
    mysql: 'healthy',
    batch_writer: 'healthy',
    last_persisted_at: NOW,
    last_error_at: null,
    degradation_reasons: [],
    critical_faults: [],
    collectors: [
      collector(),
      collector({
        lane: 'file',
        status: 'degraded',
        depth: 90,
        capacity: 100,
        utilization_pct: 90,
        watermark: 'high',
        dropped: 5,
        persist_failures: 1,
        persist_p99_ms: 230,
      }),
    ],
    scheduler: 'healthy',
    ...overrides,
  };
}

export function healthResponse(overrides: Partial<HealthResponse> = {}): HealthResponse {
  return {
    status: 'healthy',
    generated_at: NOW,
    modules: [{ name: 'api', status: 'healthy', message: null }],
    database_ok: true,
    pipeline: healthSnapshot(),
    version: {
      product: 'Unified Security Platform',
      version: '0.1.0',
      build: 'test',
      schema_version: 1,
    },
    ...overrides,
  };
}

export function monitoringSnapshot(): MonitoringSnapshot {
  return {
    health: healthSnapshot(),
    metrics: {
      sampled_at: NOW,
      event_received_per_second: 12.5,
      queue: {
        received: 120,
        enqueued: 118,
        queue_full: 2,
        consumed: 110,
        consumer_errors: 0,
        consumer_restarts: 0,
        consumers: { configured: 2, alive: 2, busy: 1, backing_off: 0 },
        dropped: 5,
        protection_failures: 0,
        queue_len: 90,
        queue_capacity: 100,
        utilization_pct: 90,
        watermark: 'high',
        ingress_latency: null,
      },
      drops: { by_reason: { queue_full: 3, dedup: 4 }, by_severity: {} },
      processing: null,
      wal: null,
      database: {
        connected: true,
        pool_connections: null,
        idle_connections: null,
        active_connections: null,
      },
      batch_writer: null,
      persistence: null,
    },
    history: [],
  };
}

export function pipelineStatus(): PipelineStatusResponse {
  return {
    health: healthSnapshot(),
    queue: monitoringSnapshot().metrics.queue,
    consumers: { state: 'running', configured: 2, alive: 2, busy: 1, backing_off: 0 },
    database_connected: true,
  };
}
