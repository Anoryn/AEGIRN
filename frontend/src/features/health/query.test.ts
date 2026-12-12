import { describe, expect, it } from 'vitest';
import {
  classifyLoadState,
  collectorView,
  databaseStatus,
  deriveOverallTone,
  describeReasons,
  describeStatus,
  healthSnapshotOf,
  healthTimes,
  normalizeStatus,
  queueDepthView,
  sumDropEvents,
  toneColor,
} from './query';
import type { HealthData } from './types';
import {
  collector,
  healthResponse,
  healthSnapshot,
  monitoringSnapshot,
  pipelineStatus,
} from './testFixtures';

describe('健康状态归一化', () => {
  it('按契约区分 6 种状态，unhealthy 归为 failed', () => {
    expect(normalizeStatus('healthy')).toBe('healthy');
    expect(normalizeStatus('degraded')).toBe('degraded');
    expect(normalizeStatus('failed')).toBe('failed');
    expect(normalizeStatus('unhealthy')).toBe('failed');
    expect(normalizeStatus('recovering')).toBe('recovering');
    expect(normalizeStatus('stopping')).toBe('stopping');
  });

  it('null / 未知字符串不得标绿', () => {
    expect(normalizeStatus(null)).toBe('unknown');
    expect(normalizeStatus(undefined)).toBe('unknown');
    expect(normalizeStatus('mystery')).toBe('unknown');
    expect(describeStatus(null).label).toBe('未知');
    expect(describeStatus(null).color).toBe('default');
    expect(toneColor('unknown')).toBe('default');
    expect(describeStatus('unhealthy').label).toBe('不健康');
    expect(describeStatus('unhealthy').tone).toBe('failed');
  });
});

describe('总体健康推导', () => {
  it('全部正常才返回 healthy', () => {
    expect(deriveOverallTone(['healthy', 'healthy'])).toBe('healthy');
    expect(deriveOverallTone([])).toBe('unknown');
  });

  it('故障优先于降级，未知不得被健康覆盖', () => {
    expect(deriveOverallTone(['healthy', 'degraded', 'failed'])).toBe('failed');
    expect(deriveOverallTone(['healthy', 'degraded'])).toBe('degraded');
    expect(deriveOverallTone(['healthy', null])).toBe('unknown');
    expect(deriveOverallTone(['healthy', 'recovering'])).toBe('recovering');
    expect(deriveOverallTone(['healthy', 'stopping'])).toBe('stopping');
  });
});

describe('数据读取与 Not Implemented 判定', () => {
  const data: HealthData = {
    health: healthResponse(),
    metrics: monitoringSnapshot(),
    status: pipelineStatus(),
  };

  it('快照优先取 metrics.health，并在缺失时回退', () => {
    expect(healthSnapshotOf(data)?.sampled_at).toBe('2026-12-12T12:00:00.000000Z');
    expect(healthSnapshotOf({ health: healthResponse(), metrics: null, status: null })?.status).toBe(
      'healthy',
    );
    expect(healthSnapshotOf({ health: null, metrics: null, status: null })).toBeNull();
  });

  it('collectors 缺失或空数组都不补造数据', () => {
    expect(collectorView(null).state).toBe('missing');
    expect(collectorView(healthSnapshot({ collectors: undefined })).state).toBe('missing');
    expect(collectorView(healthSnapshot({ collectors: [] })).state).toBe('empty');
    const view = collectorView(healthSnapshot());
    expect(view.state).toBe('available');
    expect(view.items.map((item) => item.lane)).toEqual(['process', 'file']);
    expect(view.items[1]).toMatchObject({
      status: 'degraded',
      depth: 90,
      capacity: 100,
      dropped: 5,
      persist_failures: 1,
      persist_p99_ms: 230,
    });
  });

  it('队列深度与丢弃总数来自真实字段，无样本返回 null', () => {
    expect(queueDepthView(data.metrics, data.status)).toEqual({
      depth: 90,
      capacity: 100,
      utilization: 90,
    });
    expect(queueDepthView(null, null)).toEqual({
      depth: null,
      capacity: null,
      utilization: null,
    });
    expect(sumDropEvents(data.metrics, data.status)).toBe(7);
    expect(sumDropEvents(null, null)).toBeNull();
  });

  it('数据库状态优先使用 /health 的探测结果', () => {
    expect(databaseStatus(data)).toBe(true);
    expect(databaseStatus({ ...data, health: healthResponse({ database_ok: false }) })).toBe(false);
    expect(
      databaseStatus({
        health: null,
        metrics: null,
        status: null,
      }),
    ).toBeNull();
  });

  it('更新时间分别取 sampled_at 与 generated_at', () => {
    expect(healthTimes(data)).toEqual({
      sampledAt: '2026-12-12T12:00:00.000000Z',
      generatedAt: '2026-12-12T12:00:00.000000Z',
    });
    expect(healthTimes({ health: null, metrics: null, status: null })).toEqual({
      sampledAt: null,
      generatedAt: null,
    });
  });

  it('降级码翻译后保留未登记码', () => {
    expect(describeReasons(['queue_backpressure', 'new_code'])).toEqual(['队列背压', 'new_code']);
  });

  it('采集器字段可单独覆盖而不影响其他 lane', () => {
    const file = collector({ lane: 'file', protection_failures: 2 });
    expect(file.protection_failures).toBe(2);
    expect(file.dropped).toBe(0);
  });
});

describe('统一数据状态机', () => {
  const base = { hasLoadedOnce: true, loading: false, settled: 3, succeeded: 3, hasData: true };

  it('区分 Initial / Refreshing / Success / Empty / Error / Partial', () => {
    expect(classifyLoadState({ ...base, hasLoadedOnce: false, loading: true })).toBe('initial');
    expect(classifyLoadState({ ...base, loading: true })).toBe('refreshing');
    expect(classifyLoadState({ ...base, loading: false })).toBe('success');
    expect(classifyLoadState({ ...base, hasData: false })).toBe('empty');
    expect(classifyLoadState({ ...base, succeeded: 0, hasData: false })).toBe('error');
    expect(classifyLoadState({ ...base, succeeded: 2 })).toBe('partial');
  });
});
