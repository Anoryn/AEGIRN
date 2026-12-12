import { describe, expect, it } from 'vitest';
import {
  DETECTION_RULES_PATH,
  RISK_LEVEL_META,
  buildRiskEventQuery,
  evidencePath,
  normalizeEvidence,
  normalizeRules,
} from './query';

describe('risk event query helpers', () => {
  it('编码全部分页与过滤参数', () => {
    const url = buildRiskEventQuery({
      level: 'high',
      ruleId: 'net.high_conn_rate.v1',
      ip: '203.0.113.7',
      domain: 'example.com',
      from: '2026-12-10T11:00:00.000Z',
      to: '2026-12-10T12:00:00.000Z',
      limit: 25,
      after: 'cursor-1',
    });
    expect(url).toContain('level=high');
    expect(url).toContain('rule_id=net.high_conn_rate.v1');
    expect(url).toContain('ip=203.0.113.7');
    expect(url).toContain('domain=example.com');
    expect(url).toContain('from=2026-12-10T11%3A00%3A00.000Z');
    expect(url).toContain('to=2026-12-10T12%3A00%3A00.000Z');
    expect(url).toContain('limit=25');
    expect(url).toContain('after=cursor-1');
  });

  it('省略空过滤项，仅保留 limit', () => {
    expect(buildRiskEventQuery({ limit: 50 })).toBe('/api/v1/risk-events?limit=50');
  });

  it('风险等级颜色语义清晰且固定', () => {
    expect(RISK_LEVEL_META.low).toEqual({ label: '低', color: 'blue' });
    expect(RISK_LEVEL_META.medium).toEqual({ label: '中', color: 'gold' });
    expect(RISK_LEVEL_META.high).toEqual({ label: '高', color: 'orange' });
    expect(RISK_LEVEL_META.critical).toEqual({ label: '严重', color: 'red' });
  });

  it('证据路径对事件 ID 做 URI 编码', () => {
    expect(evidencePath('a/b')).toBe('/api/v1/risk-events/a%2Fb/evidence');
    expect(DETECTION_RULES_PATH).toBe('/api/v1/detection/rules');
  });

  it('规则响应兼容数组与 { rules } 两种形式', () => {
    const rule = { id: 'r', name: '规则', version: '1.0.0', risk_level: 'low', enabled: true, event_types: [] };
    expect(normalizeRules([rule])).toEqual([rule]);
    expect(normalizeRules({ rules: [rule] })).toEqual([rule]);
    expect(normalizeRules({})).toEqual([]);
  });

  it('证据归一化兼容 payload 包裹并过滤非字符串 ID', () => {
    const body = {
      payload: {
        evidence: { count: 3 },
        source_event_ids: ['abc', 42, null],
        process_context: { pid: 1 },
        network_context: null,
      },
    };
    expect(normalizeEvidence(body)).toEqual({
      evidence: { count: 3 },
      sourceEventIds: ['abc'],
      processContext: { pid: 1 },
      networkContext: null,
    });
  });

  it('证据缺失时返回空值而非伪造数据', () => {
    expect(normalizeEvidence({})).toEqual({
      evidence: {},
      sourceEventIds: [],
      processContext: null,
      networkContext: null,
    });
  });
});
