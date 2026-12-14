import { describe, expect, it } from 'vitest';
import {
  DEFAULT_SOURCE_WINDOW_SECONDS,
  DETECTION_RULES_PATH,
  RISK_LEVEL_META,
  buildRiskEventQuery,
  evidenceWindowSeconds,
  formatConfidence,
  formatDomain,
  formatIp,
  isDomainLike,
  isIpAddress,
  linkedEventQuery,
  normalizeEvidence,
  normalizeRiskEventDetail,
  normalizeRules,
  normalizeEvidenceIntegrity,
  riskEventDetailPath,
  riskEventEvidencePath,
  riskLevelMeta,
  sourceEventWindow,
  summarizeEvidenceAddresses,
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
    expect(riskLevelMeta(null)).toEqual({ label: '—', color: 'default' });
    expect(riskLevelMeta('unknown-level')).toEqual({ label: 'unknown-level', color: 'default' });
  });

  it('详情路径携带必需的时间主键并编码事件 ID', () => {
    expect(riskEventDetailPath('a/b', '2026-12-10T11:30:00.000Z')).toBe(
      '/api/v1/risk-events/a%2Fb?event_time=2026-12-10T11%3A30%3A00.000Z',
    );
    expect(DETECTION_RULES_PATH).toBe('/api/v1/detection/rules');
  });

  it('规则响应兼容数组与 { rules } 两种形式', () => {
    const rule = { id: 'r', name: '规则', version: '1.0.0', risk_level: 'low', enabled: true, event_types: [] };
    expect(normalizeRules([rule])).toEqual([rule]);
    expect(normalizeRules({ rules: [rule] })).toEqual([rule]);
    expect(normalizeRules({})).toEqual([]);
  });

  it('证据端点按契约归一化，并构造带复合主键的路径', () => {
    expect(riskEventEvidencePath('a/b', '2026-12-10T11:30:00.000Z')).toBe(
      '/api/v1/risk-events/a%2Fb/evidence?event_time=2026-12-10T11%3A30%3A00.000Z',
    );
    const body = {
      event_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
      rule_id: 'net.high_conn_rate.v1',
      evidence: { count: 3 },
    };
    expect(normalizeEvidence(body)).toEqual(body);
    expect(normalizeEvidence({ payload: body })).toEqual(body);
  });

  it('证据缺失时返回 null，不伪造载荷', () => {
    expect(normalizeEvidence({})).toBeNull();
    expect(normalizeEvidence({ event_id: 'a' })).toBeNull();
    expect(normalizeEvidence({ evidence: {} })).toBeNull();
  });

  it('证据完整性只接受契约枚举，其余视为未核对', () => {
    expect(
      normalizeEvidenceIntegrity({
        status: 'partial',
        referenced: 7,
        found: 5,
        missing: 2,
        declared: 7,
        references_truncated: false,
      }),
    ).toEqual({
      status: 'partial',
      referenced: 7,
      found: 5,
      missing: 2,
      declared: 7,
      references_truncated: false,
    });
    expect(normalizeEvidenceIntegrity({ status: 'excellent' })).toBeNull();
    expect(normalizeEvidenceIntegrity(null)).toBeNull();
  });

  it('详情归一化读取扁平结构并保留全部展示字段', () => {
    const detail = normalizeRiskEventDetail({
      event_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
      event_time: '2026-12-10T11:30:00.000000Z',
      rule_id: 'net.high_conn_rate.v1',
      rule_version: '1.0.0',
      risk_level: 'high',
      reason: '连接数超阈值',
      confidence: 0.82,
      source_event_time: '2026-12-10T11:29:00.000000Z',
      detected_at: '2026-12-10T11:30:05.000000Z',
      process_instance_id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
      device_id: '22222222-2222-2222-2222-222222222222',
      source: 'collector-windows',
      severity: 3,
      evidence: { connection_count: 321, sample_remote_addrs: ['203.0.113.7'] },
      source_event_ids: ['cccccccc-cccc-cccc-cccc-cccccccccccc', 7],
      evidence_integrity: {
        status: 'partial',
        referenced: 2,
        found: 1,
        missing: 1,
        declared: 2,
        references_truncated: false,
      },
    });
    expect(detail).not.toBeNull();
    expect(detail?.event_time).toBe('2026-12-10T11:30:00.000000Z');
    expect(detail?.risk_level).toBe('high');
    expect(detail?.device_id).toBe('22222222-2222-2222-2222-222222222222');
    expect(detail?.severity).toBe(3);
    expect(detail?.evidence).toEqual({ connection_count: 321, sample_remote_addrs: ['203.0.113.7'] });
    expect(detail?.source_event_ids).toEqual(['cccccccc-cccc-cccc-cccc-cccccccccccc']);
    expect(detail?.evidence_integrity?.status).toBe('partial');
    expect(detail?.evidence_integrity?.missing).toBe(1);
  });

  it('详情缺少必需字段时返回 null，不填充默认值', () => {
    expect(normalizeRiskEventDetail({})).toBeNull();
    expect(
      normalizeRiskEventDetail({
        event_id: 'a',
        rule_id: 'r',
        risk_level: 'high',
        confidence: Number.NaN,
      }),
    ).toBeNull();
    expect(normalizeRiskEventDetail({ event_id: 'a', rule_id: 'r', risk_level: 'nope', confidence: 0.5 })).toBeNull();
    expect(normalizeRiskEventDetail(null)).toBeNull();
  });

  it('IP 与域名判定、格式化口径统一', () => {
    expect(isIpAddress('203.0.113.7')).toBe(true);
    expect(isIpAddress('203.0.113.999')).toBe(false);
    expect(isIpAddress('2001:DB8::7')).toBe(true);
    expect(isIpAddress('example.com')).toBe(false);
    expect(formatIp(' 2001:DB8::7 ')).toBe('2001:db8::7');
    expect(formatDomain('Example.COM.')).toBe('example.com');
    expect(isDomainLike('a.example.com')).toBe(true);
    expect(isDomainLike('203.0.113.7')).toBe(false);
    expect(isDomainLike('not a domain')).toBe(false);
    expect(formatConfidence(0.8166)).toBe('0.82');
    expect(formatConfidence(null)).toBe('—');
  });

  it('证据地址按方向键名分类，不推断、不补全', () => {
    const summary = summarizeEvidenceAddresses({
      window_secs: 60,
      connection_count: 321,
      sample_remote_addrs: ['203.0.113.7', '2001:DB8::1', '203.0.113.7'],
      sample_domains: ['Example.COM.', 'a.example.com'],
      domain: 'login.example.com',
      answer_ip: '198.51.100.9',
      local_addr: '10.0.0.5',
      process_path: 'C:\\Windows\\System32\\svchost.exe',
    });
    expect(summary.sourceIps).toEqual(['10.0.0.5']);
    expect(summary.targetIps).toEqual(['203.0.113.7', '2001:db8::1', '198.51.100.9']);
    expect(summary.otherIps).toEqual([]);
    expect(summary.domains).toEqual(['example.com', 'a.example.com', 'login.example.com']);
    expect(summarizeEvidenceAddresses(null)).toEqual({
      sourceIps: [],
      targetIps: [],
      otherIps: [],
      domains: [],
    });
    expect(summarizeEvidenceAddresses({ note: 'no addresses here' }).domains).toEqual([]);
  });

  it('来源事件检索窗口依据 source_event_time 与 window_secs 推导', () => {
    const derived = sourceEventWindow('2026-12-10T11:30:00.000Z', 60);
    expect(derived).not.toBeNull();
    expect(derived?.derived).toBe(true);
    expect(derived?.windowSeconds).toBe(60);
    expect(derived?.start).toBe('2026-12-10T11:29:59.000Z');
    expect(derived?.end).toBe('2026-12-10T11:31:01.000Z');

    const fallback = sourceEventWindow('2026-12-10T11:30:00.000Z', null);
    expect(fallback?.derived).toBe(false);
    expect(fallback?.windowSeconds).toBe(DEFAULT_SOURCE_WINDOW_SECONDS);

    expect(sourceEventWindow(null, 60)).toBeNull();
    expect(sourceEventWindow('not-a-time', 60)).toBeNull();
  });

  it('来源事件检索请求带 event_id 与时间窗口', () => {
    const url = linkedEventQuery({
      eventId: 'cccccccc-cccc-cccc-cccc-cccccccccccc',
      start: '2026-12-10T11:29:59.000Z',
      end: '2026-12-10T11:31:01.000Z',
    });
    expect(url).toContain('event_id=cccccccc-cccc-cccc-cccc-cccccccccccc');
    expect(url).toContain('start=2026-12-10T11%3A29%3A59.000Z');
    expect(url).toContain('end=2026-12-10T11%3A31%3A01.000Z');
    expect(url).toContain('page_size=1');
  });

  it('evidence.window_secs 仅在为正数时采用', () => {
    expect(evidenceWindowSeconds({ window_secs: 60 })).toBe(60);
    expect(evidenceWindowSeconds({ window_secs: 0 })).toBeNull();
    expect(evidenceWindowSeconds({ window_secs: '60' })).toBeNull();
    expect(evidenceWindowSeconds({})).toBeNull();
  });
});
