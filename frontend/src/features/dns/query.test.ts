import dayjs from 'dayjs';
import { describe, expect, it } from 'vitest';
import {
  DNS_QUERY_STATUSES,
  DNS_STATUS_META,
  PROCESS_NAME_UNAVAILABLE,
  buildDnsEventQuery,
  buildDnsStatsQuery,
  dnsStatusMeta,
  formatAnswers,
  formatDurationMs,
  rawEventDetailPath,
  trendData,
  validateWindow,
} from './query';

describe('dns query helpers', () => {
  it('编码全部列表过滤与分页参数', () => {
    const url = buildDnsEventQuery({
      start: '2026-12-12T10:00:00.000Z',
      end: '2026-12-12T11:00:00.000Z',
      queryName: 'a.example.com',
      queryType: 'A',
      queryStatus: 'timeout',
      pid: 4242,
      limit: 25,
      after: 'cur/sor+1',
    });
    expect(url).toContain('start=2026-12-12T10%3A00%3A00.000Z');
    expect(url).toContain('dns_query_name=a.example.com');
    expect(url).toContain('dns_query_type=A');
    expect(url).toContain('query_status=timeout');
    expect(url).toContain('pid=4242');
    expect(url).toContain('limit=25');
    expect(url).toContain('after=cur%2Fsor%2B1');
  });

  it('省略空过滤项，stats 缺省时无查询串', () => {
    expect(buildDnsEventQuery({ start: 'a', end: 'b', limit: 50 })).toBe(
      '/api/v1/dns/events?start=a&end=b&limit=50',
    );
    expect(buildDnsStatsQuery()).toBe('/api/v1/dns/stats');
    expect(buildDnsStatsQuery({ from: 'a', to: 'b' })).toBe('/api/v1/dns/stats?from=a&to=b');
  });

  it('时间窗校验拒绝倒置与超过 7 天', () => {
    const end = dayjs('2026-12-12T12:00:00.000Z');
    expect(validateWindow(end.subtract(1, 'day'), end)).toBeNull();
    expect(validateWindow(end, end)).toContain('早于');
    expect(validateWindow(end.subtract(8, 'day'), end)).toContain('7 天');
  });

  it('四态严格透传：timeout 不是 NXDOMAIN，no_records 不是成功', () => {
    expect([...DNS_QUERY_STATUSES]).toEqual(['success', 'no_records', 'failure', 'timeout']);
    expect(DNS_STATUS_META.timeout).toEqual({ label: '查询超时', color: 'gold' });
    expect(DNS_STATUS_META.no_records).toEqual({ label: '无记录', color: 'blue' });
    expect(dnsStatusMeta('timeout').label).not.toContain('NXDOMAIN');
    expect(dnsStatusMeta('no_records').label).not.toContain('成功');
    expect(dnsStatusMeta('success').label).toBe('查询成功');
    expect(dnsStatusMeta('failure').label).toBe('查询失败');
    expect(dnsStatusMeta('nxdomain')).toEqual({ label: 'nxdomain', color: 'default' });
    expect(dnsStatusMeta(null)).toEqual({ label: '—', color: 'default' });
  });

  it('只有真实采集的应答才展示 IP，其余一律未采集到应答', () => {
    expect(formatAnswers(['203.0.113.9'], true)).toBe('203.0.113.9');
    expect(formatAnswers(['203.0.113.9', '203.0.113.10'], true)).toBe('203.0.113.9、203.0.113.10');
    expect(formatAnswers([], false)).toBe('未采集到应答');
    expect(formatAnswers([], true)).toBe('未采集到应答');
    expect(formatAnswers(null, true)).toBe('未采集到应答');
    expect(formatAnswers(['203.0.113.9'], false)).toBe('未采集到应答');
  });

  it('延迟与进程名称不伪造', () => {
    expect(formatDurationMs(3)).toBe('3 ms');
    expect(formatDurationMs(0)).toBe('0 ms');
    expect(formatDurationMs(null)).toBe('—');
    expect(formatDurationMs(undefined)).toBe('—');
    expect(PROCESS_NAME_UNAVAILABLE).toContain('不可用');
  });

  it('原始事件详情路径携带编码后的复合主键', () => {
    expect(rawEventDetailPath('a/b', '2026-12-12T11:30:00.000Z')).toBe(
      '/api/v1/events/a%2Fb?event_time=2026-12-12T11%3A30%3A00.000Z',
    );
  });

  it('趋势数据只转换真实桶', () => {
    expect(trendData([])).toEqual({ categories: [], values: [] });
    // 契约要求前端展示统一转本地时区，期望值由 dayjs 按当前环境计算。
    const bucket = '2026-12-12T15:00:00.000000Z';
    expect(trendData([{ bucket, count: 8 }])).toEqual({
      categories: [dayjs(bucket).format('MM-DD HH:mm')], values: [8],
    });
  });
});
