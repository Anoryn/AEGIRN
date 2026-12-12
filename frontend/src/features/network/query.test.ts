import dayjs from 'dayjs';
import { describe, expect, it } from 'vitest';
import {
  MAX_WINDOW_DAYS,
  buildNetworkEventQuery,
  buildNetworkStatsQuery,
  endpoint,
  parsePort,
  portInputError,
  protocolMeta,
  rawEventDetailPath,
  trendData,
  validateWindow,
} from './query';

describe('network query helpers', () => {
  it('编码全部列表过滤与分页参数', () => {
    const url = buildNetworkEventQuery({
      start: '2026-12-12T10:00:00.000Z',
      end: '2026-12-12T11:00:00.000Z',
      protocol: 'tcp',
      localAddress: '10.0.0.5',
      remoteAddress: '1.1.1.1',
      remotePort: 443,
      limit: 25,
      after: 'cur/sor+1',
    });
    expect(url).toContain('start=2026-12-12T10%3A00%3A00.000Z');
    expect(url).toContain('end=2026-12-12T11%3A00%3A00.000Z');
    expect(url).toContain('protocol=tcp');
    expect(url).toContain('local_address=10.0.0.5');
    expect(url).toContain('remote_address=1.1.1.1');
    expect(url).toContain('remote_port=443');
    expect(url).toContain('limit=25');
    expect(url).toContain('after=cur%2Fsor%2B1');
  });

  it('省略空过滤项，stats 缺省时无查询串', () => {
    expect(buildNetworkEventQuery({
      start: 'a', end: 'b', limit: 50,
    })).toBe('/api/v1/network/events?start=a&end=b&limit=50');
    expect(buildNetworkStatsQuery()).toBe('/api/v1/network/stats');
    expect(buildNetworkStatsQuery({ from: 'a', to: 'b' })).toBe('/api/v1/network/stats?from=a&to=b');
  });

  it('时间窗校验拒绝倒置与超过 7 天', () => {
    const end = dayjs('2026-12-12T12:00:00.000Z');
    expect(validateWindow(end.subtract(1, 'hour'), end)).toBeNull();
    expect(MAX_WINDOW_DAYS).toBe(7);
    expect(validateWindow(end, end)).toContain('早于');
    expect(validateWindow(end, end.subtract(1, 'hour'))).toContain('早于');
    expect(validateWindow(end.subtract(8, 'day'), end)).toContain('7 天');
  });

  it('端口解析只接受 1–65535 整数', () => {
    expect(parsePort('443')).toBe(443);
    expect(parsePort(' 80 ')).toBe(80);
    expect(parsePort('')).toBeUndefined();
    expect(parsePort('0')).toBeUndefined();
    expect(parsePort('65536')).toBeUndefined();
    expect(parsePort('abc')).toBeUndefined();
    expect(portInputError('')).toBeNull();
    expect(portInputError('443')).toBeNull();
    expect(portInputError('-1')).toContain('1–65535');
  });

  it('协议与端点展示不伪造缺失值', () => {
    expect(protocolMeta('tcp')).toEqual({ label: 'TCP', color: 'blue' });
    expect(protocolMeta('udp')).toEqual({ label: 'UDP', color: 'gold' });
    expect(protocolMeta('icmp')).toEqual({ label: 'icmp', color: 'default' });
    expect(endpoint('10.0.0.5', 443)).toBe('10.0.0.5:443');
    expect(endpoint('1.1.1.1', null)).toBe('1.1.1.1');
    expect(endpoint(null, 443)).toBe('—:443');
  });

  it('原始事件详情路径携带编码后的复合主键', () => {
    expect(rawEventDetailPath('a/b', '2026-12-12T11:30:00.000Z')).toBe(
      '/api/v1/events/a%2Fb?event_time=2026-12-12T11%3A30%3A00.000Z',
    );
  });

  it('趋势数据只转换真实桶，不插入模拟点', () => {
    expect(trendData([])).toEqual({ categories: [], values: [] });
    const bucket = '2026-12-12T15:00:00.000000Z';
    expect(trendData([
      { bucket, count: 12 },
      { bucket: 'invalid', count: 3 },
    ])).toEqual({
      categories: [dayjs(bucket).format('MM-DD HH:mm'), 'invalid'],
      values: [12, 3],
    });
  });
});
