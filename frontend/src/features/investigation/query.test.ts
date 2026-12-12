import { describe, expect, it } from 'vitest';
import dayjs from 'dayjs';
import type { CorrelationEvidence, CorrelationGap } from '../../types/api';
import {
  DEFAULT_WINDOW_HOURS,
  MAX_WINDOW_DAYS,
  advanceCursor,
  alertBundlePath,
  basisLabel,
  defaultWindow,
  domainBundlePath,
  entityTypeLabel,
  eventProcessPath,
  evidenceMeta,
  gapLabel,
  ipBundlePath,
  isValidDomain,
  isValidIp,
  pidHistoryPath,
  processBundlePath,
  relationLabel,
  unifiedTimelinePath,
  validateWindow,
} from './query';

const START = '2026-12-10T11:00:00.000Z';
const END = '2026-12-10T12:00:00.000Z';

function evidence(overrides: Partial<CorrelationEvidence> = {}): CorrelationEvidence {
  return {
    level: 'strong',
    basis: ['same_device', 'same_pid', 'within_process_lifetime'],
    summary: '强证据：同一设备；PID 相同；事件时间落在进程存活窗口内',
    algorithm_version: 'm6.1',
    conclusive: true,
    speculative: false,
    ...overrides,
  };
}

describe('关联调查路径构造', () => {
  it('进程包路径带上窗口与分页参数', () => {
    const path = processBundlePath('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', {
      start: START,
      end: END,
      limit: 50,
      after: '2026-12-10T11:30:00.000Z|bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
      deviceId: '22222222-2222-2222-2222-222222222222',
    });
    expect(path.startsWith('/api/v1/correlation/processes/')).toBe(true);
    expect(path).toContain('start=2026-12-10T11%3A00%3A00.000Z');
    expect(path).toContain('limit=50');
    expect(path).toContain('device_id=22222222-2222-2222-2222-222222222222');
    expect(path).toContain('after=');
  });

  it('PID 历史必须携带 pid，device_id 可选', () => {
    const withDevice = pidHistoryPath(4242, '22222222-2222-2222-2222-222222222222', START, END);
    expect(withDevice).toContain('pid=4242');
    expect(withDevice).toContain('device_id=');
    const withoutDevice = pidHistoryPath(4242, null, START, END);
    expect(withoutDevice).toContain('pid=4242');
    expect(withoutDevice).not.toContain('device_id=');
  });

  it('事件→进程路径必须同时带 event_time（事件主键为复合键）', () => {
    const path = eventProcessPath(
      'cccccccc-cccc-cccc-cccc-cccccccccccc',
      '2026-12-12T08:42:25.378824Z',
    );
    expect(path).toContain('/api/v1/correlation/events/cccccccc-cccc-cccc-cccc-cccccccccccc');
    expect(path).toContain('event_time=2026-12-12T08%3A42%3A25.378824Z');
  });

  it('IP/域名/告警路径对输入做编码', () => {
    expect(ipBundlePath('198.51.100.7', { start: START, end: END })).toContain('/correlation/ip/198.51.100.7');
    expect(domainBundlePath('a.example.com', { start: START, end: END })).toContain(
      '/correlation/domains/a.example.com',
    );
    expect(alertBundlePath('dddddddd-dddd-dddd-dddd-dddddddddddd', { start: START, end: END })).toContain(
      '/correlation/alerts/dddddddd-dddd-dddd-dddd-dddddddddddd',
    );
  });

  it('统一时间线带 entity 与 entity_id', () => {
    const path = unifiedTimelinePath('domain', 'a.example.com', { start: START, end: END });
    expect(path).toContain('entity=domain');
    expect(path).toContain('entity_id=a.example.com');
  });
});

describe('窗口与分页', () => {
  it('默认窗口为最近 24 小时且合法', () => {
    const [start, end] = defaultWindow(dayjs(END));
    expect(end.diff(start, 'hour')).toBe(DEFAULT_WINDOW_HOURS);
    expect(validateWindow(start, end)).toBeNull();
  });

  it('拒绝倒序与超过 7 天的窗口', () => {
    const end = dayjs(END);
    expect(validateWindow(end, end.subtract(1, 'hour'))).not.toBeNull();
    expect(validateWindow(end.subtract(MAX_WINDOW_DAYS + 1, 'day'), end)).not.toBeNull();
    expect(validateWindow(end.subtract(MAX_WINDOW_DAYS, 'day'), end)).toBeNull();
  });

  it('游标推进不修改原数组', () => {
    const original = ['a'];
    const next = advanceCursor(original, 1, 'b');
    expect(original).toEqual(['a']);
    expect(next).toEqual(['a', 'b']);
  });
});

describe('证据展示口径', () => {
  it('exact/strong 展示为确定，不标注推测', () => {
    expect(evidenceMeta(evidence({ level: 'exact' })).speculative).toBe(false);
    expect(evidenceMeta(evidence({ level: 'strong' })).speculative).toBe(false);
    expect(evidenceMeta(evidence({ level: 'exact' })).label).toBe('确定');
  });

  it('probable/weak 必须标注推测', () => {
    expect(evidenceMeta(evidence({ level: 'probable', conclusive: false, speculative: true })).speculative).toBe(true);
    expect(evidenceMeta(evidence({ level: 'weak', conclusive: false, speculative: true })).speculative).toBe(true);
    expect(evidenceMeta(evidence({ level: 'weak', conclusive: false, speculative: true })).label).toContain('推测');
  });

  it('服务端判定非结论时，前端不得提升为确定', () => {
    // 即便等级写成 strong，只要服务端 conclusive=false 就必须按推测展示
    const meta = evidenceMeta(evidence({ level: 'strong', conclusive: false, speculative: true }));
    expect(meta.speculative).toBe(true);
    expect(meta.label).toContain('推测');
  });

  it('缺失证据按证据不足处理', () => {
    expect(evidenceMeta(null).label).toBe('证据不足');
    expect(evidenceMeta(undefined).speculative).toBe(true);
  });
});

describe('文案映射', () => {
  it('关系与依据有中文口径，未知值原样透传', () => {
    expect(relationLabel('process_parent')).toBe('父进程');
    expect(relationLabel('unknown_relation')).toBe('unknown_relation');
    expect(basisLabel('instance_id_match')).toBe('实例标识完全一致');
    expect(basisLabel('mystery_basis')).toBe('mystery_basis');
  });

  it('缺口有标题与说明，未知代码原样透传', () => {
    const gap: CorrelationGap = { code: 'pid_reuse_detected', message: '检测到复用' };
    expect(gapLabel(gap).title).toBe('检测到 PID 复用');
    expect(gapLabel(gap).detail).toBe('检测到复用');
    expect(gapLabel({ code: 'x_unknown', message: 'm' }).title).toBe('x_unknown');
  });

  it('实体类型标签完整', () => {
    expect(entityTypeLabel('process')).toBe('进程实例');
    expect(entityTypeLabel('ip')).toBe('IP 地址');
    expect(entityTypeLabel('domain')).toBe('域名');
    expect(entityTypeLabel('alert')).toBe('风险告警');
  });
});

describe('输入校验', () => {
  it('接受合法 IPv4 与 IPv6，拒绝非法值', () => {
    expect(isValidIp('198.51.100.7')).toBe(true);
    expect(isValidIp('2001:DB8::1')).toBe(true);
    expect(isValidIp('999.1.1.1')).toBe(false);
    expect(isValidIp('')).toBe(false);
    expect(isValidIp('1.2.3')).toBe(false);
  });

  it('接受带尾点的合法域名，拒绝空 label', () => {
    expect(isValidDomain('a.example.com')).toBe(true);
    expect(isValidDomain('Example.COM.')).toBe(true);
    expect(isValidDomain('a..b')).toBe(false);
    expect(isValidDomain('.example.com')).toBe(false);
    expect(isValidDomain('')).toBe(false);
  });
});
