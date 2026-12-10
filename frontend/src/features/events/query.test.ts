import { describe, expect, it } from 'vitest';
import dayjs from 'dayjs';
import { MAX_WINDOW_DAYS, buildEventQuery, eventDetailPath, validateWindow } from './query';

const start = dayjs('2026-12-10T11:00:00.000Z');
const end = dayjs('2026-12-10T12:00:00.000Z');

describe('validateWindow', () => {
  it('接受一小时窗口', () => {
    expect(validateWindow(start, end)).toBeNull();
  });

  it('拒绝倒置与零长度窗口', () => {
    expect(validateWindow(end, start)).toBe('开始时间必须早于结束时间');
    expect(validateWindow(start, start)).toBe('开始时间必须早于结束时间');
  });

  it('拒绝超过后端上限的时间跨度', () => {
    expect(validateWindow(start, start.add(MAX_WINDOW_DAYS, 'day'))).toBeNull();
    expect(validateWindow(start, start.add(MAX_WINDOW_DAYS, 'day').add(1, 'minute'))).toBe(
      '时间跨度不得超过 7 天',
    );
  });
});

describe('buildEventQuery', () => {
  it('默认包含时间窗口、排序与分页大小', () => {
    const path = buildEventQuery({ start, end, order: 'desc', pageSize: 25 });
    const params = new URLSearchParams(path.split('?')[1]);
    expect(path.startsWith('/api/v1/events?')).toBe(true);
    expect(params.get('start')).toBe(start.toISOString());
    expect(params.get('end')).toBe(end.toISOString());
    expect(params.get('order')).toBe('desc');
    expect(params.get('page_size')).toBe('25');
    expect(params.has('cursor')).toBe(false);
    expect(params.has('event_type')).toBe(false);
  });

  it('携带筛选条件与游标', () => {
    const path = buildEventQuery({
      start,
      end,
      eventType: 'process',
      severity: 3,
      order: 'asc',
      pageSize: 100,
      cursor: 'a|b|c',
    });
    const params = new URLSearchParams(path.split('?')[1]);
    expect(params.get('event_type')).toBe('process');
    expect(params.get('severity')).toBe('3');
    expect(params.get('order')).toBe('asc');
    expect(params.get('page_size')).toBe('100');
    expect(params.get('cursor')).toBe('a|b|c');
  });

  it('保留 severity=0 的显式筛选', () => {
    const params = new URLSearchParams(
      buildEventQuery({ start, end, severity: 0, order: 'desc', pageSize: 25 }).split('?')[1],
    );
    expect(params.get('severity')).toBe('0');
  });
});

describe('eventDetailPath', () => {
  it('同时携带事件 ID 与事件时间', () => {
    const path = eventDetailPath({
      event_id: '11111111-1111-1111-1111-111111111111',
      event_time: '2026-12-10T11:30:00.000000Z',
    });
    expect(path).toBe(
      '/api/v1/events/11111111-1111-1111-1111-111111111111?event_time=2026-12-10T11%3A30%3A00.000000Z',
    );
  });
});
