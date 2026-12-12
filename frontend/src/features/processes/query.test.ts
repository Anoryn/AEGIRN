import { describe, expect, it } from 'vitest';
import dayjs from 'dayjs';
import type { ProcessSummary } from '../../types/api';
import {
  MAX_WINDOW_DAYS,
  advanceCursor,
  buildProcessQuery,
  commandLineAvailable,
  commandLineLabel,
  collectCompleteness,
  parentProcessName,
  parsePid,
  processActionLabel,
  processDetailPath,
  processStatusMeta,
  rawEventDetailPath,
  validateWindow,
} from './query';

const START = dayjs('2026-12-10T11:00:00.000Z');
const END = dayjs('2026-12-10T12:00:00.000Z');

function summary(overrides: Partial<ProcessSummary> = {}): ProcessSummary {
  return {
    instance_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
    device_id: '22222222-2222-2222-2222-222222222222',
    pid: 4242,
    process_name: 'cmd.exe',
    image_path: 'C:\\Windows\\System32\\cmd.exe',
    parent_pid: 4,
    parent_instance_id: null,
    create_time: '2026-12-10T11:00:00.000000Z',
    exit_time: null,
    last_event_time: '2026-12-10T11:30:00.000000Z',
    event_count: 7,
    status: 'running',
    command_line_available: false,
    completeness: ['command_line'],
    ...overrides,
  };
}

describe('process query helpers', () => {
  it('构造列表查询串，编码全部过滤与分页参数', () => {
    const url = buildProcessQuery({
      start: START,
      end: END,
      pid: 4242,
      processName: 'cmd exe',
      status: 'exited',
      limit: 25,
      after: 'cursor-1',
    });
    expect(url).toContain('start=2026-12-10T11%3A00%3A00.000Z');
    expect(url).toContain('end=2026-12-10T12%3A00%3A00.000Z');
    expect(url).toContain('pid=4242');
    expect(url).toContain('process_name=cmd+exe');
    expect(url).toContain('status=exited');
    expect(url).toContain('limit=25');
    expect(url).toContain('after=cursor-1');
  });

  it('省略空过滤项并忽略越界或非法 pid', () => {
    expect(buildProcessQuery({ start: START, end: END, limit: 50 })).toBe(
      '/api/v1/processes?start=2026-12-10T11%3A00%3A00.000Z&end=2026-12-10T12%3A00%3A00.000Z&limit=50',
    );
    expect(buildProcessQuery({ start: START, end: END, limit: 25, pid: -1 })).not.toContain('pid=');
    expect(buildProcessQuery({ start: START, end: END, limit: 25, pid: 0x100000000 })).not.toContain(
      'pid=',
    );
    expect(buildProcessQuery({ start: START, end: END, limit: 25, pid: NaN })).not.toContain('pid=');
  });

  it('时间窗校验：相等、倒序与超过上限均拒绝', () => {
    expect(validateWindow(START, END)).toBeNull();
    expect(validateWindow(END, END)).toBe('开始时间必须早于结束时间');
    expect(validateWindow(END, START)).toBe('开始时间必须早于结束时间');
    expect(validateWindow(START, START.add(8, 'day'))).toBe(
      `时间跨度不得超过 ${MAX_WINDOW_DAYS} 天`,
    );
  });

  it('解析 PID：仅接受 u32 十进制整数', () => {
    expect(parsePid('4242')).toBe(4242);
    expect(parsePid(' 0 ')).toBe(0);
    expect(parsePid('4294967295')).toBe(0xffffffff);
    expect(parsePid('4294967296')).toBeNull();
    expect(parsePid('4.2')).toBeNull();
    expect(parsePid('-1')).toBeNull();
    expect(parsePid('abc')).toBeNull();
    expect(parsePid('')).toBeNull();
    expect(parsePid(null)).toBeNull();
  });

  it('详情路径以 instance_id 标识并携带时间窗', () => {
    expect(processDetailPath('instance/a', '2026-12-10T11:00:00.000Z', '2026-12-10T12:00:00.000Z')).toBe(
      '/api/v1/processes/instance%2Fa?start=2026-12-10T11%3A00%3A00.000Z&end=2026-12-10T12%3A00%3A00.000Z',
    );
  });

  it('原始事件详情路径携带真实 event_time', () => {
    expect(rawEventDetailPath('evt/1', '2026-12-10T11:30:00.000Z')).toBe(
      '/api/v1/events/evt%2F1?event_time=2026-12-10T11%3A30%3A00.000Z',
    );
  });

  it('运行状态只按后端字段展示，不按退出时间推导', () => {
    expect(processStatusMeta('running')).toEqual({ label: '运行中', color: 'green' });
    expect(processStatusMeta('exited')).toEqual({ label: '已退出', color: 'default' });
    expect(processStatusMeta('weird')).toEqual({ label: 'weird', color: 'default' });
    expect(processStatusMeta(null)).toEqual({ label: '—', color: 'default' });
  });

  it('时间线动作展示：start=创建、exit=退出、未知透传', () => {
    expect(processActionLabel('start')).toBe('创建');
    expect(processActionLabel('exit')).toBe('退出');
    expect(processActionLabel('suspend')).toBe('suspend');
    expect(processActionLabel(null)).toBe('—');
  });

  it('命令行不可得时明确标注，不伪造内容', () => {
    expect(commandLineAvailable(summary())).toBe(false);
    expect(commandLineLabel(summary())).toBe('命令行不可用');
    expect(
      commandLineAvailable(summary({ command_line_available: true, completeness: ['command_line'] })),
    ).toBe(false);
    expect(
      commandLineAvailable(summary({ command_line_available: true, completeness: [] })),
    ).toBe(true);
    expect(commandLineLabel(summary({ command_line_available: true, completeness: [] }))).toBe(
      '可用（明文不在接口中返回）',
    );
  });

  it('父进程名称默认不可得，接口未提供时返回 null', () => {
    expect(parentProcessName(summary())).toBeNull();
    expect(parentProcessName(summary({ parent_pid: 4 }))).toBeNull();
    expect(
      parentProcessName(
        summary() as ProcessSummary & { parent_process_name?: string },
      ),
    ).toBeNull();
  });

  it('游标数组不可变推进：页码 1 写入索引 1 供下一页读取', () => {
    expect(advanceCursor([], 1, 'cursor-1')).toEqual(['', 'cursor-1']);
    expect(advanceCursor(['', 'cursor-1'], 2, 'cursor-2')).toEqual(['', 'cursor-1', 'cursor-2']);
    const original = ['', 'cursor-1'];
    expect(advanceCursor(original, 2, 'cursor-2')).not.toBe(original);
    expect(original).toEqual(['', 'cursor-1']);
  });

  it('汇总 completeness 字段用于 Partial 提示', () => {
    const rows = [
      summary(),
      summary({ instance_id: 'b', completeness: ['command_line', 'parent_name'] }),
      summary({ instance_id: 'c', completeness: [] }),
    ];
    expect(collectCompleteness(rows)).toEqual(['command_line', 'parent_name']);
    expect(collectCompleteness([])).toEqual([]);
  });
});
