import type { Dayjs } from 'dayjs';
import type { ProcessRuntimeStatus, ProcessSummary } from '../../types/api';

/** 与后端一致的时间窗口上限（契约 §0：查询跨度 ≤7 天）。 */
export const MAX_WINDOW_DAYS = 7;

/** u32 上界：后端 pid 参数为 u32。 */
export const MAX_PID = 0xffffffff;

export interface ProcessQueryInput {
  start: Dayjs;
  end: Dayjs;
  /** 已通过 parsePid 校验的数值；非法值不会被写入 URL。 */
  pid?: number;
  processName?: string;
  status?: ProcessRuntimeStatus;
  limit: number;
  after?: string;
}

/** 本地先行校验，避免把必然失败的请求送到后端。 */
export function validateWindow(start: Dayjs, end: Dayjs): string | null {
  if (!start.isBefore(end)) return '开始时间必须早于结束时间';
  if (end.diff(start, 'day', true) > MAX_WINDOW_DAYS) return `时间跨度不得超过 ${MAX_WINDOW_DAYS} 天`;
  return null;
}

/** PID 输入解析：仅接受十进制整数字符串，且落在 u32 范围；空值/非法值返回 null。 */
export function parsePid(value: string | null | undefined): number | null {
  if (value == null) return null;
  const text = value.trim();
  if (!/^\d+$/.test(text)) return null;
  const parsed = Number(text);
  if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > MAX_PID) return null;
  return parsed;
}

/**
 * 构造 GET /api/v1/processes 查询串（契约 §2.2）。
 * 空过滤项不写入 URL；非法 pid 被忽略，避免后端 E_INVALID_INPUT。
 */
export function buildProcessQuery(input: ProcessQueryInput): string {
  const params = new URLSearchParams({
    start: input.start.toISOString(),
    end: input.end.toISOString(),
    limit: String(input.limit),
  });
  if (
    input.pid != null &&
    Number.isInteger(input.pid) &&
    input.pid >= 0 &&
    input.pid <= MAX_PID
  ) {
    params.set('pid', String(input.pid));
  }
  const name = input.processName?.trim();
  if (name) params.set('process_name', name);
  if (input.status) params.set('status', input.status);
  if (input.after) params.set('after', input.after);
  return `/api/v1/processes?${params.toString()}`;
}

/**
 * GET /api/v1/processes/{instance_id}?start=&end=（契约 §2.3）。
 * 实例标识必须是 instance_id：PID 只是属性且可能复用。
 */
export function processDetailPath(instanceId: string, start: string, end: string): string {
  const params = new URLSearchParams({ start, end });
  return `/api/v1/processes/${encodeURIComponent(instanceId)}?${params.toString()}`;
}

/**
 * 原始进程事件详情端点（复用既有 GET /api/v1/events/{id}?event_time=）。
 * 时间线条目携带真实 event_time，直接用它构造路径，不推测时间。
 */
export function rawEventDetailPath(eventId: string, eventTime: string): string {
  const params = new URLSearchParams({ event_time: eventTime });
  return `/api/v1/events/${encodeURIComponent(eventId)}?${params.toString()}`;
}

/** 运行状态展示：只信后端 status 字段，不由 exit_time 等推导。 */
export function processStatusMeta(
  status: ProcessRuntimeStatus | string | null | undefined,
): { label: string; color: string } {
  if (status === 'running') return { label: '运行中', color: 'green' };
  if (status === 'exited') return { label: '已退出', color: 'default' };
  return { label: status ? String(status) : '—', color: 'default' };
}

/** 时间线动作展示口径，未知动作原样透传。 */
export function processActionLabel(action: string | null | undefined): string {
  if (action === 'start') return '创建';
  if (action === 'exit') return '退出';
  return action ? String(action) : '—';
}

/**
 * 命令行是否可得。契约 §2.2：仅 command_line_available=true 且 completeness 不含
 * command_line 时视为可用；任何情况下接口都不返回命令行明文。
 */
export function commandLineAvailable(
  row: Pick<ProcessSummary, 'command_line_available' | 'completeness'>,
): boolean {
  return row.command_line_available === true && !row.completeness?.includes('command_line');
}

/** 命令行可得性文案；不可得时明确标注，绝不尝试非授权获取。 */
export function commandLineLabel(
  row: Pick<ProcessSummary, 'command_line_available' | 'completeness'>,
): string {
  return commandLineAvailable(row) ? '可用（明文不在接口中返回）' : '命令行不可用';
}

/**
 * 父进程名称：契约未定义该字段，后端不返回。仅当响应意外携带非空字符串时展示；
 * 否则返回 null，由界面标注“不可用”，不伪造父进程身份。
 */
export function parentProcessName(row: ProcessSummary): string | null {
  const value = (row as ProcessSummary & { parent_process_name?: unknown }).parent_process_name;
  return typeof value === 'string' && value.trim() ? value : null;
}

/**
 * 记录下一页游标：索引 = 当前页码（下一页读取 cursors[pageNumber]）。
 * 采用不可变更新，避免游标数组原地修改导致的渲染泄漏。
 */
export function advanceCursor(cursors: string[], pageNumber: number, nextCursor: string): string[] {
  const updated = [...cursors];
  while (updated.length < pageNumber) updated.push('');
  updated[pageNumber] = nextCursor;
  return updated;
}

/** 汇总当前页所有 completeness 字段，用于 Partial 状态提示。 */
export function collectCompleteness(rows: ProcessSummary[]): string[] {
  const fields = new Set<string>();
  for (const row of rows) {
    for (const field of row.completeness ?? []) fields.add(field);
  }
  return [...fields].sort();
}
