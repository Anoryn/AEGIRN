import type { Dayjs } from 'dayjs';
import type { EventPage } from '../../../types/api';
import { MAX_WINDOW_DAYS, validateWindow } from '../query';

/** 安全事件实时动态只展示契约 §1 的五种类型，全部来自 GET /api/v1/events。 */
export const ACTIVITY_TYPES = [
  { value: 'process', label: '进程' },
  { value: 'file', label: '文件' },
  { value: 'network', label: '网络' },
  { value: 'dns', label: 'DNS' },
  { value: 'alert', label: '告警' },
] as const;

export type ActivityType = (typeof ACTIVITY_TYPES)[number]['value'];

/** 列表接口不支持的筛选维度必须原样提示，禁止前端伪造过滤结果。 */
export const UNSUPPORTED_FILTER_NOTE = '该维度列表接口不支持，请打开事件详情查看';

/** 无真实数据源的字段统一标记，绝不显示 0 或空串冒充。 */
export const NOT_IMPLEMENTED_LABEL = '暂不可用（Not Implemented）';

export const ACTIVITY_REFRESH_MS = 15000;

export function activityTypeLabel(value: string | undefined): string {
  if (!value) return '全部类型';
  return ACTIVITY_TYPES.find((item) => item.value === value)?.label ?? `其他(${value})`;
}

export interface ActivityQueryInput {
  start: Dayjs;
  end: Dayjs;
  eventType?: string;
  severity?: number;
  /** /api/v1/events 原生支持 action（process 的 start / exit）。 */
  action?: string;
  order: 'asc' | 'desc';
  pageSize: number;
  cursor?: string;
}

/** 复用既有事件端点；不改动 ../query.ts，新增参数只在本模块内构造。 */
export function buildActivityQuery(input: ActivityQueryInput): string {
  const params = new URLSearchParams({
    start: input.start.toISOString(),
    end: input.end.toISOString(),
    page_size: String(input.pageSize),
    order: input.order,
  });
  if (input.eventType) params.set('event_type', input.eventType);
  if (input.severity != null) params.set('severity', String(input.severity));
  if (input.action) params.set('action', input.action);
  if (input.cursor) params.set('cursor', input.cursor);
  return `/api/v1/events?${params.toString()}`;
}

export function validateActivityWindow(start: Dayjs, end: Dayjs): string | null {
  const error = validateWindow(start, end);
  return error ? `${error}（列表接口跨度上限 ${MAX_WINDOW_DAYS} 天）` : null;
}

/** 统一数据状态；错误绝不冒充空数据。 */
export type ActivityViewState =
  | 'initial'
  | 'refreshing'
  | 'success'
  | 'empty'
  | 'error'
  | 'partial'
  | 'not-implemented';

export const ACTIVITY_STATE_LABELS: Record<ActivityViewState, string> = {
  initial: 'Initial Loading / 初始加载',
  refreshing: 'Refreshing / 刷新中',
  success: 'Success / 成功',
  empty: 'Empty / 真实空数据',
  error: 'Error / 错误（可重试）',
  partial: 'Partial / 部分数据',
  'not-implemented': 'Not Implemented / 暂不可用',
};

export interface DeriveStateInput {
  loading: boolean;
  error: string | null;
  page: EventPage | null;
}

export function deriveViewState({ loading, error, page }: DeriveStateInput): ActivityViewState {
  if (error) return page ? 'partial' : 'error';
  if (loading) return page ? 'refreshing' : 'initial';
  if (!page) return 'initial';
  return page.items.length === 0 ? 'empty' : 'success';
}

/** 详情载荷的结构化字段；列表接口不提供这些列，只有打开详情后才可能拿到。 */
export interface ActivityFields {
  processName: string | null;
  pid: string | null;
  target: string | null;
  action: string | null;
  status: string | null;
  queryStatus: string | null;
  ruleId: string | null;
}

const EMPTY_FIELDS: ActivityFields = {
  processName: null,
  pid: null,
  target: null,
  action: null,
  status: null,
  queryStatus: null,
  ruleId: null,
};

type AnyRecord = Record<string, unknown>;

/** 兼容扁平载荷与一层嵌套（process/network/dns/file/data）载荷。 */
function flattenPayload(payload: AnyRecord | null): AnyRecord {
  if (!payload) return {};
  const nestedKeys = ['process', 'network', 'dns', 'file', 'alert', 'data', 'payload'];
  const merged: AnyRecord = { ...payload };
  for (const key of nestedKeys) {
    const child = payload[key];
    if (child && typeof child === 'object' && !Array.isArray(child)) {
      for (const [childKey, value] of Object.entries(child as AnyRecord)) {
        if (merged[childKey] == null) merged[childKey] = value;
      }
    }
  }
  return merged;
}

function pickText(payload: AnyRecord, keys: readonly string[]): string | null {
  for (const key of keys) {
    const value = payload[key];
    if (typeof value === 'string' && value.trim()) return value;
    if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  }
  return null;
}

const PID_KEYS = ['pid', 'process_id', 'processId', 'process_pid'] as const;
const ACTION_KEYS = ['action', 'operation', 'event_action', 'eventAction'] as const;

/**
 * 按事件类型从详情 payload 解析字段；缺失值返回 null，由界面显示"暂不可用"。
 * processingStatus 来自详情顶层（真实字段），优先级高于 payload 内的 status。
 */
export function parseActivityFields(
  eventType: string,
  payload: AnyRecord | null,
  processingStatus?: string | null,
): ActivityFields {
  if (!payload) return { ...EMPTY_FIELDS, status: processingStatus ?? null };
  const flat = flattenPayload(payload);
  const pid = pickText(flat, PID_KEYS);
  const action = pickText(flat, ACTION_KEYS);
  const status = processingStatus ?? pickText(flat, ['status', 'processing_status', 'state']);

  switch (eventType) {
    case 'process':
      return {
        ...EMPTY_FIELDS,
        processName: pickText(flat, ['process_name', 'processName', 'image_path', 'imagePath', 'process_image', 'executable', 'name']),
        pid,
        action,
        status,
      };
    case 'file':
      return {
        ...EMPTY_FIELDS,
        processName: pickText(flat, ['process_name', 'processName', 'image_path', 'imagePath']),
        pid,
        target: pickText(flat, ['path', 'file_path', 'filePath', 'target_path', 'targetPath']),
        action,
        status,
      };
    case 'network':
      return {
        ...EMPTY_FIELDS,
        processName: pickText(flat, ['process_name', 'processName', 'image_path', 'imagePath']),
        pid,
        target: pickText(flat, ['remote_address', 'remote_addr', 'remoteAddress', 'destination_ip', 'dst_ip', 'host', 'address']),
        action: action ?? pickText(flat, ['direction', 'state']),
        status,
      };
    case 'dns':
      return {
        ...EMPTY_FIELDS,
        processName: pickText(flat, ['process_name', 'processName', 'image_path', 'imagePath']),
        pid,
        target: pickText(flat, ['query_name', 'dns_query_name', 'queryName', 'domain', 'qname']),
        action: pickText(flat, ['query_type', 'queryType']),
        status,
        queryStatus: pickText(flat, ['query_status', 'queryStatus']),
      };
    case 'alert':
      return {
        ...EMPTY_FIELDS,
        processName: pickText(flat, ['process_name', 'processName']),
        pid,
        target: pickText(flat, ['ip', 'domain', 'remote_address', 'remote_addr']),
        action,
        status,
        ruleId: pickText(flat, ['rule_id', 'ruleId', 'rule']),
      };
    default:
      return { ...EMPTY_FIELDS, pid, action, status };
  }
}
