import dayjs, { type Dayjs } from 'dayjs';
import type { TrendBucket } from '../../types/api';

/** 查询端点的时间窗上限（见 api-contracts §0）。 */
export const MAX_WINDOW_DAYS = 7;

/** GET /api/v1/network/events 的过滤/分页输入（与契约 §2.4 一一对应）。 */
export interface NetworkEventQueryInput {
  start: string;
  end: string;
  protocol?: string;
  localAddress?: string;
  remoteAddress?: string;
  remotePort?: number;
  limit: number;
  after?: string;
}

/** 构造网络事件列表查询串；空过滤项不写入 URL。 */
export function buildNetworkEventQuery(input: NetworkEventQueryInput): string {
  const params = new URLSearchParams({
    start: input.start,
    end: input.end,
    limit: String(input.limit),
  });
  if (input.protocol) params.set('protocol', input.protocol);
  if (input.localAddress) params.set('local_address', input.localAddress);
  if (input.remoteAddress) params.set('remote_address', input.remoteAddress);
  if (input.remotePort != null && Number.isFinite(input.remotePort)) {
    params.set('remote_port', String(input.remotePort));
  }
  if (input.after) params.set('after', input.after);
  return `/api/v1/network/events?${params.toString()}`;
}

/** 构造网络统计查询串（from/to 可选，缺省由后端回溯 24h）。 */
export function buildNetworkStatsQuery(input: { from?: string; to?: string } = {}): string {
  const params = new URLSearchParams();
  if (input.from) params.set('from', input.from);
  if (input.to) params.set('to', input.to);
  const query = params.toString();
  return query ? `/api/v1/network/stats?${query}` : '/api/v1/network/stats';
}

/** 本地先行校验时间窗，避免把非法跨度发给后端。 */
export function validateWindow(start: Dayjs, end: Dayjs): string | null {
  if (!start.isValid() || !end.isValid()) return '时间窗无效，请选择有效的起止时间';
  if (!start.isBefore(end)) return '起始时间必须早于结束时间';
  if (end.diff(start, 'day', true) > MAX_WINDOW_DAYS) {
    return `时间窗跨度不得超过 ${MAX_WINDOW_DAYS} 天，请缩小范围`;
  }
  return null;
}

/** 端口输入解析：仅 1–65535 整数为合法；空值表示不过滤。 */
export function parsePort(value: string): number | undefined {
  const text = value.trim();
  if (!text) return undefined;
  if (!/^\d+$/.test(text)) return undefined;
  const port = Number(text);
  return port > 0 && port <= 65535 ? port : undefined;
}

/** 端口输入错误提示；合法或空值返回 null。 */
export function portInputError(value: string): string | null {
  return value.trim() && parsePort(value) === undefined ? '端口必须为 1–65535 的整数' : null;
}

export const NETWORK_PROTOCOLS = [
  { label: 'TCP', value: 'tcp' },
  { label: 'UDP', value: 'udp' },
];

/** 协议展示；未知值原样呈现，不映射成 tcp/udp。 */
export function protocolMeta(value: string): { label: string; color: string } {
  const normalized = value.toLowerCase();
  if (normalized === 'tcp') return { label: 'TCP', color: 'blue' };
  if (normalized === 'udp') return { label: 'UDP', color: 'gold' };
  return { label: value || '—', color: 'default' };
}

/** 地址:端口展示；缺失端口不补 0，缺失地址明确用破折号。 */
export function endpoint(addr: string | null | undefined, port: number | null | undefined): string {
  const host = addr ? addr : '—';
  return port == null ? host : `${host}:${port}`;
}

/**
 * 原始事件详情路径：后端以 (event_id, event_time) 为复合主键，
 * event_time 必填；调用方在缺失时须明确提示，不猜测时间。
 */
export function rawEventDetailPath(eventId: string, eventTime: string): string {
  const params = new URLSearchParams({ event_time: eventTime });
  return `/api/v1/events/${encodeURIComponent(eventId)}?${params.toString()}`;
}

/** 趋势桶转为 TrendChart 的 categories/values；无效时间只回退为原值，不插入模拟点。 */
export function trendData(trend: TrendBucket[]): { categories: string[]; values: number[] } {
  return {
    categories: trend.map((item) => {
      const parsed = dayjs(item.bucket);
      return parsed.isValid() ? parsed.format('MM-DD HH:mm') : item.bucket;
    }),
    values: trend.map((item) => item.count),
  };
}
