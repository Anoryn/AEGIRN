import dayjs, { type Dayjs } from 'dayjs';
import type { TrendBucket } from '../../types/api';

/** 查询端点的时间窗上限（见 api-contracts §0）。 */
export const MAX_WINDOW_DAYS = 7;

/** 后端四态严格透传；顺序与契约 §2.6 一致。 */
export const DNS_QUERY_STATUSES = ['success', 'no_records', 'failure', 'timeout'] as const;
export type DnsQueryStatus = (typeof DNS_QUERY_STATUSES)[number];

export const DNS_QUERY_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'PTR', 'SOA', 'SRV'];

/**
 * 查询状态展示。
 * 重要：timeout = 查询超时（绝不显示 NXDOMAIN），no_records = 无记录（绝不显示成功）。
 */
export const DNS_STATUS_META: Record<DnsQueryStatus, { label: string; color: string }> = {
  success: { label: '查询成功', color: 'green' },
  no_records: { label: '无记录', color: 'blue' },
  failure: { label: '查询失败', color: 'red' },
  timeout: { label: '查询超时', color: 'gold' },
};

/** 未知状态原样展示，不映射成四态中的任一真实状态。 */
export function dnsStatusMeta(value: string | null | undefined): { label: string; color: string } {
  if (!value) return { label: '—', color: 'default' };
  return DNS_STATUS_META[value as DnsQueryStatus] ?? { label: value, color: 'default' };
}

/**
 * 响应结果展示。仅当 has_response=true 且 answer_ips 非空时展示真实应答 IP；
 * 其余情况一律显示“未采集到应答”，不伪造 IP，也不解释为空串=无风险。
 */
export function formatAnswers(answerIps: string[] | null | undefined, hasResponse: boolean | null | undefined): string {
  if (hasResponse === true && Array.isArray(answerIps) && answerIps.length > 0) {
    return answerIps.join('、');
  }
  return '未采集到应答';
}

/** 关联进程名称：后端 DnsEventRow 未返回该字段，明确标注不可用。 */
export const PROCESS_NAME_UNAVAILABLE = '进程名称不可用（后端未返回）';

/** 查询延迟仅展示真实采集值；非法值不填 0。 */
export function formatDurationMs(value: number | null | undefined): string {
  return typeof value === 'number' && Number.isFinite(value) ? `${value} ms` : '—';
}

/** GET /api/v1/dns/events 的过滤/分页输入（与契约 §2.6 一一对应）。 */
export interface DnsEventQueryInput {
  start: string;
  end: string;
  queryName?: string;
  queryType?: string;
  queryStatus?: string;
  pid?: number;
  limit: number;
  after?: string;
}

/** 构造 DNS 事件列表查询串；空过滤项不写入 URL。 */
export function buildDnsEventQuery(input: DnsEventQueryInput): string {
  const params = new URLSearchParams({
    start: input.start,
    end: input.end,
    limit: String(input.limit),
  });
  if (input.queryName) params.set('dns_query_name', input.queryName);
  if (input.queryType) params.set('dns_query_type', input.queryType);
  if (input.queryStatus) params.set('query_status', input.queryStatus);
  if (input.pid != null && Number.isFinite(input.pid)) params.set('pid', String(input.pid));
  if (input.after) params.set('after', input.after);
  return `/api/v1/dns/events?${params.toString()}`;
}

/** 构造 DNS 统计查询串（from/to 可选，缺省由后端回溯 24h）。 */
export function buildDnsStatsQuery(input: { from?: string; to?: string } = {}): string {
  const params = new URLSearchParams();
  if (input.from) params.set('from', input.from);
  if (input.to) params.set('to', input.to);
  const query = params.toString();
  return query ? `/api/v1/dns/stats?${query}` : '/api/v1/dns/stats';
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

/**
 * 原始事件详情路径：(event_id, event_time) 复合主键，event_time 必填。
 */
export function rawEventDetailPath(eventId: string, eventTime: string): string {
  const params = new URLSearchParams({ event_time: eventTime });
  return `/api/v1/events/${encodeURIComponent(eventId)}?${params.toString()}`;
}

/** 趋势桶转为 TrendChart 的 categories/values；无效时间只回退为原值。 */
export function trendData(trend: TrendBucket[]): { categories: string[]; values: number[] } {
  return {
    categories: trend.map((item) => {
      const parsed = dayjs(item.bucket);
      return parsed.isValid() ? parsed.format('MM-DD HH:mm') : item.bucket;
    }),
    values: trend.map((item) => item.count),
  };
}
