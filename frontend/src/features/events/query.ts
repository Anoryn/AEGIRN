import type { Dayjs } from 'dayjs';

/** 与后端一致的时间窗口上限。 */
export const MAX_WINDOW_DAYS = 7;

export interface EventQueryInput {
  start: Dayjs;
  end: Dayjs;
  eventType?: string;
  severity?: number;
  order: 'asc' | 'desc';
  pageSize: number;
  cursor?: string;
}

/** 本地先行校验，避免把必然失败的请求送到后端。 */
export function validateWindow(start: Dayjs, end: Dayjs): string | null {
  if (!start.isBefore(end)) return '开始时间必须早于结束时间';
  if (end.diff(start, 'day', true) > MAX_WINDOW_DAYS) return `时间跨度不得超过 ${MAX_WINDOW_DAYS} 天`;
  return null;
}

export function buildEventQuery(input: EventQueryInput): string {
  const params = new URLSearchParams({
    start: input.start.toISOString(),
    end: input.end.toISOString(),
    page_size: String(input.pageSize),
    order: input.order,
  });
  if (input.eventType) params.set('event_type', input.eventType);
  if (input.severity != null) params.set('severity', String(input.severity));
  if (input.cursor) params.set('cursor', input.cursor);
  return `/api/v1/events?${params.toString()}`;
}

/** 构造首页真实事件总数查询。 */
export function buildEventCountsQuery(input: { start: string; end: string }): string {
  const params = new URLSearchParams({ start: input.start, end: input.end });
  return `/api/v1/events/counts?${params.toString()}`;
}

/** 详情必须携带事件时间：主键为 (event_id, event_time)。 */
export function eventDetailPath(event: { event_id: string; event_time: string }): string {
  return `/api/v1/events/${encodeURIComponent(event.event_id)}?event_time=${encodeURIComponent(event.event_time)}`;
}
