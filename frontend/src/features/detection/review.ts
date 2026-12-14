import type { RiskEventSummary } from '../../types/api';

export const REVIEW_KEY = 'aegirn.alert-review';
export type ReviewStatus = 'read' | 'ignored';
export type Reviews = Record<string, ReviewStatus>;

export function reviewId(event: RiskEventSummary) {
  return JSON.stringify([event.event_id, event.event_time ?? null]);
}

export function decodeReviews(value: unknown): Reviews {
  if (!value || typeof value !== 'object') return {};
  return Object.fromEntries(Object.entries(value).filter(([, status]) => status === 'read' || status === 'ignored'));
}

export function reviewLabel(value: ReviewStatus | undefined) {
  if (value === 'ignored') return '已忽略';
  return value === 'read' ? '已读' : '未读';
}
