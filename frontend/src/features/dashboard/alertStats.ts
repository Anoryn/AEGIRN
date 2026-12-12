import type { RiskEventPage, RiskLevel, RiskStatsResponse } from '../../types/api';
import { RISK_LEVELS } from '../detection/query';

/** 契约 §0：所有查询端点时间跨度上限 7 天。 */
export const MAX_RANGE_DAYS = 7;
/** 最近告警列表条数（契约 §2.7 复用 /risk-events?limit=8）。 */
export const RECENT_ALERT_LIMIT = 8;
export const ALERT_STATS_PATH = '/api/v1/risk-events/stats';

export type RangeValidation =
  | { ok: true; from: string; to: string }
  | { ok: false; reason: string };

/**
 * 前端先校验时间窗：格式合法、起点不晚于终点、跨度不超过 7 天。
 * 校验只决定是否发请求，不构造/补造任何统计数据。
 */
export function validateAlertRange(from: string, to: string): RangeValidation {
  const start = Date.parse(from);
  const end = Date.parse(to);
  if (!Number.isFinite(start) || !Number.isFinite(end)) {
    return { ok: false, reason: '时间格式无效，请选择完整的起止时间' };
  }
  if (start > end) {
    return { ok: false, reason: '起始时间不能晚于结束时间' };
  }
  const maxSpanMs = MAX_RANGE_DAYS * 24 * 60 * 60 * 1000;
  if (end - start > maxSpanMs) {
    return { ok: false, reason: `时间范围不能超过 ${MAX_RANGE_DAYS} 天，请缩小范围后重试` };
  }
  return { ok: true, from, to };
}

/** 统计接口路径：无时间窗时省略参数，由后端按契约默认回溯 24h。 */
export function buildAlertStatsPath(from?: string, to?: string): string {
  const params = new URLSearchParams();
  if (from) params.set('from', from);
  if (to) params.set('to', to);
  const query = params.toString();
  return query ? `${ALERT_STATS_PATH}?${query}` : ALERT_STATS_PATH;
}

/**
 * 归一化统计响应。by_level 缺键按 0（合法计数）处理；整体结构非法返回 null，
 * 由界面展示错误态，绝不以空对象伪造成功数据。
 */
export function normalizeRiskStats(body: unknown): RiskStatsResponse | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null;
  const root = body as Record<string, unknown>;
  if (typeof root.total !== 'number' || !Number.isFinite(root.total) || root.total < 0) return null;
  if (typeof root.today_new !== 'number' || !Number.isFinite(root.today_new) || root.today_new < 0) return null;
  const rawLevels = root.by_level;
  if (!rawLevels || typeof rawLevels !== 'object' || Array.isArray(rawLevels)) return null;

  const byLevel = {} as Record<RiskLevel, number>;
  for (const level of RISK_LEVELS) {
    const value = (rawLevels as Record<string, unknown>)[level];
    byLevel[level] = typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : 0;
  }
  const text = (value: unknown): string => (typeof value === 'string' ? value : '');
  return {
    start: text(root.start),
    end: text(root.end),
    total: root.total,
    by_level: byLevel,
    today_new: root.today_new,
    unhandled: typeof root.unhandled === 'number' && Number.isFinite(root.unhandled) ? root.unhandled : null,
    unhandled_source: text(root.unhandled_source),
    generated_at: text(root.generated_at),
  };
}

/** unhandled 恒 null 且 source=not_implemented 时无真实数据源。 */
export function isUnhandledImplemented(stats: RiskStatsResponse | null): boolean {
  return Boolean(
    stats && typeof stats.unhandled === 'number' && stats.unhandled_source !== 'not_implemented',
  );
}

export interface LevelCount {
  level: RiskLevel;
  count: number;
}

/** 四个等级的真实计数（按后端顺序，不重排）。 */
export function levelCounts(stats: RiskStatsResponse | null): LevelCount[] {
  if (!stats) return [];
  return RISK_LEVELS.map((level) => ({ level, count: stats.by_level[level] ?? 0 }));
}

export type LevelNavigator = (level: RiskLevel) => void;

/**
 * 统计卡片点击：有导航回调则跳转筛选后的告警页；无回调时给出明确提示，绝不做死按钮。
 * notify 由调用方注入，保持本模块纯函数、可在 node 环境单测。
 */
export function resolveLevelAction(
  level: RiskLevel,
  onNavigate: LevelNavigator | undefined,
  notify: (text: string) => void,
): void {
  if (onNavigate) onNavigate(level);
  else notify('请在告警中心按该等级筛选');
}

/** 归一化列表响应；结构非法时返回 null（错误态），不是真实空数据。 */
export function normalizeRiskEventPage(body: unknown): RiskEventPage | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null;
  const root = body as Record<string, unknown>;
  if (!Array.isArray(root.items)) return null;
  return {
    items: root.items as RiskEventPage['items'],
    next_cursor: typeof root.next_cursor === 'string' ? root.next_cursor : null,
    limit: typeof root.limit === 'number' && Number.isFinite(root.limit) ? root.limit : RECENT_ALERT_LIMIT,
  };
}
