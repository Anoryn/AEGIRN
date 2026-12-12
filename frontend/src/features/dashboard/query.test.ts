import { describe, expect, it, vi } from 'vitest';
import {
  MAX_RANGE_DAYS,
  RECENT_ALERT_LIMIT,
  buildAlertStatsPath,
  isUnhandledImplemented,
  levelCounts,
  normalizeRiskEventPage,
  normalizeRiskStats,
  resolveLevelAction,
  validateAlertRange,
} from './alertStats';

const statsBody = {
  start: '2026-12-12T00:00:00.000000Z',
  end: '2026-12-12T16:00:00.000000Z',
  total: 12,
  by_level: { low: 2, medium: 3, high: 5, critical: 2 },
  today_new: 4,
  unhandled: null,
  unhandled_source: 'not_implemented',
  generated_at: '2026-12-12T16:00:01.000000Z',
};

describe('告警统计纯函数', () => {
  it('校验时间窗：7 天内通过，超 7 天 / 逆序 / 非法格式拒绝', () => {
    const from = '2026-12-05T00:00:00.000Z';
    const to = '2026-12-12T00:00:00.000Z';
    expect(validateAlertRange(from, to)).toEqual({ ok: true, from, to });
    expect(MAX_RANGE_DAYS).toBe(7);

    const tooWide = validateAlertRange('2026-12-01T00:00:00.000Z', to);
    expect(tooWide.ok).toBe(false);
    if (!tooWide.ok) expect(tooWide.reason).toContain('7 天');
    expect(validateAlertRange(to, from).ok).toBe(false);
    expect(validateAlertRange('not-a-date', to).ok).toBe(false);
  });

  it('统计路径携带 from/to，无参数时省略查询串', () => {
    expect(buildAlertStatsPath()).toBe('/api/v1/risk-events/stats');
    const path = buildAlertStatsPath('2026-12-05T00:00:00.000Z', '2026-12-12T00:00:00.000Z');
    expect(path).toContain('from=');
    expect(path).toContain('to=');
    expect(decodeURIComponent(path)).toContain('2026-12-05T00:00:00.000Z');
  });

  it('归一化统计响应，缺键按真实 0 计数，整体非法返回 null', () => {
    const stats = normalizeRiskStats(statsBody);
    expect(stats?.total).toBe(12);
    expect(stats?.by_level).toEqual({ low: 2, medium: 3, high: 5, critical: 2 });
    expect(stats?.today_new).toBe(4);
    expect(stats?.unhandled).toBeNull();

    const partial = normalizeRiskStats({ ...statsBody, by_level: { high: 1 } });
    expect(partial?.by_level).toEqual({ low: 0, medium: 0, high: 1, critical: 0 });
    expect(normalizeRiskStats({ ...statsBody, total: '12' })).toBeNull();
    expect(normalizeRiskStats(null)).toBeNull();
  });

  it('unhandled 未实现时不得视为数字 0', () => {
    expect(isUnhandledImplemented(normalizeRiskStats(statsBody))).toBe(false);
    expect(
      isUnhandledImplemented(
        normalizeRiskStats({ ...statsBody, unhandled: 3, unhandled_source: 'security_alert' }),
      ),
    ).toBe(true);
    expect(isUnhandledImplemented(null)).toBe(false);
  });

  it('等级计数按后端顺序输出，空数据为四个真实 0', () => {
    expect(levelCounts(normalizeRiskStats(statsBody)).map((item) => item.count)).toEqual([2, 3, 5, 2]);
    expect(levelCounts(normalizeRiskStats(statsBody)).map((item) => item.level)).toEqual([
      'low',
      'medium',
      'high',
      'critical',
    ]);
    expect(levelCounts(null)).toEqual([]);
    expect(levelCounts(normalizeRiskStats({ ...statsBody, by_level: {} })).map((item) => item.count)).toEqual([
      0, 0, 0, 0,
    ]);
  });

  it('卡片点击有回调则按等级导航，无回调时提示且不静默', () => {
    const navigate = vi.fn();
    const notify = vi.fn();
    resolveLevelAction('high', navigate, notify);
    expect(navigate).toHaveBeenCalledWith('high');
    expect(notify).not.toHaveBeenCalled();

    resolveLevelAction('critical', undefined, notify);
    expect(notify).toHaveBeenCalledWith('请在告警中心按该等级筛选');
  });

  it('列表响应结构非法返回 null，真实空数组保留为空数据', () => {
    expect(normalizeRiskEventPage({ items: [], next_cursor: null, limit: 8 })?.items).toEqual([]);
    expect(normalizeRiskEventPage({ code: 'E_DATABASE' })).toBeNull();
    expect(RECENT_ALERT_LIMIT).toBe(8);
  });
});
