import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import Overview from './Overview';
import { reviewId } from '../detection/review';
import type { RiskEventSummary } from '../../types/api';

const time = '2026-12-12T16:00:00Z';
const event: RiskEventSummary = {
  event_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', event_time: time,
  rule_id: 'net.high_conn_rate.v1', rule_version: '1', risk_level: 'high',
  reason: '60 秒内连接数 321', confidence: 0.82, source_event_time: time, detected_at: time,
  process_instance_id: null,
};
const stats = { total: 12, by_level: { low: 2, medium: 3, high: 5, critical: 2 }, today_new: 4 };

function stubService(options: { offline?: boolean; statsError?: boolean; events?: RiskEventSummary[] } = {}) {
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (options.offline) throw new TypeError('Failed to fetch');
    if (url.endsWith('/health')) return Response.json({
      status: 'healthy', database_ok: true, generated_at: time, pipeline: null,
      modules: [{ name: 'collector-windows', status: 'healthy', message: null }],
    });
    if (url.endsWith('/stats')) return options.statsError
      ? Response.json({ code: 'E_FORBIDDEN', message: 'forbidden' }, { status: 403 })
      : Response.json(stats);
    return Response.json({ items: options.events ?? [event], limit: 8, next_cursor: null });
  }));
}

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe('首页状态和提醒', () => {
  it('区分服务、检测与 AI 状态，优先显示严重提醒并打开对应的事件详情', async () => {
    const critical = { ...event, event_id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', risk_level: 'critical' as const };
    stubService({ events: [event, critical] });
    const navigate = vi.fn();
    render(<Overview onNavigateToAlerts={navigate} />);
    expect(await screen.findByText('安全服务运行正常')).toBeInTheDocument();
    expect(await screen.findByText('统计可读取')).toBeInTheDocument();
    expect(screen.getByText('未接入')).toBeInTheDocument();
    expect(screen.getByText('7')).toBeInTheDocument();
    expect(within(screen.getByRole('status')).getByText('严重风险提醒待查看')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: '查看提醒' }));
    expect(navigate).toHaveBeenCalledWith(undefined, critical);
  });

  it('忽略的提醒不再主动突出，统计仍取自服务', async () => {
    stubService();
    render(<Overview reviews={{ [reviewId(event)]: 'ignored' }} />);
    expect(await screen.findByText('暂无可显示的风险事件')).toBeInTheDocument();
    expect(screen.queryByText('高风险提醒待查看')).toBeNull();
    expect(screen.getByText('4')).toBeInTheDocument();
  });

  it('服务离线和局部失败分别显示，避免把错误呈现成零告警', async () => {
    stubService({ offline: true });
    const first = render(<Overview />);
    expect(await screen.findByText('安全服务离线')).toBeInTheDocument();
    expect(screen.queryByText('0')).toBeNull();
    first.unmount();

    stubService({ statsError: true });
    render(<Overview />);
    expect(await screen.findByText('安全服务运行正常')).toBeInTheDocument();
    expect(await screen.findByText(/E_FORBIDDEN/)).toBeInTheDocument();
    expect(screen.getAllByText(event.reason).length).toBeGreaterThan(0);
  });

  it('卸载时中断在途请求', async () => {
    const signals: AbortSignal[] = [];
    vi.stubGlobal('fetch', vi.fn((_input, init) => {
      signals.push(init.signal);
      return new Promise(() => {});
    }));
    const { unmount } = render(<Overview />);
    await waitFor(() => expect(signals).toHaveLength(3));
    unmount();
    expect(signals.every((signal) => signal.aborted)).toBe(true);
  });
});
