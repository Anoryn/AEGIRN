import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import Overview from './Overview';

vi.mock('echarts', () => ({
  init: () => ({ setOption: vi.fn(), resize: vi.fn(), dispose: vi.fn() }),
}));

type Handler = (url: string, init?: RequestInit) => Response | Promise<Response>;

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function stubFetch(handler: Handler) {
  const mock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) =>
    handler(String(input), init),
  );
  vi.stubGlobal('fetch', mock);
  return mock;
}

const version = { product: 'USP', version: '1.2.3', build: 'b1', schema_version: 1 };
const health = {
  status: 'healthy',
  generated_at: '2026-12-12T16:00:00.000000Z',
  modules: [{ name: 'database', status: 'healthy', message: null }],
  database_ok: true,
  pipeline: null,
  version,
};
const system = {
  uptime_seconds: 123,
  server_time: '2026-12-12T16:00:00.000000Z',
  database_connected: true,
  capture_enabled: false,
  network_block_enabled: false,
};
const stats = {
  start: '2026-12-12T00:00:00.000000Z',
  end: '2026-12-12T16:00:00.000000Z',
  total: 12,
  by_level: { low: 2, medium: 3, high: 5, critical: 2 },
  today_new: 4,
  unhandled: null,
  unhandled_source: 'not_implemented',
  generated_at: '2026-12-12T16:00:01.000000Z',
};
const alertRow = {
  event_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
  event_time: undefined,
  rule_id: 'net.high_conn_rate.v1',
  rule_version: '1',
  risk_level: 'high',
  reason: '60 秒内连接数 321',
  confidence: 0.82,
  source_event_time: '2026-12-12T11:29:00.000000Z',
  detected_at: '2026-12-12T11:30:00.000000Z',
  process_instance_id: null,
};
const list = { items: [alertRow], next_cursor: null, limit: 8 };

function defaultFetch(options: { stats?: unknown; list?: unknown } = {}) {
  return stubFetch((url) => {
    if (url.includes('/api/v1/health')) return json(health);
    if (url.includes('/api/v1/system/status')) return json(system);
    if (url.includes('/api/v1/version')) return json(version);
    if (url.includes('/api/v1/risk-events/stats')) {
      const body = options.stats;
      return body instanceof Response ? body : json(body ?? stats);
    }
    if (url.includes('/api/v1/risk-events?')) {
      const body = options.list;
      return body instanceof Response ? body : json(body ?? list);
    }
    return json({ code: 'E_HTTP', message: 'unexpected endpoint' }, 500);
  });
}

/** antd Statistic 会拆节点，按标题读取完整内容。 */
function statText(title: string): string | null {
  const node = Array.from(document.querySelectorAll('.ant-statistic')).find(
    (item) => item.querySelector('.ant-statistic-title')?.textContent?.trim() === title,
  );
  return node?.querySelector('.ant-statistic-content')?.textContent?.replace(/[\s,]+/g, '') ?? null;
}

describe('Overview 告警统计模块', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('展示真实统计与最近告警；未处理暂不可用；卡片点击触发导航回调', async () => {
    defaultFetch();
    const onNavigate = vi.fn();
    render(<Overview onNavigateToAlerts={onNavigate} />);

    expect(screen.getByText('告警统计')).toBeInTheDocument();
    await waitFor(() => expect(statText('严重')).toBe('2'));
    expect(statText('高危')).toBe('5');
    expect(statText('中危')).toBe('3');
    expect(statText('低危')).toBe('2');
    expect(statText('今日新增')).toBe('4');
    expect(statText('未处理')).toBe('暂不可用');
    expect(screen.getByText('net.high_conn_rate.v1')).toBeInTheDocument();
    expect(screen.getByText('0.82')).toBeInTheDocument();
    expect(screen.getByText('系统状态')).toBeInTheDocument();
    expect(screen.getByText('采集服务状态')).toBeInTheDocument();

    fireEvent.click(screen.getByTestId('alert-card-critical'));
    expect(onNavigate).toHaveBeenCalledWith('critical');

    const detailButton = screen.getByRole('button', { name: '详情' });
    expect(detailButton).toBeDisabled();
    expect(screen.getByText(/部分告警缺少 event_time（复合主键/)).toBeInTheDocument();

  });

  it('真实空数据显示 Empty 与真实 0，不伪造告警', async () => {
    const emptyStats = {
      ...stats,
      total: 0,
      today_new: 0,
      by_level: { low: 0, medium: 0, high: 0, critical: 0 },
    };
    defaultFetch({ stats: emptyStats, list: { items: [], next_cursor: null, limit: 8 } });
    render(<Overview />);

    await waitFor(() => expect(statText('严重')).toBe('0'));
    expect(await screen.findByText('所选时间范围内没有告警')).toBeInTheDocument();
    expect(screen.getByText('所选时间范围内没有告警，分布图为空')).toBeInTheDocument();
  });

  it('统计接口失败时报错告警，保留成功的列表但绝不伪造统计 0', async () => {
    defaultFetch({ stats: json({ code: 'E_FORBIDDEN', message: 'no permission' }, 403) });
    render(<Overview />);

    expect((await screen.findAllByText('告警统计不可用')).length).toBeGreaterThan(0);
    expect((await screen.findAllByText(/E_FORBIDDEN/)).length).toBeGreaterThan(0);
    await waitFor(() => expect(statText('严重')).toBe('—'));
    expect(screen.getByText('告警严重程度分布')).toBeInTheDocument();
    // 列表接口成功：部分失败时保留已成功数据
    expect(screen.getByText('net.high_conn_rate.v1')).toBeInTheDocument();
  });

  it('组件卸载时中断所有在途请求', async () => {
    const signals: AbortSignal[] = [];
    stubFetch((_url, init) => {
      if (init?.signal) signals.push(init.signal);
      return new Promise<Response>(() => {});
    });
    const view = render(<Overview />);
    await waitFor(() => expect(signals.length).toBeGreaterThanOrEqual(5));

    view.unmount();
    await waitFor(() => expect(signals.every((signal) => signal.aborted)).toBe(true));
  });
});
