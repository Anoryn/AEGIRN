import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '../../test/render';
import dayjs from 'dayjs';
import NetworkMonitor from './NetworkMonitor';
import type { NetworkEventPage, NetworkEventRow, NetworkStatsResponse } from '../../types/api';

vi.mock('../../components/TrendChart', () => ({
  default: () => null,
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

const STATS: NetworkStatsResponse = {
  start: '2026-12-12T10:00:00.000000Z',
  end: '2026-12-12T11:00:00.000000Z',
  total: 120,
  by_protocol: [{ name: 'tcp', count: 90 }, { name: 'udp', count: 30 }],
  top_remote_ips: [{ name: '1.1.1.1', count: 40 }],
  top_remote_ports: [{ name: '443', count: 35 }],
  trend: [{ bucket: '2026-12-12T10:00:00.000000Z', count: 12 }],
};

function networkRow(overrides: Partial<NetworkEventRow> = {}): NetworkEventRow {
  return {
    event_id: 'aaaaaaaa-1111-1111-1111-111111111111',
    event_time: '2026-12-12T10:30:00.000000Z',
    process_instance_id: 'bbbbbbbb-2222-2222-2222-222222222222',
    severity: 0,
    protocol: 'tcp',
    local_addr: '10.0.0.5',
    local_port: 50000,
    remote_addr: '1.1.1.1',
    remote_port: 443,
    direction: 'outbound',
    state: 'connect',
    pid: 4242,
    completeness: [],
    ...overrides,
  };
}

function networkPage(items: NetworkEventRow[], nextCursor: string | null = null): NetworkEventPage {
  return { items, start: STATS.start, end: STATS.end, limit: 25, next_cursor: nextCursor };
}

function listCalls(mock: ReturnType<typeof stubFetch>) {
  return mock.mock.calls.filter(([url]) => String(url).includes('/api/v1/network/events?'));
}

function statText(title: string): string | null {
  const node = Array.from(document.querySelectorAll('.ant-statistic')).find(
    (item) => item.querySelector('.ant-statistic-title')?.textContent?.trim() === title,
  );
  return node?.querySelector('.ant-statistic-content')?.textContent?.replace(/[\s,]+/g, '') ?? null;
}

describe('NetworkMonitor', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('渲染统计、能力边界与真实列表字段，并使用 after 游标翻页', async () => {
    const mock = stubFetch((url) => {
      if (url.includes('/api/v1/network/stats')) return json(STATS);
      if (url.includes('after=')) {
        return json(networkPage([networkRow({ event_id: 'eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee' })]));
      }
      return json(networkPage([networkRow()], 'cursor-1'));
    });
    render(<NetworkMonitor />);

    expect(await screen.findByText('网络事件总量')).toBeInTheDocument();
    expect(statText('网络事件总量')).toBe('120');
    expect(screen.getAllByText('TCP').length).toBeGreaterThan(0);
    expect(screen.getByText(/V1 采集能力边界/)).toBeInTheDocument();
    expect(screen.getByText(/UDP 按数据报事件计数/)).toBeInTheDocument();
    expect(screen.getByText(/第 1 页 · 本页 1 条/)).toBeInTheDocument();

    const table = screen.getByRole('table');
    expect(within(table).getByText('1.1.1.1:443')).toBeInTheDocument();
    expect(within(table).getByText('10.0.0.5:50000')).toBeInTheDocument();
    expect(within(table).getByText(dayjs('2026-12-12T10:30:00.000Z').format('YYYY-MM-DD HH:mm:ss'))).toBeInTheDocument();
    expect(within(table).getByText('bbbbbbbb')).toBeInTheDocument();
    expect(within(table).getByRole('button', { name: '详情' })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: '下一页' }));
    await waitFor(() => expect(listCalls(mock).some(([url]) =>
      String(url).includes('after=cursor-1'),
    )).toBe(true));
  }, 12000);

  it('空数据展示真实空状态；错误分别提示且不冒充空数据', async () => {
    stubFetch((url) => {
      if (url.includes('/api/v1/network/stats')) return json(STATS);
      return json(networkPage([]));
    });
    const empty = render(<NetworkMonitor />);
    expect(await screen.findByText(/当前条件下没有网络事件/)).toBeInTheDocument();
    await waitFor(() => expect(statText('网络事件总量')).toBe('120'));
    empty.unmount();

    stubFetch((url) => {
      if (url.includes('/api/v1/network/stats')) {
        return json({ code: 'E_FORBIDDEN', message: 'no permission' }, 403);
      }
      return json({ code: 'E_DATABASE', message: 'database unavailable' }, 503);
    });
    render(<NetworkMonitor />);
    expect(await screen.findByText('网络事件查询失败')).toBeInTheDocument();
    expect(await screen.findByText('网络统计加载失败（未以空数据代替）')).toBeInTheDocument();
    expect(screen.getByText(/E_DATABASE/)).toBeInTheDocument();
    expect(screen.getByText(/E_FORBIDDEN/)).toBeInTheDocument();
    expect(screen.queryByText(/当前条件下没有网络事件/)).not.toBeInTheDocument();
  }, 12000);
});
