import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '../../test/render';
import dayjs from 'dayjs';
import DnsMonitor from './DnsMonitor';
import type { DnsEventPage, DnsEventRow, DnsStatsResponse } from '../../types/api';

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

const STATS: DnsStatsResponse = {
  start: '2026-12-12T10:00:00.000000Z',
  end: '2026-12-12T11:00:00.000000Z',
  total: 80,
  by_query_type: [{ name: 'A', count: 60 }],
  by_status: [{ name: 'success', count: 50 }, { name: 'no_records', count: 10 }],
  top_domains: [{ name: 'a.example.com', count: 20 }],
  trend: [{ bucket: '2026-12-12T10:00:00.000000Z', count: 8 }],
};

function dnsRow(overrides: Partial<DnsEventRow> = {}): DnsEventRow {
  return {
    event_id: 'aaaaaaaa-1111-1111-1111-111111111111',
    event_time: '2026-12-12T10:30:00.000000Z',
    process_instance_id: 'bbbbbbbb-2222-2222-2222-222222222222',
    severity: 0,
    query_name: 'a.example.com',
    query_type: 'A',
    query_status: 'success',
    response_code: 0,
    duration_ms: 3,
    answer_ips: ['203.0.113.9'],
    has_response: true,
    pid: 4242,
    completeness: [],
    ...overrides,
  };
}

function dnsPage(items: DnsEventRow[], nextCursor: string | null = null): DnsEventPage {
  return { items, start: STATS.start, end: STATS.end, limit: 25, next_cursor: nextCursor };
}

function listCalls(mock: ReturnType<typeof stubFetch>) {
  return mock.mock.calls.filter(([url]) => String(url).includes('/api/v1/dns/events?'));
}

function statText(title: string): string | null {
  const node = Array.from(document.querySelectorAll('.ant-statistic')).find(
    (item) => item.querySelector('.ant-statistic-title')?.textContent?.trim() === title,
  );
  return node?.querySelector('.ant-statistic-content')?.textContent?.replace(/[\s,]+/g, '') ?? null;
}

describe('DnsMonitor', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('渲染统计、四态、真实应答与能力边界，并使用 after 游标翻页', async () => {
    const mock = stubFetch((url) => {
      if (url.includes('/api/v1/dns/stats')) return json(STATS);
      if (url.includes('after=')) {
        return json(dnsPage([dnsRow({ event_id: 'dddddddd-0000-0000-0000-000000000000' })]));
      }
      return json(dnsPage([
        dnsRow(),
        dnsRow({
          event_id: 'bbbbbbbb-0000-0000-0000-000000000000',
          query_name: 'timeout.example.com',
          query_status: 'timeout',
          answer_ips: [],
          has_response: false,
          duration_ms: 1500,
        }),
        dnsRow({
          event_id: 'cccccccc-0000-0000-0000-000000000000',
          query_name: 'empty.example.com',
          query_status: 'no_records',
          answer_ips: [],
          has_response: false,
        }),
      ], 'cursor-1'));
    });
    render(<DnsMonitor />);

    expect(await screen.findByText('DNS 查询总量')).toBeInTheDocument();
    expect(statText('DNS 查询总量')).toBe('80');
    expect(screen.getByText(/DoH\/DoT/)).toBeInTheDocument();
    expect(screen.getByText(/第 1 页 · 本页 3 条/)).toBeInTheDocument();

    const table = screen.getByRole('table');
    expect(within(table).getByText('203.0.113.9')).toBeInTheDocument();
    expect(within(table).getByText('查询成功')).toBeInTheDocument();
    expect(within(table).getByText('查询超时')).toBeInTheDocument();
    expect(within(table).getByText('无记录')).toBeInTheDocument();
    expect(within(table).getAllByText('3 ms').length).toBeGreaterThan(0);
    expect(within(table).getByText('1500 ms')).toBeInTheDocument();
    expect(within(table).getAllByText('未采集到应答')).toHaveLength(2);
    // 四态标签不得伪造 NXDOMAIN（能力说明文字不属于表格，不参与断言）。
    expect(within(table).queryByText(/NXDOMAIN/)).not.toBeInTheDocument();
    expect(within(table).getAllByText('进程名称不可用（后端未返回）').length).toBeGreaterThan(0);
    expect(within(table).getAllByText(dayjs('2026-12-12T10:30:00.000Z').format('YYYY-MM-DD HH:mm:ss')).length).toBeGreaterThan(0);
    expect(within(table).getAllByRole('button', { name: '详情' }).length).toBeGreaterThan(0);

    fireEvent.click(screen.getByRole('button', { name: '下一页' }));
    await waitFor(() => expect(listCalls(mock).some(([url]) =>
      String(url).includes('after=cursor-1'),
    )).toBe(true));
  }, 12000);

  it('空数据展示真实空状态；错误分别提示且不冒充空数据', async () => {
    stubFetch((url) => {
      if (url.includes('/api/v1/dns/stats')) return json(STATS);
      return json(dnsPage([]));
    });
    const empty = render(<DnsMonitor />);
    expect(await screen.findByText(/当前条件下没有 DNS 查询事件/)).toBeInTheDocument();
    await waitFor(() => expect(statText('DNS 查询总量')).toBe('80'));
    empty.unmount();

    stubFetch((url) => {
      if (url.includes('/api/v1/dns/stats')) {
        return json({ code: 'E_FORBIDDEN', message: 'no permission' }, 403);
      }
      return json({ code: 'E_DATABASE', message: 'database unavailable' }, 503);
    });
    render(<DnsMonitor />);
    expect(await screen.findByText('DNS 事件查询失败')).toBeInTheDocument();
    expect(await screen.findByText('DNS 统计加载失败（未以空数据代替）')).toBeInTheDocument();
    expect(screen.getByText(/E_DATABASE/)).toBeInTheDocument();
    expect(screen.getByText(/E_FORBIDDEN/)).toBeInTheDocument();
    expect(screen.queryByText(/当前条件下没有 DNS 查询事件/)).not.toBeInTheDocument();
  }, 12000);
});
