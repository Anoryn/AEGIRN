import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '../../test/render';
import Insights from './Insights';

function json(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
}

const now = '2026-12-14T12:00:00.000000Z';

function stubFetch() {
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes('/api/v1/network/stats')) {
      return json({ start: now, end: now, total: 0, by_protocol: [], top_remote_ips: [], top_remote_ports: [], trend: [] });
    }
    if (url.includes('/api/v1/network/events')) {
      return json({ items: [], start: now, end: now, limit: 25, next_cursor: null });
    }
    if (url.includes('/api/v1/dns/stats')) {
      return json({ start: now, end: now, total: 0, by_query_type: [], by_status: [], top_domains: [], trend: [] });
    }
    if (url.includes('/api/v1/dns/events')) {
      return json({ items: [], start: now, end: now, limit: 25, next_cursor: null });
    }
    return json({ items: [], start: now, end: now, page_size: 25, next_cursor: null });
  }));
}

describe('Insights 关联跳转入口', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('按 IP 跳转时直接进入网络连接并预填远端地址', async () => {
    stubFetch();
    render(
      <Insights
        initialInvestigation={null}
        initialContext={{ view: 'network', ip: '203.0.113.7', ipDirection: 'target' }}
      />,
    );
    expect(screen.getByRole('tab', { name: '网络连接' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByPlaceholderText('远程 IP 搜索')).toHaveValue('203.0.113.7');
    expect(screen.getByPlaceholderText('本地 IP 搜索')).toHaveValue('');
  });

  it('源 IP 跳转预填本地地址；域名跳转预填 DNS 查询名', () => {
    stubFetch();
    const { unmount } = render(
      <Insights
        initialInvestigation={null}
        initialContext={{ view: 'network', ip: '10.0.0.5', ipDirection: 'source' }}
      />,
    );
    expect(screen.getByPlaceholderText('本地 IP 搜索')).toHaveValue('10.0.0.5');
    unmount();

    render(
      <Insights
        initialInvestigation={null}
        initialContext={{ view: 'dns', domain: 'example.com' }}
      />,
    );
    expect(screen.getByRole('tab', { name: 'DNS 查询' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByPlaceholderText('域名搜索')).toHaveValue('example.com');
  });

  it('未携带上下文时保持默认活动时间线', () => {
    stubFetch();
    render(<Insights initialInvestigation={null} />);
    expect(screen.getByRole('tab', { name: '活动时间线' })).toHaveAttribute('aria-selected', 'true');
  });
});
