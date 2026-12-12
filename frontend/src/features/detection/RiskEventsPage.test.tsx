import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import dayjs from 'dayjs';
import RiskEventsPage from './RiskEventsPage';
import { detectionRules, riskEventPage, riskEventSummary } from '../../test/fixtures';

// 本文件只覆盖列表/筛选/分页，不打开抽屉；抽屉链路见 RiskEventDrawer.test.tsx。
// 说明：本仓库 antd 由 Vite 预打包，vi.mock('antd') 的工厂不会被调用，因此不在此处做无用的 Drawer mock。

// jsdom 未实现 getComputedStyle 的伪元素分支；rc-util 测滚动条宽度时会反复抛错并拖慢渲染。
const nativeGetComputedStyle = window.getComputedStyle.bind(window);
window.getComputedStyle = ((elt: Element, pseudoElt?: string | null) =>
  pseudoElt
    ? ({ getPropertyValue: () => '' } as unknown as CSSStyleDeclaration)
    : nativeGetComputedStyle(elt)) as typeof window.getComputedStyle;

type Handler = (url: string) => Response | Promise<Response>;

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function stubFetch(handler: Handler) {
  const mock = vi.fn(async (input: RequestInfo | URL) => handler(String(input)));
  vi.stubGlobal('fetch', mock);
  return mock;
}

/** 测试用默认分发：规则清单 + 风险事件列表。 */
function defaultFetch(list: Handler = () => json(riskEventPage([riskEventSummary()]))) {
  return stubFetch((url) => {
    if (url.includes('/api/v1/detection/rules')) return json(detectionRules());
    if (url.includes('/api/v1/risk-events/')) return json({ code: 'E_HTTP', message: 'unexpected' }, 500);
    return list(url);
  });
}

const listCalls = (mock: ReturnType<typeof stubFetch>) =>
  mock.mock.calls.filter(([url]) => String(url).includes('/api/v1/risk-events?'));

const expectedTime = (value: string) => dayjs(value).format('YYYY-MM-DD HH:mm:ss');

describe('RiskEventsPage 列表与筛选', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('使用接口返回渲染列表字段、风险等级 Tag 与分页信息', async () => {
    defaultFetch();
    render(<RiskEventsPage />);

    expect(await screen.findAllByText('net.high_conn_rate.v1')).not.toHaveLength(0);
    expect(screen.getAllByText('高').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('0.82')).toBeInTheDocument();
    expect(screen.getByText(expectedTime('2026-12-10T11:30:00.000000Z'))).toBeInTheDocument();
    expect(screen.getByText('bbbbbbbb')).toBeInTheDocument();
    expect(screen.getByText(/60 秒内连接数 321/)).toBeInTheDocument();
    expect(screen.getByText(/第 1 页 · 本页 1 条/)).toBeInTheDocument();
    // 规则启用状态来自 /api/v1/detection/rules，不展示内置规则冒充真实状态
    expect(await screen.findByText(/高频连接检测/)).toBeInTheDocument();
    expect(screen.getByText(/已启用/)).toBeInTheDocument();
    expect(screen.getByText(/未启用/)).toBeInTheDocument();
  });

  it('规则接口失败时显示规则信息未加载，不伪造规则', async () => {
    stubFetch((url) => {
      if (url.includes('/api/v1/detection/rules')) {
        return json({ code: 'E_FORBIDDEN', message: 'no permission' }, 403);
      }
      return json(riskEventPage([riskEventSummary()]));
    });
    render(<RiskEventsPage />);

    expect(await screen.findByText('规则信息未加载')).toBeInTheDocument();
    expect(screen.getByText(/E_FORBIDDEN/)).toBeInTheDocument();
  });

  it('空结果显示空状态而不是伪造数据', async () => {
    defaultFetch(() => json(riskEventPage([])));
    render(<RiskEventsPage />);

    expect(await screen.findByText('当前条件下没有风险事件')).toBeInTheDocument();
  });

  it('列表接口失败时提示错误码且不保留伪造行', async () => {
    stubFetch((url) => {
      if (url.includes('/api/v1/detection/rules')) return json(detectionRules());
      return json({ code: 'E_DATABASE', message: 'database unavailable' }, 503);
    });
    render(<RiskEventsPage />);

    expect(await screen.findByText('风险事件查询失败')).toBeInTheDocument();
    expect(screen.getByText(/E_DATABASE/)).toBeInTheDocument();
    expect(screen.queryByText('net.high_conn_rate.v1')).not.toBeInTheDocument();
  });

  it('过滤写入查询 URL、重置页码，下一页使用 after 游标', async () => {
    const mock = stubFetch((url) => {
      if (url.includes('/api/v1/detection/rules')) return json(detectionRules());
      return json(
        url.includes('after=')
          ? riskEventPage([riskEventSummary({ event_id: 'eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee' })])
          : riskEventPage([riskEventSummary()], 'cursor-1'),
      );
    });
    render(<RiskEventsPage />);
    await screen.findAllByText('net.high_conn_rate.v1');

    const beforeFilter = listCalls(mock).length;
    fireEvent.change(screen.getByPlaceholderText('规则 ID'), {
      target: { value: 'dns.tunnel.v1' },
    });
    await waitFor(() => expect(listCalls(mock).length).toBeGreaterThan(beforeFilter));
    const filtered = listCalls(mock);
    expect(String(filtered[filtered.length - 1][0])).toContain('rule_id=dns.tunnel.v1');
    expect(screen.getByPlaceholderText('源 IP')).toBeInTheDocument();
    expect(screen.getByPlaceholderText('域名')).toBeInTheDocument();
    expect(screen.getAllByText('风险等级').length).toBeGreaterThan(0);

    const beforeNext = listCalls(mock).length;
    fireEvent.click(screen.getByRole('button', { name: '下一页' }));
    await waitFor(() => expect(listCalls(mock).length).toBeGreaterThan(beforeNext));
    const paged = listCalls(mock);
    expect(String(paged[paged.length - 1][0])).toContain('after=cursor-1');
    expect(String(paged[paged.length - 1][0])).toContain('rule_id=dns.tunnel.v1');
    expect(await screen.findByText(/第 2 页 · 本页 1 条/)).toBeInTheDocument();
  });
});
