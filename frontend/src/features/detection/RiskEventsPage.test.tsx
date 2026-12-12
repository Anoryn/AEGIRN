import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ReactNode } from 'react';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import dayjs from 'dayjs';
import RiskEventsPage from './RiskEventsPage';
import { detectionRules, riskEventPage, riskEventSummary, riskEvidence } from '../../test/fixtures';

// antd Drawer 在 jsdom 中的 portal/scroll-lock 会阻塞渲染（getComputedStyle 未实现）。
// 这里仅把容器替换为轻量实现，抽屉内部的全部业务断言保持原样。
vi.mock('antd', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  return {
    ...actual,
    Drawer: ({
      open,
      title,
      children,
    }: {
      open: boolean;
      title: ReactNode;
      children: ReactNode;
    }) => (open ? <div data-testid="drawer"><div>{title}</div>{children}</div> : null),
  };
});

// jsdom 未实现 getComputedStyle 的伪元素分支；rc-util 测滚动条宽度时会反复抛错并拖慢渲染。
const nativeGetComputedStyle = window.getComputedStyle.bind(window);
window.getComputedStyle = ((elt: Element, pseudoElt?: string | null) =>
  pseudoElt
    ? ({ getPropertyValue: () => '' } as unknown as CSSStyleDeclaration)
    : nativeGetComputedStyle(elt)) as typeof window.getComputedStyle;

// 本环境单测整体偏慢（antd + jsdom），单项上限设为 15 秒，不使用长时等待。
vi.setConfig({ testTimeout: 15000 });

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

/** 测试用默认分发：规则清单 + 风险事件列表 + 证据详情。 */
function defaultFetch(list: Handler = () => json(riskEventPage([riskEventSummary()]))) {
  return stubFetch((url) => {
    if (url.includes('/api/v1/detection/rules')) return json(detectionRules());
    if (url.includes('/evidence')) return json(riskEvidence());
    return list(url);
  });
}

const listCalls = (mock: ReturnType<typeof stubFetch>) =>
  mock.mock.calls.filter(([url]) => String(url).includes('/api/v1/risk-events?'));

const expectedTime = (value: string) => dayjs(value).format('YYYY-MM-DD HH:mm:ss');

describe('RiskEventsPage', () => {
  beforeEach(() => {
    vi.useRealTimers();
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it('使用接口返回渲染列表、字段与风险等级 Tag', async () => {
    defaultFetch();
    const view = render(<RiskEventsPage />);

    expect(await screen.findAllByText('net.high_conn_rate.v1')).not.toHaveLength(0);
    expect(view.container.querySelector('.ant-tag-orange')).toHaveTextContent('高');
    expect(screen.getByText('0.82')).toBeInTheDocument();
    expect(screen.getByText(expectedTime('2026-12-10T11:30:00.000000Z'))).toBeInTheDocument();
    expect(screen.getByText('bbbbbbbb')).toBeInTheDocument();
    expect(screen.getByText(/60 秒内连接数 321/)).toBeInTheDocument();
  });

  it('展示规则启用状态（enabled）', async () => {
    defaultFetch();
    render(<RiskEventsPage />);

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

  it('过滤表单输入写入查询 URL', async () => {
    const mock = defaultFetch();
    render(<RiskEventsPage />);
    await screen.findAllByText('net.high_conn_rate.v1');

    const before = listCalls(mock).length;
    fireEvent.change(screen.getByPlaceholderText('规则 ID'), {
      target: { value: 'dns.tunnel.v1' },
    });

    await waitFor(() => expect(listCalls(mock).length).toBeGreaterThan(before));
    const calls = listCalls(mock);
    expect(String(calls[calls.length - 1][0])).toContain('rule_id=dns.tunnel.v1');
    expect(screen.getByPlaceholderText('源 IP')).toBeInTheDocument();
    expect(screen.getByPlaceholderText('域名')).toBeInTheDocument();
    expect(screen.getAllByText('风险等级').length).toBeGreaterThan(0);
  });

  it('点击证据展开抽屉并结构化展示证据与关联 ID', async () => {
    defaultFetch();
    render(<RiskEventsPage />);
    fireEvent.click((await screen.findAllByRole('button', { name: '证据' }))[0]);

    expect(await screen.findByText('风险事件证据详情')).toBeInTheDocument();
    expect(await screen.findByText(/connection_count/)).toBeInTheDocument();
    expect(screen.getByText(/203\.0\.113\.7/)).toBeInTheDocument();
    expect(screen.getByText('cccccccc-cccc-cccc-cccc-cccccccccccc')).toBeInTheDocument();
    expect(screen.getByText('关联跳转未实现')).toBeInTheDocument();
    expect(screen.queryByText('进程上下文未实现')).not.toBeInTheDocument();
  });

  it('上下文与关联缺失时显示未实现标记', async () => {
    stubFetch((url) => {
      if (url.includes('/api/v1/detection/rules')) return json(detectionRules());
      if (url.includes('/evidence')) {
        return json(
          riskEvidence({ source_event_ids: [], process_context: null, network_context: null }),
        );
      }
      return json(riskEventPage([riskEventSummary()]));
    });
    render(<RiskEventsPage />);
    fireEvent.click((await screen.findAllByRole('button', { name: '证据' }))[0]);

    expect(await screen.findByText('原始事件关联未实现')).toBeInTheDocument();
    expect(screen.getByText('进程上下文未实现')).toBeInTheDocument();
    expect(screen.getByText('网络上下文未实现')).toBeInTheDocument();
  });

  it('证据接口失败时在抽屉内提示', async () => {
    stubFetch((url) => {
      if (url.includes('/api/v1/detection/rules')) return json(detectionRules());
      if (url.includes('/evidence')) {
        return json({ code: 'E_EVENT_NOT_FOUND', message: 'event not found' }, 404);
      }
      return json(riskEventPage([riskEventSummary()]));
    });
    render(<RiskEventsPage />);
    fireEvent.click((await screen.findAllByRole('button', { name: '证据' }))[0]);

    expect(await screen.findByText('证据详情不可用')).toBeInTheDocument();
    expect(screen.getByText(/E_EVENT_NOT_FOUND/)).toBeInTheDocument();
  });

  it('下一页使用 after 游标', async () => {
    const mock = stubFetch((url) => {
      if (url.includes('/api/v1/detection/rules')) return json(detectionRules());
      if (url.includes('/evidence')) return json(riskEvidence());
      return json(
        url.includes('after=')
          ? riskEventPage([riskEventSummary({ event_id: 'eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee' })])
          : riskEventPage([riskEventSummary()], 'cursor-1'),
      );
    });
    render(<RiskEventsPage />);
    await screen.findAllByText('net.high_conn_rate.v1');

    const before = listCalls(mock).length;
    fireEvent.click(screen.getByRole('button', { name: '下一页' }));
    await waitFor(() => expect(listCalls(mock).length).toBeGreaterThan(before));
    const calls = listCalls(mock);
    expect(String(calls[calls.length - 1][0])).toContain('after=cursor-1');
  });
});
