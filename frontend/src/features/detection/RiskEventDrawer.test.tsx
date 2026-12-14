import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '../../test/render';
import RiskEventsPage from './RiskEventsPage';
import { riskEventDetailFixture } from './testFixtures';
import { detectionRules, riskEventPage, riskEventSummary } from '../../test/fixtures';

// 说明：本仓库 antd 由 Vite 预打包，实测 vi.mock('antd') 的工厂不会被调用，
// 因此这里使用真实 antd Drawer（portal）。jsdom 未实现 getComputedStyle 的伪元素分支，
// rc-util 测滚动条宽度时会反复抛错并拖慢渲染，仅在测试内做最小替身。
const nativeGetComputedStyle = window.getComputedStyle.bind(window);
window.getComputedStyle = ((elt: Element, pseudoElt?: string | null) =>
  pseudoElt
    ? ({ getPropertyValue: () => '' } as unknown as CSSStyleDeclaration)
    : nativeGetComputedStyle(elt)) as typeof window.getComputedStyle;

// antd Drawer 在 jsdom 下渲染开销大（本文件实测 30s 量级），仅放宽本文件超时。
vi.setConfig({ testTimeout: 90_000 });

const ROW = riskEventSummary({
  event_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
  event_time: '2026-12-10T11:30:00.000000Z',
});

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

function stubFetch() {
  const mock = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes('/api/v1/detection/rules')) return json(detectionRules());
    if (/\/api\/v1\/risk-events\/[^?]+\?event_time=/.test(url)) return json(riskEventDetailFixture());
    if (url.includes('after=')) {
      return json(riskEventPage([{ ...ROW, event_id: 'eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee' }]));
    }
    // 按 rule_id 过滤后返回可区分的行，用于确认筛选响应已应用（避免请求竞态）
    if (url.includes('rule_id=dns.tunnel.v1')) {
      return json(riskEventPage([{ ...ROW, rule_id: 'dns.tunnel.v1' }], 'cursor-1'));
    }
    return json(riskEventPage([ROW], 'cursor-1'));
  });
  vi.stubGlobal('fetch', mock);
  return mock;
}

const callsMatching = (mock: ReturnType<typeof stubFetch>, needle: string) =>
  mock.mock.calls.filter(([url]) => String(url).includes(needle));

describe('风险事件详情抽屉', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('打开详情展示全字段与可跳转关联入口，关闭后筛选与页码保留', async () => {
    const mock = stubFetch();
    const onOpenContext = vi.fn();
    render(<RiskEventsPage onOpenContext={onOpenContext} />);
    await screen.findAllByText('net.high_conn_rate.v1');

    // 先筛选并翻到第 2 页，制造需要恢复的上下文（等筛选结果落到表格后再翻页）
    fireEvent.change(screen.getByPlaceholderText('规则 ID'), { target: { value: 'dns.tunnel.v1' } });
    expect(await screen.findByText('dns.tunnel.v1')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: '下一页' }));
    expect(await screen.findByText(/第 2 页 · 本页 1 条/)).toBeInTheDocument();
    // 等待第 2 页真实数据落地，避免点到上一页保留下来的行。
    await screen.findByText('net.high_conn_rate.v1');

    fireEvent.click(screen.getAllByRole('button', { name: '详情' })[0]);

    // 详情端点必须带复合主键 event_time
    expect(await screen.findByTestId('risk-event-detail')).toBeInTheDocument();
    const detailCalls = callsMatching(mock, '/api/v1/risk-events/');
    expect(String(detailCalls[detailCalls.length - 1][0])).toContain(
      'event_time=2026-12-10T11%3A30%3A00.000000Z',
    );
    expect(await screen.findByText(/connection_count/)).toBeInTheDocument();
    expect(await screen.findByText('高频连接检测')).toBeInTheDocument();
    expect(screen.getAllByText('0.82').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('203.0.113.7').length).toBeGreaterThanOrEqual(1);
    // 证据视图：详情里的完整性 + 证据端点（同一复合主键）都被使用
    expect(await screen.findByTestId('evidence-panel')).toBeInTheDocument();
    expect(screen.getByTestId('evidence-integrity-status')).toHaveTextContent('引用完整');
    const evidenceCalls = callsMatching(mock, '/evidence');
    expect(evidenceCalls.length).toBeGreaterThan(0);
    expect(String(evidenceCalls[0][0])).toContain('event_time=2026-12-10T11%3A30%3A00.000000Z');

    // 进程 / 网络 / DNS 均为真实入口：点击后把定位条件交给上层导航
    for (const key of ['process', 'network', 'dns']) {
      expect(screen.getByTestId(`context-link-${key}`)).toHaveTextContent('可跳转');
    }
    fireEvent.click(screen.getByRole('button', { name: /打开关联调查/ }));
    expect(onOpenContext).toHaveBeenCalledWith({
      view: 'investigation',
      processInstanceId: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
    });

    // 关闭抽屉后列表筛选与页码保持
    const closeButton = document.querySelector('.ant-drawer-close');
    expect(closeButton).not.toBeNull();
    fireEvent.click(closeButton as Element);
    await waitFor(() => expect(screen.queryByTestId('risk-event-detail')).not.toBeInTheDocument());

    expect(screen.getByText(/第 2 页 · 本页 1 条/)).toBeInTheDocument();
    expect(screen.getByPlaceholderText('规则 ID')).toHaveValue('dns.tunnel.v1');
  });
});
