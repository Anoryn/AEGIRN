import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '../../test/render';
import ThreatBoardPage from './ThreatBoardPage';
import type { ProcessSummary, RiskEventSummary } from '../../types/api';

// jsdom 未实现 getComputedStyle 的伪元素分支；rc-util 测滚动条宽度时会反复抛错并拖慢渲染。
const nativeGetComputedStyle = window.getComputedStyle.bind(window);
window.getComputedStyle = ((elt: Element, pseudoElt?: string | null) =>
  pseudoElt
    ? ({ getPropertyValue: () => '' } as unknown as CSSStyleDeclaration)
    : nativeGetComputedStyle(elt)) as typeof window.getComputedStyle;

// 捕获 ECharts setOption 与节点点击回调：jsdom 无 canvas，图表逻辑以桩替身驱动。
const echartsState = vi.hoisted(() => ({
  options: [] as Array<Record<string, unknown>>,
  clickHandlers: [] as Array<(params: unknown) => void>,
}));

vi.mock('echarts', () => ({
  init: () => ({
    setOption: (option: Record<string, unknown>) => {
      echartsState.options.push(option);
    },
    resize: vi.fn(),
    dispose: vi.fn(),
    on: (_event: string, handler: (params: unknown) => void) => {
      echartsState.clickHandlers.push(handler);
    },
    off: vi.fn(),
  }),
}));

// ---- 测试数据（确定性 fixture，非真实事件） ----

const SHA256 = 'ab'.repeat(32);

function alertFixture(overrides: Partial<RiskEventSummary> = {}): RiskEventSummary {
  return {
    event_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
    event_time: '2026-12-14T10:00:05.000000Z',
    rule_id: 'net.high_conn_rate.v1',
    rule_version: '1.0.0',
    risk_level: 'high',
    reason: '60 秒内连接数 321 超过阈值 200（fixture 测试数据）',
    confidence: 0.82,
    source_event_time: '2026-12-14T10:00:00.000000Z',
    detected_at: '2026-12-14T10:00:05.000000Z',
    process_instance_id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
    ...overrides,
  };
}

function processFixture(overrides: Partial<ProcessSummary> = {}): ProcessSummary {
  return {
    instance_id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
    device_id: 'dev',
    pid: 1234,
    process_name: 'evil.exe',
    image_path: 'C:\\tmp\\evil.exe',
    parent_pid: null,
    parent_instance_id: null,
    create_time: '2026-12-14T09:00:00.000000Z',
    exit_time: null,
    last_event_time: '2026-12-14T10:00:00.000000Z',
    event_count: 3,
    status: 'running',
    command_line_available: false,
    completeness: [],
    ...overrides,
  };
}

const networkRow = {
  event_id: 'c1',
  event_time: '2026-12-14T10:00:01.000000Z',
  process_instance_id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
  severity: 3,
  protocol: 'tcp',
  local_addr: '10.0.0.2',
  local_port: 4422,
  remote_addr: '203.0.113.9',
  remote_port: 443,
  direction: 'outbound',
  state: 'established',
  pid: 1234,
  completeness: [],
};

const dnsRow = {
  event_id: 'd1',
  event_time: '2026-12-14T09:59:00.000000Z',
  process_instance_id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
  severity: 2,
  query_name: 'evil.example.com',
  query_type: 'A',
  query_status: 'success',
  response_code: 0,
  duration_ms: 12,
  answer_ips: ['203.0.113.9'],
  has_response: true,
  pid: 1234,
  completeness: [],
};

const fileEvent = {
  event_id: 'f1',
  device_id: 'dev',
  event_type: 'file',
  event_time: '2026-12-14T09:58:00.000000Z',
  ingest_time: '2026-12-14T09:58:01.000000Z',
  source: 'collector-windows',
  process_instance_id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
  severity: 1,
  correlation_id: null,
  schema_version: 1,
  summary: 'C:\\tmp\\dropped.dll',
};

const WIN = { start: '2026-12-13T12:00:00.000Z', end: '2026-12-14T12:00:00.000Z' };

const health = {
  status: 'healthy',
  generated_at: '2026-12-14T12:00:00.000000Z',
  modules: [],
  database_ok: true,
  pipeline: null,
  version: { product: 'AEGIRN', version: '1.0.0', build: 'b1', schema_version: 1 },
};

const stats = {
  start: WIN.start,
  end: WIN.end,
  total: 1,
  by_level: { low: 0, medium: 0, high: 1, critical: 0 },
  today_new: 1,
  unhandled: null,
  unhandled_source: 'not_implemented',
  generated_at: '2026-12-14T12:00:00.000000Z',
};

const networkStats = { start: WIN.start, end: WIN.end, total: 7, by_protocol: [], top_remote_ips: [], top_remote_ports: [], trend: [] };

const alertDetail = {
  event_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
  event_time: '2026-12-14T10:00:05.000000Z',
  rule_id: 'net.high_conn_rate.v1',
  rule_version: '1.0.0',
  risk_level: 'high',
  reason: '60 秒内连接数 321 超过阈值 200（fixture 测试数据）',
  confidence: 0.82,
  source_event_time: '2026-12-14T10:00:00.000000Z',
  detected_at: '2026-12-14T10:00:05.000000Z',
  process_instance_id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
  evidence: { connection_count: 321, sha256: SHA256 },
  source_event_ids: ['c1'],
  evidence_integrity: { status: 'complete', referenced: 1, found: 1, missing: 0, declared: 1, references_truncated: false },
};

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

/** 有数据的默认分发：覆盖态势大屏全部数据源。 */
function dataFetch(): Handler {
  return (url) => {
    if (url.includes('/api/v1/health')) return json(health);
    if (url.includes('/api/v1/risk-events/stats')) return json(stats);
    if (url.includes('/api/v1/risk-events/aaaaaaaa') && url.includes('event_time=')) return json(alertDetail);
    if (url.includes('/api/v1/risk-events')) return json({ items: [alertFixture()], next_cursor: null, limit: 50 });
    if (url.includes('/api/v1/processes')) return json({ items: [processFixture()], start: WIN.start, end: WIN.end, limit: 60, next_cursor: null });
    if (url.includes('/api/v1/network/stats')) return json(networkStats);
    if (url.includes('/api/v1/network/events')) return json({ items: [networkRow], start: WIN.start, end: WIN.end, limit: 60, next_cursor: null });
    if (url.includes('/api/v1/dns/events')) return json({ items: [dnsRow], start: WIN.start, end: WIN.end, limit: 60, next_cursor: null });
    if (url.includes('/api/v1/response/quarantine')) return json({ items: [] });
    if (url.includes('operation=create')) return json({ items: [fileEvent], start: WIN.start, end: WIN.end, page_size: 40, next_cursor: null });
    if (url.includes('operation=write')) return json({ items: [], start: WIN.start, end: WIN.end, page_size: 40, next_cursor: null });
    if (url.includes('/api/v1/correlation/')) {
      return json({
        entity: { type: 'ip', id: '203.0.113.9', label: '203.0.113.9' },
        window: WIN,
        summary: { network_event_count: 7, dns_query_count: 2, distinct_process_instances: 1, protocols: [], remote_ports: [] },
        processes: [{ instance_id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', pid: 1234, process_name: 'evil.exe', create_time: null, exit_time: null }],
        dns_evidence: [],
        timeline: { items: [], limit: 20, next_cursor: null },
        gaps: [],
        generated_at: WIN.end,
      });
    }
    return json({ code: 'E_HTTP', message: 'unexpected' }, 500);
  };
}

/** 触发最后一个图表实例的节点点击（复用 setOption 捕获的真实节点引用）。 */
function clickNode(kind: string) {
  const option = echartsState.options.at(-1);
  expect(option).toBeTruthy();
  const series = (option as { series: Array<{ data: Array<Record<string, unknown>> }> }).series[0];
  const data = series.data.find((item) => item.kind === kind);
  expect(data).toBeTruthy();
  const handler = echartsState.clickHandlers.at(-1);
  expect(handler).toBeTruthy();
  handler!({ dataType: 'node', data });
}

describe('ThreatBoardPage 态势大屏', () => {
  beforeEach(() => {
    echartsState.options.length = 0;
    echartsState.clickHandlers.length = 0;
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({} as CanvasRenderingContext2D);
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('空数据展示空态而不是伪造图形；KPI 显示真实 0', async () => {
    stubFetch((url) => {
      if (url.includes('/api/v1/health')) return json(health);
      if (url.includes('/api/v1/risk-events/stats')) return json({ ...stats, total: 0, by_level: { low: 0, medium: 0, high: 0, critical: 0 }, today_new: 0 });
      if (url.includes('/api/v1/risk-events')) return json({ items: [], next_cursor: null, limit: 50 });
      if (url.includes('/api/v1/processes')) return json({ items: [], start: WIN.start, end: WIN.end, limit: 60, next_cursor: null });
      if (url.includes('/api/v1/network/stats')) return json({ ...networkStats, total: 0 });
      if (url.includes('/api/v1/network/events')) return json({ items: [], start: WIN.start, end: WIN.end, limit: 60, next_cursor: null });
      if (url.includes('/api/v1/dns/events')) return json({ items: [], start: WIN.start, end: WIN.end, limit: 60, next_cursor: null });
      if (url.includes('/api/v1/response/quarantine')) return json({ items: [] });
      return json({ items: [], start: WIN.start, end: WIN.end, page_size: 40, next_cursor: null });
    });
    render(<ThreatBoardPage />);

    expect(await screen.findByTestId('threat-graph-empty')).toBeInTheDocument();
    // 等告警列表查询落地后再断言时间线空态与 KPI
    expect(await screen.findByText('窗口内没有高危（高 / 严重）告警')).toBeInTheDocument();
    expect(screen.getByText('今日事件数')).toBeInTheDocument();
    // stats.total=0 直接来自统计接口，展示真实 0
    const alertCount = screen.getByText('告警数（窗口内）').nextElementSibling;
    expect(alertCount?.textContent).toBe('0');
  });

  it('接口返回数据时构建图谱，点击进程节点打开抽屉并展示真实响应操作', async () => {
    stubFetch(dataFetch());
    render(<ThreatBoardPage />);

    await waitFor(() => expect(echartsState.options.length).toBeGreaterThan(0));
    const series = (echartsState.options[0] as { series: Array<{ data: Array<Record<string, unknown>>; links: Array<Record<string, unknown>> }> }).series[0];
    // 节点/边由真实数据构建：告警→进程（触发）、进程→IP（连接）
    expect(series.data.some((item) => item.kind === 'alert')).toBe(true);
    expect(series.data.some((item) => item.kind === 'process')).toBe(true);
    expect(series.links.some((link) => link.source === 'alert:aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa')).toBe(true);

    clickNode('process');
    expect(await screen.findByTestId('board-node-detail')).toBeInTheDocument();
    expect(screen.getByText('evil.exe')).toBeInTheDocument();
    expect(screen.getByText('C:\\tmp\\evil.exe')).toBeInTheDocument();
    // 仅在有真实 image_path / pid 时展示响应操作
    expect(screen.getByRole('button', { name: /终止进程/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /隔离文件/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /阻断网络/ })).toBeInTheDocument();
  });

  it('点击告警节点读取详情：命中规则、证据完整性来自详情接口，信任候选来自真实证据', async () => {
    const mock = stubFetch(dataFetch());
    render(<ThreatBoardPage />);

    await waitFor(() => expect(echartsState.options.length).toBeGreaterThan(0));
    clickNode('alert');

    expect(await screen.findByText('证据完整性：完整')).toBeInTheDocument();
    expect(screen.getByText('net.high_conn_rate.v1（v1.0.0）')).toBeInTheDocument();
    expect(screen.getByText('0.82')).toBeInTheDocument();
    // 详情请求按复合主键携带 event_time
    const detailCalls = mock.mock.calls.filter(([url]) => String(url).includes('/risk-events/aaaaaaaa') && String(url).includes('event_time='));
    expect(detailCalls.length).toBeGreaterThan(0);
    // 证据中的 SHA-256 成为信任候选
    expect(await screen.findByRole('button', { name: /信任 SHA-256/ })).toBeInTheDocument();
  });

  it('时间窗切换后请求携带新窗口的 from/to', async () => {
    const mock = stubFetch(dataFetch());
    render(<ThreatBoardPage />);
    await screen.findByText('行为关联图谱');

    const riskCalls = () => mock.mock.calls.filter(([url]) => String(url).includes('/api/v1/risk-events?'));
    expect(riskCalls().length).toBeGreaterThan(0);
    const first = String(riskCalls().at(-1)![0]);
    expect(first).toContain('from=');
    expect(first).toContain('to=');

    fireEvent.click(screen.getByText('最近 7 天'));
    await waitFor(() => {
      const last = String(riskCalls().at(-1)![0]);
      expect(new URLSearchParams(last.split('?')[1]).get('from')).not.toEqual(
        new URLSearchParams(first.split('?')[1]).get('from'),
      );
    });
  });

  it('接口全部失败时停止自动轮询：初始失败后不再发起新请求', async () => {
    vi.useFakeTimers();
    try {
      const mock = stubFetch(() => json({ code: 'E_DATABASE', message: 'database unavailable' }, 500));
      render(<ThreatBoardPage />);
      await vi.advanceTimersByTimeAsync(0);
      const initial = mock.mock.calls.length;
      expect(initial).toBeGreaterThan(0);
      expect(screen.getAllByText(/E_DATABASE/).length).toBeGreaterThan(0);

      // 轮询间隔 60s：推进 3 个周期不应产生新请求（失败后 polling() 返回 false）
      await vi.advanceTimersByTimeAsync(180_000);
      expect(mock.mock.calls.length).toBe(initial);
    } finally {
      vi.useRealTimers();
    }
  });

  it('服务离线（fetch 抛 TypeError）时展示诊断提示而不崩溃', async () => {
    stubFetch(() => Promise.reject(new TypeError('Failed to fetch')));
    render(<ThreatBoardPage />);

    expect(await screen.findAllByText('后台服务未启动').then((nodes) => nodes.length)).toBeGreaterThan(0);
    expect(screen.getByText(/请检查本机安全服务状态/)).toBeInTheDocument();
  });
});
