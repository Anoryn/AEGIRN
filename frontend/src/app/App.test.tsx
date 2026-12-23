import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '../test/render';
import App from './App';

// ECharts 在 jsdom 下无 canvas，桩掉以避免渲染细节（不改变页面逻辑）。
// on/off 供 ThreatGraph 注册节点点击回调使用。
vi.mock('echarts', () => ({
  init: () => ({ setOption: vi.fn(), resize: vi.fn(), dispose: vi.fn(), on: vi.fn(), off: vi.fn() }),
}));

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

const version = { product: 'AEGIRN', version: '1.0.0', build: 'b1', schema_version: 1 };
const health = {
  status: 'healthy',
  generated_at: '2026-12-12T16:00:00.000000Z',
  modules: [{ name: 'database', status: 'healthy', message: null }],
  database_ok: true,
  pipeline: null,
  version,
};
const system = {
  uptime_seconds: 1,
  server_time: '2026-12-12T16:00:00.000000Z',
  database_connected: true,
  capture_enabled: false,
  network_block_enabled: false,
};
const stats = {
  start: '2026-12-12T00:00:00.000000Z',
  end: '2026-12-12T16:00:00.000000Z',
  total: 0,
  by_level: { low: 0, medium: 0, high: 0, critical: 0 },
  today_new: 0,
  unhandled: null,
  unhandled_source: 'not_implemented',
  generated_at: '2026-12-12T16:00:01.000000Z',
};

/** 为所有新端点返回结构合法的空数据，聚焦"页面能否挂载"而非业务。 */
function route(url: string): Response {
  if (url.includes('/api/v1/health')) return json(health);
  if (url.includes('/api/v1/system/status')) return json(system);
  if (url.includes('/api/v1/version')) return json(version);
  if (url.includes('/api/v1/risk-events/stats')) return json(stats);
  if (url.includes('/api/v1/risk-events')) return json({ items: [], start: stats.start, end: stats.end, limit: 8, next_cursor: null });
  if (url.includes('/api/v1/detection/rules')) return json({ source: 'test', rules: [] });
  if (url.includes('/api/v1/protection/policy'))
    return json({
      paused: false,
      behavior_correlation: true,
      malicious_file_drop: false,
      persistence_monitoring: true,
      large_file_monitoring: true,
    });
  if (url.includes('/api/v1/settings/trust')) return json({ items: [] });
  if (url.includes('/api/v1/processes')) return json({ items: [], start: stats.start, end: stats.end, limit: 25, next_cursor: null });
  if (url.includes('/api/v1/network/stats'))
    return json({ start: stats.start, end: stats.end, total: 0, by_protocol: [], top_remote_ips: [], top_remote_ports: [], trend: [] });
  if (url.includes('/api/v1/network/events')) return json({ items: [], start: stats.start, end: stats.end, limit: 25, next_cursor: null });
  if (url.includes('/api/v1/dns/stats'))
    return json({ start: stats.start, end: stats.end, total: 0, by_query_type: [], by_status: [], top_domains: [], trend: [] });
  if (url.includes('/api/v1/dns/events')) return json({ items: [], start: stats.start, end: stats.end, limit: 25, next_cursor: null });
  if (url.includes('/api/v1/response/quarantine')) return json({ items: [] });
  if (url.includes('/api/v1/events')) return json({ items: [], start: stats.start, end: stats.end, page_size: 25, next_cursor: null });
  if (url.includes('/api/v1/pipeline/status'))
    return json({ health: {}, queue: null, consumers: null, database_connected: true });
  if (url.includes('/api/v1/pipeline/metrics'))
    return json({ health: {}, metrics: { sampled_at: stats.start, database: {} }, history: [] });
  return json({});
}

beforeEach(() => {
  const values = new Map<string, string>();
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => values.set(key, value),
    removeItem: (key: string) => values.delete(key),
  });
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => route(String(input))));
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('App 集成冒烟', () => {
  it('旧 usp.* 偏好在首次读取时迁移到 aegirn.* 并清理旧键', () => {
    localStorage.setItem('usp.priority-reminders', 'false');
    localStorage.setItem('usp.appearance', '"dark"');
    render(<App />);
    expect(localStorage.getItem('aegirn.priority-reminders')).toBe('false');
    expect(localStorage.getItem('aegirn.appearance')).toBe('"dark"');
    expect(localStorage.getItem('usp.priority-reminders')).toBeNull();
    expect(localStorage.getItem('usp.appearance')).toBeNull();
  });

  it('已存在的新键优先，不被旧键覆盖', () => {
    localStorage.setItem('usp.priority-reminders', 'false');
    localStorage.setItem('aegirn.priority-reminders', 'true');
    render(<App />);
    expect(localStorage.getItem('aegirn.priority-reminders')).toBe('true');
    expect(localStorage.getItem('usp.priority-reminders')).toBeNull();
  });

  it('主导航五个入口与设置弹层可进入，防护中心与活动追踪真实联通', async () => {
    render(<App />);
    const nav = within(screen.getByRole('navigation', { name: '主导航' }));
    expect(nav.getAllByRole('button')).toHaveLength(5);
    expect(screen.getByTitle('防护中心')).toBeInTheDocument();
    // 防护中心：健康时展示保护标题、五通道与活动回放
    expect(await screen.findByText('正在保护这台电脑')).toBeInTheDocument();
    for (const label of ['进程', '文件', '网络', 'DNS', '持久化']) {
      expect(screen.getByTitle(`查看近 1 小时${label}活动`)).toBeInTheDocument();
    }
    expect(screen.getByText('活动回放')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /服务正常/ })).toBeInTheDocument();
    // 安全提醒
    fireEvent.click(nav.getByRole('button', { name: /安全提醒/ }));
    expect(await screen.findByRole('heading', { name: '安全提醒' })).toBeInTheDocument();
    expect(screen.getByText('没有匹配的记录')).toBeInTheDocument();
    // 活动追踪：高级视图内文件活动使用真实文件类型筛选
    fireEvent.click(nav.getByRole('button', { name: /活动追踪/ }));
    expect(await screen.findByRole('heading', { name: '活动追踪' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /高级视图/ }));
    fireEvent.click(screen.getByRole('tab', { name: '文件活动' }));
    await waitFor(() => expect(vi.mocked(fetch).mock.calls.some(([path]) => String(path).includes('event_type=file'))).toBe(true));
    // 隔离区与信任
    fireEvent.click(nav.getByRole('button', { name: /隔离区/ }));
    expect(await screen.findByRole('heading', { name: '隔离区' })).toBeInTheDocument();
    fireEvent.click(nav.getByRole('button', { name: /信任/ }));
    expect(await screen.findByRole('heading', { name: '信任管理' })).toBeInTheDocument();
    // 设置弹层：防护策略（读取 /api/v1/protection/policy 的真实开关状态）
    fireEvent.click(screen.getByRole('button', { name: '设置' }));
    fireEvent.click(screen.getByRole('button', { name: /防护策略/ }));
    await waitFor(() => {
      expect(screen.getByRole('switch', { name: '行为关联检测' })).toHaveAttribute('aria-checked', 'true');
      expect(screen.getByRole('switch', { name: '恶意文件落地检测' })).toHaveAttribute('aria-checked', 'false');
    }, { timeout: 30_000 });
    expect(screen.queryByText(/缺少的接口：防护策略读写/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: '完成' }));
    // 回到防护中心
    fireEvent.click(nav.getByRole('button', { name: /防护中心/ }));
    expect(await screen.findByText('正在保护这台电脑')).toBeInTheDocument();
  }, 90_000);
});
