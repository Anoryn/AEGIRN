import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '../test/render';
import App from './App';

// App 默认挂载防护中心；jsdom 无 canvas 实现，桩掉 ECharts 避免无关渲染噪音。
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

function baseRoute(url: string): Response {
  if (url.includes('/api/v1/health')) return json(health);
  if (url.includes('/api/v1/system/status')) return json(system);
  if (url.includes('/api/v1/version')) return json(version);
  if (url.includes('/api/v1/risk-events/stats')) return json(stats);
  if (url.includes('/api/v1/risk-events')) return json({ items: [], start: stats.start, end: stats.end, limit: 8, next_cursor: null });
  if (url.includes('/api/v1/detection/rules')) return json({ source: 'test', rules: [] });
  if (url.includes('/api/v1/settings/trust')) return json({ items: [] });
  if (url.includes('/api/v1/settings/storage-backend'))
    return json({ active_backend: 'sqlite', configured_backend: 'sqlite', connected: true, mysql_configured: false, restart_required: false, sqlite_path_hint: 'var/aegirn.db' });
  if (url.includes('/api/v1/processes')) return json({ items: [], start: stats.start, end: stats.end, limit: 25, next_cursor: null });
  if (url.includes('/api/v1/network/stats'))
    return json({ start: stats.start, end: stats.start, total: 0, by_protocol: [], top_remote_ips: [], top_remote_ports: [], trend: [] });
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

interface Overrides {
  /** undefined 表示响应中缺省 capacity 字段，null 表示显式 null。 */
  capacity?: unknown;
  health?: Response;
  storageGet?: Response;
  storagePost?: (url: string, init?: RequestInit) => Response;
}

function fetchStub(overrides: Overrides = {}) {
  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (overrides.health && url.includes('/api/v1/health')) return overrides.health;
    if (url.includes('/api/v1/pipeline/metrics')) {
      const capacity = overrides.capacity === undefined ? {} : { capacity: overrides.capacity };
      return json({ health: {}, metrics: { sampled_at: stats.start, database: {}, ...capacity }, history: [] });
    }
    if (url.includes('/api/v1/settings/storage-backend')) {
      if (init?.method === 'POST') {
        return overrides.storagePost
          ? overrides.storagePost(url, init)
          : json({ active_backend: 'mysql', configured_backend: 'mysql', connected: true, mysql_configured: true, restart_required: true, sqlite_path_hint: 'var/aegirn.db' });
      }
      return overrides.storageGet ?? baseRoute(url);
    }
    return baseRoute(url);
  });
}

beforeEach(() => {
  const values = new Map<string, string>();
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => values.set(key, value),
    removeItem: (key: string) => values.delete(key),
  });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

async function openStorageModal() {
  render(<App />);
  fireEvent.click(screen.getByTitle('查看本地存储'));
  expect(await screen.findByText('切换存储后端')).toBeTruthy();
}

describe('A–C 针对性验证', () => {
  it('存储后端切换按钮调用 POST mutation，并显示保存与重启提示', async () => {
    const posts: unknown[] = [];
    const backendResponse = () => json({ active_backend: 'mysql', configured_backend: 'mysql', connected: true, mysql_configured: true, restart_required: true, sqlite_path_hint: 'var/aegirn.db' });
    vi.stubGlobal('fetch', fetchStub({
      storageGet: backendResponse(),
      storagePost: (_url, init) => {
        posts.push(JSON.parse(String(init?.body ?? '{}')));
        return backendResponse();
      },
    }));

    await openStorageModal();
    fireEvent.click(screen.getByRole('button', { name: 'MySQL' }));

    await waitFor(() => expect(posts).toEqual([{ backend: 'mysql' }]));
    expect((await screen.findAllByText('设置已保存，重启 AegirnService 后生效。')).length).toBeGreaterThan(0);
    expect(await screen.findByText(/请重启 AegirnService 后生效/)).toBeTruthy();
  });

  it('存储后端切换失败时展示服务端错误，不伪造成功', async () => {
    vi.stubGlobal('fetch', fetchStub({
      storagePost: () => json({ code: 'E_DATABASE', message: 'boom' }, 500),
    }));

    await openStorageModal();
    fireEvent.click(screen.getByRole('button', { name: 'MySQL' }));

    expect(await screen.findByText('保存失败：boom')).toBeTruthy();
    expect(screen.queryByText('设置已保存，重启 AegirnService 后生效。')).toBeNull();
  });

  it.each<[string, unknown, string]>([
    ['capacity 缺省', undefined, '容量数据不可用（监控快照未提供）'],
    ['capacity 为 null', null, '容量数据不可用（监控快照未提供）'],
    ['capacity_bytes=0', {
      state: 'normal',
      capacity_bytes: 0,
      used_bytes: 1536,
      percent_used: null,
      dropped_ordinary: 0,
      dropped_process: 0,
      dropped_file: 0,
      dropped_network: 0,
      dropped_dns: 0,
      transitions: 0,
      protect_entries: 0,
      last_change_at: null,
      disk_pressure: false,
      binlog_pressure: false,
      protecting: false,
      binlog_bytes: null,
    }, '1.5 KB / 未设置上限'],
  ])('%s 时降级展示，不再显示“接口未提供”', async (_label, capacity, expected) => {
    vi.stubGlobal('fetch', fetchStub({ capacity }));

    await openStorageModal();

    expect(await screen.findByText(expected)).toBeTruthy();
    expect(screen.queryByText('接口未提供容量配额查询')).toBeNull();
  });

  it('online=false 时挂载诊断面板，非 Tauri 环境优雅降级', async () => {
    vi.stubGlobal('fetch', fetchStub({
      health: json({ code: 'E_UNAUTHORIZED', message: 'token rejected' }, 401),
    }));

    render(<App />);

    expect(await screen.findByTestId('backend-status-alert')).toBeTruthy();
    expect(await screen.findByText(/当前不在桌面端运行/)).toBeTruthy();
    expect(screen.queryByTestId('backend-status-detail')).toBeNull();
  });
});
