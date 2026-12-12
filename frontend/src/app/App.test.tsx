import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import App from './App';

// ECharts 在 jsdom 下无 canvas，桩掉以避免渲染细节（不改变页面逻辑）。
vi.mock('echarts', () => ({
  init: () => ({ setOption: vi.fn(), resize: vi.fn(), dispose: vi.fn() }),
}));

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

const version = { product: 'USP', version: '1.0.0', build: 'b1', schema_version: 1 };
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
  if (url.includes('/api/v1/processes')) return json({ items: [], start: stats.start, end: stats.end, limit: 25, next_cursor: null });
  if (url.includes('/api/v1/network/stats'))
    return json({ start: stats.start, end: stats.end, total: 0, by_protocol: [], top_remote_ips: [], top_remote_ports: [], trend: [] });
  if (url.includes('/api/v1/network/events')) return json({ items: [], start: stats.start, end: stats.end, limit: 25, next_cursor: null });
  if (url.includes('/api/v1/dns/stats'))
    return json({ start: stats.start, end: stats.end, total: 0, by_query_type: [], by_status: [], top_domains: [], trend: [] });
  if (url.includes('/api/v1/dns/events')) return json({ items: [], start: stats.start, end: stats.end, limit: 25, next_cursor: null });
  if (url.includes('/api/v1/events')) return json({ items: [], start: stats.start, end: stats.end, page_size: 25, next_cursor: null });
  if (url.includes('/api/v1/pipeline/status'))
    return json({ health: {}, queue: null, consumers: null, database_connected: true });
  if (url.includes('/api/v1/pipeline/metrics'))
    return json({ health: {}, metrics: { sampled_at: stats.start, database: {} }, history: [] });
  return json({});
}

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => route(String(input))));
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('App 集成冒烟', () => {
  it('默认进入总览并渲染告警统计区（不崩溃）', async () => {
    render(<App />);
    // 侧边栏与标题都可能含"安全总览"，用 getAllByText 容错。
    await waitFor(() =>
      expect(screen.getAllByText('安全总览').length).toBeGreaterThan(0),
    );
  });

  // 说明：antd Menu 在 jsdom 中只渲染已展开分组的子项，未展开分组的子项文本不进入 DOM，
  // 因此"逐菜单切换"不适合作为断言。六个页面的挂载正确性由各模块组件测试 + tsc/vite build
  // （import 全部解析成功）共同保证；此处只验证应用根可渲染、不崩溃。
});
