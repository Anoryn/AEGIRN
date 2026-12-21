import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, render, screen, waitFor } from '../test/render';
import App from './App';

vi.mock('echarts', () => ({
  init: () => ({ setOption: vi.fn(), resize: vi.fn(), dispose: vi.fn(), on: vi.fn(), off: vi.fn() }),
}));

const listen = vi.fn();
vi.mock('@tauri-apps/api/event', () => ({
  listen: (...args: unknown[]) => listen(...args),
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
const stats = {
  start: '2026-12-12T00:00:00.000000Z',
  end: '2026-12-12T16:00:00.000000Z',
  total: 2,
  by_level: { low: 0, medium: 0, high: 2, critical: 0 },
  today_new: 0,
  unhandled: null,
  unhandled_source: 'not_implemented',
  generated_at: '2026-12-12T16:00:01.000000Z',
};

const alertA = {
  event_id: 'evt-a',
  event_time: '2026-12-12T15:00:00.000000Z',
  rule_id: 'detect.persistence.run_key',
  rule_version: '1',
  risk_level: 'high',
  reason: '告警 A：启动项变更',
  confidence: 0.9,
  source_event_time: '2026-12-12T14:59:00.000000Z',
  detected_at: '2026-12-12T15:00:00.000000Z',
  process_instance_id: null,
};
const alertB = {
  ...alertA,
  event_id: 'evt-b',
  event_time: '2026-12-12T15:30:00.000000Z',
  rule_id: 'detect.malicious_file_drop.sha256',
  reason: '告警 B：恶意文件落地',
  detected_at: '2026-12-12T15:30:00.000000Z',
};

function detailOf(event: typeof alertA) {
  return {
    ...event,
    device_id: 'dev-1',
    source: 'collector',
    severity: 3,
    evidence: {},
    source_event_ids: [],
  };
}

function stubApi() {
  const fetcher = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes('/api/v1/health')) return json(health);
    if (url.includes('/api/v1/risk-events/stats')) return json(stats);
    if (url.includes('/api/v1/risk-events/evt-a')) return json(detailOf(alertA));
    if (url.includes('/api/v1/risk-events/evt-b')) return json(detailOf(alertB));
    if (url.includes('/api/v1/risk-events')) return json({ items: [alertA, alertB], next_cursor: null, limit: 50 });
    if (url.includes('/api/v1/detection/rules')) return json({ source: 'test', rules: [] });
    if (url.includes('/api/v1/events')) return json({ items: [], start: stats.start, end: stats.end, page_size: 25, next_cursor: null });
    if (url.includes('/api/v1/pipeline/metrics')) {
      return json({ health: {}, metrics: { sampled_at: stats.start, database: {} }, history: [] });
    }
    return json({});
  });
  vi.stubGlobal('fetch', fetcher);
  return fetcher;
}

beforeEach(() => {
  const values = new Map<string, string>();
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => values.set(key, value),
    removeItem: (key: string) => values.delete(key),
  });
  listen.mockReset();
});

afterEach(() => {
  cleanup();
  delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
  vi.unstubAllGlobals();
});

describe('托盘告警事件 aegirn://open-alert', () => {
  it('桌面端收到事件后切换到安全提醒并聚焦指定告警，卸载时调用 unlisten；非法 payload 被忽略', async () => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    const fetcher = stubApi();
    let handler: ((event: { payload: { event_id?: unknown } }) => void) | null = null;
    const unlisten = vi.fn();
    listen.mockImplementation(async (_name: string, callback: typeof handler) => {
      handler = callback;
      return unlisten;
    });

    const { unmount } = render(<App />);
    await waitFor(() => expect(handler).not.toBeNull());
    expect(listen).toHaveBeenCalledWith('aegirn://open-alert', expect.any(Function));

    // 空/非字符串 event_id 直接忽略，不切视图。
    act(() => {
      handler?.({ payload: { event_id: '' } });
      handler?.({ payload: {} });
      handler?.({ payload: { event_id: 123 } });
    });
    expect(screen.queryByRole('heading', { name: '安全提醒' })).not.toBeInTheDocument();

    act(() => {
      handler?.({ payload: { event_id: 'evt-b' } });
    });

    expect(await screen.findByRole('heading', { name: '安全提醒' })).toBeInTheDocument();
    // 聚焦第二条告警 evt-b：读取其详情（而不是列表第一条 evt-a）。
    await waitFor(() =>
      expect(fetcher.mock.calls.some(([input]) => String(input).includes('/api/v1/risk-events/evt-b'))).toBe(true));
    expect(fetcher.mock.calls.some(([input]) => String(input).includes('/api/v1/risk-events/evt-a'))).toBe(false);

    unmount();
    expect(unlisten).toHaveBeenCalledTimes(1);
  });

  it('非 Tauri 环境不注册事件监听且不报错', async () => {
    stubApi();
    render(<App />);
    expect(await screen.findByText('正在保护这台电脑')).toBeInTheDocument();
    expect(listen).not.toHaveBeenCalled();
  });
});
