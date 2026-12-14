import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ReactNode } from 'react';
import { QueryClientProvider } from '@tanstack/react-query';
import { act, cleanup, renderHook, waitFor } from '../test/render';
import { makeQueryClient } from './queryClient';
import { useDnsEventsQuery, useNetworkEventsQuery } from './queries';

/** 单个测试内共享同一 QueryClient，才能验证跨组件缓存去重。 */
function sharedWrapper() {
  const client = makeQueryClient();
  client.setDefaultOptions({ queries: { retry: false, staleTime: 0 } });
  return ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  );
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

const EMPTY_PAGE = {
  items: [],
  start: '2026-12-14T10:00:00.000000Z',
  end: '2026-12-14T11:00:00.000000Z',
  limit: 25,
  next_cursor: null,
};

function callsTo(mock: ReturnType<typeof vi.fn>, fragment: string): number {
  return mock.mock.calls.filter(([input]) => String(input).includes(fragment)).length;
}

describe('页面查询：去重 / 筛选变化 / 失败停止轮询', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it('相同 query key 的两个组件只发一次并发请求（缓存去重）', async () => {
    const mock = vi.fn(async () => json(EMPTY_PAGE));
    vi.stubGlobal('fetch', mock);
    const path = '/api/v1/network/events?limit=25';

    const wrapper = sharedWrapper();
    const first = renderHook(() => useNetworkEventsQuery(path), { wrapper });
    const second = renderHook(() => useNetworkEventsQuery(path), { wrapper });

    await waitFor(() => {
      expect(first.result.current.isSuccess).toBe(true);
      expect(second.result.current.isSuccess).toBe(true);
    });
    expect(mock).toHaveBeenCalledTimes(1);
  });

  it('筛选条件变化生成新 key 触发请求，相同参数不重复请求', async () => {
    const mock = vi.fn(async () => json(EMPTY_PAGE));
    vi.stubGlobal('fetch', mock);

    const { rerender } = renderHook(
      ({ path }: { path: string }) => useNetworkEventsQuery(path),
      { wrapper: sharedWrapper(), initialProps: { path: '/api/v1/network/events?limit=25' } },
    );
    await waitFor(() => expect(callsTo(mock, 'limit=25')).toBe(1));

    // 相同参数重渲染：命中缓存，不再发请求
    rerender({ path: '/api/v1/network/events?limit=25' });
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(callsTo(mock, 'limit=25')).toBe(1);

    rerender({ path: '/api/v1/network/events?limit=25&remote_address=203.0.113.7' });
    await waitFor(() => expect(callsTo(mock, 'remote_address=203.0.113.7')).toBe(1));
  });

  it('查询失败后停止自动轮询，不形成重试风暴', async () => {
    vi.useFakeTimers();
    const mock = vi.fn(async () => {
      throw new TypeError('Failed to fetch');
    });
    vi.stubGlobal('fetch', mock);

    const { result } = renderHook(
      () => useDnsEventsQuery('/api/v1/dns/events?limit=25', 1000),
      { wrapper: sharedWrapper() },
    );

    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(result.current.isError).toBe(true);
    const afterFirstFailure = mock.mock.calls.length;
    expect(afterFirstFailure).toBe(1);

    // 推进 5 个轮询周期：错误态下 refetchInterval 返回 false，不应再发请求
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(mock.mock.calls.length).toBe(afterFirstFailure);
  });

  it('手动重试成功后恢复查询', async () => {
    const mock = vi
      .fn()
      .mockRejectedValueOnce(new TypeError('Failed to fetch'))
      .mockResolvedValue(json(EMPTY_PAGE));
    vi.stubGlobal('fetch', mock);

    const { result } = renderHook(() => useDnsEventsQuery('/api/v1/dns/events?limit=25'), {
      wrapper: sharedWrapper(),
    });
    await waitFor(() => expect(result.current.isError).toBe(true));

    await act(async () => {
      await result.current.refetch();
    });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(mock).toHaveBeenCalledTimes(2);
  });
});
