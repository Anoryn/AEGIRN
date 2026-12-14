import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, renderHook, waitFor } from '@testing-library/react';
import { useHealthQuery } from './queries';
import { TestProviders } from '../test/render';

function json(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
}

describe('TanStack Query 缓存与去重', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('两个组件共享 health key 时只发一次并发请求', async () => {
    const mock = vi.fn(async () => json({
      status: 'healthy',
      database_ok: true,
      generated_at: '2026-12-14T10:00:00Z',
      modules: [],
    }));
    vi.stubGlobal('fetch', mock);

    const { result } = renderHook(
      () => ({ first: useHealthQuery(false), second: useHealthQuery(false) }),
      { wrapper: TestProviders },
    );

    await waitFor(() => {
      expect(result.current.first.data?.status).toBe('healthy');
      expect(result.current.second.data?.status).toBe('healthy');
    });
    expect(mock).toHaveBeenCalledTimes(1);
  });
});
