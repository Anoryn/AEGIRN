import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError, apiGetSignal } from './http';

const signal = new AbortController().signal;

function stubFetch(body: unknown, status = 200) {
  vi.stubGlobal(
    'fetch',
    vi.fn(async () =>
      new Response(typeof body === 'string' ? body : JSON.stringify(body), {
        status,
        headers: { 'content-type': 'application/json' },
      }),
    ),
  );
}

describe('apiGetSignal', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('返回解析后的 JSON', async () => {
    stubFetch({ ok: true });
    await expect(apiGetSignal<{ ok: boolean }>('/api/v1/version', signal)).resolves.toEqual({ ok: true });
  });

  it('把后端错误结构转成 ApiError', async () => {
    stubFetch({ code: 'E_MONITOR_UNAVAILABLE', message: 'pipeline snapshot unavailable' }, 503);
    await expect(apiGetSignal('/api/v1/pipeline/metrics', signal)).rejects.toMatchObject({
      status: 503,
      code: 'E_MONITOR_UNAVAILABLE',
      message: 'pipeline snapshot unavailable',
    });
  });

  it('事件查询繁忙时重试同一个只读请求', async () => {
    const fetcher = vi.fn()
      .mockResolvedValueOnce(Response.json({ code: 'E_QUERY_BUSY' }, { status: 503 }))
      .mockResolvedValueOnce(Response.json({ items: [] }));
    vi.stubGlobal('fetch', fetcher);
    await expect(apiGetSignal('/api/v1/events', signal)).resolves.toEqual({ items: [] });
    expect(fetcher).toHaveBeenCalledTimes(2);
    expect(fetcher.mock.calls[1]).toEqual(fetcher.mock.calls[0]);
  });

  it('非 JSON 错误响应也保持可诊断', async () => {
    stubFetch('<html>gateway</html>', 502);
    await expect(apiGetSignal('/api/v1/events', signal)).rejects.toMatchObject({ status: 502, code: 'E_HTTP' });
  });

  it('捕获关联 ID 与稳定错误码，不依赖英文文本', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        new Response(JSON.stringify({ code: 'E_FORBIDDEN', message: 'role lacks the required capability' }), {
          status: 403,
          headers: { 'content-type': 'application/json', 'x-request-id': '2c1f6a4e-8f2b-4d8a-9c31-6b7a5f0d1e22' },
        }),
      ),
    );
    const failure = await apiGetSignal('/api/v1/events', signal).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(ApiError);
    const apiError = failure as ApiError;
    expect(apiError.status).toBe(403);
    expect(apiError.code).toBe('E_FORBIDDEN');
    expect(apiError.requestId).toBe('2c1f6a4e-8f2b-4d8a-9c31-6b7a5f0d1e22');
  });

  it('未授权响应保留状态码', async () => {
    stubFetch({ code: 'E_UNAUTHORIZED', message: 'missing token' }, 401);
    const failure = await apiGetSignal('/api/v1/events', signal).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(ApiError);
    expect((failure as ApiError).status).toBe(401);
  });

  it('透传中断信号', async () => {
    const controller = new AbortController();
    let delivered: AbortSignal | null = null;
    vi.stubGlobal(
      'fetch',
      vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
        delivered = init?.signal ?? null;
        return new Promise<Response>((_resolve, reject) => {
          const fail = () => reject(new DOMException('aborted', 'AbortError'));
          if (delivered?.aborted) return fail();
          delivered?.addEventListener('abort', fail);
        });
      }),
    );
    const pending = apiGetSignal('/api/v1/events', controller.signal);
    await vi.waitFor(() => expect(delivered).not.toBeNull());
    controller.abort();
    await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
  });
});
