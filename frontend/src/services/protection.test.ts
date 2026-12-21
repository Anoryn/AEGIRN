import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from './http';
import { decodeProtectionPolicy, fetchProtectionPolicy, updateProtectionPolicy } from './protection';
import type { ProtectionPolicy } from '../types/api';

const policy: ProtectionPolicy = {
  paused: false,
  behavior_correlation: true,
  malicious_file_drop: false,
  persistence_monitoring: true,
  large_file_monitoring: true,
};

function stubFetch(body: unknown, status = 200, headers: Record<string, string> = {}) {
  const fetcher = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { 'content-type': 'application/json', ...headers },
    }),
  );
  vi.stubGlobal('fetch', fetcher);
  return fetcher;
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('decodeProtectionPolicy', () => {
  it('合法响应解码为 5 个布尔字段并丢弃未知字段', () => {
    const decoded = decodeProtectionPolicy({ ...policy, extra: 'ignored', paused: false });
    expect(decoded).toEqual(policy);
    expect(Object.keys(decoded).sort()).toEqual([
      'behavior_correlation',
      'large_file_monitoring',
      'malicious_file_drop',
      'paused',
      'persistence_monitoring',
    ]);
  });

  it('非对象响应被拒绝', () => {
    for (const invalid of [null, undefined, 'ok', 42, []]) {
      expect(() => decodeProtectionPolicy(invalid)).toThrow('防护策略响应格式无法识别');
    }
  });

  it('字段缺失被拒绝', () => {
    const { paused: _paused, ...missing } = policy;
    void _paused;
    expect(() => decodeProtectionPolicy(missing)).toThrow('防护策略响应格式无法识别');
  });

  it('字段非布尔被拒绝（不得把 1/“true” 当作已开启）', () => {
    expect(() => decodeProtectionPolicy({ ...policy, behavior_correlation: 1 })).toThrow('防护策略响应格式无法识别');
    expect(() => decodeProtectionPolicy({ ...policy, paused: 'false' })).toThrow('防护策略响应格式无法识别');
    expect(() => decodeProtectionPolicy({ ...policy, large_file_monitoring: null })).toThrow('防护策略响应格式无法识别');
  });
});

describe('protection API', () => {
  it('GET /api/v1/protection/policy 返回解码后的策略', async () => {
    const fetcher = stubFetch(policy);
    await expect(fetchProtectionPolicy()).resolves.toEqual(policy);
    expect(fetcher).toHaveBeenCalledTimes(1);
    expect(String(fetcher.mock.calls[0][0])).toMatch(/\/api\/v1\/protection\/policy$/);
  });

  it('PUT 发送全部 5 个布尔字段且不携带未知字段', async () => {
    const next = { ...policy, behavior_correlation: false };
    const fetcher = stubFetch(next);
    await expect(
      updateProtectionPolicy({ ...next, stray: true } as ProtectionPolicy),
    ).resolves.toEqual(next);

    expect(fetcher).toHaveBeenCalledTimes(1);
    const [url, init] = fetcher.mock.calls[0];
    expect(String(url)).toMatch(/\/api\/v1\/protection\/policy$/);
    expect(init?.method).toBe('PUT');
    expect((init?.headers as Record<string, string>)['Content-Type']).toBe('application/json');
    expect(JSON.parse(String(init?.body))).toEqual(next);
    expect(Object.keys(JSON.parse(String(init?.body))).sort()).toEqual([
      'behavior_correlation',
      'large_file_monitoring',
      'malicious_file_drop',
      'paused',
      'persistence_monitoring',
    ]);
  });

  it('PUT 失败透传 ApiError（含 code / requestId）', async () => {
    stubFetch(
      { code: 'E_FORBIDDEN', message: 'role lacks the required capability' },
      403,
      { 'x-request-id': 'req-policy-403' },
    );
    const failure = await updateProtectionPolicy(policy).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(ApiError);
    const apiError = failure as ApiError;
    expect(apiError.status).toBe(403);
    expect(apiError.code).toBe('E_FORBIDDEN');
    expect(apiError.message).toBe('role lacks the required capability');
    expect(apiError.requestId).toBe('req-policy-403');
  });

  it('PUT 响应结构不合法时抛出格式错误', async () => {
    stubFetch({ paused: false });
    await expect(updateProtectionPolicy(policy)).rejects.toThrow('防护策略响应格式无法识别');
  });

  it('GET 响应结构不合法时抛出格式错误', async () => {
    stubFetch({ ...policy, persistence_monitoring: 'yes' });
    await expect(fetchProtectionPolicy()).rejects.toThrow('防护策略响应格式无法识别');
  });
});
