const API_BASE = import.meta.env.VITE_AEGIRN_API_BASE
  ?? (import.meta.env.DEV && typeof window !== 'undefined'
    ? window.location.origin
    : 'http://127.0.0.1:8787');

// ---- 全局请求并发闸门 ----
// Dashboard 等页面挂载多张卡片时会同时发出大量 fetch，造成瞬时惊群。
// 这里把同时在途的请求数限制为 MAX_CONCURRENT_FETCHES，超出的按 FIFO 排队，
// 使前端加载平缓；请求失败/中断不占坑（finally 释放）。
const MAX_CONCURRENT_FETCHES = 3;
let inFlight = 0;
const waiters: Array<() => void> = [];

/** 申请并发槽位；队列满时排队等待前序请求释放。 */
function acquireSlot(): Promise<void> {
  return new Promise((resolve) => {
    if (inFlight < MAX_CONCURRENT_FETCHES) {
      inFlight += 1;
      resolve();
    } else {
      // resolve 本身即"已获得槽位"：releaseSlot 移交时直接调用它。
      waiters.push(resolve);
    }
  });
}

/** 释放并发槽位并移交给下一个排队请求（若有）。 */
function releaseSlot(): void {
  inFlight -= 1;
  const next = waiters.shift();
  if (next) {
    inFlight += 1;
    next();
  }
}

/** 受并发闸门约束的 fetch。中断信号原样透传给 fetch。 */
async function throttledFetch(input: string, init: RequestInit): Promise<Response> {
  await acquireSlot();
  try {
    return await fetch(input, init);
  } finally {
    releaseSlot();
  }
}

function isTauri(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

/** 生产环境下令牌由 Tauri 安全 IPC 提供；浏览器开发模式使用显式配置的令牌。 */
async function resolveToken(): Promise<string | undefined> {
  if (isTauri()) {
    try {
      const { invoke } = await import('@tauri-apps/api/core');
      return await invoke<string>('get_api_token');
    } catch {
      return undefined;
    }
  }
  return import.meta.env.VITE_AEGIRN_API_TOKEN;
}

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
    /** 服务端关联 ID（响应头 x-request-id），用于对日志排查。 */
    public readonly requestId?: string,
  ) {
    super(message);
  }
}

/** 统一从响应头读取关联 ID；缺失时为 undefined。 */
function requestIdOf(response: Response): string | undefined {
  return response.headers.get('x-request-id') ?? undefined;
}

export async function apiGet<T>(path: string): Promise<T> {
  const token = await resolveToken();
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const response = await throttledFetch(`${API_BASE}${path}`, { headers });
  const body = (await response.json().catch(() => ({}))) as Record<string, unknown>;

  if (!response.ok) {
    throw new ApiError(
      response.status,
      typeof body.code === 'string' ? body.code : 'E_HTTP',
      typeof body.message === 'string' ? body.message : `HTTP ${response.status}`,
      requestIdOf(response),
    );
  }

  return body as T;
}

export async function apiGetSignal<T>(path: string, signal: AbortSignal): Promise<T> {
  const token = await resolveToken();
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  // 最多 2 次重试，指数退避（300ms / 900ms），避免多面板同时 503 时的惊群重试。
  for (const delay of [300, 900, 0]) {
    signal.throwIfAborted();
    const response = await throttledFetch(`${API_BASE}${path}`, { headers, signal });
    const body = (await response.json().catch(() => ({}))) as Record<string, unknown>;
    if (response.ok) return body as T;
    if (response.status === 503 && body.code === 'E_QUERY_BUSY' && delay) {
      await waitForQuerySlot(delay, signal);
      continue;
    }
    throw new ApiError(response.status, typeof body.code === 'string' ? body.code : 'E_HTTP',
      typeof body.message === 'string' ? body.message : `HTTP ${response.status}`, requestIdOf(response));
  }
  throw new Error('Event query retry exhausted');
}

function waitForQuerySlot(delay: number, signal: AbortSignal): Promise<void> {
  signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    function abort() {
      globalThis.clearTimeout(timer);
      reject(signal.reason);
    }
    // globalThis 兼容浏览器与 node 测试环境。
    const timer = globalThis.setTimeout(() => {
      signal.removeEventListener('abort', abort);
      resolve();
    }, delay);
    signal.addEventListener('abort', abort, { once: true });
  });
}

/** 通用 POST：JSON 请求体 + Bearer 令牌，响应同样走 ApiError 归一化。signal 可选，用于中止长耗时分析。 */
export async function apiPost<T>(path: string, body: unknown, signal?: AbortSignal): Promise<T> {
  const token = await resolveToken();
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'Content-Type': 'application/json',
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const response = await throttledFetch(`${API_BASE}${path}`, {
    method: 'POST',
    headers,
    body: JSON.stringify(body ?? {}),
    signal,
  });
  const payload = (await response.json().catch(() => ({}))) as Record<string, unknown>;

  if (!response.ok) {
    throw new ApiError(
      response.status,
      typeof payload.code === 'string' ? payload.code : 'E_HTTP',
      typeof payload.message === 'string' ? payload.message : `HTTP ${response.status}`,
      requestIdOf(response),
    );
  }

  return payload as T;
}

/** 通用 PUT：JSON 请求体 + Bearer 令牌，响应同样走 ApiError 归一化。 */
export async function apiPut<T>(path: string, body: unknown, signal?: AbortSignal): Promise<T> {
  const token = await resolveToken();
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'Content-Type': 'application/json',
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const response = await throttledFetch(`${API_BASE}${path}`, {
    method: 'PUT',
    headers,
    body: JSON.stringify(body ?? {}),
    signal,
  });
  const payload = (await response.json().catch(() => ({}))) as Record<string, unknown>;

  if (!response.ok) {
    throw new ApiError(
      response.status,
      typeof payload.code === 'string' ? payload.code : 'E_HTTP',
      typeof payload.message === 'string' ? payload.message : `HTTP ${response.status}`,
      requestIdOf(response),
    );
  }

  return payload as T;
}

/** 通用 DELETE：查询串由调用方构造，响应仍走 ApiError 归一化。 */
export async function apiDelete<T>(path: string): Promise<T> {
  const token = await resolveToken();
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;

  const response = await throttledFetch(`${API_BASE}${path}`, { method: 'DELETE', headers });
  const payload = (await response.json().catch(() => ({}))) as Record<string, unknown>;

  if (!response.ok) {
    throw new ApiError(
      response.status,
      typeof payload.code === 'string' ? payload.code : 'E_HTTP',
      typeof payload.message === 'string' ? payload.message : `HTTP ${response.status}`,
      requestIdOf(response),
    );
  }

  return payload as T;
}
