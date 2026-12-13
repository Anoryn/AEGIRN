const API_BASE = import.meta.env.VITE_USP_API_BASE ?? 'http://127.0.0.1:8787';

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
  return import.meta.env.VITE_USP_API_TOKEN;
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

  const response = await fetch(`${API_BASE}${path}`, { headers });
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
  // The service allows one event query at a time. Independently loaded panels share that slot.
  for (const delay of [150, 350, 700, 0]) {
    signal.throwIfAborted();
    const response = await fetch(`${API_BASE}${path}`, { headers, signal });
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
      window.clearTimeout(timer);
      reject(signal.reason);
    }
    const timer = window.setTimeout(() => {
      signal.removeEventListener('abort', abort);
      resolve();
    }, delay);
    signal.addEventListener('abort', abort, { once: true });
  });
}
