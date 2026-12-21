/**
 * 桌面端（Tauri）后端状态诊断。
 *
 * 只用于"本机服务离线 / 启动异常"的排障展示：
 * - 非 Tauri（浏览器开发、测试）环境直接返回不可用，不抛错、不触发重试；
 * - 只透出后端已脱敏的 state / message / last_error / exit_code，
 *   不传令牌、请求头或响应体原文。
 */

export type BackendState = 'running' | 'unauthorized' | 'offline';

export interface BackendStatus {
  state: BackendState;
  running: boolean;
  port: number;
  message: string;
  last_error: string | null;
  exit_code: number | null;
}

export type BackendDiagnostics =
  | { available: true; status: BackendStatus }
  | { available: false; reason: string };

const STATES: BackendState[] = ['running', 'unauthorized', 'offline'];
const MAX_ERROR_LENGTH = 300;

/** 与 http.ts 一致的最小运行时探测：不引入桌面端依赖。 */
export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

function text(value: unknown, maxLength = MAX_ERROR_LENGTH): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  return trimmed.length > maxLength ? `${trimmed.slice(0, maxLength)}…` : trimmed;
}

/** 白名单式归一化：未识别的字段一律丢弃，避免把原始错误对象带进界面。 */
function sanitize(input: unknown): BackendStatus | null {
  if (!input || typeof input !== 'object') return null;
  const raw = input as Record<string, unknown>;
  if (typeof raw.state !== 'string' || !STATES.includes(raw.state as BackendState)) return null;
  return {
    state: raw.state as BackendState,
    running: raw.running === true,
    port: typeof raw.port === 'number' ? raw.port : 8787,
    message: text(raw.message) ?? '未知状态',
    last_error: text(raw.last_error),
    exit_code: typeof raw.exit_code === 'number' ? raw.exit_code : null,
  };
}

export function backendStatusUnavailable(reason: string): BackendDiagnostics {
  return { available: false, reason };
}

/** 读取桌面端后端状态；任何失败都降级为可展示的说明，不向上抛错。 */
export async function fetchBackendStatus(): Promise<BackendDiagnostics> {
  if (!isTauriRuntime()) {
    return backendStatusUnavailable('当前不在桌面端运行，无法读取本机服务进程状态。');
  }
  try {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<unknown>('get_backend_status');
    const status = sanitize(raw);
    if (!status) {
      return backendStatusUnavailable('桌面端返回的状态结构无法识别。');
    }
    return { available: true, status };
  } catch {
    return backendStatusUnavailable('桌面端诊断接口不可用（IPC 调用失败）。');
  }
}
