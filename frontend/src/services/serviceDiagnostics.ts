/**
 * 桌面端服务诊断（Tauri IPC）。
 *
 * - `get_service_diagnostics`：读取 Windows 服务状态、8787 端口与 360/火绒等潜在冲突进程；
 * - `restart_backend_service`：一键重启 AegirnService（需要管理员权限时如实返回 needs_admin）。
 *
 * 与 backendStatus.ts 一致：非 Tauri / IPC 异常一律降级为可展示结果，不向上抛错；
 * 白名单式归一化，不把原始错误对象或未知字段带进界面。
 */
import { isTauriRuntime } from './backendStatus';

export type ServiceState =
  | 'running'
  | 'stopped'
  | 'start_pending'
  | 'stop_pending'
  | 'paused'
  | 'not_installed'
  | 'unknown';

export interface ServiceConflict {
  id: string;
  label: string;
  processes: string[];
}

export interface ServiceDiagnostics {
  service_state: ServiceState;
  port_open: boolean;
  conflicts: ServiceConflict[];
}

export type ServiceDiagnosticsResult =
  | { available: true; data: ServiceDiagnostics }
  | { available: false; reason: string };

export interface RestartBackendServiceResult {
  ok: boolean;
  needs_admin: boolean;
  state: string;
  message: string;
}

const SERVICE_STATES: ServiceState[] = [
  'running',
  'stopped',
  'start_pending',
  'stop_pending',
  'paused',
  'not_installed',
  'unknown',
];

const MAX_TEXT = 300;
const MAX_CONFLICTS = 8;
const MAX_PROCESSES = 12;

/** 非 Tauri / 权限不足时给用户的可执行操作提示（管理员 PowerShell）。 */
export const MANUAL_RESTART_HINT =
  '请以管理员身份在 PowerShell 执行：net stop AegirnService 然后 net start AegirnService（或 Restart-Service AegirnService）。';

function text(value: unknown, maxLength = MAX_TEXT): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  return trimmed.length > maxLength ? `${trimmed.slice(0, maxLength)}…` : trimmed;
}

function sanitizeConflicts(input: unknown): ServiceConflict[] {
  if (!Array.isArray(input)) return [];
  const conflicts: ServiceConflict[] = [];
  for (const item of input) {
    if (conflicts.length >= MAX_CONFLICTS) break;
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const raw = item as Record<string, unknown>;
    const id = text(raw.id, 40);
    if (!id) continue;
    const label = text(raw.label, 80) ?? id;
    const processes = Array.isArray(raw.processes)
      ? raw.processes
          .map((entry) => text(entry, 80))
          .filter((entry): entry is string => entry !== null)
          .slice(0, MAX_PROCESSES)
      : [];
    conflicts.push({ id, label, processes });
  }
  return conflicts;
}

/** 白名单式归一化；完全无法识别时返回 null。 */
function sanitizeDiagnostics(input: unknown): ServiceDiagnostics | null {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
  const raw = input as Record<string, unknown>;
  const state = typeof raw.service_state === 'string' && SERVICE_STATES.includes(raw.service_state as ServiceState)
    ? (raw.service_state as ServiceState)
    : 'unknown';
  return {
    service_state: state,
    port_open: raw.port_open === true,
    conflicts: sanitizeConflicts(raw.conflicts),
  };
}

function sanitizeRestart(input: unknown): RestartBackendServiceResult {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return {
      ok: false,
      needs_admin: true,
      state: 'unknown',
      message: `桌面端返回的重启结果无法识别。${MANUAL_RESTART_HINT}`,
    };
  }
  const raw = input as Record<string, unknown>;
  const ok = raw.ok === true;
  const needsAdmin = raw.needs_admin === true;
  const state = text(raw.state, 40) ?? 'unknown';
  const message = text(raw.message) ?? (ok ? '服务已重启' : '');
  return { ok, needs_admin: needsAdmin, state, message };
}

export async function fetchServiceDiagnostics(): Promise<ServiceDiagnosticsResult> {
  if (!isTauriRuntime()) {
    return { available: false, reason: '当前不在桌面端运行，无法读取 Windows 服务与端口诊断。' };
  }
  try {
    const { invoke } = await import('@tauri-apps/api/core');
    const data = sanitizeDiagnostics(await invoke<unknown>('get_service_diagnostics'));
    if (!data) {
      return { available: false, reason: '桌面端返回的服务诊断结构无法识别。' };
    }
    return { available: true, data };
  } catch {
    return { available: false, reason: '桌面端服务诊断接口不可用（IPC 调用失败）。' };
  }
}

export async function restartBackendService(): Promise<RestartBackendServiceResult> {
  if (!isTauriRuntime()) {
    return {
      ok: false,
      needs_admin: true,
      state: 'unavailable',
      message: `当前不在桌面端运行，无法调用一键重启。${MANUAL_RESTART_HINT}`,
    };
  }
  try {
    const { invoke } = await import('@tauri-apps/api/core');
    return sanitizeRestart(await invoke<unknown>('restart_backend_service'));
  } catch {
    return {
      ok: false,
      needs_admin: true,
      state: 'error',
      message: `重启服务调用失败（IPC 调用失败）。${MANUAL_RESTART_HINT}`,
    };
  }
}
