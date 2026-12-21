import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '../../test/render';
import { useRuntimeStore } from '../../store/runtimeStore';
import ServiceHealthChecks from './ServiceHealthChecks';

const invoke = vi.fn();
vi.mock('@tauri-apps/api/core', () => ({ invoke: (...args: unknown[]) => invoke(...args) }));

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

const version = { product: 'AEGIRN', version: '1.0.0', build: 'b1', schema_version: 1 };

function healthBody(overrides: Partial<{
  database_ok: boolean;
  modules: Array<{ name: string; status: string; message: string | null }>;
}> = {}) {
  return {
    status: 'healthy',
    generated_at: '2026-12-12T16:00:00.000000Z',
    modules: [
      { name: 'database', status: 'healthy', message: null },
      { name: 'collector-windows', status: 'healthy', message: null },
      { name: 'collector-file', status: 'healthy', message: null },
      { name: 'collector-network', status: 'healthy', message: null },
      { name: 'collector-dns', status: 'healthy', message: null },
      { name: 'collector-registry', status: 'healthy', message: null },
    ],
    database_ok: true,
    pipeline: null,
    version,
    ...overrides,
  };
}

/** 每次请求都生成新的 Response，避免失效重取时复用同一 body。 */
function stubFetch(health: () => Response) {
  const fetcher = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes('/api/v1/health')) return health();
    return json({ code: 'E_NOT_FOUND', message: 'not found' }, 404);
  });
  vi.stubGlobal('fetch', fetcher);
  return fetcher;
}

function setTauri(on: boolean) {
  if (on) (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
  else delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
}

const runningStatus = {
  state: 'running',
  running: true,
  port: 8787,
  message: '本机服务运行中',
  last_error: null,
  exit_code: null,
};

const runningDiagnostics = { service_state: 'running', port_open: true, conflicts: [] };

afterEach(() => {
  cleanup();
  invoke.mockReset();
  useRuntimeStore.setState({ online: null });
  setTauri(false);
  vi.unstubAllGlobals();
});

describe('ServiceHealthChecks 服务健康自检', () => {
  it('健康时 5 项自检全部正常，并展示采集器与冲突检查结果', async () => {
    setTauri(true);
    useRuntimeStore.setState({ online: true });
    stubFetch(() => json(healthBody()));
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_backend_status') return runningStatus;
      if (cmd === 'get_service_diagnostics') return runningDiagnostics;
      throw new Error(`unexpected ${cmd}`);
    });
    render(<ServiceHealthChecks />);

    await waitFor(() => {
      for (const id of ['service', 'port', 'database', 'etw', 'conflicts']) {
        expect(screen.getByTestId(`health-check-${id}`)).toHaveAttribute('data-status', 'ok');
      }
    });
    expect(screen.getByTestId('health-check-service')).toHaveTextContent('AegirnService 运行中');
    expect(screen.getByTestId('health-check-port')).toHaveTextContent('127.0.0.1:8787');
    expect(screen.getByTestId('health-check-database')).toHaveTextContent('database_ok=true');
    expect(screen.getByTestId('health-check-etw')).toHaveTextContent('5 个采集器模块全部正常');
    expect(screen.getByTestId('health-check-conflicts')).toHaveTextContent('未发现 360/火绒进程冲突');
  });

  it('ETW 采集器降级、数据库不可用与 360/火绒冲突命中时给出警告', async () => {
    setTauri(true);
    useRuntimeStore.setState({ online: true });
    stubFetch(() => json(healthBody({
      database_ok: false,
      modules: [
        { name: 'database', status: 'healthy', message: null },
        { name: 'collector-windows', status: 'healthy', message: null },
        { name: 'collector-dns', status: 'degraded', message: 'session lost' },
      ],
    })));
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_backend_status') return runningStatus;
      if (cmd === 'get_service_diagnostics') {
        return {
          service_state: 'running',
          port_open: true,
          conflicts: [{ id: '360', label: '360 安全软件', processes: ['360tray.exe'] }],
        };
      }
      throw new Error(`unexpected ${cmd}`);
    });
    render(<ServiceHealthChecks />);

    await waitFor(() =>
      expect(screen.getByTestId('health-check-etw')).toHaveAttribute('data-status', 'warn'));
    expect(screen.getByTestId('health-check-etw')).toHaveTextContent('collector-dns=degraded');

    expect(screen.getByTestId('health-check-database')).toHaveAttribute('data-status', 'warn');
    expect(screen.getByTestId('health-check-database')).toHaveTextContent('database_ok=false');

    const conflicts = screen.getByTestId('health-check-conflicts');
    expect(conflicts).toHaveAttribute('data-status', 'warn');
    expect(conflicts).toHaveTextContent('360 安全软件');
    expect(conflicts).toHaveTextContent('360tray.exe');
    expect(conflicts).toHaveTextContent('ETW/驱动资源');

    expect(screen.getByTestId('health-check-service')).toHaveAttribute('data-status', 'ok');
    expect(screen.getByTestId('health-check-port')).toHaveAttribute('data-status', 'ok');
  });

  it('非 Tauri 环境降级：不调用 invoke，冲突项说明仅桌面端检测，重启给出管理员操作提示', async () => {
    setTauri(false);
    useRuntimeStore.setState({ online: false });
    stubFetch(() => json({ code: 'E_UNAUTHORIZED', message: 'token rejected' }, 401));
    render(<ServiceHealthChecks />);

    await waitFor(() =>
      expect(screen.getByTestId('health-check-port')).toHaveAttribute('data-status', 'warn'));
    expect(screen.getByTestId('health-check-service')).toHaveTextContent('页面健康探测不可达');
    expect(screen.getByTestId('health-check-port')).toHaveTextContent('无法连接 127.0.0.1:8787');
    expect(screen.getByTestId('health-check-database')).toHaveAttribute('data-status', 'unknown');
    expect(screen.getByTestId('health-check-etw')).toHaveAttribute('data-status', 'unknown');
    expect(screen.getByTestId('health-check-conflicts')).toHaveTextContent('仅桌面端检测');

    fireEvent.click(screen.getByRole('button', { name: '重启服务' }));

    const feedback = await screen.findByTestId('restart-feedback');
    expect(feedback).toHaveAttribute('data-tone', 'warn');
    expect(feedback).toHaveTextContent('net stop AegirnService');
    expect(feedback).toHaveTextContent('Restart-Service AegirnService');
    expect(invoke).not.toHaveBeenCalled();
  });

  it('Tauri 环境重启成功：提示服务已重启并重新拉取诊断', async () => {
    setTauri(true);
    useRuntimeStore.setState({ online: true });
    const fetcher = stubFetch(() => json(healthBody()));
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_backend_status') return runningStatus;
      if (cmd === 'get_service_diagnostics') return runningDiagnostics;
      if (cmd === 'restart_backend_service') {
        return { ok: true, needs_admin: false, state: 'running', message: '服务已重启' };
      }
      throw new Error(`unexpected ${cmd}`);
    });
    render(<ServiceHealthChecks />);
    await waitFor(() =>
      expect(screen.getByTestId('health-check-service')).toHaveAttribute('data-status', 'ok'));

    fireEvent.click(screen.getByRole('button', { name: '重启服务' }));

    const feedback = await screen.findByTestId('restart-feedback');
    expect(feedback).toHaveAttribute('data-tone', 'ok');
    expect(feedback).toHaveTextContent('服务已重启');
    expect(invoke).toHaveBeenCalledWith('restart_backend_service');

    // 成功后失效 health 与 diagnostics，触发重新拉取。
    await waitFor(() => {
      expect(fetcher.mock.calls.length).toBeGreaterThanOrEqual(2);
      expect(invoke.mock.calls.filter(([cmd]) => cmd === 'get_backend_status').length).toBeGreaterThanOrEqual(2);
    });
  });

  it('重启需要管理员权限时展示操作提示而不是崩溃', async () => {
    setTauri(true);
    useRuntimeStore.setState({ online: true });
    stubFetch(() => json(healthBody()));
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_backend_status') return runningStatus;
      if (cmd === 'get_service_diagnostics') return runningDiagnostics;
      if (cmd === 'restart_backend_service') {
        return { ok: false, needs_admin: true, state: 'stopped', message: '拒绝访问：需要管理员权限' };
      }
      throw new Error(`unexpected ${cmd}`);
    });
    render(<ServiceHealthChecks />);
    await waitFor(() =>
      expect(screen.getByTestId('health-check-conflicts')).toHaveAttribute('data-status', 'ok'));

    fireEvent.click(screen.getByRole('button', { name: '重启服务' }));

    const feedback = await screen.findByTestId('restart-feedback');
    expect(feedback).toHaveAttribute('data-tone', 'warn');
    expect(feedback).toHaveTextContent('需要管理员权限重启服务');
    expect(feedback).toHaveTextContent('拒绝访问：需要管理员权限');
    expect(feedback).toHaveTextContent('net stop AegirnService');
    expect(invoke).toHaveBeenCalledWith('restart_backend_service');
  });
});
