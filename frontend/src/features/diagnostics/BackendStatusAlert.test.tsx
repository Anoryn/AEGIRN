import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '../../test/render';
import { useRuntimeStore } from '../../store/runtimeStore';
import BackendStatusAlert from './BackendStatusAlert';

const invoke = vi.fn();
vi.mock('@tauri-apps/api/core', () => ({ invoke: (...args: unknown[]) => invoke(...args) }));

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

const health = {
  status: 'healthy',
  generated_at: '2026-12-12T16:00:00.000000Z',
  modules: [{ name: 'database', status: 'healthy', message: null }],
  database_ok: true,
  pipeline: null,
  version: { product: 'AEGIRN', version: '1.0.0', build: 'b1', schema_version: 1 },
};

function setOnline(online: boolean | null) {
  useRuntimeStore.setState({ online });
}

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async () => json(health)));
});

describe('BackendStatusAlert', () => {
  afterEach(() => {
    cleanup();
    invoke.mockReset();
    setOnline(null);
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
    vi.unstubAllGlobals();
  });

  it('在线时不渲染诊断面板', () => {
    setOnline(true);
    render(<BackendStatusAlert />);
    expect(screen.queryByTestId('backend-status-alert')).not.toBeInTheDocument();
  });

  it('非 Tauri 环境优雅降级为说明文案，不抛出错误', async () => {
    setOnline(false);
    render(<BackendStatusAlert />);
    expect(await screen.findByText('本机服务离线')).toBeInTheDocument();
    expect(
      await screen.findByText('当前不在桌面端运行，无法读取本机服务进程状态。'),
    ).toBeInTheDocument();
    expect(screen.getByText(/net start AegirnService/)).toBeInTheDocument();
    expect(screen.getByTestId('service-health-checks')).toBeInTheDocument();
    await vi.waitFor(() =>
      expect(screen.getByTestId('health-check-conflicts')).toHaveTextContent('仅桌面端检测'));
    expect(invoke).not.toHaveBeenCalled();
  });

  it('桌面端展示 state / last_error / exit_code，且只渲染白名单字段', async () => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    setOnline(false);
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_backend_status') {
        return {
          state: 'offline',
          running: false,
          port: 8787,
          message: '后台服务未启动，请检查服务状态',
          last_error: 'connection refused',
          exit_code: 1067,
          token: 'should-never-render',
          raw: { authorization: 'Bearer secret' },
        };
      }
      if (cmd === 'get_service_diagnostics') {
        return { service_state: 'stopped', port_open: false, conflicts: [] };
      }
      throw new Error(`unexpected ${cmd}`);
    });
    render(<BackendStatusAlert />);

    expect(await screen.findByTestId('backend-status-detail')).toBeInTheDocument();
    expect(invoke).toHaveBeenCalledWith('get_backend_status');
    expect(screen.getByText('offline')).toBeInTheDocument();
    expect(screen.getByText('connection refused')).toBeInTheDocument();
    expect(screen.getByText('1067')).toBeInTheDocument();
    expect(screen.queryByText(/should-never-render/)).not.toBeInTheDocument();
    expect(screen.queryByText(/Bearer secret/)).not.toBeInTheDocument();

    // 自检项：服务状态 stopped、端口未开放均给出警告，冲突项无命中。
    await waitForStatus('service', 'warn');
    expect(screen.getByTestId('health-check-service')).toHaveTextContent('服务离线');
    await waitForStatus('port', 'warn');
    expect(screen.getByTestId('health-check-port')).toHaveTextContent('无法连接 127.0.0.1:8787');
    await waitForStatus('conflicts', 'ok');
    expect(screen.getByTestId('health-check-conflicts')).toHaveTextContent('未发现 360/火绒进程冲突');
  });

  it('IPC 调用失败时降级说明而不是崩溃', async () => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    setOnline(false);
    invoke.mockRejectedValue(new Error('ipc closed'));
    render(<BackendStatusAlert />);
    expect(
      await screen.findByText('桌面端诊断接口不可用（IPC 调用失败）。'),
    ).toBeInTheDocument();
    expect(screen.queryByTestId('backend-status-detail')).not.toBeInTheDocument();
  });

  it('自检冲突命中时告警，重启服务需管理员权限时展示操作提示', async () => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    setOnline(false);
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_backend_status') {
        return {
          state: 'offline',
          running: false,
          port: 8787,
          message: '后台服务未启动，请检查服务状态',
          last_error: null,
          exit_code: null,
        };
      }
      if (cmd === 'get_service_diagnostics') {
        return {
          service_state: 'stopped',
          port_open: false,
          conflicts: [{ id: 'huorong', label: '火绒安全软件', processes: ['HipsTray.exe'] }],
        };
      }
      if (cmd === 'restart_backend_service') {
        return { ok: false, needs_admin: true, state: 'stopped', message: '拒绝访问：需要管理员权限' };
      }
      throw new Error(`unexpected ${cmd}`);
    });
    render(<BackendStatusAlert />);
    expect(await screen.findByTestId('backend-status-detail')).toBeInTheDocument();

    await waitForStatus('conflicts', 'warn');
    const conflicts = screen.getByTestId('health-check-conflicts');
    expect(conflicts).toHaveTextContent('火绒安全软件');
    expect(conflicts).toHaveTextContent('HipsTray.exe');

    fireEvent.click(screen.getByRole('button', { name: '重启服务' }));
    const feedback = await screen.findByTestId('restart-feedback');
    expect(feedback).toHaveAttribute('data-tone', 'warn');
    expect(feedback).toHaveTextContent('net stop AegirnService');
    expect(feedback).toHaveTextContent('Restart-Service AegirnService');
    expect(invoke).toHaveBeenCalledWith('restart_backend_service');
  });
});

async function waitForStatus(id: string, status: string) {
  await vi.waitFor(() => {
    expect(screen.getByTestId(`health-check-${id}`)).toHaveAttribute('data-status', status);
  });
}
