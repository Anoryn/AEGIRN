import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '../../test/render';
import { useRuntimeStore } from '../../store/runtimeStore';
import BackendStatusAlert from './BackendStatusAlert';

const invoke = vi.fn();
vi.mock('@tauri-apps/api/core', () => ({ invoke: (...args: unknown[]) => invoke(...args) }));

function setOnline(online: boolean | null) {
  useRuntimeStore.setState({ online });
}

describe('BackendStatusAlert', () => {
  afterEach(() => {
    cleanup();
    invoke.mockReset();
    setOnline(null);
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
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
    expect(invoke).not.toHaveBeenCalled();
  });

  it('桌面端展示 state / last_error / exit_code，且只渲染白名单字段', async () => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    setOnline(false);
    invoke.mockResolvedValue({
      state: 'offline',
      running: false,
      port: 8787,
      message: '后台服务未启动，请检查服务状态',
      last_error: 'connection refused',
      exit_code: 1067,
      token: 'should-never-render',
      raw: { authorization: 'Bearer secret' },
    });
    render(<BackendStatusAlert />);

    expect(await screen.findByTestId('backend-status-detail')).toBeInTheDocument();
    expect(invoke).toHaveBeenCalledWith('get_backend_status');
    expect(screen.getByText('offline')).toBeInTheDocument();
    expect(screen.getByText('connection refused')).toBeInTheDocument();
    expect(screen.getByText('1067')).toBeInTheDocument();
    expect(screen.queryByText(/should-never-render/)).not.toBeInTheDocument();
    expect(screen.queryByText(/Bearer secret/)).not.toBeInTheDocument();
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
});
