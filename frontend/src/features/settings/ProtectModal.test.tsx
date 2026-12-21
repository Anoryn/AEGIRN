import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '../../test/render';
import { useNotice } from '../shell/ui';
import ProtectModal from './ProtectModal';

const basePolicy = {
  paused: false,
  behavior_correlation: true,
  malicious_file_drop: false,
  persistence_monitoring: true,
  large_file_monitoring: true,
};

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

const health = {
  status: 'healthy',
  generated_at: '2026-12-12T16:00:00.000000Z',
  modules: [],
  database_ok: true,
  pipeline: null,
  version: { product: 'AEGIRN', version: '1.0.0', build: 'b1', schema_version: 1 },
};

interface ApiOptions {
  policyResponse?: () => Response | Promise<Response>;
  putResponse?: (body: Record<string, unknown>) => Response | Promise<Response>;
}

function stubApi(options: ApiOptions = {}) {
  const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url.includes('/api/v1/protection/policy')) {
      if ((init?.method ?? 'GET').toUpperCase() === 'PUT') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return options.putResponse ? options.putResponse(body) : json(body);
      }
      return options.policyResponse ? options.policyResponse() : json(basePolicy);
    }
    if (url.includes('/api/v1/health')) return json(health);
    if (url.includes('/api/v1/detection/rules')) return json({ source: 'test', rules: [] });
    if (url.includes('/api/v1/risk-events')) return json({ items: [], next_cursor: null, limit: 20 });
    return json({});
  });
  vi.stubGlobal('fetch', fetcher);
  return fetcher;
}

function putCalls(fetcher: ReturnType<typeof stubApi>) {
  return fetcher.mock.calls
    .filter(([input, init]) =>
      String(input).includes('/api/v1/protection/policy') &&
      String(init?.method ?? '').toUpperCase() === 'PUT')
    .map(([, init]) => JSON.parse(String(init?.body)) as Record<string, unknown>);
}

beforeEach(() => {
  useNotice.getState().clear();
});

afterEach(() => {
  cleanup();
  useNotice.getState().clear();
  vi.unstubAllGlobals();
});

function sw(name: string) {
  return screen.getByRole('switch', { name });
}

describe('ProtectModal 防护策略读写', () => {
  it('读取中开关保持未知且禁用，读取成功后展示四个开关的真实状态', async () => {
    stubApi();
    render(<ProtectModal onClose={vi.fn()} />);

    // 读取完成前不得误报已开启。
    expect(sw('行为关联检测')).toBeDisabled();
    expect(sw('行为关联检测')).toHaveAttribute('aria-checked', 'false');
    expect(screen.getByText('策略读取中…')).toBeInTheDocument();

    await waitFor(() => expect(sw('行为关联检测')).toHaveAttribute('aria-checked', 'true'));
    expect(sw('行为关联检测')).not.toBeDisabled();
    expect(sw('恶意文件落地检测')).toHaveAttribute('aria-checked', 'false');
    expect(sw('持久化监测')).toHaveAttribute('aria-checked', 'true');
    expect(sw('大文件写入与外发监测')).toHaveAttribute('aria-checked', 'true');
    // 不再出现只读/缺少接口的旧说明。
    expect(screen.queryByText(/缺少的接口：防护策略读写/)).not.toBeInTheDocument();
    expect(screen.queryByTitle(/只读状态/)).not.toBeInTheDocument();
  });

  it('paused=true 时顶部展示暂停提示，开关仍反映各自标志值', async () => {
    stubApi({ policyResponse: () => json({ ...basePolicy, paused: true }) });
    render(<ProtectModal onClose={vi.fn()} />);

    expect(await screen.findByText('防护已暂停（可在系统托盘恢复）')).toBeInTheDocument();
    await waitFor(() => expect(sw('行为关联检测')).toHaveAttribute('aria-checked', 'true'));
    expect(sw('恶意文件落地检测')).toHaveAttribute('aria-checked', 'false');
  });

  it('开启类关闭操作：先内联二次确认，取消不发请求且状态不变', async () => {
    const fetcher = stubApi();
    render(<ProtectModal onClose={vi.fn()} />);
    await waitFor(() => expect(sw('行为关联检测')).toHaveAttribute('aria-checked', 'true'));

    fireEvent.click(sw('行为关联检测'));

    expect(await screen.findByText(/关闭「行为关联检测」后/)).toBeInTheDocument();
    expect(putCalls(fetcher)).toHaveLength(0);
    expect(sw('行为关联检测')).toHaveAttribute('aria-checked', 'true');

    fireEvent.click(screen.getByRole('button', { name: '取消' }));
    await waitFor(() =>
      expect(screen.queryByRole('button', { name: '取消' })).not.toBeInTheDocument());

    expect(putCalls(fetcher)).toHaveLength(0);
    expect(sw('行为关联检测')).toHaveAttribute('aria-checked', 'true');
  });

  it('确认关闭后才发 PUT（全量 5 字段），成功后更新开关并提示', async () => {
    const fetcher = stubApi();
    render(<ProtectModal onClose={vi.fn()} />);
    await waitFor(() => expect(sw('行为关联检测')).toHaveAttribute('aria-checked', 'true'));

    fireEvent.click(sw('行为关联检测'));
    fireEvent.click(await screen.findByRole('button', { name: '确认关闭' }));

    await waitFor(() => expect(sw('行为关联检测')).toHaveAttribute('aria-checked', 'false'));
    const puts = putCalls(fetcher);
    expect(puts).toHaveLength(1);
    expect(puts[0]).toEqual({ ...basePolicy, behavior_correlation: false });
    await waitFor(() =>
      expect(useNotice.getState().text).toBe('已更新：行为关联检测 已关闭'));
  });

  it('由关到开直接 PUT 不弹确认，成功后更新开关并提示；请求进行中开关禁用防重复', async () => {
    let release!: () => void;
    const fetcher = stubApi({
      putResponse: (body) => new Promise<Response>((resolve) => {
        release = () => resolve(json(body));
      }),
    });
    render(<ProtectModal onClose={vi.fn()} />);
    await waitFor(() => expect(sw('行为关联检测')).toHaveAttribute('aria-checked', 'true'));
    await waitFor(() => expect(sw('恶意文件落地检测')).not.toBeDisabled());
    expect(sw('恶意文件落地检测')).toHaveAttribute('aria-checked', 'false');

    fireEvent.click(sw('恶意文件落地检测'));

    await waitFor(() => expect(putCalls(fetcher)).toHaveLength(1));
    expect(screen.queryByRole('button', { name: '确认关闭' })).not.toBeInTheDocument();
    expect(putCalls(fetcher)[0]).toEqual({ ...basePolicy, malicious_file_drop: true });

    // 请求未完成：对应开关禁用，重复点击不会再次提交。
    await waitFor(() => expect(sw('恶意文件落地检测')).toBeDisabled());
    fireEvent.click(sw('恶意文件落地检测'));
    expect(putCalls(fetcher)).toHaveLength(1);

    release();
    await waitFor(() => expect(sw('恶意文件落地检测')).toHaveAttribute('aria-checked', 'true'));
    await waitFor(() =>
      expect(useNotice.getState().text).toBe('已更新：恶意文件落地检测 已开启'));
  });

  it('PUT 失败保持原状态，并展示 API message 与请求 ID', async () => {
    const fetcher = stubApi({
      putResponse: () => json(
        { code: 'E_FORBIDDEN', message: '拒绝：需要策略管理权限' },
        403,
        { 'x-request-id': 'req-policy-403' },
      ),
    });
    render(<ProtectModal onClose={vi.fn()} />);
    await waitFor(() => expect(sw('行为关联检测')).toHaveAttribute('aria-checked', 'true'));
    await waitFor(() => expect(sw('恶意文件落地检测')).not.toBeDisabled());
    expect(sw('恶意文件落地检测')).toHaveAttribute('aria-checked', 'false');

    fireEvent.click(sw('恶意文件落地检测'));

    expect(await screen.findByTestId('protection-submit-error')).toHaveTextContent(
      '更新失败：拒绝：需要策略管理权限（请求 ID：req-policy-403）',
    );
    expect(putCalls(fetcher)).toHaveLength(1);
    // 失败后开关回到可操作状态且保持原值。
    await waitFor(() => expect(sw('恶意文件落地检测')).not.toBeDisabled());
    expect(sw('恶意文件落地检测')).toHaveAttribute('aria-checked', 'false');
    expect(useNotice.getState().text).toBe('');
  });

  it('读取失败时开关保持未知/禁用并展示策略接口不可用', async () => {
    stubApi({
      policyResponse: () => json(
        { code: 'E_UNAVAILABLE', message: 'policy store offline' },
        503,
        { 'x-request-id': 'req-policy-503' },
      ),
    });
    render(<ProtectModal onClose={vi.fn()} />);

    expect(await screen.findByTestId('protection-policy-error')).toHaveTextContent(
      '策略接口不可用：policy store offline（请求 ID：req-policy-503）',
    );
    for (const label of ['行为关联检测', '恶意文件落地检测', '持久化监测', '大文件写入与外发监测']) {
      expect(sw(label)).toBeDisabled();
      expect(sw(label)).toHaveAttribute('aria-checked', 'false');
    }
    expect(screen.getByRole('button', { name: '重试读取' })).toBeInTheDocument();
  });
});
