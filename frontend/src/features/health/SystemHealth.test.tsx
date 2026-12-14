import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor } from '../../test/render';
import type { HealthResponse } from '../../types/api';
import SystemHealth from './SystemHealth';
import type { HealthSnapshotWithCollectors } from './types';
import {
  healthResponse,
  healthSnapshot,
  monitoringSnapshot,
  pipelineStatus,
} from './testFixtures';

type Handler = (url: string, init?: RequestInit) => Response | Promise<Response>;

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function stubFetch(handler: Handler) {
  const mock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) =>
    handler(String(input), init),
  );
  vi.stubGlobal('fetch', mock);
  return mock;
}

function okResponses(url: string): Response {
  if (url.includes('/api/v1/health')) return json(healthResponse());
  if (url.includes('/api/v1/pipeline/metrics')) return json(monitoringSnapshot());
  return json(pipelineStatus());
}

/** antd Statistic 把整数与小数拆成多个节点，按标题读取完整文本。 */
function statText(title: string): string | null {
  const node = Array.from(document.querySelectorAll('.ant-statistic')).find(
    (item) => item.querySelector('.ant-statistic-title')?.textContent?.trim() === title,
  );
  return node?.querySelector('.ant-statistic-content')?.textContent?.replace(/[\s,]+/g, '') ?? null;
}

function cardTag(title: string): { text: string | null; className: string | null } {
  const label = screen.queryByText(title, { exact: true });
  const tag = label?.closest('.ant-card')?.querySelector('.ant-tag') ?? null;
  return { text: tag?.textContent ?? null, className: tag?.className ?? null };
}

describe('SystemHealth', () => {
  beforeEach(() => {
    vi.useRealTimers();
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it('展示真实服务 / 流水线 / 采集器状态并可展开明细', async () => {
    stubFetch(okResponses);
    render(<SystemHealth />);

    expect(await screen.findByText('系统健康监控')).toBeInTheDocument();
    await waitFor(() => expect(statText('丢弃事件总数')).toBe('7'));
    expect(statText('队列深度')).toBe('90/100');
    expect(statText('最近健康更新时间')).toContain('2026-12-12');
    expect(screen.getByText(/采集器健康 · 2 lane/)).toBeInTheDocument();
    expect(screen.getAllByText('降级').length).toBeGreaterThan(0);
    expect(cardTag('Rust 服务健康').text).toBe('正常');

    fireEvent.click(screen.getByText('file'));
    expect(await screen.findByText('入队 → 落盘 P99')).toBeInTheDocument();
    expect(screen.getByText('230 ms')).toBeInTheDocument();
    expect(screen.getByText('持久化失败')).toBeInTheDocument();
  });

  it('主机资源明确标注未接入，不伪造数值', async () => {
    stubFetch(okResponses);
    render(<SystemHealth />);
    await screen.findByText('系统健康监控');
    await waitFor(() => expect(screen.getAllByText('未接入/暂不可用')).toHaveLength(3));
    expect(screen.getByText(/不使用浏览器性能 API 或固定值替代/)).toBeInTheDocument();
  });

  it('旧接口缺少 collectors 时显示未接入而不是占位数据', async () => {
    stubFetch((url) => {
      if (url.includes('/api/v1/health')) {
        return json(healthResponse({ pipeline: healthSnapshot({ collectors: undefined }) }));
      }
      if (url.includes('/api/v1/pipeline/metrics')) {
        const snapshot = monitoringSnapshot();
        (snapshot.health as HealthSnapshotWithCollectors).collectors = undefined;
        return json(snapshot);
      }
      const status = pipelineStatus();
      (status.health as HealthSnapshotWithCollectors).collectors = undefined;
      return json(status);
    });
    render(<SystemHealth />);

    expect(await screen.findByText('采集器明细未接入')).toBeInTheDocument();
    expect(screen.getByText(/旧版本接口/)).toBeInTheDocument();
    expect(screen.queryByText(/采集器健康 ·/)).not.toBeInTheDocument();
  });

  it('全部接口失败时进入 Error 态并支持重试', async () => {
    let failing = true;
    stubFetch((url) => (failing ? json({ code: 'E_MONITOR_UNAVAILABLE', message: 'down' }, 503) : okResponses(url)));
    render(<SystemHealth />);

    expect(await screen.findByText('系统健康数据不可用')).toBeInTheDocument();
    expect(screen.getAllByText(/E_MONITOR_UNAVAILABLE/).length).toBeGreaterThan(0);
    expect(cardTag('总体健康').text).toBe('未知');

    failing = false;
    fireEvent.click(screen.getByRole('button', { name: /重\s*试/ }));
    await waitFor(() => expect(screen.queryByText('系统健康数据不可用')).not.toBeInTheDocument());
    expect(statText('丢弃事件总数')).toBe('7');
  });

  it('部分接口失败时进入 Partial 态并保留真实数据', async () => {
    stubFetch((url) =>
      url.includes('/api/v1/pipeline/metrics')
        ? json({ code: 'E_MONITOR_UNAVAILABLE', message: 'snapshot missing' }, 503)
        : okResponses(url),
    );
    render(<SystemHealth />);

    expect(await screen.findByText('部分健康接口不可用，以下仅展示已成功获取的数据')).toBeInTheDocument();
    expect(cardTag('Rust 服务健康').text).toBe('正常');
    expect(screen.getByText(/采集器健康 · 2 lane/)).toBeInTheDocument();
  });

  it('未知状态不被标记为绿色', async () => {
    stubFetch((url) => {
      if (url.includes('/api/v1/health')) {
        const response = healthResponse();
        delete (response as Partial<HealthResponse>).status;
        return json(response);
      }
      return okResponses(url);
    });
    render(<SystemHealth />);

    await screen.findByText('系统健康监控');
    await waitFor(() => expect(cardTag('Rust 服务健康').text).toBe('未知'));
    expect(cardTag('Rust 服务健康').className).toContain('ant-tag-default');
    expect(cardTag('Rust 服务健康').className).not.toContain('ant-tag-green');
  });

  it('暂停自动刷新后不再轮询，恢复后重新开始', async () => {
    vi.useFakeTimers();
    const mock = stubFetch(okResponses);
    render(<SystemHealth />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(mock).toHaveBeenCalledTimes(3);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(mock.mock.calls.length).toBeGreaterThanOrEqual(6);

    fireEvent.click(screen.getByRole('button', { name: /暂停自动刷新/ }));
    const paused = mock.mock.calls.length;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(15000);
    });
    expect(mock).toHaveBeenCalledTimes(paused);
    expect(screen.getByText('自动刷新已暂停')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /恢复自动刷新/ }));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(mock.mock.calls.length).toBeGreaterThan(paused);
  });

  it('在途请求未结束时自动刷新不叠加新请求', async () => {
    vi.useFakeTimers();
    const gateRef: { release: (() => void) | null } = { release: null };
    const gate = new Promise<void>((resolve) => {
      gateRef.release = resolve;
    });
    const mock = stubFetch(async (url) => {
      await gate;
      return okResponses(url);
    });

    render(<SystemHealth />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(mock).toHaveBeenCalledTimes(3);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(10000);
    });
    expect(mock).toHaveBeenCalledTimes(3);

    await act(async () => {
      gateRef.release?.();
      await vi.advanceTimersByTimeAsync(0);
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(screen.getAllByText('未接入/暂不可用')).toHaveLength(3);
    expect(mock).toHaveBeenCalledTimes(3);
  });

  it('卸载时中断在途请求且不在 aborted 后刷新界面', async () => {
    const signals: AbortSignal[] = [];
    stubFetch((_url, init) => {
      if (init?.signal) signals.push(init.signal);
      return new Promise<Response>(() => {});
    });
    const view = render(<SystemHealth />);
    await waitFor(() => expect(signals).toHaveLength(3));
    view.unmount();
    await waitFor(() => expect(signals.every((signal) => signal.aborted)).toBe(true));
  });
});
