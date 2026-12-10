import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import PipelineDashboard from './PipelineDashboard';
import { monitoringSnapshot, pipelineStatus } from '../../test/fixtures';

vi.mock('echarts', () => ({
  init: () => ({ setOption: vi.fn(), resize: vi.fn(), dispose: vi.fn() }),
}));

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

const dashboardCalls = (mock: ReturnType<typeof stubFetch>) =>
  mock.mock.calls.filter(([url]) => String(url).includes('/api/v1/pipeline/'));

/** antd Statistic 把整数与小数拆成多个节点，按标题读取完整文本。 */
function statText(title: string): string | null {
  const node = Array.from(document.querySelectorAll('.ant-statistic')).find(
    (item) => item.querySelector('.ant-statistic-title')?.textContent?.trim() === title,
  );
  return node?.querySelector('.ant-statistic-content')?.textContent?.replace(/[\s,]+/g, '') ?? null;
}

describe('PipelineDashboard', () => {
  beforeEach(() => {
    // 关闭自动刷新计时器对断言的影响，每个用例自行控制
    vi.useRealTimers();
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it('展示真实运行状态与累计指标', async () => {
    stubFetch((url) =>
      url.includes('/pipeline/metrics')
        ? json(monitoringSnapshot())
        : json(pipelineStatus()),
    );
    render(<PipelineDashboard />);

    expect(await screen.findByText('流水线监控')).toBeInTheDocument();
    await waitFor(() => expect(statText('事件接收速率')).toBe('12.5e/s'));
    expect(statText('队列长度')).toBe('42/1000');
    expect(statText('WAL 未确认事件')).toBe('4');
    expect(statText('持久化成功')).toBe('1150');
    expect(screen.getByText(/4\.2%/)).toBeInTheDocument();
    expect(screen.getByText('2/2 存活 · 1 处理中 · 0 退避')).toBeInTheDocument();
    expect(screen.getByText('已连接')).toBeInTheDocument();
    expect(screen.getByText('2.40 ms')).toBeInTheDocument();
    expect(screen.getByText('自动刷新中')).toBeInTheDocument();
  });

  it('指标为 null 时显示暂无样本而不是伪造数值', async () => {
    const snapshot = monitoringSnapshot();
    snapshot.metrics = {
      ...snapshot.metrics,
      event_received_per_second: null,
      queue: null,
      wal: null,
      batch_writer: null,
    };
    snapshot.history = [];
    stubFetch((url) => (url.includes('/pipeline/metrics') ? json(snapshot) : json(pipelineStatus())));

    render(<PipelineDashboard />);
    await screen.findByText('流水线监控');
    const placeholders = await screen.findAllByText('暂无样本');
    expect(placeholders.length).toBeGreaterThan(2);
    expect(screen.getByText('尚无历史采样点，趋势图将在下一次采样后出现')).toBeInTheDocument();
  });

  it('监控接口失败时明确报错且不伪装为正常', async () => {
    stubFetch((url) =>
      url.includes('/pipeline/metrics')
        ? json({ code: 'E_MONITOR_UNAVAILABLE', message: 'pipeline snapshot unavailable' }, 503)
        : json(pipelineStatus()),
    );
    render(<PipelineDashboard />);

    expect(await screen.findByText('监控数据不可用')).toBeInTheDocument();
    expect(screen.getByText(/E_MONITOR_UNAVAILABLE/)).toBeInTheDocument();
  });

  it('状态接口失败时降级展示并提示消费者信息缺失', async () => {
    stubFetch((url) =>
      url.includes('/pipeline/metrics')
        ? json(monitoringSnapshot())
        : json({ code: 'E_MONITOR_UNAVAILABLE', message: 'pipeline snapshot unavailable' }, 503),
    );
    render(<PipelineDashboard />);

    expect(await screen.findByText('运行状态接口不可用，消费者信息暂缺')).toBeInTheDocument();
    await waitFor(() => expect(statText('事件接收速率')).toBe('12.5e/s'));
  });

  it('暂停自动刷新后不再轮询，恢复后重新开始', async () => {
    vi.useFakeTimers();
    const mock = stubFetch((url) =>
      url.includes('/pipeline/metrics') ? json(monitoringSnapshot()) : json(pipelineStatus()),
    );
    render(<PipelineDashboard />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(dashboardCalls(mock)).toHaveLength(2);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(dashboardCalls(mock).length).toBeGreaterThanOrEqual(4);

    fireEvent.click(screen.getByRole('button', { name: /暂停自动刷新/ }));
    const paused = dashboardCalls(mock).length;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(15000);
    });
    expect(dashboardCalls(mock)).toHaveLength(paused);
    expect(screen.getByText('自动刷新已暂停')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /恢复自动刷新/ }));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(dashboardCalls(mock).length).toBeGreaterThan(paused);
  });

  it('手动刷新会重新请求两个接口', async () => {
    const mock = stubFetch((url) =>
      url.includes('/pipeline/metrics') ? json(monitoringSnapshot()) : json(pipelineStatus()),
    );
    render(<PipelineDashboard />);
    await waitFor(() => expect(statText('事件接收速率')).toBe('12.5e/s'));
    expect(dashboardCalls(mock)).toHaveLength(2);

    fireEvent.click(screen.getByRole('button', { name: /立即刷新/ }));
    await waitFor(() => expect(dashboardCalls(mock)).toHaveLength(4));
  });

  it('页面卸载时中断在途请求', async () => {
    const signals: AbortSignal[] = [];
    stubFetch((_url, init) => {
      if (init?.signal) signals.push(init.signal);
      return new Promise<Response>(() => {});
    });
    const view = render(<PipelineDashboard />);
    await waitFor(() => expect(signals).toHaveLength(2));
    view.unmount();
    await waitFor(() => expect(signals.every((signal) => signal.aborted)).toBe(true));
  });
});
