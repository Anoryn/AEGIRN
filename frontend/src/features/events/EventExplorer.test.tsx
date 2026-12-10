import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import dayjs from 'dayjs';
import EventExplorer from './EventExplorer';
import { eventDetail, eventPage, eventSummary } from '../../test/fixtures';
import type { EventSummary } from '../../types/api';

type Handler = (url: string) => Response | Promise<Response>;

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function stubFetch(handler: Handler) {
  const mock = vi.fn(async (input: RequestInfo | URL) => handler(String(input)));
  vi.stubGlobal('fetch', mock);
  return mock;
}

const listCalls = (mock: ReturnType<typeof stubFetch>) =>
  mock.mock.calls.filter(([url]) => String(url).includes('/api/v1/events?'));

const expectedTime = (value: string) => dayjs(value).format('YYYY-MM-DD HH:mm:ss');

describe('EventExplorer', () => {
  beforeEach(() => {
    vi.useRealTimers();
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it('使用真实接口返回渲染事件列表', async () => {
    stubFetch(() => json(eventPage([eventSummary()])));
    render(<EventExplorer />);

    expect(await screen.findByText('C:\\Windows\\System32\\cmd.exe')).toBeInTheDocument();
    expect(screen.getByText('process')).toBeInTheDocument();
    expect(screen.getByText('高')).toBeInTheDocument();
    expect(screen.getByText(expectedTime('2026-12-10T11:30:00.000000Z'))).toBeInTheDocument();
    expect(screen.getByText('22222222')).toBeInTheDocument();
    expect(screen.getByText(/第 1 页/)).toBeInTheDocument();
  });

  it('空结果展示空状态而不是伪造数据', async () => {
    stubFetch(() => json(eventPage([])));
    render(<EventExplorer />);

    expect(await screen.findByText('当前条件下没有事件')).toBeInTheDocument();
  });

  it('下一页使用复合游标并保留筛选条件', async () => {
    const rows: EventSummary[] = [eventSummary()];
    const mock = stubFetch((url) =>
      json(url.includes('cursor=') ? eventPage([eventSummary({ event_id: '44444444-4444-4444-4444-444444444444' })]) : eventPage(rows, 'cursor-1')),
    );
    render(<EventExplorer />);
    await screen.findByText('C:\\Windows\\System32\\cmd.exe');

    fireEvent.click(screen.getByRole('button', { name: '下一页' }));

    await waitFor(() => expect(listCalls(mock).length).toBe(2));
    expect(String(listCalls(mock)[1][0])).toContain('cursor=cursor-1');
    expect(String(listCalls(mock)[1][0])).toContain('order=desc');
    expect(await screen.findByText(/第 2 页/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '下一页' })).toBeDisabled();
  });

  it('刷新失败时提示错误并保留上一次结果', async () => {
    let fail = false;
    stubFetch(() => (fail ? json({ code: 'E_DATABASE', message: 'event database query failed' }, 503) : json(eventPage([eventSummary()]))));
    render(<EventExplorer />);
    await screen.findByText('C:\\Windows\\System32\\cmd.exe');

    fail = true;
    fireEvent.click(screen.getByRole('button', { name: /立即刷新/ }));

    expect(await screen.findByText('刷新失败，列表为上一次成功查询的结果')).toBeInTheDocument();
    expect(screen.getByText(/E_DATABASE/)).toBeInTheDocument();
    expect(screen.getByText('C:\\Windows\\System32\\cmd.exe')).toBeInTheDocument();
  });

  it('连接中断时给出明确提示', async () => {
    stubFetch(() => {
      throw new TypeError('Failed to fetch');
    });
    render(<EventExplorer />);

    expect(await screen.findByText('事件查询失败')).toBeInTheDocument();
    expect(screen.getByText(/请求被中断或本地服务未启动/)).toBeInTheDocument();
  });

  it('点击事件行打开详情并展示载荷', async () => {
    stubFetch((url) =>
      url.includes('/api/v1/events?') ? json(eventPage([eventSummary()])) : json(eventDetail()),
    );
    render(<EventExplorer />);
    fireEvent.click(await screen.findByText('C:\\Windows\\System32\\cmd.exe'));

    expect(await screen.findByText('事件详情')).toBeInTheDocument();
    expect(await screen.findByText('persisted')).toBeInTheDocument();
    expect(screen.getByText('available')).toBeInTheDocument();
    expect(screen.getByText(/11111111-1111-1111-1111-111111111111/)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText(/action/)).toBeInTheDocument());
  });

  it('详情接口失败时在抽屉内提示', async () => {
    stubFetch((url) =>
      url.includes('/api/v1/events?')
        ? json(eventPage([eventSummary()]))
        : json({ code: 'E_EVENT_NOT_FOUND', message: 'event not found' }, 404),
    );
    render(<EventExplorer />);
    fireEvent.click(await screen.findByText('C:\\Windows\\System32\\cmd.exe'));

    expect(await screen.findByText('详情不可用')).toBeInTheDocument();
    expect(screen.getByText(/E_EVENT_NOT_FOUND/)).toBeInTheDocument();
  });

  it('暂停自动刷新后停止轮询', async () => {
    vi.useFakeTimers();
    const mock = stubFetch(() => json(eventPage([eventSummary()])));
    render(<EventExplorer />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(listCalls(mock)).toHaveLength(1);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(15000);
    });
    expect(listCalls(mock).length).toBeGreaterThanOrEqual(2);

    fireEvent.click(screen.getByRole('button', { name: /暂停自动刷新/ }));
    const paused = listCalls(mock).length;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(45000);
    });
    expect(listCalls(mock)).toHaveLength(paused);
  });

  it('页面卸载时中断在途请求', async () => {
    const signals: AbortSignal[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
        if (init?.signal) signals.push(init.signal);
        return new Promise<Response>(() => {});
      }),
    );
    const view = render(<EventExplorer />);
    await waitFor(() => expect(signals).toHaveLength(1));
    view.unmount();
    await waitFor(() => expect(signals[0].aborted).toBe(true));
  });
});
