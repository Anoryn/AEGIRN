import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import dayjs from 'dayjs';
import ProcessesPage from './ProcessesPage';
import { json, processPage, processSummary } from './fixtures';

type Handler = (url: string) => Response | Promise<Response>;

function stubFetch(handler: Handler) {
  const mock = vi.fn(async (input: RequestInfo | URL) => handler(String(input)));
  vi.stubGlobal('fetch', mock);
  return mock;
}

const listCalls = (mock: ReturnType<typeof stubFetch>) =>
  mock.mock.calls.filter(([url]) => String(url).includes('/api/v1/processes?'));

const expectedTime = (value: string) => dayjs(value).format('YYYY-MM-DD HH:mm:ss');

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('ProcessesPage 列表', () => {
  it('渲染真实字段；PID 复用不合并；缺失字段明确标注', async () => {
    const mock = stubFetch(() =>
      json(
        processPage([
          processSummary(),
          processSummary({
            instance_id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
            process_name: 'powershell.exe',
          }),
        ]),
      ),
    );
    render(<ProcessesPage />);

    expect(await screen.findByText('cmd.exe')).toBeInTheDocument();
    expect(screen.getByText('powershell.exe')).toBeInTheDocument();
    expect(screen.getAllByText('4242')).toHaveLength(2);
    expect(screen.getAllByText('aaaaaaaa').length).toBeGreaterThan(0);
    expect(screen.getAllByText('4').length).toBeGreaterThan(0);
    expect(screen.getAllByText('不可用').length).toBeGreaterThan(0);
    expect(screen.getAllByText('命令行不可用').length).toBeGreaterThan(0);
    expect(screen.getAllByText('运行中').length).toBeGreaterThan(0);
    expect(screen.getAllByText('7').length).toBeGreaterThan(0);
    expect(screen.getAllByText(expectedTime('2026-12-10T11:00:00.000000Z')).length).toBeGreaterThan(0);
    expect(screen.getByText(/第 1 页/)).toBeInTheDocument();
    expect(String(listCalls(mock)[0][0])).toContain('/api/v1/processes?');
  });

  it('退出进程按 status 显示“已退出”', async () => {
    stubFetch(() => json(processPage([processSummary({ status: 'exited', exit_time: null })])));
    render(<ProcessesPage />);

    expect(await screen.findByText('已退出')).toBeInTheDocument();
    expect(screen.queryByText('运行中')).not.toBeInTheDocument();
  });

  it('真实空结果显示空状态而不是伪造数据', async () => {
    stubFetch(() => json(processPage([])));
    render(<ProcessesPage />);

    expect(await screen.findByText('当前条件下没有进程实例')).toBeInTheDocument();
  });

  it('过滤参数写入查询串；非法 PID 不发请求；请求失败保留上次结果', async () => {
    let fail = false;
    const mock = stubFetch(() =>
      fail
        ? json({ code: 'E_DATABASE', message: 'database unavailable' }, 503)
        : json(processPage([processSummary()])),
    );
    render(<ProcessesPage />);
    await screen.findByText('cmd.exe');

    fireEvent.change(screen.getByLabelText('PID 搜索'), { target: { value: '4242' } });
    fireEvent.change(screen.getByLabelText('进程名称搜索'), { target: { value: 'cmd' } });

    await waitFor(() => {
      const calls = listCalls(mock);
      const last = String(calls[calls.length - 1][0]);
      expect(last).toContain('pid=4242');
      expect(last).toContain('process_name=cmd');
    });

    const before = listCalls(mock).length;
    fireEvent.change(screen.getByLabelText('PID 搜索'), { target: { value: 'abc' } });
    expect(await screen.findByText(/PID 必须为 0–4294967295 的整数/)).toBeInTheDocument();
    expect(listCalls(mock).length).toBe(before);
    expect(screen.getByText('cmd.exe')).toBeInTheDocument();

    fail = true;
    fireEvent.change(screen.getByLabelText('PID 搜索'), { target: { value: '' } });
    expect(await screen.findByText('刷新失败，列表为上一次成功查询的结果')).toBeInTheDocument();
    expect(screen.getByText(/E_DATABASE/)).toBeInTheDocument();
    expect(screen.getByText('cmd.exe')).toBeInTheDocument();
  });

  it('卸载时中断在途列表请求', async () => {
    const signals: AbortSignal[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
        if (init?.signal) signals.push(init.signal);
        return new Promise<Response>(() => {});
      }),
    );
    const view = render(<ProcessesPage />);
    await waitFor(() => expect(signals).toHaveLength(1));

    view.unmount();
    await waitFor(() => expect(signals[0].aborted).toBe(true));
  });
});
