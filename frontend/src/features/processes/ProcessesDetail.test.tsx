import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import ProcessesPage from './ProcessesPage';
import { json, processDetail, processPage, processSummary, rawEventDetail } from './fixtures';

function stubFetch(handler: (url: string) => Response | Promise<Response>) {
  const mock = vi.fn(async (input: RequestInfo | URL) => handler(String(input)));
  vi.stubGlobal('fetch', mock);
  return mock;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('ProcessesPage 详情', () => {
  it(
    '时间线展示创建/退出事件，点击可跳转真实原始事件详情',
    async () => {
      const mock = stubFetch((url) => {
        if (url.includes('/api/v1/processes?')) return json(processPage([processSummary()]));
        if (url.includes('/api/v1/events/')) return json(rawEventDetail());
        if (url.includes('/api/v1/processes/')) return json(processDetail());
        return json({});
      });
      render(<ProcessesPage />);
      fireEvent.click(await screen.findByText('cmd.exe'));

      expect(await screen.findByText('进程实例详情')).toBeInTheDocument();
      expect(await screen.findByText('创建 / 退出事件时间线')).toBeInTheDocument();
      expect(screen.getByText('创建')).toBeInTheDocument();
      expect(screen.getByText('退出')).toBeInTheDocument();
      expect(screen.getByText('不可用（接口未返回）')).toBeInTheDocument();
      expect(screen.getAllByText('命令行不可用').length).toBeGreaterThan(0);
      expect(screen.getAllByText('查看原始事件')).toHaveLength(2);

      fireEvent.click(screen.getAllByText('查看原始事件')[0]);

      expect(await screen.findByRole('button', { name: /返回进程详情/ })).toBeInTheDocument();
      expect(await screen.findByText('cmd.exe start')).toBeInTheDocument();
      expect(screen.getByText(/"action": "start"/)).toBeInTheDocument();
      const rawCall = mock.mock.calls
        .map(([url]) => String(url))
        .find((url) => url.includes('/api/v1/events/'));
      expect(rawCall).toContain('event_time=2026-12-10T11%3A00%3A00.000000Z');
    },
    15000,
  );

  it('详情接口失败时显示错误态而不是空白', async () => {
    stubFetch((url) =>
      url.includes('/api/v1/processes?')
        ? json(processPage([processSummary()]))
        : json({ code: 'E_PROCESS_NOT_FOUND', message: 'process instance not found' }, 404),
    );
    render(<ProcessesPage />);
    fireEvent.click(await screen.findByText('cmd.exe'));

    expect(await screen.findByText('详情不可用')).toBeInTheDocument();
    expect(screen.getByText(/E_PROCESS_NOT_FOUND/)).toBeInTheDocument();
  });
});
