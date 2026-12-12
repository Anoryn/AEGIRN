import { afterEach, describe, expect, it, vi } from 'vitest';
import dayjs from 'dayjs';
import { createElement } from 'react';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { eventDetail, eventPage, eventSummary } from '../../../test/fixtures';
import {
  NOT_IMPLEMENTED_LABEL,
  UNSUPPORTED_FILTER_NOTE,
  buildActivityQuery,
  deriveViewState,
  parseActivityFields,
  validateActivityWindow,
} from './query';

const start = dayjs('2026-12-10T11:00:00.000Z');
const end = dayjs('2026-12-10T12:00:00.000Z');

describe('buildActivityQuery', () => {
  it('默认最新优先且只请求五类事件同源端点', () => {
    const path = buildActivityQuery({ start, end, order: 'desc', pageSize: 25 });
    const params = new URLSearchParams(path.split('?')[1]);
    expect(path.startsWith('/api/v1/events?')).toBe(true);
    expect(params.get('start')).toBe(start.toISOString());
    expect(params.get('end')).toBe(end.toISOString());
    expect(params.get('order')).toBe('desc');
    expect(params.get('page_size')).toBe('25');
    expect(params.has('event_type')).toBe(false);
  });

  it('携带类型、severity=0、进程动作与复合游标', () => {
    const params = new URLSearchParams(
      buildActivityQuery({
        start,
        end,
        eventType: 'process',
        severity: 0,
        action: 'exit',
        order: 'asc',
        pageSize: 100,
        cursor: 'cursor-1',
      }).split('?')[1],
    );
    expect(params.get('event_type')).toBe('process');
    expect(params.get('severity')).toBe('0');
    expect(params.get('action')).toBe('exit');
    expect(params.get('cursor')).toBe('cursor-1');
    expect(params.get('order')).toBe('asc');
  });

  it('拒绝超过 7 天的窗口且给出明确文案', () => {
    expect(validateActivityWindow(start, end)).toBeNull();
    expect(validateActivityWindow(start, start.add(7, 'day').add(1, 'minute'))).toContain('7 天');
    expect(UNSUPPORTED_FILTER_NOTE).toBe('该维度列表接口不支持，请打开事件详情查看');
  });
});

describe('deriveViewState', () => {
  const page = eventPage([eventSummary()]);

  it('区分初始加载、刷新、成功、空、错误与部分数据', () => {
    expect(deriveViewState({ loading: true, error: null, page: null })).toBe('initial');
    expect(deriveViewState({ loading: true, error: null, page })).toBe('refreshing');
    expect(deriveViewState({ loading: false, error: null, page })).toBe('success');
    expect(deriveViewState({ loading: false, error: null, page: eventPage([]) })).toBe('empty');
    expect(deriveViewState({ loading: false, error: 'E_DATABASE', page: null })).toBe('error');
    expect(deriveViewState({ loading: false, error: 'E_DATABASE', page })).toBe('partial');
  });

  it('错误不会退化成空数据', () => {
    const state = deriveViewState({ loading: false, error: 'E_QUERY_TIMEOUT', page: null });
    expect(state).not.toBe('empty');
    expect(NOT_IMPLEMENTED_LABEL).toContain('暂不可用');
  });
});

describe('parseActivityFields', () => {
  it('从 process 详情载荷解析进程名、PID、动作与状态', () => {
    const fields = parseActivityFields(
      'process',
      { action: 'start', process_name: 'powershell.exe', pid: 4242 },
      'persisted',
    );
    expect(fields).toMatchObject({
      processName: 'powershell.exe',
      pid: '4242',
      action: 'start',
      status: 'persisted',
    });
  });

  it('兼容一层嵌套的 network / dns 载荷', () => {
    const network = parseActivityFields('network', {
      network: { remote_address: '203.0.113.7', remote_port: 443 },
      pid: 900,
    });
    expect(network.target).toBe('203.0.113.7');
    expect(network.pid).toBe('900');

    const dns = parseActivityFields('dns', {
      dns: { query_name: 'a.example.com', query_type: 'A', query_status: 'no_records' },
    });
    expect(dns.target).toBe('a.example.com');
    expect(dns.action).toBe('A');
    expect(dns.queryStatus).toBe('no_records');
  });

  it('文件与告警载荷解析目标字段', () => {
    expect(parseActivityFields('file', { file_path: 'C:\\Temp\\a.dll' }).target).toBe('C:\\Temp\\a.dll');
    expect(parseActivityFields('alert', { rule_id: 'net.high_conn_rate.v1', ip: '1.1.1.1' })).toMatchObject({
      ruleId: 'net.high_conn_rate.v1',
      target: '1.1.1.1',
    });
  });

  it('载荷缺失时全部返回 null，由界面显示暂不可用', () => {
    const fields = parseActivityFields('process', null);
    expect(fields.processName).toBeNull();
    expect(fields.pid).toBeNull();
    expect(fields.action).toBeNull();
    expect(fields.status).toBeNull();
  });
});

// 组件用例只在 jsdom 下注册；vitest.unit.config.ts 的 node 环境只跑上面的纯函数。
// 与组件测试同文件可少创建一个 jsdom 环境，保证 `npx vitest run src/features/events` 的时间预算。
if (typeof document !== 'undefined') {
  const { default: ActivityPanel } = await import('./ActivityPanel');

  function json(body: unknown, status = 200): Response {
    return new Response(JSON.stringify(body), {
      status,
      headers: { 'content-type': 'application/json' },
    });
  }

  function stubFetch(handler: (url: string, init?: RequestInit) => Response | Promise<Response>) {
    const mock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => handler(String(input), init));
    vi.stubGlobal('fetch', mock);
    return mock;
  }

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  describe('安全事件实时动态（组件）', () => {
    it('列表标注接口不提供的字段，详情展示结构化字段并可跳原始详情', async () => {
      const mock = stubFetch((url) =>
        url.includes('/api/v1/events?')
          ? json(eventPage([eventSummary()]))
          : json(eventDetail({ payload: { action: 'start', process_name: 'powershell.exe', pid: 4242 } })),
      );
      const onOpenRawDetail = vi.fn();
      render(createElement(ActivityPanel, { onOpenRawDetail }));

      expect(await screen.findByText(/摘要：C:\\Windows\\System32\\cmd.exe/)).toBeInTheDocument();
      expect(screen.getByTestId('activity-state')).toHaveTextContent('Success');
      expect(screen.getAllByText('列表接口未提供，请打开详情查看').length).toBeGreaterThanOrEqual(3);
      expect(screen.getByText(/进程名搜索：该维度列表接口不支持，请打开事件详情查看/)).toBeInTheDocument();

      fireEvent.click(screen.getByRole('button', { name: /打开动态详情/ }));
      expect(await screen.findByText('powershell.exe')).toBeInTheDocument();
      expect(screen.getByText('4242')).toBeInTheDocument();
      expect(screen.getByText('start')).toBeInTheDocument();
      expect(screen.getByText('persisted')).toBeInTheDocument();

      fireEvent.click(screen.getByRole('button', { name: '查看原始事件详情' }));
      expect(onOpenRawDetail).toHaveBeenCalledTimes(1);
      const detailCall = mock.mock.calls.find(([url]) => String(url).includes('/api/v1/events/'));
      expect(String(detailCall?.[0])).toContain('event_time=2026-12-10T11%3A30%3A00.000000Z');
    });

    it('错误可重试并进入部分数据态，空列表显示 Empty', async () => {
      let fail = true;
      stubFetch((url) => {
        if (!url.includes('/api/v1/events?')) return json(eventDetail());
        return fail ? json({ code: 'E_DATABASE', message: 'db down' }, 503) : json(eventPage([eventSummary()]));
      });
      render(createElement(ActivityPanel, {}));

      expect(await screen.findByText(/实时动态查询失败/)).toBeInTheDocument();
      expect(screen.getByTestId('activity-state')).toHaveTextContent('Error');
      expect(screen.queryByText(/暂无实时动态/)).not.toBeInTheDocument();

      fail = false;
      fireEvent.click(screen.getByRole('button', { name: '重试动态查询' }));
      expect(await screen.findByText(/摘要：C:\\Windows\\System32\\cmd.exe/)).toBeInTheDocument();

      fail = true;
      fireEvent.click(screen.getByRole('button', { name: '刷新动态' }));
      expect(await screen.findByText(/动态刷新失败，展示上一次成功结果/)).toBeInTheDocument();
      expect(screen.getByTestId('activity-state')).toHaveTextContent('Partial');
    });

    it('自动刷新不重叠，卸载中断全部在途请求', async () => {
      vi.useFakeTimers();
      const signals: AbortSignal[] = [];
      const fetchMock = vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
        if (init?.signal) signals.push(init.signal);
        return new Promise<Response>(() => {});
      });
      vi.stubGlobal('fetch', fetchMock);

      const view = render(createElement(ActivityPanel, {}));
      await act(async () => {
        await vi.advanceTimersByTimeAsync(0);
      });
      expect(fetchMock).toHaveBeenCalledTimes(1);

      await act(async () => {
        await vi.advanceTimersByTimeAsync(15000);
      });
      expect(fetchMock).toHaveBeenCalledTimes(1);

      view.unmount();
      expect(signals[0].aborted).toBe(true);
    });
  });
}
