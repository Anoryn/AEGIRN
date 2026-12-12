import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import LinkedEventView from './LinkedEventView';
import { eventDetail, eventPage, eventSummary } from '../../test/fixtures';

const nativeGetComputedStyle = window.getComputedStyle.bind(window);
window.getComputedStyle = ((elt: Element, pseudoElt?: string | null) =>
  pseudoElt
    ? ({ getPropertyValue: () => '' } as unknown as CSSStyleDeclaration)
    : nativeGetComputedStyle(elt)) as typeof window.getComputedStyle;

vi.setConfig({ testTimeout: 15000 });

const EVENT_ID = 'cccccccc-cccc-cccc-cccc-cccccccccccc';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

function stubFetch(handler: (url: string) => Response) {
  const mock = vi.fn(async (input: RequestInfo | URL) => handler(String(input)));
  vi.stubGlobal('fetch', mock);
  return mock;
}

describe('LinkedEventView（原始事件详情）', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('先按 event_id 检索再以真实 event_time 读取详情', async () => {
    const onBack = vi.fn();
    const mock = stubFetch((url) => {
      if (url.includes('/api/v1/events?')) {
        return json(eventPage([eventSummary({ event_id: EVENT_ID })]));
      }
      return json(eventDetail({ event_id: EVENT_ID }));
    });

    render(
      <LinkedEventView
        eventId={EVENT_ID}
        sourceEventTime="2026-12-10T11:30:00.000000Z"
        windowSeconds={60}
        onBack={onBack}
      />,
    );

    expect(await screen.findByText(/C:\\Windows\\System32\\cmd\.exe/)).toBeInTheDocument();
    expect(screen.getAllByText(EVENT_ID).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('process')).toBeInTheDocument();
    expect(screen.getByText('collector-windows')).toBeInTheDocument();
    expect(screen.getByText(/取自 evidence.window_secs/)).toBeInTheDocument();

    const lookup = String(mock.mock.calls[0][0]);
    expect(lookup).toContain(`event_id=${EVENT_ID}`);
    expect(lookup).toContain('start=2026-12-10T11%3A29%3A59.000Z');
    const detail = String(mock.mock.calls[1][0]);
    expect(detail).toContain(`/api/v1/events/${EVENT_ID}`);
    expect(detail).toContain('event_time=2026-12-10T11%3A30%3A00.000000Z');

    fireEvent.click(screen.getByRole('button', { name: /返回风险事件详情/ }));
    expect(onBack).toHaveBeenCalledTimes(1);
  });

  it('检索窗口为空时明确提示未找到，且不伪造事件', async () => {
    const mock = stubFetch(() => json(eventPage([])));
    render(
      <LinkedEventView
        eventId={EVENT_ID}
        sourceEventTime="2026-12-10T11:30:00.000000Z"
        windowSeconds={null}
        onBack={vi.fn()}
      />,
    );

    expect(await screen.findByText('未找到原始事件')).toBeInTheDocument();
    expect(screen.getByText(/不构造推测事件/)).toBeInTheDocument();
    expect(String(mock.mock.calls[0][0])).toContain('start=2026-12-10T11%3A29%3A59.000Z');
    // evidence 未给出 window_secs 时使用默认检索窗口，并在界面说明
    expect(screen.getByText(/使用默认检索窗口/)).toBeInTheDocument();
    expect(mock).toHaveBeenCalledTimes(1);
  });

  it('接口失败时展示错误码，不渲染占位事件', async () => {
    stubFetch(() => json({ code: 'E_QUERY_TIMEOUT', message: 'query timeout' }, 504));
    render(
      <LinkedEventView
        eventId={EVENT_ID}
        sourceEventTime="2026-12-10T11:30:00.000000Z"
        windowSeconds={60}
        onBack={vi.fn()}
      />,
    );

    expect(await screen.findByText('原始事件不可用')).toBeInTheDocument();
    expect(screen.getByText(/E_QUERY_TIMEOUT/)).toBeInTheDocument();
  });

  it('缺少 source_event_time 时不发请求，直接提示无法检索', async () => {
    const mock = stubFetch(() => json(eventPage([])));
    render(<LinkedEventView eventId={EVENT_ID} sourceEventTime={null} windowSeconds={60} onBack={vi.fn()} />);

    await waitFor(() => expect(screen.getByText(/缺少有效的 source_event_time/)).toBeInTheDocument());
    expect(mock).not.toHaveBeenCalled();
  });
});
