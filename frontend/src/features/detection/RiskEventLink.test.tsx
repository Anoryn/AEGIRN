import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '../../test/render';
import RiskEventsPage from './RiskEventsPage';
import { riskEventDetailFixture } from './testFixtures';
import { detectionRules, eventDetail, eventPage, eventSummary, riskEventPage, riskEventSummary } from '../../test/fixtures';

const nativeGetComputedStyle = window.getComputedStyle.bind(window);
window.getComputedStyle = ((elt: Element, pseudoElt?: string | null) =>
  pseudoElt
    ? ({ getPropertyValue: () => '' } as unknown as CSSStyleDeclaration)
    : nativeGetComputedStyle(elt)) as typeof window.getComputedStyle;

vi.setConfig({ testTimeout: 30000 });

const ROW = riskEventSummary({ event_time: '2026-12-10T11:30:00.000000Z' });
const SOURCE_EVENT_ID = 'cccccccc-cccc-cccc-cccc-cccccccccccc';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

function stubFetch() {
  const mock = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes('/api/v1/detection/rules')) return json(detectionRules());
    if (url.includes(`/api/v1/events/${SOURCE_EVENT_ID}`)) {
      return json(eventDetail({ event_id: SOURCE_EVENT_ID }));
    }
    if (url.includes('/api/v1/events?')) {
      return json(eventPage([eventSummary({ event_id: SOURCE_EVENT_ID })]));
    }
    if (/\/api\/v1\/risk-events\/[^?]+\?event_time=/.test(url)) return json(riskEventDetailFixture());
    return json(riskEventPage([ROW]));
  });
  vi.stubGlobal('fetch', mock);
  return mock;
}

const callsMatching = (mock: ReturnType<typeof stubFetch>, needle: string) =>
  mock.mock.calls.filter(([url]) => String(url).includes(needle));

describe('风险事件 → 原始事件关联跳转', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('从详情打开原始事件详情，全部走真实事件接口', async () => {
    const mock = stubFetch();
    render(<RiskEventsPage />);
    await screen.findAllByText('net.high_conn_rate.v1');

    fireEvent.click(screen.getAllByRole('button', { name: '详情' })[0]);
    expect(await screen.findByTestId('risk-event-detail')).toBeInTheDocument();
    // 详情证据块与折叠的证据端点载荷都会出现该字段
    expect((await screen.findAllByText(/connection_count/)).length).toBeGreaterThan(0);

    fireEvent.click(screen.getAllByRole('button', { name: '打开原始事件详情' })[0]);

    // 取真实事件详情：先按 event_id + 来源时间窗口检索，再按真实 event_time 读取
    expect(await screen.findByText(/C:\\Windows\\System32\\cmd\.exe/)).toBeInTheDocument();
    const lookup = String(callsMatching(mock, '/api/v1/events?').at(-1)?.[0]);
    expect(lookup).toContain(`event_id=${SOURCE_EVENT_ID}`);
    expect(lookup).toContain('start=2026-12-10T11%3A29%3A59.000Z');
    const sourceDetail = String(callsMatching(mock, `/api/v1/events/${SOURCE_EVENT_ID}`).at(-1)?.[0]);
    expect(sourceDetail).toContain('event_time=2026-12-10T11%3A30%3A00.000000Z');
    expect(screen.getByText(/取自 evidence.window_secs/)).toBeInTheDocument();
    expect(screen.getByText('原始事件详情')).toBeInTheDocument();

  });
});
