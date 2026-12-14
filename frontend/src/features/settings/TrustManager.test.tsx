import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '../../test/render';
import TrustManager from './TrustManager';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

const ITEM = {
  id: '11111111-1111-1111-1111-111111111111',
  kind: 'process_path' as const,
  value: 'c:\\tools\\agent.exe',
  note: '公司内部工具',
  created_at: '2026-12-14T10:00:00.000000Z',
  source_rule_id: null,
};

function stubFetch() {
  const mock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (!url.includes('/api/v1/settings/trust')) return json({});
    if (init?.method === 'POST') {
      const body = JSON.parse(String(init.body)) as Record<string, unknown>;
      return json({ ...ITEM, kind: body.kind, value: body.value, note: body.note ?? null });
    }
    if (init?.method === 'DELETE') return json({ deleted: true });
    return json({ items: [ITEM] });
  });
  vi.stubGlobal('fetch', mock);
  return mock;
}

describe('TrustManager', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('列出信任项并展示类型、范围与说明', async () => {
    stubFetch();
    render(<TrustManager />);

    expect(await screen.findByText('c:\\tools\\agent.exe')).toBeInTheDocument();
    expect(screen.getAllByText('进程路径').length).toBeGreaterThan(0);
    expect(screen.getByText('全部规则')).toBeInTheDocument();
    expect(screen.getByText('公司内部工具')).toBeInTheDocument();
    expect(screen.getByText(/信任后，命中该对象的同类告警不再产生/)).toBeInTheDocument();
  });

  it('添加信任需二次确认后调用 POST', async () => {
    const mock = stubFetch();
    render(<TrustManager />);
    await screen.findByText('c:\\tools\\agent.exe');

    fireEvent.change(screen.getByLabelText('新增信任值'), {
      target: { value: 'C:\\Tools\\Agent.EXE' },
    });
    fireEvent.click(screen.getByRole('button', { name: /添\s*加/ }));
    fireEvent.click(await screen.findByRole('button', { name: /确认信任/ }));

    await waitFor(() => {
      const posts = mock.mock.calls.filter(([, init]) => init?.method === 'POST');
      expect(posts).toHaveLength(1);
      expect(JSON.parse(String(posts[0][1]?.body))).toMatchObject({
        kind: 'process_path',
        value: 'C:\\Tools\\Agent.EXE',
      });
    });
  });

  it('删除信任项需二次确认后调用 DELETE', async () => {
    const mock = stubFetch();
    render(<TrustManager />);
    await screen.findByText('c:\\tools\\agent.exe');

    fireEvent.click(screen.getByRole('button', { name: /删\s*除/ }));
    const confirmButtons = await screen.findAllByRole('button', { name: /删\s*除/ });
    fireEvent.click(confirmButtons[confirmButtons.length - 1]);

    await waitFor(() => {
      const deletes = mock.mock.calls.filter(([, init]) => init?.method === 'DELETE');
      expect(deletes).toHaveLength(1);
      expect(String(deletes[0][0])).toContain(`id=${ITEM.id}`);
    });
  });
});
