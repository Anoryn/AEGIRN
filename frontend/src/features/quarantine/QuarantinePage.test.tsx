import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '../../test/render';
import { message } from 'antd';
import QuarantinePage from './QuarantinePage';
import { deleteQuarantined, listQuarantine, quarantineFile, restoreQuarantined } from '../../services/quarantine';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

const record = {
  id: 'q-1',
  original_path: 'C:\\Users\\Public\\trojan.exe',
  quarantine_path: 'D:\\AEGIRN-data\\quarantine\\q-1-trojan.exe',
  sha256: 'a'.repeat(64),
  file_size: 1234,
  rule_id: 'detect.malicious_file_drop',
  created_at: '2026-12-14T10:00:00Z',
  status: 'quarantined' as const,
};

describe('隔离区服务', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('四个接口调用正确路径并携带参数', async () => {
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => json(record));
    vi.stubGlobal('fetch', fetchMock);
    await quarantineFile('C:\\Users\\Public\\trojan.exe', 'rule-1');
    await listQuarantine();
    await restoreQuarantined('q-1');
    await deleteQuarantined('q-1');
    const calls = fetchMock.mock.calls.map(([input, init]) => ({
      url: String(input),
      method: (init as RequestInit | undefined)?.method ?? 'GET',
      body: (init as RequestInit | undefined)?.body ? String((init as RequestInit).body) : null,
    }));
    expect(calls[0]).toMatchObject({ url: expect.stringContaining('/api/v1/response/quarantine'), method: 'POST' });
    expect(calls[0].body).toContain('trojan.exe');
    expect(calls[1].method).toBe('GET');
    expect(calls[2].url).toContain('/restore');
    expect(calls[3].url).toContain('/delete');
    expect(calls[3].body).toContain('q-1');
  });
});

describe('隔离区页面', () => {
  afterEach(() => {
    message.destroy();
    cleanup();
    vi.unstubAllGlobals();
  });

  it('展示记录与状态，危险操作需二次确认', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => json({ items: [record] })));
    render(<QuarantinePage />);
    expect(await screen.findByText(record.original_path)).toBeInTheDocument();
    expect(screen.getByText('已隔离')).toBeInTheDocument();
    expect(screen.getByText('aaaaaaaaaaaa…')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: '彻底删除' }));
    expect(await screen.findByText(/此操作不可撤销/)).toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: '彻底删除' }).length).toBeGreaterThan(1);
  });
});
