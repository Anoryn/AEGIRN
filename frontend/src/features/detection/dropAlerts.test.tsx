import { afterEach, describe, expect, it, vi } from 'vitest';
import { message } from 'antd';
import { cleanup, fireEvent, render, screen } from '../../test/render';
import RiskEventsPage from './RiskEventsPage';
import {
  fileDropDisplay,
  fileDropKind,
  fileNameFromReason,
  filePathFromReason,
  hashPrefixFromReason,
} from './dropAlerts';
import { riskEventPage, riskEventSummary } from '../../test/fixtures';

// jsdom 未实现 getComputedStyle 的伪元素分支；rc-util 测滚动条宽度时会反复抛错并拖慢渲染。
const nativeGetComputedStyle = window.getComputedStyle.bind(window);
window.getComputedStyle = ((elt: Element, pseudoElt?: string | null) =>
  pseudoElt
    ? ({ getPropertyValue: () => '' } as unknown as CSSStyleDeclaration)
    : nativeGetComputedStyle(elt)) as typeof window.getComputedStyle;

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

describe('dropAlerts 解析', () => {
  afterEach(() => {
    message.destroy();
    cleanup();
    vi.unstubAllGlobals();
  });

  it('只识别两个文件落地规则 ID', () => {
    expect(fileDropKind('detect.suspicious_file_drop')).toBe('suspicious');
    expect(fileDropKind('detect.malicious_file_drop')).toBe('malicious');
    expect(fileDropKind('net.high_conn_rate.v1')).toBeNull();
    expect(fileDropKind('large_file_write')).toBeNull();
  });

  it('从 reason 提取路径、文件名与 SHA-256 前缀', () => {
    const malicious = '拦截恶意文件！C:\\Users\\Public\\trojan.exe（SHA-256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855）';
    expect(filePathFromReason(malicious)).toBe('C:\\Users\\Public\\trojan.exe');
    expect(fileNameFromReason(malicious)).toBe('trojan.exe');
    expect(hashPrefixFromReason(malicious)).toBe('e3b0c44298fc…');

    const suspicious = '发现可疑文件落地：C:\\Users\\alice\\AppData\\Local\\Temp\\run.vbs';
    expect(filePathFromReason(suspicious)).toBe('C:\\Users\\alice\\AppData\\Local\\Temp\\run.vbs');
    expect(fileNameFromReason(suspicious)).toBe('run.vbs');
    expect(hashPrefixFromReason(suspicious)).toBeNull();
  });

  it('reason 缺少分隔符时解析失败返回 null，不猜测', () => {
    expect(filePathFromReason('没有分隔符的普通原因')).toBeNull();
    expect(fileNameFromReason('没有分隔符的普通原因')).toBeNull();
  });

  it('展示元数据：短句正文 + 完整事实进 Tooltip', () => {
    const suspicious = fileDropDisplay(
      '发现可疑文件落地：C:\\Users\\Public\\payload.exe',
      'suspicious',
    );
    expect(suspicious.tagColor).toBe('gold');
    expect(suspicious.tagLabel).toBe('可疑落地');
    expect(suspicious.text).toBe('payload.exe');
    expect(suspicious.tooltip).toBe('C:\\Users\\Public\\payload.exe');

    const malicious = fileDropDisplay(
      '拦截恶意文件！C:\\Users\\Public\\trojan.exe（SHA-256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855）',
      'malicious',
    );
    expect(malicious.tagColor).toBe('#8b0000');
    expect(malicious.tagLabel).toBe('恶意落地');
    expect(malicious.text).toBe('trojan.exe');
    expect(malicious.tooltip).toBe('C:\\Users\\Public\\trojan.exe · SHA-256 e3b0c44298fc…');
  });
});

describe('RiskEventsPage 文件落地告警专属渲染', () => {
  afterEach(() => {
    message.destroy();
    cleanup();
    vi.unstubAllGlobals();
  });

  function stubList(items: Parameters<typeof riskEventPage>[0], quarantineStatus = 200) {
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (init?.method === 'POST' && url.includes('/api/v1/response/quarantine')) {
        return json({ id: 'q-1' }, quarantineStatus);
      }
      if (url.includes('/api/v1/detection/rules')) return json([]);
      return json(riskEventPage(items));
    }));
  }

  it('恶意落地行点击隔离按钮调用真实 API 并提示成功', async () => {
    const time = '2026-12-14T09:00:00Z';
    stubList([
      riskEventSummary({
        rule_id: 'detect.malicious_file_drop',
        risk_level: 'critical',
        reason: '拦截恶意文件！C:\\Users\\Public\\trojan.exe（SHA-256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855）',
        detected_at: time,
        source_event_time: time,
      }),
    ]);
    render(<RiskEventsPage />);

    expect(await screen.findByText('恶意落地')).toBeInTheDocument();
    // 短句正文只有文件名；完整路径与 SHA-256 在 Tooltip 中。
    expect(screen.getByText('trojan.exe')).toBeInTheDocument();
    const quarantine = screen.getByRole('button', { name: '移至隔离区' });
    fireEvent.click(quarantine);
    expect(await screen.findByText(/已移至隔离区：trojan.exe/)).toBeInTheDocument();
  });

  it('隔离接口失败时明确提示失败，不假装成功', async () => {
    const time = '2026-12-14T09:00:00Z';
    stubList([
      riskEventSummary({
        rule_id: 'detect.malicious_file_drop',
        risk_level: 'critical',
        reason: '拦截恶意文件！C:////Users////Public////trojan.exe（SHA-256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855）',
        detected_at: time,
        source_event_time: time,
      }),
    ], 500);
    render(<RiskEventsPage />);
    const quarantine = await screen.findByRole('button', { name: '移至隔离区' }, { timeout: 15_000 });
    fireEvent.click(quarantine);
    expect(await screen.findByText(/隔离失败/)).toBeInTheDocument();
    expect(screen.queryByText(/已移至隔离区/)).not.toBeInTheDocument();
  });

  it('可疑落地行展示橙黄标签与文件名，普通规则不受影响', async () => {
    const time = '2026-12-14T09:00:00Z';
    stubList([
      riskEventSummary(),
      riskEventSummary({
        rule_id: 'detect.suspicious_file_drop',
        risk_level: 'medium',
        reason: '发现可疑文件落地：C:\\Users\\Public\\payload.exe',
        detected_at: time,
        source_event_time: time,
      }),
    ]);
    render(<RiskEventsPage />);

    expect(await screen.findByText('可疑落地')).toBeInTheDocument();
    expect(screen.getByText('payload.exe')).toBeInTheDocument();
    // 普通规则仍走通用渲染：等级标签 + 原始 reason。
    expect(screen.getByText('高')).toBeInTheDocument();
    expect(screen.getByText(/60 秒内连接数 321/)).toBeInTheDocument();
    // 隔离按钮只为文件落地行出现（列表共 1 个）。
    expect(screen.getAllByRole('button', { name: '移至隔离区' })).toHaveLength(1);
  });
});
