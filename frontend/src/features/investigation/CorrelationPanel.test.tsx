import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, within } from '@testing-library/react';
import type {
  CorrelationEvidence,
  CorrelationGap,
  CorrelationLink,
  CorrelationTimelinePage,
} from '../../types/api';
import CorrelationPanel, { EvidenceTag } from './CorrelationPanel';

afterEach(() => {
  cleanup();
});

function evidence(overrides: Partial<CorrelationEvidence> = {}): CorrelationEvidence {
  return {
    level: 'strong',
    basis: ['same_device', 'same_pid', 'within_process_lifetime'],
    summary: '强证据：同一设备；PID 相同；事件落在存活窗口内',
    algorithm_version: 'm6.1',
    conclusive: true,
    speculative: false,
    ...overrides,
  };
}

function link(overrides: Partial<CorrelationLink> = {}): CorrelationLink {
  return {
    relation: 'network_remote_ip',
    target_type: 'ip',
    target_id: '198.51.100.7',
    label: '198.51.100.7:443/tcp',
    evidence: evidence(),
    occurrence_count: 3,
    first_seen: '2026-12-12T08:00:00Z',
    last_seen: '2026-12-12T09:00:00Z',
    ...overrides,
  };
}

function timeline(
  items: CorrelationTimelinePage['items'],
  next: string | null = null,
): CorrelationTimelinePage {
  return { items, limit: 50, next_cursor: next };
}

const EMPTY_TIMELINE: CorrelationTimelinePage = { items: [], limit: 50, next_cursor: null };
const NO_GAPS: CorrelationGap[] = [];

function renderPanel(overrides: Partial<React.ComponentProps<typeof CorrelationPanel>> = {}) {
  return render(
    <CorrelationPanel
      entityType="process_instance"
      entityId="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
      entityLabel="notepad.exe"
      links={[]}
      timeline={EMPTY_TIMELINE}
      gaps={NO_GAPS}
      {...overrides}
    />,
  );
}

describe('证据标签', () => {
  it('确定性证据显示为“确定/强证据”且不标注推测', () => {
    const { container } = render(<EvidenceTag evidence={evidence({ level: 'exact' })} />);
    const tag = container.querySelector('[data-evidence-level="exact"]');
    expect(tag).not.toBeNull();
    expect(tag?.getAttribute('data-speculative')).toBe('false');
    expect(tag?.textContent).toContain('确定');
  });

  it('弱关联标注为推测', () => {
    const { container } = render(
      <EvidenceTag evidence={evidence({ level: 'weak', conclusive: false, speculative: true })} />,
    );
    const tag = container.querySelector('[data-evidence-level="weak"]');
    expect(tag?.getAttribute('data-speculative')).toBe('true');
    expect(tag?.textContent).toContain('推测');
  });
});

describe('关联面板状态', () => {
  it('加载中显示 Loading，不渲染空状态', () => {
    renderPanel({ loading: true });
    expect(screen.getByTestId('correlation-loading')).toBeInTheDocument();
    expect(screen.queryByTestId('correlation-empty')).toBeNull();
  });

  it('错误状态显示 Error 并可重试', () => {
    const onRetry = vi.fn();
    renderPanel({ error: 'E_DATABASE：无法读取', onRetry });
    const alert = screen.getByTestId('correlation-error');
    expect(alert).toBeInTheDocument();
    expect(within(alert).getByText('关联数据加载失败')).toBeInTheDocument();
    // antd 会在两个汉字之间插入空格，按钮可访问名为“重 试”
    expect(within(alert).getByRole('button', { name: /重\s*试/ })).toBeInTheDocument();
  });

  it('无关联且无事件时显示空状态', () => {
    renderPanel();
    expect(screen.getByTestId('correlation-empty')).toBeInTheDocument();
  });

  it('刷新中显示 Refreshing 且保留既有数据', () => {
    renderPanel({ refreshing: true, links: [link()], timeline: timeline([]) });
    expect(screen.getByTestId('correlation-refreshing')).toBeInTheDocument();
    expect(screen.getByText('198.51.100.7:443/tcp')).toBeInTheDocument();
  });

  it('缺口显式呈现为 Partial Data，不使用占位值', () => {
    const gaps: CorrelationGap[] = [
      { code: 'no_dns_answer', message: '该域名在窗口内没有采集到真实响应地址' },
      { code: 'pid_reuse_detected', message: '同一设备存在多个相同 PID 的实例' },
    ];
    renderPanel({ gaps, links: [link()], timeline: timeline([]) });
    const box = screen.getByTestId('correlation-gaps');
    expect(within(box).getByText('Partial Data', { exact: false })).toBeInTheDocument();
    expect(within(box).getByText('无 DNS 应答')).toBeInTheDocument();
    expect(within(box).getByText(/多个相同 PID/)).toBeInTheDocument();
  });

  it('关联明细展示关系类型、证据等级与依据', () => {
    renderPanel({ links: [link()], timeline: timeline([]) });
    expect(screen.getByText('远程 IP')).toBeInTheDocument();
    expect(screen.getByText('强证据')).toBeInTheDocument();
    expect(screen.getByText(/同一设备；PID 相同/)).toBeInTheDocument();
    expect(screen.getByText(/198\.51\.100\.7/)).toBeInTheDocument();
  });
});

describe('关联事件时间线', () => {
  it('按接口顺序渲染，并标注每条事件的证据等级', () => {
    const items = [
      {
        event_id: 'e1',
        event_time: '2026-12-12T09:00:00Z',
        event_type: 'network',
        severity: 2,
        source: 'etw.kernel_network',
        process_instance_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
        related_entity: '198.51.100.7',
        evidence: evidence({ level: 'exact' }),
      },
      {
        event_id: 'e2',
        event_time: '2026-12-12T08:50:00Z',
        event_type: 'dns',
        severity: 1,
        source: 'etw.dns_client',
        process_instance_id: null,
        related_entity: 'a.example.com',
        evidence: evidence({ level: 'weak', conclusive: false, speculative: true }),
      },
    ];
    renderPanel({ links: [link()], timeline: timeline(items) });

    const list = screen.getByTestId('correlation-timeline');
    const entries = list.querySelectorAll('.ant-timeline-item');
    expect(entries).toHaveLength(2);
    // 顺序必须与接口一致（后端已按 event_time desc, event_id desc 稳定排序）
    expect(entries[0].textContent).toContain('198.51.100.7');
    expect(entries[1].textContent).toContain('a.example.com');
    expect(entries[1].querySelector('[data-evidence-level="weak"]')).not.toBeNull();
    expect(entries[1].textContent).toContain('推测');
  });

  it('存在下一页游标时提供加载更多', () => {
    const onLoadMore = vi.fn();
    const items = [
      {
        event_id: 'e1',
        event_time: '2026-12-12T09:00:00Z',
        event_type: 'network',
        severity: 2,
        source: 'etw.kernel_network',
        process_instance_id: null,
        related_entity: '198.51.100.7',
        evidence: evidence(),
      },
    ];
    renderPanel({ links: [link()], timeline: timeline(items, 'cursor-1'), onLoadMore });
    expect(screen.getByRole('button', { name: /加\s*载\s*更\s*多/ })).toBeInTheDocument();
  });

  it('没有下一页时不显示加载更多', () => {
    const items = [
      {
        event_id: 'e1',
        event_time: '2026-12-12T09:00:00Z',
        event_type: 'network',
        severity: 2,
        source: 'etw.kernel_network',
        process_instance_id: null,
        related_entity: '198.51.100.7',
        evidence: evidence(),
      },
    ];
    renderPanel({ links: [link()], timeline: timeline(items, null) });
    expect(screen.queryByRole('button', { name: /加\s*载\s*更\s*多/ })).toBeNull();
  });
});
