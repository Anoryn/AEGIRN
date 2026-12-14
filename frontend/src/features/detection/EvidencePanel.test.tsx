import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '../../test/render';
import EvidencePanel from './EvidencePanel';

const references = Array.from({ length: 12 }, (_, index) => `ref-${index}`);

describe('EvidencePanel', () => {
  afterEach(() => cleanup());

  it('展示完整性状态与计数，并折叠超出首屏的引用', () => {
    render(
      <EvidencePanel
        integrity={{
          status: 'partial',
          referenced: 12,
          found: 9,
          missing: 3,
          declared: 12,
          references_truncated: false,
        }}
        sourceEventIds={references}
      />,
    );

    expect(screen.getByTestId('evidence-integrity-status')).toHaveTextContent('部分缺失');
    expect(screen.getByText(/已核对 12 \/ 声明 12 · 命中 9 · 缺失 3/)).toBeInTheDocument();
    expect(screen.getByText('证据引用列表（12）')).toBeInTheDocument();
    expect(screen.getByText('ref-7')).toBeInTheDocument();
    expect(screen.queryByText('ref-8')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: '展开其余 4 条' }));
    expect(screen.getByText('ref-11')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: '收起' }));
    expect(screen.queryByText('ref-11')).not.toBeInTheDocument();
  });

  it('完整性缺失时明确标注未核对，不伪造 complete', () => {
    render(<EvidencePanel integrity={null} sourceEventIds={[]} />);
    expect(screen.getByTestId('evidence-integrity-status')).toHaveTextContent('未核对');
    expect(screen.getByText('未返回 evidence_integrity')).toBeInTheDocument();
    expect(screen.getByText('该事件未声明任何被引用事件。')).toBeInTheDocument();
    expect(screen.queryByTestId('evidence-payload')).not.toBeInTheDocument();
  });

  it('证据端点载荷折叠展示并标注字段数，引用可打开原始事件', () => {
    const onOpen = vi.fn();
    render(
      <EvidencePanel
        integrity={null}
        sourceEventIds={['ref-0']}
        onOpenSourceEvent={onOpen}
        state={{
          data: { event_id: 'e1', rule_id: 'r1', evidence: { a: 1, b: 2 } },
          loading: false,
          error: null,
          onRetry: vi.fn(),
        }}
      />,
    );
    expect(screen.getByTestId('evidence-payload')).toHaveTextContent('证据载荷（端点原样，2 个字段）');
    fireEvent.click(screen.getByRole('button', { name: '查看原始事件' }));
    expect(onOpen).toHaveBeenCalledWith('ref-0');
  });

  it('证据端点失败时展示错误与重试入口', () => {
    const onRetry = vi.fn();
    render(
      <EvidencePanel
        integrity={null}
        sourceEventIds={[]}
        state={{ data: null, loading: false, error: 'E_EVENT_NOT_FOUND · HTTP 404', onRetry }}
      />,
    );
    expect(screen.getByText('证据端点读取失败')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /重\s*试/ }));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });
});
