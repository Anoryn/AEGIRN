import { useState } from 'react';
import { Alert, Button, Space, Tag, Typography } from 'antd';
import type { EvidenceIntegrity, EvidenceIntegrityStatus, RiskEventEvidence } from '../../types/api';

/** 证据端点查询状态，由页面层用 TanStack Query 提供，组件本身不发请求。 */
export interface EvidenceViewState {
  data: RiskEventEvidence | null;
  loading: boolean;
  error: string | null;
  onRetry: () => void;
}

export interface EvidencePanelProps {
  /** 详情端点返回的完整性核对结果；null 表示本次未核对。 */
  integrity?: EvidenceIntegrity | null;
  /** 证据引用（source_event_ids）。 */
  sourceEventIds: string[];
  state?: EvidenceViewState | null;
  /** 打开原始事件详情（复用详情抽屉的原始事件视图）。 */
  onOpenSourceEvent?: (eventId: string) => void;
}

const STATUS_META: Record<EvidenceIntegrityStatus, { label: string; color: string; note: string }> = {
  complete: { label: '引用完整', color: 'green', note: '所有被引用事件仍可查询。' },
  partial: { label: '部分缺失', color: 'orange', note: '部分被引用事件已被清理或不在查询窗口内。' },
  missing: { label: '引用缺失', color: 'red', note: '被引用事件均不可查询，证据链已断裂。' },
  unknown: { label: '未核对', color: 'default', note: '本次未能完成核对（数据库不可用或未返回结果）。' },
};

/** 首屏展示的引用条数；其余折叠，避免大 payload 一次性渲染。 */
const VISIBLE_REFERENCES = 8;
/** 证据载荷单次展示上限（字符），超出截断并明确标注。 */
const MAX_PAYLOAD_CHARS = 8_000;

export default function EvidencePanel({
  integrity = null,
  sourceEventIds,
  state = null,
  onOpenSourceEvent,
}: EvidencePanelProps) {
  const [expanded, setExpanded] = useState(false);
  const status = integrity?.status ?? 'unknown';
  const meta = STATUS_META[status];
  const visible = expanded ? sourceEventIds : sourceEventIds.slice(0, VISIBLE_REFERENCES);
  const hidden = sourceEventIds.length - visible.length;

  const payload = state?.data?.evidence ?? null;
  const payloadText = payload ? JSON.stringify(payload, null, 2) : '';
  const truncated = payloadText.length > MAX_PAYLOAD_CHARS;

  return (
    <div data-testid="evidence-panel">
      <Space direction="vertical" size={10} style={{ width: '100%' }}>
        <Space wrap size={8}>
          <Typography.Text strong>证据核对</Typography.Text>
          <Tag color={meta.color} data-testid="evidence-integrity-status">
            {meta.label}
          </Tag>
          {integrity ? (
            <Typography.Text type="secondary">
              已核对 {integrity.referenced} / 声明 {integrity.declared} · 命中 {integrity.found} · 缺失{' '}
              {integrity.missing}
            </Typography.Text>
          ) : (
            <Typography.Text type="secondary">未返回 evidence_integrity</Typography.Text>
          )}
        </Space>
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {meta.note}
          {integrity?.references_truncated ? ' 引用数量超过核对上限，仅核对了前一部分。' : ''}
        </Typography.Text>

        <Space direction="vertical" size={6} style={{ width: '100%' }}>
          <Typography.Text strong>证据引用列表（{sourceEventIds.length}）</Typography.Text>
          {sourceEventIds.length === 0 ? (
            <Typography.Text type="secondary">该事件未声明任何被引用事件。</Typography.Text>
          ) : (
            <Space direction="vertical" size={4} style={{ width: '100%' }}>
              {visible.map((id) => (
                <Space key={id} wrap size={8}>
                  <Typography.Text code copyable>
                    {id}
                  </Typography.Text>
                  {onOpenSourceEvent && (
                    <Button size="small" type="link" onClick={() => onOpenSourceEvent(id)}>
                      查看原始事件
                    </Button>
                  )}
                </Space>
              ))}
              {sourceEventIds.length > VISIBLE_REFERENCES && (
                <Button size="small" type="link" onClick={() => setExpanded((value) => !value)}>
                  {expanded ? '收起' : `展开其余 ${hidden} 条`}
                </Button>
              )}
            </Space>
          )}
        </Space>

        {state && state.error && (
          <Alert
            type="error"
            showIcon
            message="证据端点读取失败"
            description={state.error}
            action={<Button size="small" onClick={state.onRetry}>重试</Button>}
          />
        )}
        {state && !state.error && state.loading && !payload && (
          <Typography.Text type="secondary">正在读取证据端点…</Typography.Text>
        )}
        {payload && (
          <details data-testid="evidence-payload">
            <summary style={{ cursor: 'pointer' }}>
              证据载荷（端点原样，{Object.keys(payload).length} 个字段）
            </summary>
            <pre className="payload-view" style={{ maxHeight: 240, overflow: 'auto', marginTop: 8 }}>
              {truncated ? `${payloadText.slice(0, MAX_PAYLOAD_CHARS)}\n…（已截断）` : payloadText}
            </pre>
          </details>
        )}
        {state && !state.loading && !state.error && !payload && (
          <Typography.Text type="secondary">证据端点未返回载荷。</Typography.Text>
        )}
      </Space>
    </div>
  );
}
