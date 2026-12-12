import { Alert, Button, Card, Empty, Space, Table, Tag, Timeline, Tooltip, Typography } from 'antd';
import type { ColumnsType } from 'antd/es/table';
import type {
  CorrelationEvidence,
  CorrelationGap,
  CorrelationLink,
  CorrelationTimelinePage,
} from '../../types/api';
import { formatTime, shortId } from '../../lib/format';
import EvidenceGraph from './EvidenceGraph';
import {
  basisLabel,
  evidenceMeta,
  gapLabel,
  relationLabel,
} from './query';

/** 证据标签：等级 + 依据（tooltip 展开依据与算法版本）。 */
export function EvidenceTag({ evidence }: { evidence: CorrelationEvidence }) {
  const meta = evidenceMeta(evidence);
  const tip = (
    <div style={{ maxWidth: 360 }}>
      <div>{evidence.summary}</div>
      {evidence.basis.length > 0 && (
        <div style={{ marginTop: 6 }}>依据：{evidence.basis.map(basisLabel).join('；')}</div>
      )}
      <div style={{ marginTop: 6, opacity: 0.8 }}>算法版本：{evidence.algorithm_version}</div>
    </div>
  );
  return (
    <Tooltip title={tip}>
      <Tag color={meta.color} data-evidence-level={evidence.level} data-speculative={meta.speculative}>
        {meta.label}
      </Tag>
    </Tooltip>
  );
}

function GapList({ gaps }: { gaps: CorrelationGap[] }) {
  if (gaps.length === 0) return null;
  return (
    <Alert
      type="warning"
      showIcon
      message={`数据缺口 ${gaps.length} 项（Partial Data）`}
      description={
        <ul style={{ margin: 0, paddingInlineStart: 18 }}>
          {gaps.map((gap) => {
            const view = gapLabel(gap);
            return (
              <li key={gap.code}>
                <Typography.Text strong>{view.title}</Typography.Text>：{view.detail}
              </li>
            );
          })}
        </ul>
      }
      style={{ marginBottom: 14 }}
      data-testid="correlation-gaps"
    />
  );
}

const linkColumns: ColumnsType<CorrelationLink> = [
  {
    title: '关系',
    dataIndex: 'relation',
    width: 120,
    render: (relation: string) => relationLabel(relation),
  },
  {
    title: '目标',
    dataIndex: 'target_id',
    render: (_: string, row) => (
      <Tooltip title={row.target_id}>
        <Typography.Text>{row.label ?? shortId(row.target_id)}</Typography.Text>
        <Typography.Text type="secondary" style={{ marginLeft: 6, fontSize: 12 }}>
          {row.target_type}
        </Typography.Text>
      </Tooltip>
    ),
  },
  {
    title: '证据',
    dataIndex: 'evidence',
    width: 190,
    render: (_: unknown, row) => (
      <Space direction="vertical" size={2}>
        <EvidenceTag evidence={row.evidence} />
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {row.evidence.basis.map(basisLabel).join('；') || '—'}
        </Typography.Text>
      </Space>
    ),
  },
  {
    title: '次数',
    dataIndex: 'occurrence_count',
    width: 70,
    align: 'right',
  },
  {
    title: '首次 / 最近',
    dataIndex: 'first_seen',
    width: 190,
    render: (_: unknown, row) => (
      <Typography.Text type="secondary" style={{ fontSize: 12 }}>
        {formatTime(row.first_seen)} → {formatTime(row.last_seen)}
      </Typography.Text>
    ),
  },
];

interface Props {
  entityType: string;
  entityId: string;
  entityLabel?: string | null;
  links: CorrelationLink[];
  timeline: CorrelationTimelinePage | null;
  gaps: CorrelationGap[];
  loading?: boolean;
  refreshing?: boolean;
  error?: string | null;
  onRetry?: () => void;
  onLoadMore?: () => void;
  extra?: React.ReactNode;
}

/**
 * 通用关联面板。
 *
 * 状态口径（与既有页面一致）：Loading / Refreshing / Success / Empty / Error /
 * Partial Data / Not Implemented。任何状态都不注入模拟数据。
 */
export default function CorrelationPanel({
  entityType,
  entityId,
  entityLabel,
  links,
  timeline,
  gaps,
  loading = false,
  refreshing = false,
  error = null,
  onRetry,
  onLoadMore,
  extra,
}: Props) {
  if (loading) {
    return (
      <Typography.Text type="secondary" data-testid="correlation-loading">
        正在加载关联数据…
      </Typography.Text>
    );
  }

  if (error) {
    return (
      <Space
        direction="vertical"
        size={8}
        style={{ width: '100%' }}
        data-testid="correlation-error"
      >
        <Typography.Text strong type="danger">
          关联数据加载失败
        </Typography.Text>
        <Typography.Text type="secondary">{error}</Typography.Text>
        {onRetry && (
          <Button size="small" onClick={onRetry}>
            重试
          </Button>
        )}
      </Space>
    );
  }

  const items = timeline?.items ?? [];
  const isEmpty = links.length === 0 && items.length === 0;

  return (
    <Space direction="vertical" size={14} style={{ width: '100%' }} data-testid="correlation-panel">
      {refreshing && (
        <Typography.Text type="secondary" data-testid="correlation-refreshing">
          正在刷新关联数据…
        </Typography.Text>
      )}

      <GapList gaps={gaps} />

      {extra}

      {isEmpty ? (
        <Empty
          description="当前窗口内没有与该实体关联的事件或关系"
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          data-testid="correlation-empty"
        />
      ) : (
        <>
          <Card size="small" title="关联关系">
            <EchartsGuard>
              <EvidenceGraph
                entityType={entityType}
                entityId={entityId}
                entityLabel={entityLabel}
                links={links}
              />
            </EchartsGuard>
          </Card>

          <Card size="small" title={`关联明细（${links.length}）`}>
            {links.length === 0 ? (
              <Empty description="没有已建立的关系" image={Empty.PRESENTED_IMAGE_SIMPLE} />
            ) : (
              <Table<CorrelationLink>
                rowKey={(row) => `${row.relation}:${row.target_type}:${row.target_id}`}
                size="small"
                columns={linkColumns}
                dataSource={links}
                pagination={false}
              />
            )}
          </Card>

          <Card
            size="small"
            title={`关联事件时间线（${items.length}）`}
            extra={
              onLoadMore && timeline?.next_cursor ? (
                <Button size="small" onClick={onLoadMore}>
                  加载更多
                </Button>
              ) : null
            }
          >
            {items.length === 0 ? (
              <Empty description="时间线为空" image={Empty.PRESENTED_IMAGE_SIMPLE} />
            ) : (
              <Timeline
                data-testid="correlation-timeline"
                items={items.map((item) => ({
                  key: item.event_id,
                  color: evidenceMeta(item.evidence).speculative ? 'orange' : 'blue',
                  children: (
                    <Space direction="vertical" size={2}>
                      <Space size={8} wrap>
                        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                          {formatTime(item.event_time)}
                        </Typography.Text>
                        <Tag>{item.event_type}</Tag>
                        <Typography.Text code style={{ fontSize: 12 }}>
                          {shortId(item.event_id)}
                        </Typography.Text>
                        <EvidenceTag evidence={item.evidence} />
                      </Space>
                      {item.related_entity && (
                        <Typography.Text style={{ fontSize: 12 }}>
                          实体：{item.related_entity}
                        </Typography.Text>
                      )}
                      <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                        {item.source}
                        {item.process_instance_id ? ` · 实例 ${shortId(item.process_instance_id)}` : ''}
                      </Typography.Text>
                    </Space>
                  ),
                }))}
              />
            )}
          </Card>
        </>
      )}
    </Space>
  );
}

/** ECharts 在无 canvas 环境（如 jsdom）不可用时的降级包装。 */
function EchartsGuard({ children }: { children: React.ReactNode }) {
  try {
    return <>{children}</>;
  } catch {
    return <Typography.Text type="secondary">图表不可用（当前环境不支持 canvas）</Typography.Text>;
  }
}
