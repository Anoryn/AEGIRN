import { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  DatePicker,
  Empty,
  Input,
  Select,
  Skeleton,
  Space,
  Tag,
  Tooltip,
  Typography,
} from 'antd';
import { ArrowLeftOutlined, ArrowRightOutlined, ReloadOutlined } from '@ant-design/icons';
import type { Dayjs } from 'dayjs';
import { ApiError } from '../../services/http';
import {
  useDetectionRulesQuery,
  useRiskEventDetailQuery,
  useRiskEventEvidenceQuery,
  useRiskEventListQuery,
} from '../../services/queries';
import type { InsightsContext } from '../insights/navigation';
import { useQuarantineFileMutation } from '../../services/mutations';
import type {
  RiskEventPage,
  RiskEventSummary,
  RiskLevel,
} from '../../types/api';
import { describeError, formatTime } from '../../lib/format';
import RiskEventDetail from './RiskEventDetail';
import TrustAlertButton from './TrustAlertButton';
import LinkedEventView from './LinkedEventView';
import type { ReviewPreferences } from './Alerts';
import { reviewId, reviewLabel } from './review';
import type { ReviewStatus } from './review';
import { fileDropDisplay, fileDropKind, requestFileDropQuarantine } from './dropAlerts';
import './alerts.css';
import {
  RISK_LEVEL_META,
  RISK_LEVELS,
  buildRiskEventQuery,
  evidenceWindowSeconds,
  riskLevelMeta,
} from './query';

const PAGE_SIZES = [25, 50, 100];

/** 详情抽屉内的两个视图：风险事件详情 / 原始事件详情。 */
type DetailView = 'risk' | 'source';

function describeFailure(cause: unknown, fallback: string): string {
  if (cause instanceof ApiError) {
    return describeError(cause.status, cause.code, cause.message, cause.requestId);
  }
  return `${fallback}：请求被中断或本地服务未启动`;
}

export interface RiskEventsPageProps {
  /** 由 Overview 告警统计卡片跳转时带入的初始等级筛选（可选，向后兼容）。 */
  initialLevel?: RiskLevel;
  initialEvent?: RiskEventSummary;
  reviews?: ReviewPreferences;
  onInvestigate?: (event: RiskEventSummary) => void;
  /** 跳转到安全洞察的已交付页面（进程 / 网络 / DNS）。 */
  onOpenContext?: (target: InsightsContext) => void;
}

export default function RiskEventsPage({ initialLevel, initialEvent, reviews, onInvestigate, onOpenContext }: RiskEventsPageProps) {
  const [level, setLevel] = useState<RiskLevel | undefined>(initialLevel);
  const [ruleFilter, setRuleFilter] = useState('');
  const [ipFilter, setIpFilter] = useState('');
  const [domainFilter, setDomainFilter] = useState('');
  const [range, setRange] = useState<[Dayjs, Dayjs] | null>(null);
  const [pageSize, setPageSize] = useState(25);
  const [cursors, setCursors] = useState<string[]>([]);
  const [pageNumber, setPageNumber] = useState(1);

  const [detailOpen, setDetailOpen] = useState(false);
  const [detailView, setDetailView] = useState<DetailView>('risk');
  const [detailRow, setDetailRow] = useState<RiskEventSummary | null>(null);
  const [detailLocalError, setDetailLocalError] = useState<string | null>(null);
  const [linkedEventId, setLinkedEventId] = useState<string | null>(null);
  const [lastPage, setLastPage] = useState<RiskEventPage | null>(null);

  const cursor = cursors[pageNumber - 1];
  const listPath = buildRiskEventQuery({
    level,
    ruleId: ruleFilter || undefined,
    ip: ipFilter || undefined,
    domain: domainFilter || undefined,
    from: range?.[0].toISOString(),
    to: range?.[1].toISOString(),
    limit: pageSize,
    after: cursor,
  });
  const listQuery = useRiskEventListQuery(listPath);
  const page = listQuery.data ?? lastPage;
  useEffect(() => { if (listQuery.data) setLastPage(listQuery.data); }, [listQuery.data]);
  const loading = listQuery.isFetching;
  const error = listQuery.error ? describeFailure(listQuery.error, '风险事件查询失败') : null;

  const rulesQuery = useDetectionRulesQuery();
  const rules = rulesQuery.data ?? [];
  const rulesLoading = rulesQuery.isPending;
  const rulesError = rulesQuery.error ? describeFailure(rulesQuery.error, '规则信息未加载') : null;
  const quarantineFile = useQuarantineFileMutation();
  const detailQuery = useRiskEventDetailQuery(
    detailRow?.event_id,
    detailRow?.event_time,
    detailOpen && Boolean(detailRow?.event_time),
  );
  const detail = detailQuery.data ?? null;
  const detailLoading = detailQuery.isFetching;
  const detailError =
    detailLocalError ??
    (detailQuery.error ? describeFailure(detailQuery.error, '详情不可用') : null);
  const evidenceQuery = useRiskEventEvidenceQuery(
    detail?.event_id ?? detailRow?.event_id,
    detail?.event_time ?? detailRow?.event_time,
    detailOpen && Boolean(detailRow),
  );

  const resetPaging = useCallback(() => {
    setCursors([]);
    setPageNumber(1);
  }, []);

  // 从 Overview 统计卡片跳转时带入等级筛选；同步后重置分页，确保列表按该等级加载。
  useEffect(() => {
    if (initialLevel) {
      setLevel(initialLevel);
      resetPaging();
    }
  }, [initialLevel, resetPaging]);

  const openDetail = useCallback((row: RiskEventSummary) => {
    setDetailOpen(true);
    setDetailView('risk');
    setLinkedEventId(null);
    setDetailRow(row);
    setDetailLocalError(null);

    // 详情端点以 (event_id, event_time) 为复合主键；缺时间时明确提示，不猜测。
    if (!row.event_time) {
      setDetailLocalError('列表响应缺少 event_time（复合主键），无法读取详情；请刷新列表或与后端确认契约。');
    }
  }, []);

  useEffect(() => {
    if (initialEvent) openDetail(initialEvent);
  }, [initialEvent, openDetail]);

  const closeDetail = () => {
    setDetailOpen(false);
    setDetailView('risk');
    setLinkedEventId(null);
    setDetailRow(null);
    setDetailLocalError(null);
  };

  function updateReview(status?: ReviewStatus) {
    if (!detailRow || !reviews) return;
    const id = reviewId(detailRow);
    const next = { ...reviews.value };
    if (status) next[id] = status;
    else delete next[id];
    reviews.save(next);
  }

  const review = detailRow && reviews?.value[reviewId(detailRow)];
  const hasNext = Boolean(page?.next_cursor);
  const detailTitle = detailView === 'source' ? '原始事件详情' : '风险事件详情';

  return (
    <div className="page-shell">
      <div className="page-heading">
        <div>
          <Typography.Title level={2}>风险事件</Typography.Title>
          <Typography.Text type="secondary">
            使用风险等级和时间筛选提醒。阅览状态仅保存在本机。
          </Typography.Text>
        </div>
        <Space>
          <Button icon={<ReloadOutlined />} loading={loading} onClick={() => void listQuery.refetch()}>
            立即刷新
          </Button>
        </Space>
      </div>

      <div className="evidence-split">
        <div className="list-pane">
          {error && (
            <Alert
              type="error"
              showIcon
              message={page ? '刷新失败，列表为上一次成功查询的结果' : '风险事件查询失败'}
              description={error}
              action={<Button size="small" onClick={() => void listQuery.refetch()}>重试</Button>}
              style={{ marginBottom: 16 }}
            />
          )}

          <Card>
        <Space wrap className="filter-bar" style={{ marginBottom: 12 }}>
          <Select
            allowClear
            placeholder="风险等级"
            aria-label="风险等级"
            style={{ width: 130 }}
            value={level}
            onChange={(value) => {
              setLevel(value);
              resetPaging();
            }}
            options={RISK_LEVELS.map((value) => ({ label: RISK_LEVEL_META[value].label, value }))}
          />
          <DatePicker.RangePicker
            showTime
            placeholder={['起始时间', '结束时间']}
            value={range}
            onChange={(value) => {
              const start = value?.[0];
              const end = value?.[1];
              setRange(start && end ? [start, end] : null);
              resetPaging();
            }}
          />
          <Select
            aria-label="每页条数"
            style={{ width: 120 }}
            value={pageSize}
            onChange={(value) => {
              setPageSize(value);
              resetPaging();
            }}
            options={PAGE_SIZES.map((value) => ({ label: `每页 ${value} 条`, value }))}
          />
        </Space>
        <details className="secondary-disclosure">
          <summary>高级筛选</summary>
          <Space wrap className="filter-bar">
          <Input
            allowClear
            placeholder="规则 ID"
            aria-label="规则 ID"
            style={{ width: 210 }}
            value={ruleFilter}
            onChange={(event) => {
              setRuleFilter(event.target.value);
              resetPaging();
            }}
          />
          <Input
            allowClear
            placeholder="源 IP"
            aria-label="源 IP"
            style={{ width: 160 }}
            value={ipFilter}
            onChange={(event) => {
              setIpFilter(event.target.value);
              resetPaging();
            }}
          />
          <Input
            allowClear
            placeholder="域名"
            aria-label="域名"
            style={{ width: 160 }}
            value={domainFilter}
            onChange={(event) => {
              setDomainFilter(event.target.value);
              resetPaging();
            }}
          />
          </Space>
        </details>

        {page === null && !loading && !error && (
          <Empty description="当前条件下没有风险事件" image={Empty.PRESENTED_IMAGE_SIMPLE} />
        )}

        {(page !== null || loading) && (
          <>
            {loading && !page ? <div role="status" aria-label="正在加载"><Skeleton active /></div> :
              !page?.items.length ? <Empty description="当前条件下没有风险事件" image={Empty.PRESENTED_IMAGE_SIMPLE} /> :
                <ul className="reminder-list" aria-label="风险提醒列表" aria-busy={loading}>
                  {page.items.map((row) => {
                    const risk = riskLevelMeta(row.risk_level);
                    const status = reviews?.value[reviewId(row)];
                    const dropKind = fileDropKind(row.rule_id);
                    const drop = dropKind ? fileDropDisplay(row.reason, dropKind) : null;
                    return (
                      <li key={reviewId(row)} data-priority={!status && ['high', 'critical'].includes(row.risk_level)} data-drop={dropKind ?? undefined}
                        data-selected={detailRow?.event_id === row.event_id && detailRow?.event_time === row.event_time ? 'true' : undefined}>
                        {drop
                          ? <Tag color={drop.tagColor}>{drop.tagLabel}</Tag>
                          : <Tag color={risk.color}>{risk.label}</Tag>}
                        <div className="reminder-copy">
                          <Tooltip title={drop ? drop.tooltip : undefined} placement="topLeft">
                            <strong>{drop ? drop.text : (row.reason || '检测到风险事件')}</strong>
                          </Tooltip>
                          <span><time dateTime={row.detected_at}>{formatTime(row.detected_at)}</time> · <span>{row.rule_id}</span></span>
                        </div>
                        {drop && <Button size="small" danger={drop.kind === 'malicious'}
                          onClick={() => void requestFileDropQuarantine(row, (input) => quarantineFile.mutateAsync(input), () => void listQuery.refetch())}>移至隔离区</Button>}
                        {reviews && <Tag>{reviewLabel(status)}</Tag>}
                        <TrustAlertButton row={row} onTrusted={() => void listQuery.refetch()} />
                        <Button type="link" aria-label="详情" title={`查看 ${row.reason || '风险事件'} 详情`} icon={<ArrowRightOutlined />} onClick={() => void openDetail(row)}>详情</Button>
                      </li>
                    );
                  })}
                </ul>}
             <div className="pager">
              <Typography.Text type="secondary">
                第 {pageNumber} 页 · 本页 {page?.items.length ?? 0} 条
              </Typography.Text>
              <Space>
                <Button
                  disabled={pageNumber === 1 || loading}
                  onClick={() => setPageNumber((value) => Math.max(1, value - 1))}
                >
                  上一页
                </Button>
                <Button
                  disabled={!hasNext || loading}
                  onClick={() => {
                    if (!page?.next_cursor) return;
                    const next = page.next_cursor;
                    setCursors((current) => {
                      const updated = [...current];
                      updated[pageNumber] = next;
                      return updated;
                    });
                    setPageNumber((value) => value + 1);
                  }}
                >
                  下一页
                </Button>
                <Button disabled={pageNumber === 1 || loading} onClick={resetPaging}>
                  第一页
                </Button>
              </Space>
            </div>
          </>
        )}
      </Card>

      <details className="secondary-disclosure">
        <summary>查看检测规则状态</summary>
      <Card
        title="规则状态"
        size="small"
        style={{ marginBottom: 16 }}
        loading={rulesLoading && rules.length === 0 && !rulesError}
        extra={
          <Button size="small" icon={<ReloadOutlined />} onClick={() => void rulesQuery.refetch()}>
            刷新规则
          </Button>
        }
      >
        {rulesError || rules.length === 0 ? (
          <Alert
            type="warning"
            showIcon
            message="规则信息未加载"
            description={
              rulesError ??
              'GET /api/v1/detection/rules 未返回规则清单；界面不展示本地内置规则冒充真实启用状态。'
            }
          />
        ) : (
          <Space wrap>
            {rules.map((rule) => (
              <Tag key={rule.id} color={rule.enabled ? 'green' : 'default'}>
                {rule.name}（{rule.id} v{rule.version}）· {rule.enabled ? '已启用' : '未启用'}
              </Tag>
            ))}
          </Space>
        )}
      </Card>
      </details>
        </div>

        <aside className="detail-pane surface" aria-live="polite" aria-label="事件证据详情">
          {detailOpen && detailView === 'source' && linkedEventId && detailRow ? (
            <>
              <div className="section-header">
                <Space size={8}>
                  <Button
                    size="small"
                    type="text"
                    icon={<ArrowLeftOutlined />}
                    onClick={() => {
                      setDetailView('risk');
                      setLinkedEventId(null);
                    }}
                  >
                    返回风险详情
                  </Button>
                  <h2 className="section-title">{detailTitle}</h2>
                </Space>
              </div>
              <LinkedEventView
                eventId={linkedEventId}
                sourceEventTime={detail?.source_event_time ?? detailRow.source_event_time}
                windowSeconds={evidenceWindowSeconds(detail?.evidence ?? null)}
                onBack={() => {
                  setDetailView('risk');
                  setLinkedEventId(null);
                }}
              />
            </>
          ) : detailOpen && detailRow ? (
            <>
              <div className="section-header" style={{ marginBottom: 16 }}>
                <h2 className="section-title">{detailTitle}</h2>
                <Button size="small" type="text" aria-label="关闭详情" onClick={closeDetail}>关闭</Button>
              </div>
              {reviews && (
                <div className="review-actions">
                  <Space wrap>
                    <Tag>{reviewLabel(review || undefined)}</Tag>
                    <Button size="small" onClick={() => updateReview(review === 'read' ? undefined : 'read')}>
                      {review === 'read' ? '标为未读' : '标为已读'}
                    </Button>
                    <Button size="small" onClick={() => updateReview(review === 'ignored' ? undefined : 'ignored')}>
                      {review === 'ignored' ? '取消忽略' : '忽略提醒'}
                    </Button>
                  </Space>
                  {reviews.storageError && <Alert type="error" showIcon message="无法保存阅览状态，请重试。" />}
                </div>
              )}
              {detailError && detailRow.event_time && <Button onClick={() => { setDetailLocalError(null); void detailQuery.refetch(); }}>重试详情</Button>}
              <RiskEventDetail
                row={detailRow}
                detail={detail}
                loading={detailLoading}
                error={detailError}
                rules={rules}
                rulesError={rulesError}
                onOpenContext={onOpenContext}
                evidenceView={{
                  data: evidenceQuery.data ?? null,
                  loading: evidenceQuery.isFetching,
                  error: evidenceQuery.error
                    ? describeFailure(evidenceQuery.error, '证据端点不可用')
                    : null,
                  onRetry: () => void evidenceQuery.refetch(),
                }}
                onOpenSourceEvent={(eventId) => {
                  setLinkedEventId(eventId);
                  setDetailView('source');
                }}
              />
              {reviews && (
                <section className="risk-guidance">
                  <h3>分析与处理建议</h3>
                  <p>AI 分析服务未接入。可先核对事件时间、关联应用和网络地址，再与自己的操作记录比对。</p>
                  {onInvestigate && <Button onClick={() => onInvestigate(detailRow)}>在活动追踪中调查</Button>}
                </section>
              )}
            </>
          ) : (
            <Empty
              description="在左侧选择一条提醒查看证据"
              image={Empty.PRESENTED_IMAGE_SIMPLE}
            />
          )}
        </aside>
      </div>
    </div>
  );
}
