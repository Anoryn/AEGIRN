import { useCallback, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  DatePicker,
  Descriptions,
  Drawer,
  Empty,
  Input,
  Row,
  Select,
  Space,
  Statistic,
  Table,
  Tag,
  Typography,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import {
  ArrowLeftOutlined,
  PauseCircleOutlined,
  PlayCircleOutlined,
  ReloadOutlined,
} from '@ant-design/icons';
import dayjs, { type Dayjs } from 'dayjs';
import { ApiError } from '../../services/http';
import { useDnsEventsQuery, useDnsStatsQuery, useRawEventDetailQuery } from '../../services/queries';
import type { DnsEventRow, NamedCount } from '../../types/api';
import { describeError, formatCount, formatTime, shortId, severityMeta } from '../../lib/format';
import TrendChart from '../../components/TrendChart';
import {
  DNS_QUERY_STATUSES,
  DNS_QUERY_TYPES,
  MAX_WINDOW_DAYS,
  PROCESS_NAME_UNAVAILABLE,
  buildDnsEventQuery,
  buildDnsStatsQuery,
  dnsStatusMeta,
  formatAnswers,
  formatDurationMs,
  trendData,
  validateWindow,
} from './query';

const REFRESH_INTERVAL_MS = 15000;
const PAGE_SIZES = [25, 50, 100];

function describeFailure(cause: unknown, fallback: string): string {
  if (cause instanceof ApiError) {
    return describeError(cause.status, cause.code, cause.message, cause.requestId);
  }
  return `${fallback}：请求被中断或本地服务未启动`;
}

/** 具名分布列表：只渲染后端返回的真实计数，空列表明确标注。 */
function NamedCountList({
  title,
  items,
  emptyText,
  color,
}: {
  title: string;
  items: NamedCount[];
  emptyText: string;
  color?: string;
}) {
  return (
    <div>
      <Typography.Text type="secondary">{title}</Typography.Text>
      <div style={{ marginTop: 8 }}>
        {items.length === 0 ? (
          <Typography.Text type="secondary">{emptyText}</Typography.Text>
        ) : (
          items.slice(0, 10).map((item, index) => (
            <div
              key={`${item.name}-${index}`}
              style={{ display: 'flex', justifyContent: 'space-between', gap: 8, padding: '2px 0' }}
            >
              <Typography.Text ellipsis style={{ flex: 1 }}>{`${index + 1}. ${item.name}`}</Typography.Text>
              <Tag color={color} style={{ marginInlineEnd: 0 }}>{formatCount(item.count)}</Tag>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

type DetailView = 'dns' | 'source';

export interface DnsMonitorProps {
  /** 跳转到统一关联调查页（携带真实域名）。 */
  onInvestigate?: (target: { entity: 'domain'; entityId: string; start?: string; end?: string }) => void;
  /** 由其他页面跳转带入的域名定位条件（仅作为初始筛选值）。 */
  initialQueryName?: string;
}

export default function DnsMonitor({ onInvestigate, initialQueryName }: DnsMonitorProps = {}) {
  const [range, setRange] = useState<[Dayjs, Dayjs]>([dayjs().subtract(1, 'day'), dayjs()]);
  const [queryName, setQueryName] = useState(initialQueryName ?? '');
  const [queryType, setQueryType] = useState<string | undefined>();
  const [queryStatus, setQueryStatus] = useState<string | undefined>();
  const [pageSize, setPageSize] = useState(25);

  const [cursors, setCursors] = useState<string[]>([]);
  const [pageNumber, setPageNumber] = useState(1);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [dismissedError, setDismissedError] = useState<string | null>(null);

  const [detailOpen, setDetailOpen] = useState(false);
  const [detailView, setDetailView] = useState<DetailView>('dns');
  const [detailRow, setDetailRow] = useState<DnsEventRow | null>(null);
  const [rawMissingTimeError, setRawMissingTimeError] = useState<string | null>(null);

  const cursor = cursors[pageNumber - 1];
  const windowError = useMemo(() => validateWindow(range[0], range[1]), [range]);

  const resetPaging = useCallback(() => {
    setCursors([]);
    setPageNumber(1);
  }, []);

  // 查询串即缓存键：筛选条件变化生成新 key，相同参数直接命中缓存。
  const listPath = buildDnsEventQuery({
    start: range[0].toISOString(),
    end: range[1].toISOString(),
    queryName: queryName.trim() || undefined,
    queryType,
    queryStatus,
    limit: pageSize,
    after: cursor,
  });
  const statsPath = buildDnsStatsQuery({
    from: range[0].toISOString(),
    to: range[1].toISOString(),
  });

  const listQuery = useDnsEventsQuery(
    listPath,
    autoRefresh ? REFRESH_INTERVAL_MS : false,
    !windowError,
  );
  const statsQuery = useDnsStatsQuery(
    statsPath,
    autoRefresh ? REFRESH_INTERVAL_MS : false,
    !windowError,
  );

  const page = listQuery.data ?? null;
  const loading = listQuery.isFetching;
  const queryError = listQuery.error
    ? describeFailure(listQuery.error, 'DNS 事件查询失败')
    : null;
  const error = windowError ?? (queryError && queryError !== dismissedError ? queryError : null);
  const load = () => {
    setDismissedError(null);
    void listQuery.refetch();
  };

  const stats = statsQuery.data ?? null;
  const statsLoading = statsQuery.isFetching;
  const statsQueryError = statsQuery.error
    ? describeFailure(statsQuery.error, 'DNS 统计查询失败')
    : null;
  const statsError = windowError ?? statsQueryError;
  const loadStats = () => {
    void statsQuery.refetch();
  };

  const rawQuery = useRawEventDetailQuery(
    'dns',
    detailRow?.event_id,
    detailRow?.event_time,
    detailOpen && detailView === 'source',
  );
  const rawEvent = rawQuery.data ?? null;
  const rawLoading = rawQuery.isFetching;
  const rawError =
    rawMissingTimeError ??
    (rawQuery.error ? describeFailure(rawQuery.error, '原始事件详情不可用') : null);

  const openDetail = (row: DnsEventRow) => {
    setDetailOpen(true);
    setDetailView('dns');
    setDetailRow(row);
    setRawMissingTimeError(null);
  };

  const openRawEvent = () => {
    if (!detailRow) return;
    setDetailView('source');
    if (!detailRow.event_time) {
      setRawMissingTimeError('列表响应缺少 event_time，无法按复合主键读取原始事件');
      return;
    }
    setRawMissingTimeError(null);
  };

  const closeDetail = () => {
    setDetailOpen(false);
    setDetailView('dns');
    setDetailRow(null);
    setRawMissingTimeError(null);
  };

  const columns: ColumnsType<DnsEventRow> = [
    {
      title: '查询时间',
      dataIndex: 'event_time',
      width: 160,
      render: (value: string) => formatTime(value),
    },
    {
      title: '域名',
      dataIndex: 'query_name',
      ellipsis: true,
      render: (value: string) => <Typography.Text code>{value}</Typography.Text>,
    },
    {
      title: '查询类型',
      dataIndex: 'query_type',
      width: 100,
      render: (value: string) => <Tag>{value}</Tag>,
    },
    {
      title: '查询状态',
      dataIndex: 'query_status',
      width: 110,
      render: (value: string) => {
        const meta = dnsStatusMeta(value);
        return <Tag color={meta.color}>{meta.label}</Tag>;
      },
    },
    {
      title: '响应结果',
      key: 'answer_ips',
      ellipsis: true,
      render: (_value: unknown, row) => formatAnswers(row.answer_ips, row.has_response),
    },
    {
      title: '查询延迟',
      dataIndex: 'duration_ms',
      width: 100,
      render: (value: number) => formatDurationMs(value),
    },
    {
      title: 'PID',
      dataIndex: 'pid',
      width: 80,
      render: (value: number | null) => (value == null ? '—' : value),
    },
    {
      title: '进程名称',
      key: 'process_name',
      width: 200,
      render: () => (
        <Typography.Text type="secondary" title={PROCESS_NAME_UNAVAILABLE}>
          {PROCESS_NAME_UNAVAILABLE}
        </Typography.Text>
      ),
    },
    {
      title: 'InstanceId',
      dataIndex: 'process_instance_id',
      width: 130,
      render: (value: string | null) => (value ? <Typography.Text code>{shortId(value)}</Typography.Text> : '—'),
    },
    {
      title: '操作',
      key: 'action',
      width: 130,
      render: (_value: unknown, row) => (
        <Space size={0}>
          <Button type="link" size="small" onClick={() => openDetail(row)}>
            详情
          </Button>
          <Button
            type="link"
            size="small"
            disabled={!onInvestigate || !row.query_name}
            title={row.query_name ? '以该域名为中心进行关联分析' : '该事件没有查询名'}
            onClick={() =>
              onInvestigate?.({
                entity: 'domain',
                entityId: row.query_name,
                start: range[0].toISOString(),
                end: range[1].toISOString(),
              })
            }
          >
            关联分析
          </Button>
        </Space>
      ),
    },
  ];

  const hasNext = Boolean(page?.next_cursor);
  const trend = trendData(stats?.trend ?? []);

  return (
    <div className="page-shell">
      <div className="page-heading">
        <div>
          <Typography.Title level={2}>DNS 查询</Typography.Title>
          <Typography.Text type="secondary">
            数据来源 /api/v1/dns/events 与 /api/v1/dns/stats · 时间窗最长 {MAX_WINDOW_DAYS} 天 · keyset 游标分页
          </Typography.Text>
        </div>
        <Space>
          <Button
            icon={autoRefresh ? <PauseCircleOutlined /> : <PlayCircleOutlined />}
            onClick={() => setAutoRefresh((value) => !value)}
          >
            {autoRefresh ? '暂停自动刷新' : '恢复自动刷新'}
          </Button>
          <Button icon={<ReloadOutlined />} loading={loading} onClick={() => void load()}>
            立即刷新
          </Button>
        </Space>
      </div>

      <Alert
        type="warning"
        showIcon
        style={{ marginBottom: 16 }}
        message="V1 采集能力边界"
        description="仅采集可见的明文 DNS 查询事件；DoH/DoT 等加密查询对 V1 不可见，界面不展示也不推断。响应 IP 仅来自真实采集的 answer_ips，未采集到应答一律显示“未采集到应答”，不伪造响应 IP，也不把空应答解释为无风险。timeout 表示查询超时（不等同 NXDOMAIN），no_records 表示无记录（不等于查询成功）。"
      />

      {windowError && (
        <Alert
          type="error"
          showIcon
          style={{ marginBottom: 16 }}
          message="查询条件无效"
          description={windowError}
        />
      )}

      <Card
        title="DNS 查询概览"
        size="small"
        style={{ marginBottom: 16 }}
        loading={statsLoading && stats === null && !statsError}
        extra={
          <Space size={8}>
            <Typography.Text type="secondary">1 小时趋势桶</Typography.Text>
            <Button size="small" icon={<ReloadOutlined />} onClick={() => void loadStats()}>
              刷新统计
            </Button>
          </Space>
        }
      >
        {statsError && (
          <Alert
            type="error"
            showIcon
            style={{ marginBottom: 12 }}
            message="DNS 统计加载失败（未以空数据代替）"
            description={statsError}
            action={
              <Button size="small" onClick={() => void loadStats()}>
                重试
              </Button>
            }
          />
        )}
        {!stats && !statsLoading && !statsError && (
          <Empty description="当前时间窗统计暂不可用" image={Empty.PRESENTED_IMAGE_SIMPLE} />
        )}
        {stats && (
          <>
            <Row gutter={[16, 16]}>
              <Col xs={24} sm={12} md={6}>
                <Statistic title="DNS 查询总量" value={stats.total} />
                <Typography.Text type="secondary">
                  时间窗 {formatTime(stats.start)} — {formatTime(stats.end)}
                </Typography.Text>
              </Col>
              <Col xs={24} sm={12} md={6}>
                <NamedCountList title="查询类型分布" items={stats.by_query_type} emptyText="无查询类型数据" />
              </Col>
              <Col xs={24} sm={12} md={6}>
                <NamedCountList title="查询状态分布" items={stats.by_status} emptyText="无查询状态数据" />
              </Col>
              <Col xs={24} sm={12} md={6}>
                <NamedCountList title="高频域名" items={stats.top_domains} emptyText="无域名数据" />
              </Col>
            </Row>
            <div style={{ marginTop: 16 }}>
              <Typography.Text type="secondary">域名查询趋势</Typography.Text>
              <TrendChart
                categories={trend.categories}
                series={[{ name: 'DNS 查询', data: trend.values, color: '#4c8bf5' }]}
                emptyText="当前时间窗没有趋势数据"
              />
            </div>
          </>
        )}
      </Card>

      {error && (
        <Alert
          type="error"
          showIcon
          style={{ marginBottom: 16 }}
          message={page ? '刷新失败，列表为上一次成功查询的结果（部分数据可用）' : 'DNS 事件查询失败'}
          description={error}
          closable
          onClose={() => setDismissedError(queryError)}
          action={
            !page ? (
              <Button size="small" onClick={() => void load()}>
                重试
              </Button>
            ) : undefined
          }
        />
      )}

      <Card>
        <Space wrap className="filter-bar" style={{ marginBottom: 12 }}>
          <DatePicker.RangePicker
            showTime
            value={range}
            allowClear={false}
            onChange={(value) => {
              if (value?.[0] && value[1]) {
                setRange([value[0], value[1]]);
                resetPaging();
              }
            }}
          />
          <Input
            allowClear
            placeholder="域名搜索"
            aria-label="域名搜索"
            style={{ width: 190 }}
            value={queryName}
            onChange={(event) => {
              setQueryName(event.target.value);
              resetPaging();
            }}
          />
          <Select
            allowClear
            placeholder="查询类型"
            aria-label="查询类型"
            style={{ width: 130 }}
            value={queryType}
            onChange={(value) => {
              setQueryType(value);
              resetPaging();
            }}
            options={DNS_QUERY_TYPES.map((value) => ({ label: value, value }))}
          />
          <Select
            allowClear
            placeholder="查询状态"
            aria-label="查询状态"
            style={{ width: 140 }}
            value={queryStatus}
            onChange={(value) => {
              setQueryStatus(value);
              resetPaging();
            }}
            options={[...DNS_QUERY_STATUSES].map((value) => ({
              label: dnsStatusMeta(value).label,
              value,
            }))}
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

        {page === null && !loading && !error && !windowError && (
          <Empty description="当前条件下没有 DNS 查询事件" image={Empty.PRESENTED_IMAGE_SIMPLE} />
        )}

        {(page !== null || loading) && (
          <>
            <Table<DnsEventRow>
              rowKey={(row) => `${row.event_id}-${row.event_time}`}
              loading={loading}
              dataSource={page?.items ?? []}
              columns={columns}
              pagination={false}
              size="middle"
              locale={{ emptyText: <Empty description="当前条件下没有 DNS 查询事件（真实空数据）" image={Empty.PRESENTED_IMAGE_SIMPLE} /> }}
              scroll={{ x: 1300 }}
            />
            <div className="pager">
              <Typography.Text type="secondary">
                第 {pageNumber} 页 · 本页 {page?.items.length ?? 0} 条 · 时间窗{' '}
                {formatTime(page?.start)} — {formatTime(page?.end)}
                {loading ? ' · 刷新中' : ''}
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
                  回到首页
                </Button>
              </Space>
            </div>
          </>
        )}
      </Card>

      <Drawer
        title={
          <Space size={8}>
            {detailView === 'source' && (
              <Button
                size="small"
                type="text"
                icon={<ArrowLeftOutlined />}
                onClick={() => {
                  setDetailView('dns');
                  setRawMissingTimeError(null);
                }}
              >
                返回
              </Button>
            )}
            <span>{detailView === 'source' ? '原始事件详情' : 'DNS 查询详情'}</span>
          </Space>
        }
        width={620}
        open={detailOpen}
        onClose={closeDetail}
        destroyOnClose
      >
        {detailRow && detailView === 'dns' && (
          <Space direction="vertical" size={16} style={{ width: '100%' }}>
            <Descriptions column={1} size="small" bordered>
              <Descriptions.Item label="事件 ID">
                <Typography.Text copyable>{detailRow.event_id}</Typography.Text>
              </Descriptions.Item>
              <Descriptions.Item label="查询时间">{formatTime(detailRow.event_time)}</Descriptions.Item>
              <Descriptions.Item label="查询域名">{detailRow.query_name}</Descriptions.Item>
              <Descriptions.Item label="查询类型">{detailRow.query_type}</Descriptions.Item>
              <Descriptions.Item label="查询状态">
                <Tag color={dnsStatusMeta(detailRow.query_status).color}>
                  {dnsStatusMeta(detailRow.query_status).label}
                </Tag>
              </Descriptions.Item>
              <Descriptions.Item label="响应码">{detailRow.response_code}</Descriptions.Item>
              <Descriptions.Item label="响应结果">
                {formatAnswers(detailRow.answer_ips, detailRow.has_response)}
              </Descriptions.Item>
              <Descriptions.Item label="查询延迟">{formatDurationMs(detailRow.duration_ms)}</Descriptions.Item>
              <Descriptions.Item label="关联 PID">
                {detailRow.pid == null ? '—' : detailRow.pid}
              </Descriptions.Item>
              <Descriptions.Item label="进程名称">{PROCESS_NAME_UNAVAILABLE}</Descriptions.Item>
              <Descriptions.Item label="进程 InstanceId">
                {detailRow.process_instance_id ?? '无关联进程'}
              </Descriptions.Item>
              <Descriptions.Item label="严重程度">
                {severityMeta(detailRow.severity).label}
              </Descriptions.Item>
              <Descriptions.Item label="采集完整性">
                {detailRow.completeness.length > 0 ? detailRow.completeness.join('、') : '无缺失标记'}
              </Descriptions.Item>
            </Descriptions>
            <Button icon={<ReloadOutlined />} onClick={() => void openRawEvent()}>
              查看原始事件详情
            </Button>
          </Space>
        )}
        {detailView === 'source' && (
          <Space direction="vertical" size={12} style={{ width: '100%' }}>
            {rawLoading && <Typography.Text type="secondary">正在读取原始事件…</Typography.Text>}
            {rawError && <Alert type="error" showIcon message="原始事件详情不可用" description={rawError} />}
            {rawEvent && (
              <>
                <Descriptions column={1} size="small" bordered>
                  <Descriptions.Item label="事件 ID">{rawEvent.event_id}</Descriptions.Item>
                  <Descriptions.Item label="事件类型">{rawEvent.event_type}</Descriptions.Item>
                  <Descriptions.Item label="事件时间">{formatTime(rawEvent.event_time)}</Descriptions.Item>
                  <Descriptions.Item label="接收时间">{formatTime(rawEvent.ingest_time)}</Descriptions.Item>
                  <Descriptions.Item label="事件来源">{rawEvent.source}</Descriptions.Item>
                  <Descriptions.Item label="载荷状态">{rawEvent.payload_status}</Descriptions.Item>
                </Descriptions>
                <div>
                  <Typography.Text type="secondary">载荷（按字段策略脱敏后返回）</Typography.Text>
                  <pre className="payload-view">
                    {rawEvent.payload ? JSON.stringify(rawEvent.payload, null, 2) : '载荷不可用或已按字段策略隐藏。'}
                  </pre>
                </div>
              </>
            )}
          </Space>
        )}
      </Drawer>
    </div>
  );
}
