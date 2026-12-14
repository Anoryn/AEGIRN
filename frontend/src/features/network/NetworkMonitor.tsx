import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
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
import { ApiError, apiGetSignal } from '../../services/http';
import type {
  EventDetail,
  NamedCount,
  NetworkEventPage,
  NetworkEventRow,
  NetworkStatsResponse,
} from '../../types/api';
import {
  describeError,
  formatCount,
  formatTime,
  severityMeta,
  shortId,
} from '../../lib/format';
import TrendChart from '../../components/TrendChart';
import {
  MAX_WINDOW_DAYS,
  NETWORK_PROTOCOLS,
  buildNetworkEventQuery,
  buildNetworkStatsQuery,
  endpoint,
  parsePort,
  portInputError,
  protocolMeta,
  rawEventDetailPath,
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

/** 具名计数列表：只渲染后端返回的项，空列表显示文字说明，不补 0。 */
function NamedCountList({
  title,
  items,
  emptyText,
}: {
  title: string;
  items: NamedCount[];
  emptyText: string;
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
              <Tag style={{ marginInlineEnd: 0 }}>{formatCount(item.count)}</Tag>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

export interface NetworkMonitorProps {
  /** 跳转到统一关联调查页（携带真实实体标识）。 */
  onInvestigate?: (target: { entity: 'ip'; entityId: string; start?: string; end?: string }) => void;
  /** 由其他页面跳转带入的 IP 定位条件（仅作为初始筛选值，不覆盖用户后续输入）。 */
  initialIp?: { value: string; direction: 'source' | 'target' };
}

export default function NetworkMonitor({ onInvestigate, initialIp }: NetworkMonitorProps = {}) {
  // 默认最近 1 小时：网络事件量大，24h 的 JSON 聚合在真实库上可达数秒；
  // 实时监控默认短窗口可即时呈现，用户可手动扩展到 ≤7 天（契约上限）。
  const [range, setRange] = useState<[Dayjs, Dayjs]>([dayjs().subtract(1, 'hour'), dayjs()]);
  const [protocol, setProtocol] = useState<string | undefined>();
  const [remoteAddress, setRemoteAddress] = useState(
    initialIp?.direction === 'target' ? initialIp.value : '',
  );
  const [localAddress, setLocalAddress] = useState(
    initialIp?.direction === 'source' ? initialIp.value : '',
  );
  const [remotePort, setRemotePort] = useState('');
  const [pageSize, setPageSize] = useState(25);

  const [page, setPage] = useState<NetworkEventPage | null>(null);
  const [cursors, setCursors] = useState<string[]>([]);
  const [pageNumber, setPageNumber] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(true);

  const [stats, setStats] = useState<NetworkStatsResponse | null>(null);
  const [statsLoading, setStatsLoading] = useState(true);
  const [statsError, setStatsError] = useState<string | null>(null);

  const [detailOpen, setDetailOpen] = useState(false);
  const [detailView, setDetailView] = useState<'network' | 'source'>('network');
  const [detailRow, setDetailRow] = useState<NetworkEventRow | null>(null);
  const [rawEvent, setRawEvent] = useState<EventDetail | null>(null);
  const [rawLoading, setRawLoading] = useState(false);
  const [rawError, setRawError] = useState<string | null>(null);

  // 列表 / 统计 / 详情各自独立 controller，页面卸载时全部 abort。
  const listController = useRef<AbortController | null>(null);
  const statsController = useRef<AbortController | null>(null);
  const rawController = useRef<AbortController | null>(null);
  // 自动刷新 in-flight 守卫：上一轮未完成则跳过本轮，避免重叠请求。
  const listInFlight = useRef(false);
  const statsInFlight = useRef(false);

  const cursor = cursors[pageNumber - 1];
  const windowError = useMemo(() => validateWindow(range[0], range[1]), [range]);
  const portError = useMemo(() => portInputError(remotePort), [remotePort]);
  const filterError = windowError ?? portError;

  const resetPaging = useCallback(() => {
    setCursors([]);
    setPageNumber(1);
  }, []);

  const load = useCallback(async () => {
    if (filterError) {
      setError(filterError);
      return;
    }
    listController.current?.abort();
    const controller = new AbortController();
    listController.current = controller;
    listInFlight.current = true;
    setLoading(true);
    try {
      const result = await apiGetSignal<NetworkEventPage>(
        buildNetworkEventQuery({
          start: range[0].toISOString(),
          end: range[1].toISOString(),
          protocol,
          localAddress: localAddress.trim() || undefined,
          remoteAddress: remoteAddress.trim() || undefined,
          remotePort: parsePort(remotePort),
          limit: pageSize,
          after: cursor,
        }),
        controller.signal,
      );
      if (controller.signal.aborted) return;
      setPage(result);
      setError(null);
    } catch (cause) {
      if (controller.signal.aborted) return;
      setError(describeFailure(cause, '网络事件查询失败'));
    } finally {
      if (listController.current === controller) listInFlight.current = false;
      if (!controller.signal.aborted) setLoading(false);
    }
  }, [cursor, filterError, localAddress, pageSize, protocol, range, remoteAddress, remotePort]);

  const loadStats = useCallback(async () => {
    if (windowError) {
      setStatsError(windowError);
      return;
    }
    statsController.current?.abort();
    const controller = new AbortController();
    statsController.current = controller;
    statsInFlight.current = true;
    setStatsLoading(true);
    try {
      const result = await apiGetSignal<NetworkStatsResponse>(
        buildNetworkStatsQuery({ from: range[0].toISOString(), to: range[1].toISOString() }),
        controller.signal,
      );
      if (controller.signal.aborted) return;
      setStats(result);
      setStatsError(null);
    } catch (cause) {
      if (controller.signal.aborted) return;
      setStatsError(describeFailure(cause, '网络统计查询失败'));
    } finally {
      if (statsController.current === controller) statsInFlight.current = false;
      if (!controller.signal.aborted) setStatsLoading(false);
    }
  }, [range, windowError]);

  useEffect(() => {
    void load();
    return () => listController.current?.abort();
  }, [load]);

  useEffect(() => {
    void loadStats();
    return () => statsController.current?.abort();
  }, [loadStats]);

  useEffect(() => {
    if (!autoRefresh) return;
    const listTimer = window.setInterval(() => {
      if (listInFlight.current) return;
      void load();
    }, REFRESH_INTERVAL_MS);
    const statsTimer = window.setInterval(() => {
      if (statsInFlight.current) return;
      void loadStats();
    }, REFRESH_INTERVAL_MS);
    return () => {
      window.clearInterval(listTimer);
      window.clearInterval(statsTimer);
    };
  }, [autoRefresh, load, loadStats]);

  useEffect(() => () => rawController.current?.abort(), []);

  const openDetail = (row: NetworkEventRow) => {
    rawController.current?.abort();
    setDetailOpen(true);
    setDetailView('network');
    setDetailRow(row);
    setRawEvent(null);
    setRawError(null);
    setRawLoading(false);
  };

  const openRawEvent = async () => {
    if (!detailRow) return;
    if (!detailRow.event_time) {
      setDetailView('source');
      setRawError('列表响应缺少 event_time，无法按复合主键读取原始事件');
      return;
    }
    rawController.current?.abort();
    const controller = new AbortController();
    rawController.current = controller;
    setDetailView('source');
    setRawEvent(null);
    setRawError(null);
    setRawLoading(true);
    try {
      const result = await apiGetSignal<EventDetail>(
        rawEventDetailPath(detailRow.event_id, detailRow.event_time),
        controller.signal,
      );
      if (controller.signal.aborted) return;
      setRawEvent(result);
    } catch (cause) {
      if (controller.signal.aborted) return;
      setRawError(describeFailure(cause, '原始事件详情不可用'));
    } finally {
      if (!controller.signal.aborted) setRawLoading(false);
    }
  };

  const closeDetail = () => {
    rawController.current?.abort();
    setDetailOpen(false);
    setDetailView('network');
    setDetailRow(null);
    setRawEvent(null);
    setRawError(null);
  };

  const columns: ColumnsType<NetworkEventRow> = [
    {
      title: '事件时间',
      dataIndex: 'event_time',
      width: 160,
      render: (value: string) => formatTime(value),
    },
    {
      title: '本地地址:端口',
      key: 'local',
      width: 180,
      render: (_value: unknown, row) => endpoint(row.local_addr, row.local_port),
    },
    {
      title: '远程地址:端口',
      key: 'remote',
      width: 180,
      render: (_value: unknown, row) => endpoint(row.remote_addr, row.remote_port),
    },
    {
      title: '协议',
      dataIndex: 'protocol',
      width: 90,
      render: (value: string) => {
        const meta = protocolMeta(value);
        return <Tag color={meta.color}>{meta.label}</Tag>;
      },
    },
    {
      title: '连接状态',
      dataIndex: 'state',
      width: 110,
      render: (value: string) => value || <Typography.Text type="secondary">—</Typography.Text>,
    },
    {
      title: '进程 PID',
      dataIndex: 'pid',
      width: 90,
      render: (value: number | null) => (value == null ? '—' : value),
    },
    {
      title: 'InstanceId',
      dataIndex: 'process_instance_id',
      width: 130,
      render: (value: string | null) => (value ? <Typography.Text code>{shortId(value)}</Typography.Text> : '—'),
    },
    {
      title: '严重程度',
      dataIndex: 'severity',
      width: 90,
      render: (value: number) => {
        const meta = severityMeta(value);
        return <Tag color={meta.color}>{meta.label}</Tag>;
      },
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
            disabled={!onInvestigate || !row.remote_addr}
            title={row.remote_addr ? '以该远端 IP 为中心进行关联分析' : '该事件没有远端地址'}
            onClick={() =>
              onInvestigate?.({
                entity: 'ip',
                entityId: row.remote_addr,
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
          <Typography.Title level={2}>网络监控</Typography.Title>
          <Typography.Text type="secondary">
            数据来源 /api/v1/network/events 与 /api/v1/network/stats · 时间窗最长 {MAX_WINDOW_DAYS} 天 · keyset 游标分页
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
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
        message="V1 采集能力边界"
        description="本页仅展示真实采集的网络事件元数据（本地/远程地址与端口、协议、状态、PID 与事件时间）。不提供流量字节数、上传/下载速度、地理位置推断或 TLS 内容识别；IP 只是采集到的地址，不代表设备身份或攻击者身份。UDP 按数据报事件计数，不解释为完整连接生命周期。"
      />

      {filterError && (
        <Alert
          type="error"
          showIcon
          style={{ marginBottom: 16 }}
          message="查询条件无效"
          description={filterError}
        />
      )}

      <Card
        title="网络活动概览"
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
            message="网络统计加载失败（未以空数据代替）"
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
                <Statistic title="网络事件总量" value={stats.total} />
                <Typography.Text type="secondary">
                  时间窗 {formatTime(stats.start)} — {formatTime(stats.end)}
                </Typography.Text>
              </Col>
              <Col xs={24} sm={12} md={6}>
                <NamedCountList title="协议分布" items={stats.by_protocol} emptyText="无协议分布数据" />
              </Col>
              <Col xs={24} sm={12} md={6}>
                <NamedCountList title="远程 IP 排名" items={stats.top_remote_ips} emptyText="无远程 IP 数据" />
              </Col>
              <Col xs={24} sm={12} md={6}>
                <NamedCountList title="远程端口排名" items={stats.top_remote_ports} emptyText="无端口数据" />
              </Col>
            </Row>
            <div style={{ marginTop: 16 }}>
              <Typography.Text type="secondary">网络活动趋势</Typography.Text>
              <TrendChart
                categories={trend.categories}
                series={[{ name: '网络事件', data: trend.values, color: '#4c8bf5' }]}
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
          message={page ? '刷新失败，列表为上一次成功查询的结果（部分数据可用）' : '网络事件查询失败'}
          description={error}
          closable
          onClose={() => setError(null)}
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
            placeholder="远程 IP 搜索"
            aria-label="远程 IP 搜索"
            style={{ width: 170 }}
            value={remoteAddress}
            onChange={(event) => {
              setRemoteAddress(event.target.value);
              resetPaging();
            }}
          />
          <Input
            allowClear
            placeholder="本地 IP 搜索"
            aria-label="本地 IP 搜索"
            style={{ width: 170 }}
            value={localAddress}
            onChange={(event) => {
              setLocalAddress(event.target.value);
              resetPaging();
            }}
          />
          <Input
            allowClear
            placeholder="远程端口"
            aria-label="远程端口"
            style={{ width: 120 }}
            value={remotePort}
            onChange={(event) => {
              setRemotePort(event.target.value);
              resetPaging();
            }}
          />
          <Select
            allowClear
            placeholder="协议筛选"
            aria-label="协议筛选"
            style={{ width: 130 }}
            value={protocol}
            onChange={(value) => {
              setProtocol(value);
              resetPaging();
            }}
            options={NETWORK_PROTOCOLS}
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

        {page === null && !loading && !error && !filterError && (
          <Empty description="当前条件下没有网络事件" image={Empty.PRESENTED_IMAGE_SIMPLE} />
        )}

        {(page !== null || loading) && (
          <>
            <Table<NetworkEventRow>
              rowKey={(row) => `${row.event_id}-${row.event_time}`}
              loading={loading}
              dataSource={page?.items ?? []}
              columns={columns}
              pagination={false}
              size="middle"
              locale={{ emptyText: <Empty description="当前条件下没有网络事件（真实空数据）" image={Empty.PRESENTED_IMAGE_SIMPLE} /> }}
              scroll={{ x: 1200 }}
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
                  setDetailView('network');
                  rawController.current?.abort();
                }}
              >
                返回
              </Button>
            )}
            <span>{detailView === 'source' ? '原始事件详情' : '网络事件详情'}</span>
          </Space>
        }
        width={620}
        open={detailOpen}
        onClose={closeDetail}
        destroyOnClose
      >
        {detailRow && detailView === 'network' && (
          <Space direction="vertical" size={16} style={{ width: '100%' }}>
            <Descriptions column={1} size="small" bordered>
              <Descriptions.Item label="事件 ID">
                <Typography.Text copyable>{detailRow.event_id}</Typography.Text>
              </Descriptions.Item>
              <Descriptions.Item label="事件时间">{formatTime(detailRow.event_time)}</Descriptions.Item>
              <Descriptions.Item label="本地地址:端口">
                {endpoint(detailRow.local_addr, detailRow.local_port)}
              </Descriptions.Item>
              <Descriptions.Item label="远程地址:端口">
                {endpoint(detailRow.remote_addr, detailRow.remote_port)}
              </Descriptions.Item>
              <Descriptions.Item label="协议">{protocolMeta(detailRow.protocol).label}</Descriptions.Item>
              <Descriptions.Item label="方向">{detailRow.direction || '—'}</Descriptions.Item>
              <Descriptions.Item label="连接状态">{detailRow.state || '—'}</Descriptions.Item>
              <Descriptions.Item label="进程 PID">
                {detailRow.pid == null ? '—' : detailRow.pid}
              </Descriptions.Item>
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
            <Alert
              type="info"
              showIcon
              message="以上字段均来自真实采集的元数据；V1 不提供流量统计与内容识别。"
            />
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
