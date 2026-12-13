import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  DatePicker,
  Descriptions,
  Drawer,
  Empty,
  Select,
  Space,
  Table,
  Tag,
  Typography,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { PauseCircleOutlined, PlayCircleOutlined, ReloadOutlined } from '@ant-design/icons';
import dayjs, { type Dayjs } from 'dayjs';
import { ApiError, apiGetSignal } from '../../services/http';
import type { EventDetail, EventPage, EventSummary } from '../../types/api';
import { describeError, formatTime, severityMeta } from '../../lib/format';
import { MAX_WINDOW_DAYS, buildEventQuery, eventDetailPath, validateWindow } from './query';
import { ActivitySection } from './activity/ActivityPanel';

const REFRESH_INTERVAL_MS = 15000;
const EVENT_TYPES = ['process', 'file', 'network', 'dns', 'system', 'api', 'security', 'alert', 'audit'];

function describeFailure(cause: unknown, fallback: string): string {
  if (cause instanceof ApiError) {
    return describeError(cause.status, cause.code, cause.message, cause.requestId);
  }
  return `${fallback}：请求被中断或本地服务未启动`;
}

export default function EventExplorer({ filesOnly = false }: { filesOnly?: boolean }) {
  const [range, setRange] = useState<[Dayjs, Dayjs]>([dayjs().subtract(1, 'hour'), dayjs()]);
  const [eventType, setEventType] = useState<string | undefined>(filesOnly ? 'file' : undefined);
  const [severity, setSeverity] = useState<number | undefined>();
  const [order, setOrder] = useState<'asc' | 'desc'>('desc');
  const [pageSize, setPageSize] = useState(25);
  const [page, setPage] = useState<EventPage | null>(null);
  const [cursors, setCursors] = useState<string[]>([]);
  const [pageNumber, setPageNumber] = useState(1);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [detail, setDetail] = useState<EventDetail | null>(null);
  const [detailOpen, setDetailOpen] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const listController = useRef<AbortController | null>(null);
  const detailController = useRef<AbortController | null>(null);

  const cursor = cursors[pageNumber - 1];

  const windowError = useMemo(() => validateWindow(range[0], range[1]), [range]);

  const load = useCallback(async () => {
    if (windowError) {
      setError(windowError);
      return;
    }
    listController.current?.abort();
    const controller = new AbortController();
    listController.current = controller;
    setLoading(true);
    const path = buildEventQuery({
      start: range[0],
      end: range[1],
      eventType,
      severity,
      order,
      pageSize,
      cursor,
    });
    try {
      const result = await apiGetSignal<EventPage>(path, controller.signal);
      if (controller.signal.aborted) return;
      setPage(result);
      setError(null);
    } catch (cause) {
      if (controller.signal.aborted) return;
      setError(describeFailure(cause, '事件查询失败'));
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }, [cursor, eventType, order, pageSize, range, severity, windowError]);

  useEffect(() => {
    void load();
    return () => listController.current?.abort();
  }, [load]);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = window.setInterval(() => void load(), REFRESH_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [autoRefresh, load]);

  useEffect(() => () => {
    detailController.current?.abort();
  }, []);

  const resetPaging = () => {
    setCursors([]);
    setPageNumber(1);
  };

  const openDetail = async (row: EventSummary) => {
    setDetailOpen(true);
    setDetail(null);
    setDetailError(null);
    detailController.current?.abort();
    const controller = new AbortController();
    detailController.current = controller;
    setDetailLoading(true);
    try {
      const result = await apiGetSignal<EventDetail>(eventDetailPath(row), controller.signal);
      if (controller.signal.aborted) return;
      setDetail(result);
    } catch (cause) {
      if (controller.signal.aborted) return;
      setDetailError(describeFailure(cause, '事件详情不可用'));
    } finally {
      if (!controller.signal.aborted) setDetailLoading(false);
    }
  };

  const closeDetail = () => {
    detailController.current?.abort();
    setDetailOpen(false);
    setDetail(null);
    setDetailError(null);
  };

  const columns: ColumnsType<EventSummary> = [
    {
      title: '事件时间',
      dataIndex: 'event_time',
      width: 170,
      render: (value: string) => formatTime(value),
    },
    { title: '事件类型', dataIndex: 'event_type', width: 110 },
    {
      title: '严重程度',
      dataIndex: 'severity',
      width: 100,
      render: (value: number) => {
        const meta = severityMeta(value);
        return <Tag color={meta.color}>{meta.label}</Tag>;
      },
    },
    {
      title: '来源设备',
      dataIndex: 'device_id',
      width: 130,
      render: (value: string | null) => (value ? value.slice(0, 8) : '—'),
    },
    {
      title: '进程实例',
      dataIndex: 'process_instance_id',
      width: 130,
      render: (value: string | null) => (value ? value.slice(0, 8) : '—'),
    },
    {
      title: '事件摘要',
      dataIndex: 'summary',
      ellipsis: true,
      render: (value: string | null) => value ?? <Typography.Text type="secondary">载荷无可用标识</Typography.Text>,
    },
    { title: '来源', dataIndex: 'source', width: 130 },
  ];

  const hasNext = Boolean(page?.next_cursor);

  return (
    <div className="page-shell">
      <div className="page-heading">
        <div>
          <Typography.Title level={2}>{filesOnly ? '文件活动' : '系统事件'}</Typography.Title>
          <Typography.Text type="secondary">
            {filesOnly ? '按时间查看本机已采集的文件事件。' : `查看活动记录与原始证据。最长可查询 ${MAX_WINDOW_DAYS} 天。`}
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

      {error && (
        <Alert
          type="error"
          showIcon
          message={page ? '刷新失败，列表为上一次成功查询的结果' : '事件查询失败'}
          description={error}
          closable
          onClose={() => setError(null)}
          style={{ marginBottom: 16 }}
        />
      )}

      {!filesOnly && <ActivitySection onOpenRawDetail={(row) => void openDetail(row)} />}

      <Card>
        <Space wrap className="filter-bar">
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
          {!filesOnly && (
          <Select
            allowClear
            placeholder="事件类型"
            aria-label="事件类型"
            style={{ width: 140 }}
            value={eventType}
            onChange={(value) => {
              setEventType(value);
              resetPaging();
            }}
            options={EVENT_TYPES.map((value) => ({ label: value, value }))}
          />
          )}
          <Select
            allowClear
            placeholder="严重程度"
            aria-label="严重程度"
            style={{ width: 130 }}
            value={severity}
            onChange={(value) => {
              setSeverity(value);
              resetPaging();
            }}
            options={[0, 1, 2, 3, 4].map((value) => ({ label: severityMeta(value).label, value }))}
          />
          <Select
            aria-label="排序"
            style={{ width: 140 }}
            value={order}
            onChange={(value) => {
              setOrder(value);
              resetPaging();
            }}
            options={[
              { label: '最新优先', value: 'desc' },
              { label: '最早优先', value: 'asc' },
            ]}
          />
          <Select
            aria-label="每页条数"
            style={{ width: 120 }}
            value={pageSize}
            onChange={(value) => {
              setPageSize(value);
              resetPaging();
            }}
            options={[25, 50, 100].map((value) => ({ label: `每页 ${value} 条`, value }))}
          />
        </Space>

        {page === null && !loading && !error && (
          <Empty description="当前条件下没有事件" image={Empty.PRESENTED_IMAGE_SIMPLE} />
        )}

        {(page !== null || loading) && (
          <>
            <Table<EventSummary>
              rowKey={(row) => `${row.event_id}-${row.event_time}`}
              loading={loading}
              dataSource={page?.items ?? []}
              columns={columns}
              pagination={false}
              size="middle"
              locale={{ emptyText: <Empty description="当前条件下没有事件" image={Empty.PRESENTED_IMAGE_SIMPLE} /> }}
              onRow={(record) => ({ onClick: () => void openDetail(record), style: { cursor: 'pointer' } })}
              scroll={{ x: 960 }}
            />
            <div className="pager">
              <Typography.Text type="secondary">
                第 {pageNumber} 页 · 本页 {page?.items.length ?? 0} 条 · 时间窗口{' '}
                {formatTime(page?.start)} — {formatTime(page?.end)}
              </Typography.Text>
              <Space>
                <Button disabled={pageNumber === 1 || loading} onClick={() => setPageNumber((value) => Math.max(1, value - 1))}>
                  上一页
                </Button>
                <Button
                  disabled={!hasNext || loading}
                  onClick={() => {
                    if (!page?.next_cursor) return;
                    setCursors((current) => {
                      const next = current.slice(0, pageNumber);
                      next[pageNumber] = page.next_cursor as string;
                      return next;
                    });
                    setPageNumber((value) => value + 1);
                  }}
                >
                  下一页
                </Button>
                <Button disabled={pageNumber === 1 || loading} onClick={resetPaging}>
                  回到第一页
                </Button>
              </Space>
            </div>
          </>
        )}
      </Card>

      <Drawer
        title="事件详情"
        width={620}
        open={detailOpen}
        onClose={closeDetail}
        destroyOnClose
        loading={detailLoading}
      >
        {detailError && <Alert type="error" showIcon message="详情不可用" description={detailError} />}
        {detail && (
          <Space direction="vertical" size={16} style={{ width: '100%' }}>
            <Descriptions column={1} size="small" bordered>
              <Descriptions.Item label="事件 ID">
                <Typography.Text copyable>{detail.event_id}</Typography.Text>
              </Descriptions.Item>
              <Descriptions.Item label="事件时间">{formatTime(detail.event_time)}</Descriptions.Item>
              <Descriptions.Item label="接收时间">{formatTime(detail.ingest_time)}</Descriptions.Item>
              <Descriptions.Item label="事件类型">{detail.event_type}</Descriptions.Item>
              <Descriptions.Item label="严重程度">
                <Tag color={severityMeta(detail.severity).color}>{severityMeta(detail.severity).label}</Tag>
              </Descriptions.Item>
              <Descriptions.Item label="来源设备">{detail.device_id ?? '不可用'}</Descriptions.Item>
              <Descriptions.Item label="进程实例">{detail.process_instance_id ?? '无关联进程'}</Descriptions.Item>
              <Descriptions.Item label="事件来源">{detail.source}</Descriptions.Item>
              <Descriptions.Item label="关联 ID">{detail.correlation_id ?? '—'}</Descriptions.Item>
              <Descriptions.Item label="Schema 版本">{detail.schema_version}</Descriptions.Item>
              <Descriptions.Item label="处理状态">
                <Tag color={detail.processing_status === 'persisted' ? 'green' : 'gold'}>
                  {detail.processing_status}
                </Tag>
              </Descriptions.Item>
              <Descriptions.Item label="载荷状态">{detail.payload_status}</Descriptions.Item>
              <Descriptions.Item label="事件摘要">{detail.summary ?? '载荷无可用标识'}</Descriptions.Item>
            </Descriptions>
            <div>
              <Typography.Text type="secondary">
                载荷经字段策略过滤后返回；命令行为敏感字段时不在此展示。
              </Typography.Text>
              <pre className="payload-view">
                {detail.payload ? JSON.stringify(detail.payload, null, 2) : '载荷不可用或已按字段策略隐藏。'}
              </pre>
            </div>
          </Space>
        )}
      </Drawer>
    </div>
  );
}
