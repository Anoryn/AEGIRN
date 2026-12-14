import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  DatePicker,
  Descriptions,
  Drawer,
  Empty,
  Input,
  message,
  Modal,
  Select,
  Space,
  Table,
  Tag,
  Timeline,
  Typography,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { ReloadOutlined } from '@ant-design/icons';
import dayjs, { type Dayjs } from 'dayjs';
import { ApiError, apiGetSignal } from '../../services/http';
import {
  blockProcessNetwork,
  defaultRuleName,
  terminateProcess,
  unblockProcessNetwork,
} from '../../services/response';
import type {
  ProcessDetail,
  ProcessPage,
  ProcessRuntimeStatus,
  ProcessSummary,
} from '../../types/api';
import { describeError, formatCount, formatTime, shortId } from '../../lib/format';
import RawEventView from './RawEventView';
import {
  MAX_WINDOW_DAYS,
  advanceCursor,
  buildProcessQuery,
  collectCompleteness,
  commandLineLabel,
  parentProcessName,
  parsePid,
  processActionLabel,
  processDetailPath,
  processStatusMeta,
  validateWindow,
} from './query';

const PAGE_SIZES = [25, 50, 100];
const REFRESH_INTERVAL_MS = 15000;

function describeFailure(cause: unknown, fallback: string): string {
  if (cause instanceof ApiError) {
    return describeError(cause.status, cause.code, cause.message, cause.requestId);
  }
  return `${fallback}：请求被中断或本地服务未启动`;
}

export interface ProcessesPageProps {
  /** 跳转到统一关联调查页（携带真实实例标识与当前时间窗）。 */
  onInvestigate?: (target: {
    entity: 'process';
    entityId: string;
    start?: string;
    end?: string;
  }) => void;
}

type DetailView = 'summary' | 'raw';

/** 进程实例列表 + 详情抽屉（只读）。实例唯一标识为 instance_id，PID 仅为属性且可复用。 */
export default function ProcessesPage({ onInvestigate }: ProcessesPageProps = {}) {
  const [range, setRange] = useState<[Dayjs, Dayjs]>(() => [dayjs().subtract(24, 'hour'), dayjs()]);
  const [pidInput, setPidInput] = useState('');
  const [nameInput, setNameInput] = useState('');
  const [status, setStatus] = useState<ProcessRuntimeStatus | undefined>();
  const [limit, setLimit] = useState(25);
  const [page, setPage] = useState<ProcessPage | null>(null);
  const [cursors, setCursors] = useState<string[]>([]);
  const [pageNumber, setPageNumber] = useState(1);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(false);

  // 响应处置：本会话内已添加的防火墙阻断规则（规则名集合）。
  const [blocking, setBlocking] = useState(false);
  const [blockedRules, setBlockedRules] = useState<Set<string>>(new Set());

  const [detailOpen, setDetailOpen] = useState(false);
  const [detailView, setDetailView] = useState<DetailView>('summary');
  const [detailRow, setDetailRow] = useState<ProcessSummary | null>(null);
  const [detail, setDetail] = useState<ProcessDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [rawEvent, setRawEvent] = useState<{ event_id: string; event_time: string } | null>(null);

  const listController = useRef<AbortController | null>(null);
  const listInFlight = useRef(false);
  const detailController = useRef<AbortController | null>(null);

  const cursor = cursors[pageNumber - 1];
  const windowError = useMemo(() => validateWindow(range[0], range[1]), [range]);
  const parsedPid = useMemo(() => parsePid(pidInput), [pidInput]);
  const pidInvalid = pidInput.trim() !== '' && parsedPid === null;
  const completenessFields = useMemo(() => collectCompleteness(page?.items ?? []), [page]);
  const hasNext = Boolean(page?.next_cursor);

  const resetPaging = useCallback(() => {
    setCursors([]);
    setPageNumber(1);
  }, []);

  const load = useCallback(async () => {
    if (windowError) {
      setError(`查询条件无效：${windowError}`);
      return;
    }
    if (pidInvalid) {
      setError('查询条件无效：PID 必须为 0–4294967295 的整数');
      return;
    }

    listController.current?.abort();
    const controller = new AbortController();
    listController.current = controller;
    listInFlight.current = true;
    setLoading(true);

    const path = buildProcessQuery({
      start: range[0],
      end: range[1],
      pid: parsedPid ?? undefined,
      processName: nameInput || undefined,
      status,
      limit,
      after: cursor,
    });

    try {
      const result = await apiGetSignal<ProcessPage>(path, controller.signal);
      if (controller.signal.aborted) return;
      setPage(result);
      setError(null);
    } catch (cause) {
      if (controller.signal.aborted) return;
      setError(describeFailure(cause, '进程查询失败'));
    } finally {
      // 被后续请求取代时，不要错误地把新请求标记为“不在途”。
      if (listController.current === controller) {
        listInFlight.current = false;
        if (!controller.signal.aborted) setLoading(false);
      }
    }
  }, [cursor, limit, nameInput, parsedPid, pidInvalid, range, status, windowError]);

  useEffect(() => {
    void load();
    return () => listController.current?.abort();
  }, [load]);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = window.setInterval(() => {
      if (listInFlight.current) return; // 防重叠：在途时不叠加轮询
      void load();
    }, REFRESH_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [autoRefresh, load]);

  useEffect(() => () => detailController.current?.abort(), []);

  const openDetail = useCallback(async (row: ProcessSummary) => {
    detailController.current?.abort();
    setDetailOpen(true);
    setDetailView('summary');
    setDetailRow(row);
    setDetail(null);
    setDetailError(null);
    setRawEvent(null);

    if (windowError) {
      setDetailError(`无法读取详情：${windowError}`);
      return;
    }

    const controller = new AbortController();
    detailController.current = controller;
    setDetailLoading(true);
    try {
      const result = await apiGetSignal<ProcessDetail>(
        processDetailPath(row.instance_id, range[0].toISOString(), range[1].toISOString()),
        controller.signal,
      );
      if (controller.signal.aborted) return;
      setDetail(result);
    } catch (cause) {
      if (controller.signal.aborted) return;
      setDetailError(describeFailure(cause, '进程详情不可用'));
    } finally {
      if (!controller.signal.aborted) setDetailLoading(false);
    }
  }, [range, windowError]);

  const closeDetail = () => {
    detailController.current?.abort();
    setDetailOpen(false);
    setDetailView('summary');
    setDetailRow(null);
    setDetail(null);
    setDetailError(null);
    setRawEvent(null);
  };

  // 响应处置：确认后调用防火墙阻断/解除接口。规则名由镜像路径派生。
  const [killing, setKilling] = useState(false);

  /** 高危确认后强制终止进程（PID 复用窗口极小但存在，确认框中明示）。 */
  const confirmTerminateProcess = useCallback(
    (row: ProcessSummary) => {
      Modal.confirm({
        title: '确认要强制终止该进程吗？',
        content: (
          <Space direction="vertical" size={4}>
            <Typography.Text code>
              {row.image_path ?? row.process_name} (PID {row.pid})
            </Typography.Text>
            <Typography.Text type="secondary">
              这可能导致未保存的数据丢失。强制终止不可恢复；PID 存在被复用的极小可能，终止前请确认仍指向同一进程实例。
            </Typography.Text>
          </Space>
        ),
        okText: '强制终止',
        okButtonProps: { danger: true },
        cancelText: '取消',
        onOk: async () => {
          setKilling(true);
          try {
            await terminateProcess(row.pid);
            message.success('进程已终止');
            void load();
          } catch (cause) {
            const text =
              cause instanceof ApiError
                ? describeFailure(cause, '终止进程失败')
                : '终止进程失败：请求被中断或本地服务未启动';
            message.error(text);
            throw cause;
          } finally {
            setKilling(false);
          }
        },
      });
    },
    [load],
  );

  const confirmBlockNetwork = useCallback((row: ProcessSummary) => {
    const path = row.image_path;
    if (!path) return;
    const ruleName = defaultRuleName(path);
    Modal.confirm({
      title: '确认阻断该进程的网络访问？',
      content: (
        <Space direction="vertical" size={4}>
          <Typography.Text code>{path}</Typography.Text>
          <Typography.Text type="secondary">
            将添加 Windows 防火墙出站 Block 规则（{ruleName}），该进程将无法发起任何出站连接。
          </Typography.Text>
        </Space>
      ),
      okText: '确认阻断',
      okButtonProps: { danger: true },
      cancelText: '取消',
      onOk: async () => {
        setBlocking(true);
        try {
          await blockProcessNetwork(path, ruleName);
          setBlockedRules((current) => new Set(current).add(ruleName));
          message.success('已阻断该进程网络');
        } catch (cause) {
          const detail =
            cause instanceof ApiError
              ? describeFailure(cause, '阻断失败')
              : '阻断失败：请求被中断或本地服务未启动';
          message.error(detail);
          throw cause; // 保持确认框错误状态，便于用户重试
        } finally {
          setBlocking(false);
        }
      },
    });
  }, []);

  const confirmUnblockNetwork = useCallback((row: ProcessSummary) => {
    const path = row.image_path;
    if (!path) return;
    const ruleName = defaultRuleName(path);
    Modal.confirm({
      title: '确认解除该进程的网络阻断？',
      content: (
        <Space direction="vertical" size={4}>
          <Typography.Text code>{path}</Typography.Text>
          <Typography.Text type="secondary">将移除防火墙规则 {ruleName}，恢复该进程的出站网络访问。</Typography.Text>
        </Space>
      ),
      okText: '确认解除',
      cancelText: '取消',
      onOk: async () => {
        setBlocking(true);
        try {
          await unblockProcessNetwork(ruleName);
          setBlockedRules((current) => {
            const next = new Set(current);
            next.delete(ruleName);
            return next;
          });
          message.success('已解除该进程网络阻断');
        } catch (cause) {
          const detail =
            cause instanceof ApiError
              ? describeFailure(cause, '解除阻断失败')
              : '解除阻断失败：请求被中断或本地服务未启动';
          message.error(detail);
          throw cause;
        } finally {
          setBlocking(false);
        }
      },
    });
  }, []);

  const columns = useMemo<ColumnsType<ProcessSummary>>(() => [
    {
      title: 'PID',
      dataIndex: 'pid',
      width: 90,
      render: (value: number) => <Typography.Text code>{value}</Typography.Text>,
    },
    {
      title: '进程名称',
      dataIndex: 'process_name',
      width: 180,
      ellipsis: true,
    },
    {
      title: '进程实例 InstanceId',
      dataIndex: 'instance_id',
      width: 140,
      render: (value: string) => (
        <Typography.Text code copyable title={value}>
          {shortId(value)}
        </Typography.Text>
      ),
    },
    {
      title: '父进程 PID',
      dataIndex: 'parent_pid',
      width: 110,
      render: (value: number | null) => (value == null ? '—' : value),
    },
    {
      title: '父进程名称',
      key: 'parent_name',
      width: 110,
      render: (_value: unknown, row: ProcessSummary) => {
        const name = parentProcessName(row);
        return name ? (
          name
        ) : (
          <Typography.Text type="secondary">不可用</Typography.Text>
        );
      },
    },
    {
      title: '创建时间',
      dataIndex: 'create_time',
      width: 170,
      render: (value: string | null) => formatTime(value),
    },
    {
      title: '退出时间',
      dataIndex: 'exit_time',
      width: 170,
      render: (value: string | null) => formatTime(value),
    },
    {
      title: '运行状态',
      dataIndex: 'status',
      width: 100,
      render: (value: ProcessRuntimeStatus) => {
        const meta = processStatusMeta(value);
        return <Tag color={meta.color}>{meta.label}</Tag>;
      },
    },
    {
      title: '最近事件时间',
      dataIndex: 'last_event_time',
      width: 170,
      render: (value: string) => formatTime(value),
    },
    {
      title: '相关事件数量',
      dataIndex: 'event_count',
      width: 120,
      render: (value: number) => formatCount(value),
    },
    {
      title: '命令行',
      key: 'command_line',
      width: 110,
      render: (_value: unknown, row: ProcessSummary) => (
        <Typography.Text type={commandLineLabel(row) === '命令行不可用' ? 'secondary' : undefined}>
          {commandLineLabel(row)}
        </Typography.Text>
      ),
    },
    {
      title: '操作',
      key: 'action',
      width: 210,
      render: (_value: unknown, row: ProcessSummary) => {
        const ruleName = row.image_path ? defaultRuleName(row.image_path) : null;
        const blocked = ruleName !== null && blockedRules.has(ruleName);
        return (
          <Space size={0} onClick={(event) => event.stopPropagation()}>
            <Button
              type="link"
              size="small"
              onClick={(event) => {
                event.stopPropagation();
                void openDetail(row);
              }}
            >
              详情
            </Button>
            {ruleName ? (
              blocked ? (
                <Button
                  type="link"
                  size="small"
                  danger
                  loading={blocking}
                  onClick={(event) => {
                    event.stopPropagation();
                    confirmUnblockNetwork(row);
                  }}
                >
                  解除阻断
                </Button>
              ) : (
                <Button
                  type="link"
                  size="small"
                  danger
                  loading={blocking}
                  onClick={(event) => {
                    event.stopPropagation();
                    confirmBlockNetwork(row);
                  }}
                >
                  阻断网络
                </Button>
              )
            ) : (
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                路径不可用
              </Typography.Text>
            )}
            {row.status === 'running' && (
              <Button
                type="link"
                size="small"
                danger
                loading={killing}
                onClick={(event) => {
                  event.stopPropagation();
                  confirmTerminateProcess(row);
                }}
              >
                ❌ 终止进程
              </Button>
            )}
          </Space>
        );
      },
    },
  ], [openDetail, confirmBlockNetwork, confirmUnblockNetwork, confirmTerminateProcess, blocking, killing, blockedRules]);

  const rowProps = useCallback(
    (record: ProcessSummary) => ({ onClick: () => void openDetail(record), style: { cursor: 'pointer' } }),
    [openDetail],
  );

  return (
    <div className="page-shell">
      <div className="page-heading">
        <div>
          <Typography.Title level={2}>进程监控</Typography.Title>
          <Typography.Text type="secondary">
            按 instance_id 聚合进程实例（最长 {MAX_WINDOW_DAYS} 天窗口）· PID 仅为属性，复用不合并 · 只读展示，不获取命令行明文
          </Typography.Text>
        </div>
        <Space>
          <Button onClick={() => setAutoRefresh((value) => !value)}>
            {autoRefresh ? '关闭自动刷新' : '开启自动刷新'}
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
          message={page ? '刷新失败，列表为上一次成功查询的结果' : '进程查询失败'}
          description={error}
          action={
            <Button size="small" onClick={() => void load()}>
              重试
            </Button>
          }
          closable
          onClose={() => setError(null)}
          style={{ marginBottom: 16 }}
        />
      )}

      {completenessFields.length > 0 && (
        <Alert
          type="warning"
          showIcon
          message="部分实例字段采集不完整（Partial）"
          description={`completeness 标注缺失字段：${completenessFields.join('、')}。命令行不可得时明确显示“命令行不可用”，接口不返回明文，界面也不尝试非授权获取。`}
          style={{ marginBottom: 16 }}
        />
      )}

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
          <Input
            allowClear
            placeholder="PID（u32 精确匹配）"
            aria-label="PID 搜索"
            style={{ width: 200 }}
            value={pidInput}
            onChange={(event) => {
              setPidInput(event.target.value);
              resetPaging();
            }}
          />
          <Input
            allowClear
            placeholder="进程名称（不区分大小写子串）"
            aria-label="进程名称搜索"
            style={{ width: 240 }}
            value={nameInput}
            onChange={(event) => {
              setNameInput(event.target.value);
              resetPaging();
            }}
          />
          <Select
            allowClear
            placeholder="运行状态"
            aria-label="运行状态"
            style={{ width: 130 }}
            value={status}
            onChange={(value) => {
              setStatus(value);
              resetPaging();
            }}
            options={[
              { label: '运行中', value: 'running' },
              { label: '已退出', value: 'exited' },
            ]}
          />
          <Select
            aria-label="每页条数"
            style={{ width: 120 }}
            value={limit}
            onChange={(value) => {
              setLimit(value);
              resetPaging();
            }}
            options={PAGE_SIZES.map((value) => ({ label: `每页 ${value} 条`, value }))}
          />
        </Space>

        {page === null && loading && (
          <Typography.Text type="secondary" data-testid="process-initial-loading">
            正在加载进程列表…
          </Typography.Text>
        )}

        {page === null && !loading && !error && (
          <Empty description="当前条件下没有进程实例" image={Empty.PRESENTED_IMAGE_SIMPLE} />
        )}

        {(page !== null || loading) && (
          <>
            <Table<ProcessSummary>
              rowKey={(row) => row.instance_id}
              loading={loading}
              dataSource={page?.items ?? []}
              columns={columns}
              pagination={false}
              size="middle"
              locale={{
                emptyText: <Empty description="当前条件下没有进程实例" image={Empty.PRESENTED_IMAGE_SIMPLE} />,
              }}
              onRow={rowProps}
              scroll={{ x: 1810 }}
            />
            <div className="pager">
              <Typography.Text type="secondary">
                第 {pageNumber} 页 · 本页 {page?.items.length ?? 0} 条 · 时间窗口{' '}
                {formatTime(page?.start)} — {formatTime(page?.end)}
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
                    setCursors((current) => advanceCursor(current, pageNumber, next));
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
        title={
          <Space size={8}>
            <span>进程实例详情</span>
            {detailRow && (
              <Typography.Text type="secondary" code>
                {shortId(detailRow.instance_id)}
              </Typography.Text>
            )}
          </Space>
        }
        width={720}
        open={detailOpen}
        onClose={closeDetail}
        destroyOnClose
        extra={
          onInvestigate && detailRow ? (
            <Button
              size="small"
              onClick={() =>
                onInvestigate({
                  entity: 'process',
                  entityId: detailRow.instance_id,
                  start: range[0].toISOString(),
                  end: range[1].toISOString(),
                })
              }
            >
              关联分析
            </Button>
          ) : null
        }
      >
        {detailOpen && detailView === 'raw' && rawEvent ? (
          <RawEventView
            eventId={rawEvent.event_id}
            eventTime={rawEvent.event_time}
            onBack={() => setDetailView('summary')}
          />
        ) : detailOpen && detailRow ? (
          <Space direction="vertical" size={14} style={{ width: '100%' }} data-testid="process-detail">
            <Descriptions size="small" column={1} bordered>
              <Descriptions.Item label="InstanceId">
                <Typography.Text code copyable>
                  {detailRow.instance_id}
                </Typography.Text>
              </Descriptions.Item>
              <Descriptions.Item label="PID">
                <Typography.Text code>{detailRow.pid}</Typography.Text>
              </Descriptions.Item>
              <Descriptions.Item label="进程名称">{detailRow.process_name}</Descriptions.Item>
              <Descriptions.Item label="镜像路径">{detailRow.image_path ?? '—'}</Descriptions.Item>
              <Descriptions.Item label="父进程 PID">
                {detailRow.parent_pid == null ? '—' : detailRow.parent_pid}
              </Descriptions.Item>
              <Descriptions.Item label="父进程名称">
                {parentProcessName(detailRow) ?? (
                  <Typography.Text type="secondary">不可用（接口未返回）</Typography.Text>
                )}
              </Descriptions.Item>
              <Descriptions.Item label="创建时间">{formatTime(detailRow.create_time)}</Descriptions.Item>
              <Descriptions.Item label="退出时间">{formatTime(detailRow.exit_time)}</Descriptions.Item>
              <Descriptions.Item label="运行状态">
                <Tag color={processStatusMeta(detailRow.status).color}>
                  {processStatusMeta(detailRow.status).label}
                </Tag>
              </Descriptions.Item>
              <Descriptions.Item label="最近事件时间">{formatTime(detailRow.last_event_time)}</Descriptions.Item>
              <Descriptions.Item label="相关事件数量">{formatCount(detailRow.event_count)}</Descriptions.Item>
              <Descriptions.Item label="命令行">
                <Typography.Text type="secondary">{commandLineLabel(detailRow)}</Typography.Text>
              </Descriptions.Item>
            </Descriptions>

            {detailError && <Alert type="error" showIcon message="详情不可用" description={detailError} />}
            {detailLoading && (
              <Typography.Text type="secondary" data-testid="process-detail-loading">
                正在读取进程详情…
              </Typography.Text>
            )}

            {detail && !detailLoading && (
              <>
                <div>
                  <Typography.Text strong>创建 / 退出事件时间线</Typography.Text>
                  {detail.timeline.length > 0 ? (
                    <Timeline
                      style={{ marginTop: 12 }}
                      items={detail.timeline.map((entry) => ({
                        color: entry.action === 'start' ? 'green' : entry.action === 'exit' ? 'red' : 'blue',
                        children: (
                          <Space direction="vertical" size={2}>
                            <Space wrap size={8}>
                              <Tag>{processActionLabel(entry.action)}</Tag>
                              <Typography.Text>{formatTime(entry.event_time)}</Typography.Text>
                              <Typography.Text type="secondary">来源 {entry.source}</Typography.Text>
                            </Space>
                            <Button
                              type="link"
                              size="small"
                              onClick={() => {
                                setRawEvent({ event_id: entry.event_id, event_time: entry.event_time });
                                setDetailView('raw');
                              }}
                            >
                              查看原始事件
                            </Button>
                          </Space>
                        ),
                      }))}
                    />
                  ) : (
                    <Empty
                      description="该实例暂无事件时间线"
                      image={Empty.PRESENTED_IMAGE_SIMPLE}
                      style={{ marginTop: 12 }}
                    />
                  )}
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                    时间线仅来自该实例的原始进程事件，不做跨进程关联；点击条目可查看真实原始事件详情。
                  </Typography.Text>
                </div>
              </>
            )}

            {!detail && !detailLoading && !detailError && (
              <Alert
                type="warning"
                showIcon
                message="详情未加载"
                description="尚未取得 /api/v1/processes/{instance_id}?start=&end= 的响应；时间线不做展示。"
              />
            )}
          </Space>
        ) : null}
      </Drawer>
    </div>
  );
}
