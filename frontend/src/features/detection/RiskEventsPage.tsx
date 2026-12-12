import { useCallback, useEffect, useRef, useState } from 'react';
import type { CSSProperties } from 'react';
import {
  Alert,
  Button,
  Card,
  DatePicker,
  Descriptions,
  Drawer,
  Empty,
  Input,
  Select,
  Space,
  Table,
  Tag,
  Typography,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { ReloadOutlined } from '@ant-design/icons';
import type { Dayjs } from 'dayjs';
import { ApiError, apiGetSignal } from '../../services/http';
import type {
  DetectionRule,
  RiskEventEvidence,
  RiskEventPage,
  RiskEventSummary,
  RiskLevel,
} from '../../types/api';
import { describeError, formatTime } from '../../lib/format';
import {
  DETECTION_RULES_PATH,
  RISK_LEVELS,
  RISK_LEVEL_META,
  buildRiskEventQuery,
  evidencePath,
  normalizeEvidence,
  normalizeRules,
} from './query';

const PAGE_SIZES = [25, 50, 100];

function describeFailure(cause: unknown, fallback: string): string {
  if (cause instanceof ApiError) {
    return describeError(cause.status, cause.code, cause.message, cause.requestId);
  }
  return `${fallback}：请求被中断或本地服务未启动`;
}

const jsonBoxStyle: CSSProperties = {
  background: '#1f1f1f',
  border: '1px solid #303030',
  borderRadius: 6,
  padding: 12,
  marginTop: 8,
  maxHeight: 260,
  overflow: 'auto',
};

/** 结构化 JSON 展示；接口未返回该对象时展示未实现标记，不渲染猜测数据。 */
function ContextBlock({
  title,
  value,
  missingLabel,
}: {
  title?: string;
  value: Record<string, unknown> | null;
  missingLabel: string;
}) {
  return (
    <div style={{ marginBottom: 12 }}>
      {title && <Typography.Text strong>{title}</Typography.Text>}
      {value && Object.keys(value).length > 0 ? (
        <pre className="payload-view" style={jsonBoxStyle}>
          {JSON.stringify(value, null, 2)}
        </pre>
      ) : (
        <Alert
          type="warning"
          showIcon
          message={missingLabel}
          description="接口未返回该字段；界面不展示推测数据。"
          style={{ marginTop: 8 }}
        />
      )}
    </div>
  );
}

export default function RiskEventsPage() {
  const [level, setLevel] = useState<RiskLevel | undefined>();
  const [ruleFilter, setRuleFilter] = useState('');
  const [ipFilter, setIpFilter] = useState('');
  const [domainFilter, setDomainFilter] = useState('');
  const [range, setRange] = useState<[Dayjs, Dayjs] | null>(null);
  const [pageSize, setPageSize] = useState(25);
  const [page, setPage] = useState<RiskEventPage | null>(null);
  const [cursors, setCursors] = useState<string[]>([]);
  const [pageNumber, setPageNumber] = useState(1);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [rules, setRules] = useState<DetectionRule[]>([]);
  const [rulesLoading, setRulesLoading] = useState(true);
  const [rulesError, setRulesError] = useState<string | null>(null);

  const [detailOpen, setDetailOpen] = useState(false);
  const [detail, setDetail] = useState<RiskEventEvidence | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const listController = useRef<AbortController | null>(null);
  const rulesController = useRef<AbortController | null>(null);
  const detailController = useRef<AbortController | null>(null);

  const cursor = cursors[pageNumber - 1];

  const resetPaging = useCallback(() => {
    setCursors([]);
    setPageNumber(1);
  }, []);

  const load = useCallback(async () => {
    listController.current?.abort();
    const controller = new AbortController();
    listController.current = controller;
    setLoading(true);
    const path = buildRiskEventQuery({
      level,
      ruleId: ruleFilter || undefined,
      ip: ipFilter || undefined,
      domain: domainFilter || undefined,
      from: range?.[0].toISOString(),
      to: range?.[1].toISOString(),
      limit: pageSize,
      after: cursor,
    });
    try {
      const result = await apiGetSignal<RiskEventPage>(path, controller.signal);
      if (controller.signal.aborted) return;
      setPage(result);
      setError(null);
    } catch (cause) {
      if (controller.signal.aborted) return;
      setError(describeFailure(cause, '风险事件查询失败'));
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }, [cursor, domainFilter, ipFilter, level, pageSize, range, ruleFilter]);

  const loadRules = useCallback(async () => {
    rulesController.current?.abort();
    const controller = new AbortController();
    rulesController.current = controller;
    setRulesLoading(true);
    try {
      const body = await apiGetSignal<unknown>(DETECTION_RULES_PATH, controller.signal);
      if (controller.signal.aborted) return;
      setRules(normalizeRules(body));
      setRulesError(null);
    } catch (cause) {
      if (controller.signal.aborted) return;
      setRulesError(describeFailure(cause, '规则信息未加载'));
    } finally {
      if (!controller.signal.aborted) setRulesLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    return () => listController.current?.abort();
  }, [load]);

  useEffect(() => {
    void loadRules();
    return () => rulesController.current?.abort();
  }, [loadRules]);

  useEffect(() => () => detailController.current?.abort(), []);

  const openDetail = async (row: RiskEventSummary) => {
    setDetailOpen(true);
    setDetail(null);
    setDetailError(null);
    detailController.current?.abort();
    const controller = new AbortController();
    detailController.current = controller;
    setDetailLoading(true);
    try {
      const body = await apiGetSignal<unknown>(evidencePath(row.event_id), controller.signal);
      if (controller.signal.aborted) return;
      const normalized = normalizeEvidence(body);
      setDetail({
        event_id: row.event_id,
        evidence: normalized.evidence,
        source_event_ids: normalized.sourceEventIds,
        process_context: normalized.processContext,
        network_context: normalized.networkContext,
      });
    } catch (cause) {
      if (controller.signal.aborted) return;
      setDetailError(describeFailure(cause, '证据详情不可用'));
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

  const columns: ColumnsType<RiskEventSummary> = [
    {
      title: '事件 ID',
      dataIndex: 'event_id',
      width: 130,
      render: (value: string) => <Typography.Text code copyable>{value.slice(0, 8)}</Typography.Text>,
    },
    {
      title: '命中规则',
      dataIndex: 'rule_id',
      width: 180,
      ellipsis: true,
      render: (value: string, row) => (
        <Space size={4}>
          <span>{value}</span>
          <Typography.Text type="secondary">v{row.rule_version}</Typography.Text>
        </Space>
      ),
    },
    {
      title: '风险等级',
      dataIndex: 'risk_level',
      width: 100,
      render: (value: RiskLevel) => {
        const meta = RISK_LEVEL_META[value] ?? { label: value, color: 'default' };
        return <Tag color={meta.color}>{meta.label}</Tag>;
      },
    },
    {
      title: '置信度',
      dataIndex: 'confidence',
      width: 90,
      render: (value: number) => value.toFixed(2),
    },
    { title: '命中原因（reason）', dataIndex: 'reason', ellipsis: true },
    {
      title: '源事件时间',
      dataIndex: 'source_event_time',
      width: 170,
      render: (value: string) => formatTime(value),
    },
    {
      title: '检测时间',
      dataIndex: 'detected_at',
      width: 170,
      render: (value: string) => formatTime(value),
    },
    {
      title: '进程实例',
      dataIndex: 'process_instance_id',
      width: 130,
      render: (value: string | null) =>
        value ? <Typography.Text code>{value.slice(0, 8)}</Typography.Text> : '—',
    },
    {
      title: '操作',
      key: 'action',
      width: 90,
      render: (_value: unknown, row) => (
        <Button
          type="link"
          size="small"
          onClick={(event) => {
            event.stopPropagation();
            void openDetail(row);
          }}
        >
          证据
        </Button>
      ),
    },
  ];

  const hasNext = Boolean(page?.next_cursor);

  return (
    <div className="page-shell">
      <div className="page-heading">
        <div>
          <Typography.Text className="eyebrow">DETECTION / READ-ONLY</Typography.Text>
          <Typography.Title level={2}>风险事件</Typography.Title>
          <Typography.Text type="secondary">
            数据来源 /api/v1/risk-events · 只读展示，不修改规则与事件 · 证据与上下文按接口返回呈现
          </Typography.Text>
        </div>
        <Space>
          <Button icon={<ReloadOutlined />} loading={loading} onClick={() => void load()}>
            立即刷新
          </Button>
        </Space>
      </div>

      <Card
        title="规则状态"
        size="small"
        style={{ marginBottom: 16 }}
        loading={rulesLoading && rules.length === 0 && !rulesError}
        extra={
          <Button size="small" icon={<ReloadOutlined />} onClick={() => void loadRules()}>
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

      {error && (
        <Alert
          type="error"
          showIcon
          message={page ? '刷新失败，列表为上一次成功查询的结果' : '风险事件查询失败'}
          description={error}
          closable
          onClose={() => setError(null)}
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

        {page === null && !loading && !error && (
          <Empty description="当前条件下没有风险事件" image={Empty.PRESENTED_IMAGE_SIMPLE} />
        )}

        {(page !== null || loading) && (
          <>
            <Table<RiskEventSummary>
              rowKey={(row) => row.event_id}
              loading={loading}
              dataSource={page?.items ?? []}
              columns={columns}
              pagination={false}
              size="middle"
              locale={{ emptyText: <Empty description="当前条件下没有风险事件" image={Empty.PRESENTED_IMAGE_SIMPLE} /> }}
              onRow={(record) => ({ onClick: () => void openDetail(record), style: { cursor: 'pointer' } })}
              scroll={{ x: 1240 }}
            />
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
                  回到首页
                </Button>
              </Space>
            </div>
          </>
        )}
      </Card>

      <Drawer
        title="风险事件证据详情"
        width={640}
        open={detailOpen}
        onClose={closeDetail}
        destroyOnClose
      >
        {detailLoading && <Card loading bordered={false} />}
        {detailError && (
          <Alert type="error" showIcon message="证据详情不可用" description={detailError} />
        )}
        {detail && !detailLoading && (
          <Space direction="vertical" size={12} style={{ width: '100%' }}>
            <Descriptions size="small" column={1} bordered>
              <Descriptions.Item label="事件 ID">{detail.event_id}</Descriptions.Item>
              <Descriptions.Item label="关联原始事件数">
                {detail.source_event_ids?.length ?? 0}
              </Descriptions.Item>
            </Descriptions>

            <div>
              <Typography.Text strong>命中证据（payload.evidence）</Typography.Text>
              <ContextBlock
                title=""
                value={detail.evidence}
                missingLabel="证据载荷为空"
              />
            </div>

            <div>
              <Typography.Text strong>原始事件关联（source_event_ids）</Typography.Text>
              {detail.source_event_ids && detail.source_event_ids.length > 0 ? (
                <>
                  <ul style={{ marginTop: 8 }}>
                    {detail.source_event_ids.map((id) => (
                      <li key={id}>
                        <Typography.Text code>{id}</Typography.Text>
                      </li>
                    ))}
                  </ul>
                  <Alert
                    type="warning"
                    showIcon
                    message="关联跳转未实现"
                    description="当前导航未启用事件详情独立路由，暂不支持点击跳转到原始事件；请复制 ID 后在系统事件中查询。"
                  />
                </>
              ) : (
                <Alert
                  type="warning"
                  showIcon
                  message="原始事件关联未实现"
                  description="接口未返回 source_event_ids，界面不展示推测的关联关系。"
                  style={{ marginTop: 8 }}
                />
              )}
            </div>

            <ContextBlock
              title="进程上下文（process_context）"
              value={detail.process_context ?? null}
              missingLabel="进程上下文未实现"
            />
            <ContextBlock
              title="网络上下文（network_context）"
              value={detail.network_context ?? null}
              missingLabel="网络上下文未实现"
            />
          </Space>
        )}
      </Drawer>
    </div>
  );
}