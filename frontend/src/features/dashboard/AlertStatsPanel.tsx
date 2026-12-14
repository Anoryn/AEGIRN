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
  Modal,
  Row,
  Space,
  Statistic,
  Table,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import dayjs from 'dayjs';
import { useQueryClient } from '@tanstack/react-query';
import { RefreshCw, Shield, ShieldOff } from 'lucide-react';
import type { Dayjs } from 'dayjs';
import { ApiError, apiGetSignal } from '../../services/http';
import { decodeRiskEventDetail } from '../../services/decoders';
import { queryKeys } from '../../services/queryKeys';
import { useRiskEventDetailQuery, useRiskEventListQuery, useRiskStatsQuery } from '../../services/queries';
import { useBlockProcessNetworkMutation, useUnblockProcessNetworkMutation, useTerminateProcessMutation } from '../../services/mutations';
import { defaultRuleName } from '../../services/response';
import type {
  RiskEventDetail,
  RiskEventSummary,
  RiskLevel,
} from '../../types/api';
import { describeError, formatCount, formatTime } from '../../lib/format';
import {
  RISK_LEVEL_META,
  buildRiskEventQuery,
  formatConfidence,
  riskEventDetailPath,
  riskLevelMeta,
} from '../detection/query';
import AlertLevelPie from './AlertLevelPie';
import TrustAlertButton from '../detection/TrustAlertButton';
import {
  MAX_RANGE_DAYS,
  RECENT_ALERT_LIMIT,
  buildAlertStatsPath,
  isUnhandledImplemented,
  levelCounts,
  resolveLevelAction,
  validateAlertRange,
} from './alertStats';

const REFRESH_INTERVAL_MS = 60_000;
const MISSING_EVENT_TIME_HINT =
  '列表响应缺少 event_time（复合主键 (event_id, event_time)），无法读取详情；请刷新列表或与后端确认契约。';

function describeFailure(cause: unknown, fallback: string): string {
  if (cause instanceof ApiError) {
    return describeError(cause.status, cause.code, cause.message, cause.requestId);
  }
  return `${fallback}：请求被中断或本地服务未启动`;
}

/**
 * 从告警详情 evidence 中提取可阻断的进程路径。
 * 优先级：文件写入路径 > 子进程镜像 > 进程镜像 > 父进程镜像。
 */
function extractBlockablePath(detail: RiskEventDetail): string | null {
  const evidence = detail.evidence ?? {};
  const candidates = ['path', 'child_image_path', 'image_path', 'parent_image_path'];
  for (const key of candidates) {
    const value = evidence[key];
    if (typeof value === 'string' && value.trim() !== '') {
      return value;
    }
  }
  return null;
}

/**
 * 从告警详情 evidence 中提取可终止的进程 PID。
 * 只接受后端写入的正整数；缺失或非数字时明确提示，不做猜测。
 */
function extractPid(detail: RiskEventDetail): number | null {
  const value = (detail.evidence ?? {}).pid;
  return typeof value === 'number' && Number.isInteger(value) && value > 0 ? value : null;
}

/** 自启动告警规则前缀（与后端 `detect.persistence_*` 口径一致）。 */
const PERSISTENCE_RULE_PREFIX = 'detect.persistence_';

function textOf(evidence: Record<string, unknown>, key: string): string | null {
  const value = evidence[key];
  if (typeof value === 'string') {
    return value.trim() === '' ? null : value;
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    return String(value);
  }
  return null;
}

/**
 * 自启动告警的具名事实：键路径 / 值名 / 命令值 / 写入进程 / PID。
 * 只展示接口返回的 evidence，缺失字段直接省略，不做推断或补全。
 */
function PersistenceFacts({ evidence }: { evidence: Record<string, unknown> | null }) {
  if (!evidence) {
    return <Alert type="info" showIcon message="正在读取持久化证据…" />;
  }
  const process = [textOf(evidence, 'process_name'), textOf(evidence, 'image_path')]
    .filter((value): value is string => Boolean(value))
    .join(' · ');
  const rows: [string, string][] = [
    ['监控通道', textOf(evidence, 'monitor') === 'polling' ? '用户态轮询（ETW 降级）' : 'ETW 内核事件'],
    [
      '注册表键路径',
      textOf(evidence, 'registry_key_display') ?? textOf(evidence, 'registry_key_path'),
    ],
    ['值名', textOf(evidence, 'registry_value_name')],
    ['命令值', textOf(evidence, 'registry_value_data')],
    ['写入进程', process === '' ? null : process],
    ['PID', textOf(evidence, 'pid')],
    ['计划任务名', textOf(evidence, 'task_name')],
    ['启动文件夹文件', textOf(evidence, 'file_path')],
  ].filter((row): row is [string, string] => Boolean(row[1]));

  if (rows.length === 0) {
    return (
      <Alert
        type="warning"
        showIcon
        message="证据中未发现可展示的持久化字段"
        description="接口返回的 evidence 不含键路径 / 值名 / 文件路径，界面不做推导。"
      />
    );
  }
  return (
    <Card size="small" title="自启动事实（evidence）">
      <Descriptions size="small" column={1} bordered>
        {rows.map(([label, value]) => (
          <Descriptions.Item key={label} label={label}>
            <Typography.Text code copyable={label !== '监控通道'}>
              {value}
            </Typography.Text>
          </Descriptions.Item>
        ))}
      </Descriptions>
    </Card>
  );
}

/**
 * 最近安全动态的详情抽屉：按复合主键读取完整证据，
 * 自启动告警给出具名事实，并复用"终止进程"与"信任"响应。
 */
function AlertDetailDrawer({
  row,
  onClose,
  onTerminate,
}: {
  row: RiskEventSummary;
  onClose: () => void;
  onTerminate: () => void;
}) {
  const detailQuery = useRiskEventDetailQuery(row.event_id, row.event_time ?? null);
  const detail = detailQuery.data ?? null;
  const error = detailQuery.error
    ? describeFailure(detailQuery.error, '读取告警详情失败')
    : null;
  const pid = detail ? extractPid(detail) : null;
  const isPersistence = row.rule_id.startsWith(PERSISTENCE_RULE_PREFIX);

  return (
    <Space direction="vertical" size="small" style={{ width: '100%' }}>
      <Typography.Text>
        规则：{row.rule_id}（v{row.rule_version}）
      </Typography.Text>
      <Typography.Text>
        等级：{RISK_LEVEL_META[row.risk_level].label} · 置信度：
        {formatConfidence(row.confidence)}
      </Typography.Text>
      <Typography.Text>命中原因：{row.reason || '—'}</Typography.Text>
      <Typography.Text>源事件时间：{formatTime(row.source_event_time)}</Typography.Text>
      <Typography.Text>事件 ID：{row.event_id}</Typography.Text>
      <Typography.Text>事件时间：{formatTime(row.event_time)}</Typography.Text>

      {error && <Alert type="error" showIcon message="详情不可用" description={error} />}
      {detailQuery.isPending && <Card loading size="small" />}
      {detail && isPersistence && <PersistenceFacts evidence={detail.evidence} />}
      {detail && !isPersistence && (
        <pre
          style={{
            background: '#1f1f1f',
            border: '1px solid #303030',
            borderRadius: 6,
            padding: 12,
            maxHeight: 240,
            overflow: 'auto',
          }}
        >
          {JSON.stringify(detail.evidence, null, 2)}
        </pre>
      )}
      {detail && (
        <Space wrap>
          <Button danger disabled={pid === null} onClick={onTerminate}>
            终止进程{pid === null ? '（无 PID）' : `（PID ${pid}）`}
          </Button>
          <TrustAlertButton row={row} onTrusted={onClose} />
        </Space>
      )}
    </Space>
  );
}

export interface AlertStatsPanelProps {
  /** 由主代理在 App.tsx 挂载导航；未传时给出明确提示，不做死按钮。 */
  onNavigateToAlerts?: (level: RiskLevel) => void;
}

/**
 * Dashboard 告警统计区：统计卡片 + 等级分布 + 最近告警。
 * 所有数据来自 /api/v1/risk-events/stats 与 /api/v1/risk-events，失败不与空数据混淆。
 */
export default function AlertStatsPanel({ onNavigateToAlerts }: AlertStatsPanelProps) {
  const [range, setRange] = useState<[Dayjs, Dayjs] | null>(null);
  const [pendingStart, setPendingStart] = useState<Dayjs | null>(null);
  const [detailRow, setDetailRow] = useState<RiskEventSummary | null>(null);
  // 响应处置：本会话内已添加的防火墙阻断规则（规则名集合）。
  const [blockedRules, setBlockedRules] = useState<Set<string>>(new Set());
  const [blocking, setBlocking] = useState(false);
  const blockMutation = useBlockProcessNetworkMutation();
  const unblockMutation = useUnblockProcessNetworkMutation();
  const terminateMutation = useTerminateProcessMutation();
  const queryClient = useQueryClient();

  /**
   * 读取告警详情 → 从 evidence.pid 取进程 → 确认后复用既有终止接口。
   * 自启动类告警（`detect.persistence_*`）只有在写入进程仍存活时才有 PID。
   */
  const onTerminateProcess = useCallback(async (row: RiskEventSummary) => {
    if (!row.event_time) {
      message.warning(MISSING_EVENT_TIME_HINT);
      return;
    }
    const eventTime = row.event_time;
    let detail: RiskEventDetail;
    try {
      detail = await queryClient.fetchQuery({
        queryKey: queryKeys.riskEvents.detail(row.event_id, eventTime),
        queryFn: async ({ signal }) =>
          decodeRiskEventDetail(
            await apiGetSignal<unknown>(riskEventDetailPath(row.event_id, eventTime), signal),
          ),
      });
    } catch (cause) {
      message.error(describeFailure(cause, '读取告警详情失败'));
      return;
    }
    const pid = extractPid(detail);
    if (pid === null) {
      message.warning('该告警未关联可终止的进程 PID，请在进程监控页操作');
      return;
    }
    const imagePath = extractBlockablePath(detail);
    Modal.confirm({
      title: '确认终止该进程？',
      content: (
        <Space direction="vertical" size={4}>
          <Typography.Text code>PID {pid}</Typography.Text>
          {imagePath && <Typography.Text code>{imagePath}</Typography.Text>}
          <Typography.Text type="secondary">
            将调用系统强制终止（TerminateProcess）。系统核心进程会被后端拒绝。
          </Typography.Text>
        </Space>
      ),
      okText: '终止',
      okButtonProps: { danger: true },
      cancelText: '取消',
      onOk: async () => {
        try {
          await terminateMutation.mutateAsync(pid);
          message.success(`已终止进程 PID ${pid}`);
          await queryClient.invalidateQueries({ queryKey: queryKeys.riskEvents.all() });
        } catch (cause) {
          message.error(
            cause instanceof ApiError
              ? describeFailure(cause, '终止进程失败')
              : '终止进程失败：请求被中断或本地服务未启动',
          );
          throw cause;
        }
      },
    });
  }, [queryClient, terminateMutation]);

  /** 读取告警详情 → 提取进程路径 → 确认后调用防火墙阻断/解除接口。 */
  const onQuickBlockNetwork = useCallback(async (row: RiskEventSummary) => {
    if (!row.event_time) {
      message.warning(MISSING_EVENT_TIME_HINT);
      return;
    }
    const eventTime = row.event_time;
    setBlocking(true);
    let detail: RiskEventDetail;
    try {
      detail = await queryClient.fetchQuery({
        queryKey: queryKeys.riskEvents.detail(row.event_id, eventTime),
        queryFn: async ({ signal }) =>
          decodeRiskEventDetail(
            await apiGetSignal<unknown>(riskEventDetailPath(row.event_id, eventTime), signal),
          ),
      });
    } catch (cause) {
      message.error(describeFailure(cause, '读取告警详情失败'));
      setBlocking(false);
      return;
    }

    const path = extractBlockablePath(detail);
    if (!path) {
      message.warning('该告警未关联可阻断的进程路径，请在进程监控页操作');
      setBlocking(false);
      return;
    }
    const ruleName = defaultRuleName(path);
    const isBlocked = blockedRules.has(ruleName);

    Modal.confirm({
      title: isBlocked ? '确认解除该进程的网络阻断？' : '一键断网：阻断该进程的网络访问？',
      content: (
        <Space direction="vertical" size={4}>
          <Typography.Text code>{path}</Typography.Text>
          <Typography.Text type="secondary">
            {isBlocked
              ? `将移除防火墙规则 ${ruleName}，恢复该进程的出站网络访问。`
              : `将添加 Windows 防火墙出站 Block 规则（${ruleName}），该进程将无法发起任何出站连接。`}
          </Typography.Text>
        </Space>
      ),
      okText: isBlocked ? '确认解除' : '确认阻断',
      okButtonProps: isBlocked ? undefined : { danger: true },
      cancelText: '取消',
      onOk: async () => {
        try {
          if (isBlocked) {
            await unblockMutation.mutateAsync(ruleName);
            setBlockedRules((current) => {
              const next = new Set(current);
              next.delete(ruleName);
              return next;
            });
            message.success('已解除该进程网络阻断');
          } else {
            await blockMutation.mutateAsync({ path, ruleName });
            setBlockedRules((current) => new Set(current).add(ruleName));
            message.success('已阻断该进程网络');
          }
        } catch (cause) {
          const text = isBlocked ? '解除阻断失败' : '阻断失败';
          message.error(
            cause instanceof ApiError
              ? describeFailure(cause, text)
              : `${text}：请求被中断或本地服务未启动`,
          );
          throw cause;
        }
      },
    });
    setBlocking(false);
  }, [blockedRules, blockMutation, queryClient, unblockMutation]);

  const from = range?.[0].toISOString();
  const to = range?.[1].toISOString();
  const statsPath = buildAlertStatsPath(from, to);
  const listPath = buildRiskEventQuery({ limit: RECENT_ALERT_LIMIT, from, to });
  const statsQuery = useRiskStatsQuery(statsPath, REFRESH_INTERVAL_MS);
  const recentQuery = useRiskEventListQuery(listPath, REFRESH_INTERVAL_MS);
  const stats = statsQuery.data ?? null;
  const recent = recentQuery.data ?? null;
  const statsError = statsQuery.error ? describeFailure(statsQuery.error, '告警统计查询失败') : null;
  const recentError = recentQuery.error ? describeFailure(recentQuery.error, '最近告警查询失败') : null;
  const loading = statsQuery.isFetching || recentQuery.isFetching;
  const initialLoading = (statsQuery.isPending || recentQuery.isPending) && loading;
  const load = () => {
    void statsQuery.refetch();
    void recentQuery.refetch();
  };

  const counts = useMemo(() => levelCounts(stats), [stats]);
  const hasStatsFailure = statsError !== null;
  const hasRecentFailure = recentError !== null;
  const statsValue = (value: number | null | undefined): string | number =>
    stats ? formatCount(value) : '—';

  const onLevelClick = (level: RiskLevel) => {
    resolveLevelAction(level, onNavigateToAlerts, (text) => void message.info(text));
  };

  const card = (title: string, value: string | number, level?: RiskLevel) => (
    <div
      role={level ? 'button' : undefined}
      tabIndex={level ? 0 : undefined}
      aria-label={level ? `按${title}等级筛选告警` : undefined}
      data-testid={level ? `alert-card-${level}` : undefined}
      onClick={level ? () => onLevelClick(level) : undefined}
      onKeyDown={
        level
          ? (event) => {
              if (event.key === 'Enter' || event.key === ' ') {
                event.preventDefault();
                onLevelClick(level);
              }
            }
          : undefined
      }
    >
      <Card size="small" hoverable={Boolean(level)}>
        <Statistic title={title} value={value} />
      </Card>
    </div>
  );

  const columns: ColumnsType<RiskEventSummary> = [
    {
      title: '规则',
      dataIndex: 'rule_id',
      ellipsis: true,
      render: (value: string, row) => (
        <Space size={4}>
          <Typography.Text code>{value}</Typography.Text>
          <Typography.Text type="secondary">v{row.rule_version}</Typography.Text>
        </Space>
      ),
    },
    {
      title: '等级',
      dataIndex: 'risk_level',
      width: 82,
      render: (value: RiskLevel) => {
        const meta = riskLevelMeta(value);
        return <Tag color={meta.color}>{meta.label}</Tag>;
      },
    },
    {
      title: '置信度',
      dataIndex: 'confidence',
      width: 84,
      render: (value: number) => formatConfidence(value),
    },
    {
      title: '源事件时间',
      dataIndex: 'source_event_time',
      width: 170,
      render: (value: string) => formatTime(value),
    },
    {
      title: '命中原因',
      dataIndex: 'reason',
      ellipsis: true,
    },
    {
      title: '操作',
      key: 'action',
      width: 280,
      render: (_value: unknown, row) => (
        <Space size={0}>
          <Tooltip title={row.event_time ? undefined : MISSING_EVENT_TIME_HINT}>
            <span>
              <Button
                type="link"
                size="small"
                disabled={!row.event_time}
                onClick={() => setDetailRow(row)}
              >
                详情
              </Button>
            </span>
          </Tooltip>
          <Tooltip
            title={
              row.event_time
                ? '读取告警详情并阻断关联进程的网络访问'
                : MISSING_EVENT_TIME_HINT
            }
          >
            <span>
              <Button
                type="link"
                size="small"
                danger
                loading={blocking}
                icon={<Shield size={16} />}
                disabled={!row.event_time}
                onClick={() => void onQuickBlockNetwork(row)}
              >
                断网
              </Button>
            </span>
          </Tooltip>
          <Tooltip
            title={
              row.event_time
                ? '从告警证据取 PID，复用响应处置的终止进程接口'
                : MISSING_EVENT_TIME_HINT
            }
          >
            <span>
              <Button
                type="link"
                size="small"
                danger
                icon={<ShieldOff size={16} />}
                disabled={!row.event_time}
                loading={terminateMutation.isPending}
                onClick={() => void onTerminateProcess(row)}
              >
                终止进程
              </Button>
            </span>
          </Tooltip>
          <TrustAlertButton row={row} onTrusted={() => void recentQuery.refetch()} />
        </Space>
      ),
    },
  ];

  const missingEventTime = Boolean(recent?.items.some((row) => !row.event_time));

  return (
    <Space direction="vertical" size="middle" style={{ width: '100%' }}>
      <Card
        title="告警统计"
        size="small"
        extra={
          <Space>
            {loading && <Typography.Text type="secondary">刷新中…</Typography.Text>}
            <Button size="small" icon={<RefreshCw size={16} />} loading={loading} onClick={() => void load()}>
              刷新告警
            </Button>
          </Space>
        }
      >
        <Space wrap className="filter-bar">
          <DatePicker.RangePicker
            showTime
            aria-label="告警统计时间范围"
            placeholder={['起始时间', '结束时间']}
            value={range}
            onCalendarChange={(values) => setPendingStart(values?.[0] ?? null)}
            disabledDate={(current) => {
              if (!current) return false;
              if (current.isAfter(dayjs(), 'day')) return true;
              return Boolean(pendingStart && current.isAfter(pendingStart.add(MAX_RANGE_DAYS, 'day')));
            }}
            onChange={(value) => {
              const start = value?.[0];
              const end = value?.[1];
              if (!start || !end) {
                setRange(null);
                setPendingStart(null);
                return;
              }
              const validation = validateAlertRange(start.toISOString(), end.toISOString());
              if (!validation.ok) {
                void message.error(validation.reason);
                return;
              }
              setRange([start, end]);
            }}
          />
          <Typography.Text type="secondary">
            时间窗上限 {MAX_RANGE_DAYS} 天；留空时由后端按默认 24 小时统计。
          </Typography.Text>
        </Space>

        {hasStatsFailure && (
          <Alert
            type={stats || recent ? 'warning' : 'error'}
            showIcon
            message={stats ? '告警统计刷新失败，保留上次成功数据' : '告警统计不可用'}
            description={statsError}
            action={
              <Button size="small" onClick={() => void load()}>
                重试
              </Button>
            }
            style={{ marginBottom: 12 }}
          />
        )}
        {hasRecentFailure && (
          <Alert
            type={stats || recent ? 'warning' : 'error'}
            showIcon
            message={recent ? '最近告警刷新失败，保留上次成功列表' : '最近告警不可用'}
            description={recentError}
            action={
              <Button size="small" onClick={() => void load()}>
                重试
              </Button>
            }
            style={{ marginBottom: 12 }}
          />
        )}

        <Row gutter={[12, 12]}>
          <Col xs={12} sm={8} lg={4}>
            {card('严重', statsValue(stats?.by_level.critical), 'critical')}
          </Col>
          <Col xs={12} sm={8} lg={4}>
            {card('高危', statsValue(stats?.by_level.high), 'high')}
          </Col>
          <Col xs={12} sm={8} lg={4}>
            {card('中危', statsValue(stats?.by_level.medium), 'medium')}
          </Col>
          <Col xs={12} sm={8} lg={4}>
            {card('低危', statsValue(stats?.by_level.low), 'low')}
          </Col>
          <Col xs={12} sm={8} lg={4}>
            {card('今日新增', statsValue(stats?.today_new))}
          </Col>
          <Col xs={12} sm={8} lg={4}>
            <Tooltip
              title={
                isUnhandledImplemented(stats)
                  ? undefined
                  : '后端 unhandled=null 且 unhandled_source=not_implemented：无真实数据源，不显示 0。'
              }
            >
              {card('未处理', isUnhandledImplemented(stats) ? statsValue(stats?.unhandled) : '暂不可用')}
            </Tooltip>
          </Col>
        </Row>
        {initialLoading && (
          <Typography.Text type="secondary">正在读取告警统计…</Typography.Text>
        )}
      </Card>

      <Row gutter={[16, 16]}>
        <Col xs={24} lg={10}>
          <Card title="告警严重程度分布" size="small" loading={initialLoading}>
            {statsError && !stats ? (
              <Alert type="error" showIcon message="分布图不可用" description={statsError} />
            ) : (
              <AlertLevelPie counts={counts} />
            )}
          </Card>
        </Col>
        <Col xs={24} lg={14}>
          <Card title="最近告警" size="small" loading={initialLoading}>
            {recentError && !recent ? (
              <Alert type="error" showIcon message="最近告警不可用" description={recentError} />
            ) : recent?.items.length ? (
              <>
                <Table<RiskEventSummary>
                  rowKey={(row) => `${row.event_id}-${row.event_time ?? ''}`}
                  size="small"
                  columns={columns}
                  dataSource={recent.items}
                  pagination={false}
                  scroll={{ x: 760 }}
                />
                {missingEventTime && (
                  <Typography.Text type="secondary">
                    部分告警缺少 event_time（复合主键 (event_id, event_time)），详情入口已禁用。
                  </Typography.Text>
                )}
              </>
            ) : (
              <Empty
                description="所选时间范围内没有告警"
                image={Empty.PRESENTED_IMAGE_SIMPLE}
              />
            )}
          </Card>
        </Col>
      </Row>

      <Drawer
        title="告警详情"
        open={detailRow !== null}
        onClose={() => setDetailRow(null)}
        width={560}
        destroyOnClose
      >
        {detailRow && (
          <AlertDetailDrawer
            row={detailRow}
            onClose={() => setDetailRow(null)}
            onTerminate={() => void onTerminateProcess(detailRow)}
          />
        )}
      </Drawer>
    </Space>
  );
}
