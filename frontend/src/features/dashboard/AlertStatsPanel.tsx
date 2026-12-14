import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  DatePicker,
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
import type { Dayjs } from 'dayjs';
import { ApiError, apiGetSignal } from '../../services/http';
import {
  blockProcessNetwork,
  defaultRuleName,
  unblockProcessNetwork,
} from '../../services/response';
import type {
  RiskEventDetail,
  RiskEventPage,
  RiskEventSummary,
  RiskLevel,
  RiskStatsResponse,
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
import {
  MAX_RANGE_DAYS,
  RECENT_ALERT_LIMIT,
  buildAlertStatsPath,
  isUnhandledImplemented,
  levelCounts,
  normalizeRiskEventPage,
  normalizeRiskStats,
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
  const [stats, setStats] = useState<RiskStatsResponse | null>(null);
  const [recent, setRecent] = useState<RiskEventPage | null>(null);
  const [statsError, setStatsError] = useState<string | null>(null);
  const [recentError, setRecentError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadedOnce, setLoadedOnce] = useState(false);
  const [detailRow, setDetailRow] = useState<RiskEventSummary | null>(null);
  // 响应处置：本会话内已添加的防火墙阻断规则（规则名集合）。
  const [blockedRules, setBlockedRules] = useState<Set<string>>(new Set());
  const [blocking, setBlocking] = useState(false);

  /** 读取告警详情 → 提取进程路径 → 确认后调用防火墙阻断/解除接口。 */
  const onQuickBlockNetwork = useCallback(async (row: RiskEventSummary) => {
    if (!row.event_time) {
      message.warning(MISSING_EVENT_TIME_HINT);
      return;
    }
    setBlocking(true);
    let detail: RiskEventDetail;
    try {
      detail = await apiGetSignal<RiskEventDetail>(
        riskEventDetailPath(row.event_id, row.event_time),
        new AbortController().signal,
      );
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
      title: isBlocked ? '确认解除该进程的网络阻断？' : '🛡️ 一键断网：阻断该进程的网络访问？',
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
            await unblockProcessNetwork(ruleName);
            setBlockedRules((current) => {
              const next = new Set(current);
              next.delete(ruleName);
              return next;
            });
            message.success('已解除该进程网络阻断');
          } else {
            await blockProcessNetwork(path, ruleName);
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
  }, [blockedRules]);

  const controllerRef = useRef<AbortController | null>(null);
  const inFlightRef = useRef(false);

  const from = range?.[0].toISOString();
  const to = range?.[1].toISOString();

  const load = useCallback(async () => {
    // 自动刷新 / 手动刷新 / 首次加载共用守卫：同一时刻只有一个在途请求。
    if (inFlightRef.current) return;
    const controller = new AbortController();
    controllerRef.current = controller;
    inFlightRef.current = true;
    setLoading(true);

    const statsPath = buildAlertStatsPath(from, to);
    const listPath = buildRiskEventQuery({ limit: RECENT_ALERT_LIMIT, from, to });

    try {
      const [statsResult, listResult] = await Promise.allSettled([
        apiGetSignal<RiskStatsResponse>(statsPath, controller.signal),
        apiGetSignal<RiskEventPage>(listPath, controller.signal),
      ]);
      if (controller.signal.aborted) return;

      if (statsResult.status === 'fulfilled') {
        const normalized = normalizeRiskStats(statsResult.value);
        if (normalized) {
          setStats(normalized);
          setStatsError(null);
        } else {
          setStats(null);
          setStatsError('统计响应字段不完整（total / today_new / by_level），已拒绝渲染。');
        }
      } else {
        setStatsError(describeFailure(statsResult.reason, '告警统计查询失败'));
      }

      if (listResult.status === 'fulfilled') {
        const normalized = normalizeRiskEventPage(listResult.value);
        if (normalized) {
          setRecent(normalized);
          setRecentError(null);
        } else {
          setRecent(null);
          setRecentError('最近告警响应字段不完整，已拒绝渲染。');
        }
      } else {
        setRecentError(describeFailure(listResult.reason, '最近告警查询失败'));
      }
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        inFlightRef.current = false;
        setLoadedOnce(true);
        setLoading(false);
      }
    }
  }, [from, to]);

  useEffect(() => {
    // 时间窗变化：中断旧请求并以新参数重新加载。
    controllerRef.current?.abort();
    controllerRef.current = null;
    inFlightRef.current = false;
    void load();
    const timer = window.setInterval(() => void load(), REFRESH_INTERVAL_MS);
    return () => {
      window.clearInterval(timer);
      controllerRef.current?.abort();
      controllerRef.current = null;
      inFlightRef.current = false;
    };
  }, [load]);

  const counts = useMemo(() => levelCounts(stats), [stats]);
  const initialLoading = !loadedOnce && loading;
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
      width: 140,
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
                disabled={!row.event_time}
                onClick={() => void onQuickBlockNetwork(row)}
              >
                🛡️ 断网
              </Button>
            </span>
          </Tooltip>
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
            <Button size="small" icon={<span>↻</span>} loading={loading} onClick={() => void load()}>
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
        title="告警摘要"
        open={detailRow !== null}
        onClose={() => setDetailRow(null)}
        width={560}
        destroyOnClose
      >
        {detailRow && (
          <Space direction="vertical" size="small" style={{ width: '100%' }}>
            <Typography.Text>规则：{detailRow.rule_id}（v{detailRow.rule_version}）</Typography.Text>
            <Typography.Text>
              等级：{RISK_LEVEL_META[detailRow.risk_level].label} · 置信度：
              {formatConfidence(detailRow.confidence)}
            </Typography.Text>
            <Typography.Text>命中原因：{detailRow.reason || '—'}</Typography.Text>
            <Typography.Text>源事件时间：{formatTime(detailRow.source_event_time)}</Typography.Text>
            <Typography.Text>事件 ID：{detailRow.event_id}</Typography.Text>
            <Typography.Text>事件时间：{formatTime(detailRow.event_time)}</Typography.Text>
            <Typography.Text type="secondary">
              以上字段来自列表响应；完整详情需按复合主键 (event_id, event_time) 读取，未返回的证据内容不做填充。
            </Typography.Text>
          </Space>
        )}
      </Drawer>
    </Space>
  );
}
