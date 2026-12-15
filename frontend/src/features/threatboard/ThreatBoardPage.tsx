import { useMemo, useState } from 'react';
import dayjs from 'dayjs';
import { Alert, Button, Segmented, Tag, Tooltip } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';
import { PageHeading, PanelState, requestFailure } from '../../app/presentation';
import {
  useApiQuery,
  useDnsEventsQuery,
  useHealthQuery,
  useNetworkEventsQuery,
  useNetworkStatsQuery,
  useProcessListQuery,
  useQuarantineQuery,
  useRiskEventListQuery,
  useRiskStatsQuery,
} from '../../services/queries';
import { decodeEventPage } from '../../services/decoders';
import { queryKeys } from '../../services/queryKeys';
import { buildRiskEventQuery, riskLevelMeta } from '../detection/query';
import { buildProcessQuery } from '../processes/query';
import { buildNetworkEventQuery, buildNetworkStatsQuery } from '../network/query';
import { buildDnsEventQuery } from '../dns/query';
import { buildAlertStatsPath } from '../dashboard/alertStats';
import { formatTime } from '../../lib/format';
import type { OverallStatus } from '../../types/api';
import ThreatGraph from './ThreatGraph';
import NodeDrawer from './NodeDrawer';
import {
  BOARD_LIST_LIMITS,
  WINDOW_PRESETS,
  boardWindow,
  buildThreatGraph,
  fileEventsPath,
  timelineAlerts,
  type BoardNodeRef,
  type WindowKey,
} from './graph';
import './threatboard.css';

/** 态势大屏轮询间隔；失败后由 services/queries.ts 的 polling() 统一停止自动轮询。 */
const POLL_MS = 60_000;

const HEALTH_STATUS_LABEL: Record<OverallStatus, { label: string; color: string }> = {
  healthy: { label: '正常', color: 'green' },
  degraded: { label: '降级', color: 'gold' },
  unhealthy: { label: '异常', color: 'red' },
};

export default function ThreatBoardPage() {
  const [windowKey, setWindowKey] = useState<WindowKey>('24h');
  // 锚点时间：挂载 / 切换窗口 / 手动刷新时固定，保证轮询期间查询串稳定。
  const [anchor, setAnchor] = useState(() => dayjs());
  const [selection, setSelection] = useState<BoardNodeRef | null>(null);
  const win = useMemo(() => boardWindow(anchor, windowKey), [anchor, windowKey]);

  // ---- 数据源：全部复用现有真实接口，带时间窗与 limit ----
  const health = useHealthQuery(POLL_MS);
  const stats = useRiskStatsQuery(buildAlertStatsPath(win.start, win.end), POLL_MS);
  const alerts = useRiskEventListQuery(
    buildRiskEventQuery({ limit: BOARD_LIST_LIMITS.alerts, from: win.start, to: win.end }),
    POLL_MS,
  );
  const processes = useProcessListQuery(
    buildProcessQuery({ start: dayjs(win.start), end: dayjs(win.end), limit: BOARD_LIST_LIMITS.processes }),
    POLL_MS,
  );
  const network = useNetworkEventsQuery(
    buildNetworkEventQuery({ start: win.start, end: win.end, limit: BOARD_LIST_LIMITS.network }),
    POLL_MS,
  );
  const networkStats = useNetworkStatsQuery(buildNetworkStatsQuery({ from: win.start, to: win.end }), POLL_MS);
  const dns = useDnsEventsQuery(
    buildDnsEventQuery({ start: win.start, end: win.end, limit: BOARD_LIST_LIMITS.dns }),
    POLL_MS,
  );
  // 文件事件按服务端 operation 筛选拉取两页，创建 / 写入边类型因此来自真实过滤。
  const filesCreated = useApiQuery(
    queryKeys.events.list(fileEventsPath(win.start, win.end, 'create')),
    fileEventsPath(win.start, win.end, 'create'),
    decodeEventPage,
    { refetchInterval: POLL_MS },
  );
  const filesWritten = useApiQuery(
    queryKeys.events.list(fileEventsPath(win.start, win.end, 'write')),
    fileEventsPath(win.start, win.end, 'write'),
    decodeEventPage,
    { refetchInterval: POLL_MS },
  );
  const quarantine = useQuarantineQuery();

  // ---- 图谱模型：仅由已加载的真实数据组装 ----
  const model = useMemo(
    () =>
      buildThreatGraph({
        alerts: alerts.data?.items ?? [],
        processes: processes.data?.items ?? [],
        network: network.data?.items ?? [],
        dns: dns.data?.items ?? [],
        filesCreated: filesCreated.data?.items ?? [],
        filesWritten: filesWritten.data?.items ?? [],
      }),
    [alerts.data, processes.data, network.data, dns.data, filesCreated.data, filesWritten.data],
  );

  const timeline = useMemo(() => timelineAlerts(alerts.data?.items ?? []), [alerts.data]);

  const offline = health.error instanceof TypeError;
  const healthMeta = health.data ? HEALTH_STATUS_LABEL[health.data.status] : null;
  const runningProcesses = (processes.data?.items ?? []).filter((item) => item.status === 'running').length;
  const quarantinedCount = (quarantine.data ?? []).filter((item) => item.status === 'quarantined').length;

  const sourcesExhausted =
    alerts.isError && processes.isError && network.isError && dns.isError &&
    filesCreated.isError && filesWritten.isError;

  const refresh = () => {
    setAnchor(dayjs());
    void health.refetch();
    void stats.refetch();
    void alerts.refetch();
    void processes.refetch();
    void network.refetch();
    void networkStats.refetch();
    void dns.refetch();
    void filesCreated.refetch();
    void filesWritten.refetch();
    void quarantine.refetch();
  };

  function switchWindow(key: WindowKey) {
    setWindowKey(key);
    setAnchor(dayjs());
  }

  return (
    <section className="page-shell">
      <PageHeading
        title="态势大屏"
        description="服务状态、风险指标与进程 / 文件 / 网络 / 告警的行为关联图谱。"
        actions={
          <div className="board-actions">
            <Segmented
              value={windowKey}
              onChange={(value) => switchWindow(value as WindowKey)}
              options={WINDOW_PRESETS.map(({ key, label }) => ({ value: key, label }))}
              aria-label="时间窗切换"
            />
            <Button icon={<ReloadOutlined />} onClick={refresh}>刷新</Button>
          </div>
        }
      />

      {offline && (
        <Alert
          type="warning"
          showIcon
          message="后台服务未启动"
          description="态势数据无法读取。请检查本机安全服务状态，或在「设置 → 系统健康」中运行诊断。"
          style={{ marginBottom: 16 }}
        />
      )}

      {/* KPI 卡：全部来自真实接口；对应查询失败时显式标注不可用 */}
      <div className="board-kpis" role="list" aria-label="态势指标">
        <div className="surface kpi-card" role="listitem">
          <span className="kpi-label">服务状态</span>
          <span className="kpi-value">
            {health.isPending && !health.data ? '检查中' : offline
              ? '离线'
              : healthMeta
                ? <Tag color={healthMeta.color}>{healthMeta.label}</Tag>
                : '不可用'}
          </span>
        </div>
        <div className="surface kpi-card" role="listitem">
          <span className="kpi-label">今日事件数</span>
          <span className="kpi-value">{stats.data ? stats.data.today_new : stats.isError ? '不可用' : '—'}</span>
        </div>
        <div className="surface kpi-card" role="listitem">
          <span className="kpi-label">告警数（窗口内）</span>
          <span className="kpi-value">{stats.data ? stats.data.total : stats.isError ? '不可用' : '—'}</span>
        </div>
        <div className="surface kpi-card" role="listitem">
          <span className="kpi-label">活跃进程（本页）</span>
          <span className="kpi-value">
            {processes.data
              ? <Tooltip title={`本页上限 ${BOARD_LIST_LIMITS.processes} 条，非全量计数`}>{runningProcesses}</Tooltip>
              : processes.isError ? '不可用' : '—'}
          </span>
        </div>
        <div className="surface kpi-card" role="listitem">
          <span className="kpi-label">网络连接</span>
          <span className="kpi-value">{networkStats.data ? networkStats.data.total : networkStats.isError ? '不可用' : '—'}</span>
        </div>
        <div className="surface kpi-card" role="listitem">
          <span className="kpi-label">隔离数量</span>
          <span className="kpi-value">{quarantine.data ? quarantinedCount : quarantine.isError ? '不可用' : '—'}</span>
        </div>
      </div>

      <div className="board-layout">
        {/* 关系图主区域 */}
        <section className="surface board-graph" aria-label="行为关联图谱">
          <header className="section-header">
            <h2 className="section-title">行为关联图谱</h2>
            <span className="board-graph-meta">
              节点 {model.nodes.length} · 边 {model.edges.length} · 窗口内最近 {BOARD_LIST_LIMITS.alerts} 条告警
            </span>
          </header>
          {sourcesExhausted && model.nodes.length === 0
            ? <PanelState failure={{ offline, auth: false, degraded: false, detail: '各数据源查询均失败，请检查服务状态后重试。' }} retry={refresh} empty="暂无数据" />
            : <ThreatGraph model={model} onSelectNode={setSelection} />}
        </section>

        {/* 最近高危告警时间线 */}
        <section className="surface board-timeline" aria-label="最近高危告警">
          <header className="section-header">
            <h2 className="section-title">最近高危告警</h2>
          </header>
          {alerts.isError && (
            <Alert type="error" showIcon message="告警查询失败" description={requestFailure(alerts.error).detail} />
          )}
          {!alerts.isError && timeline.length === 0 && (
            <PanelState loading={alerts.isPending} empty="窗口内没有高危（高 / 严重）告警" />
          )}
          {timeline.length > 0 && (
            <ul className="board-timeline-list">
              {timeline.map((alert) => {
                const level = riskLevelMeta(alert.risk_level);
                return (
                  <li key={`${alert.event_id}-${alert.detected_at}`}>
                    <button
                      type="button"
                      onClick={() => setSelection({ kind: 'alert', alert })}
                      data-testid="board-timeline-item"
                    >
                      <Tag color={level.color}>{level.label}</Tag>
                      <strong>{alert.rule_id}</strong>
                      <span>{alert.reason || '（无原因描述）'}</span>
                      <time dateTime={alert.detected_at}>{formatTime(alert.detected_at)}</time>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      </div>

      <NodeDrawer
        selection={selection}
        window={{ start: win.start, end: win.end }}
        onClose={() => setSelection(null)}
      />
    </section>
  );
}
