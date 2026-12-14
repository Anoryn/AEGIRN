import { useEffect } from 'react';
import {
  AlertOutlined, ApiOutlined, ArrowRightOutlined, CheckCircleOutlined, DisconnectOutlined,
  DashboardOutlined, ReloadOutlined, SafetyCertificateOutlined, WarningOutlined,
} from '@ant-design/icons';
import { Button, Tag, Tooltip } from 'antd';
import { PageHeading, PanelState, requestFailure } from '../../app/presentation';
import { formatClock, formatTime, statusMeta } from '../../lib/format';
import { useHealthQuery, useRiskEventListQuery, useRiskStatsQuery } from '../../services/queries';
import { useQuarantineFileMutation } from '../../services/mutations';
import { useRuntimeStore } from '../../store/runtimeStore';
import type { RiskEventSummary, RiskLevel } from '../../types/api';
import { reviewId, reviewLabel } from '../detection/review';
import type { Reviews } from '../detection/review';
import { fileDropDisplay, fileDropKind, requestFileDropQuarantine } from '../detection/dropAlerts';
import { buildRiskEventQuery, riskLevelMeta } from '../detection/query';
import { buildAlertStatsPath } from './alertStats';
import './overview.css';

interface OverviewProps {
  reviews?: Reviews;
  onNavigateToAlerts?: (level?: RiskLevel, event?: RiskEventSummary, statistics?: boolean) => void;
  onNavigateToHealth?: () => void;
  showPriority?: boolean;
}

const POLL_MS = 60_000;
const recentPath = buildRiskEventQuery({ limit: 8 });

export default function Overview({ reviews = {}, onNavigateToAlerts, onNavigateToHealth, showPriority = true }: OverviewProps) {
  const healthQuery = useHealthQuery(POLL_MS);
  const statsQuery = useRiskStatsQuery(buildAlertStatsPath(), POLL_MS);
  const recentQuery = useRiskEventListQuery(recentPath, POLL_MS);
  const health = {
    data: healthQuery.data ?? null,
    failure: healthQuery.error ? requestFailure(healthQuery.error) : null,
    loading: healthQuery.isPending,
  };
  const stats = {
    data: statsQuery.data ?? null,
    failure: statsQuery.error ? requestFailure(statsQuery.error) : null,
    loading: statsQuery.isPending,
  };
  const recent = {
    data: recentQuery.data ?? null,
    failure: recentQuery.error ? requestFailure(recentQuery.error) : null,
    loading: recentQuery.isPending,
  };
  const loading = healthQuery.isFetching || statsQuery.isFetching || recentQuery.isFetching;
  const refresh = () => {
    void healthQuery.refetch();
    void statsQuery.refetch();
    void recentQuery.refetch();
  };
  const setUnreadAlerts = useRuntimeStore((state) => state.setUnreadAlerts);
  const quarantineFile = useQuarantineFileMutation();
  const collector = health.data?.modules.find(({ name }) => name === 'collector-windows');
  const collectorStatus = collector?.status === 'unhealthy' ? '故障'
    : collector?.status === 'starting' ? '启动中' : collector?.status === 'stopped' ? '已停止'
      : collector ? statusMeta(collector.status as Parameters<typeof statusMeta>[0]).label : '暂无状态';
  const events = (recent.data?.items ?? []).filter((event) => reviews[reviewId(event)] !== 'ignored');
  const priority = ['critical', 'high'].map((level) =>
    events.find((item) => item.risk_level === level && !reviews[reviewId(item)])).find(Boolean);
  // 服务在线状态由 App 级健康查询统一维护，这里只同步首页未读数。
  useEffect(() => {
    setUnreadAlerts(events.filter((event) => !reviews[reviewId(event)]).length);
  }, [events, reviews, setUnreadAlerts]);
  const offline = health.failure?.offline;
  const healthy = health.data?.status === 'healthy' && health.data.database_ok;
  const status = health.loading ? '正在检查安全服务' : offline ? '安全服务离线'
    : health.failure ? '安全服务状态不可用' : healthy ? '安全服务运行正常' : '安全服务需要关注';
  const heroIcon = offline ? <DisconnectOutlined /> : healthy ? <SafetyCertificateOutlined />
    : health.loading ? <SafetyCertificateOutlined /> : <WarningOutlined />;

  return (
    <div className="page-shell">
      <PageHeading title="安全总览" description="查看这台电脑的监测状态与近期风险。"
        actions={<Button icon={<ReloadOutlined />} loading={loading} onClick={refresh}>刷新状态</Button>} />
      {priority && showPriority && (
        <div className="priority-banner" role="status">
          <AlertOutlined />
          <div><strong>{riskLevelMeta(priority.risk_level).label}风险提醒待查看</strong><p>{priority.reason}</p></div>
          {onNavigateToAlerts && <Button onClick={() => onNavigateToAlerts(undefined, priority)}>查看提醒</Button>}
        </div>
      )}
      <section className="overview-hero" aria-label="安全服务状态">
        <div className="hero-symbol" data-state={healthy ? 'healthy' : 'unknown'}>{heroIcon}</div>
        <div className="hero-copy" aria-live="polite">
          <div className="hero-label"><span className={`status-dot ${healthy ? 'healthy' : ''}`} />本机安全服务</div>
          <h2>{status}</h2>
          <p>{health.failure?.detail ?? '进程 / 文件 / 网络活动实时采集，风险自动识别。'}</p>
          {health.data && <small>采样于 {formatTime(health.data.generated_at)}</small>}
        </div>
        <div className="hero-motif" aria-hidden="true"><DashboardOutlined /></div>
      </section>
      <div className="home-grid">
        <section className="surface home-risk">
          <header className="section-header">
            <h2 className="section-title">最近安全动态</h2>
            {onNavigateToAlerts && <Button type="link" onClick={() => onNavigateToAlerts()}>全部提醒 <ArrowRightOutlined /></Button>}
          </header>
          {recent.loading || recent.failure || events.length === 0
            ? <PanelState loading={recent.loading} failure={recent.failure ?? undefined} retry={refresh} empty="暂无可显示的风险事件" />
            : <ul className="security-feed">{events.slice(0, 5).map((event) => {
              const level = riskLevelMeta(event.risk_level);
              const dropKind = fileDropKind(event.rule_id);
              const drop = dropKind ? fileDropDisplay(event.reason, dropKind) : null;
              return <li key={reviewId(event)} data-drop={dropKind ?? undefined}>
                {drop
                  ? <Tag color={drop.tagColor}>{drop.tagLabel}</Tag>
                  : <Tag color={level.color}>{level.label}风险</Tag>}
                <button type="button" disabled={!onNavigateToAlerts} onClick={() => onNavigateToAlerts?.(undefined, event)}>
                  <Tooltip title={drop ? drop.tooltip : undefined} placement="topLeft">
                    <strong>{drop ? drop.text : (event.reason || '检测到风险事件')}</strong>
                  </Tooltip>
                  <span>{formatTime(event.detected_at)} · {reviewLabel(reviews[reviewId(event)])}</span>
                </button>
                {drop && <Button size="small" danger={drop.kind === 'malicious'}
                  onClick={() => void requestFileDropQuarantine(event, (input) => quarantineFile.mutateAsync(input), refresh)}>移至隔离区</Button>}
                <ArrowRightOutlined aria-hidden="true" />
              </li>;
            })}</ul>}
        </section>
        <div className="home-side">
          <section className="surface">
            <header className="section-header">
              <h2 className="section-title">今日安全概览</h2>
              {onNavigateToAlerts && <Button type="link" onClick={() => onNavigateToAlerts(undefined, undefined, true)}>统计</Button>}
            </header>
            {stats.data ? <dl className="overview-metrics">
              <div><dt>今日新增提醒</dt><dd className={stats.data.today_new > 0 ? 'metric-bad' : 'metric-ok'}>{stats.data.today_new}</dd></div>
              <div><dt>24h 高危及以上</dt><dd className={stats.data.by_level.high + stats.data.by_level.critical > 0 ? 'metric-warn' : 'metric-ok'}>{stats.data.by_level.high + stats.data.by_level.critical}</dd></div>
            </dl> : <PanelState loading={stats.loading} failure={stats.failure ?? undefined} retry={refresh} empty="暂无统计" />}
          </section>
          <section className="surface">
            <header className="section-header">
              <h2 className="section-title">运行状态</h2>
              {onNavigateToHealth && <Button type="link" onClick={onNavigateToHealth}>诊断</Button>}
            </header>
            <dl className="status-facts">
              <div><dt><ApiOutlined /> 活动采集</dt><dd>{health.loading ? '检查中' : collectorStatus}</dd></div>
              <div><dt><SafetyCertificateOutlined /> 规则检测</dt><dd>{stats.data ? '统计可读取' : stats.loading ? '检查中' : '状态未知'}</dd></div>
              <div><dt><DashboardOutlined /> AI 分析</dt><dd>未接入</dd></div>
              <div><dt><CheckCircleOutlined /> 系统健康</dt><dd>{health.data ? formatClock(health.data.generated_at) + ' 已采样' : '暂无样本'}</dd></div>
            </dl>
          </section>
        </div>
      </div>
    </div>
  );
}
