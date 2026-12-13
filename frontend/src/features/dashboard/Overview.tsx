import { useState } from 'react';
import {
  AlertOutlined, ApiOutlined, ArrowRightOutlined, CheckCircleOutlined, DisconnectOutlined,
  DashboardOutlined, ReloadOutlined, SafetyCertificateOutlined, WarningOutlined,
} from '@ant-design/icons';
import { Button, Tag } from 'antd';
import { PageHeading, PanelState } from '../../app/presentation';
import { formatClock, formatTime, statusMeta } from '../../lib/format';
import { useServiceData } from '../../services/useServiceData';
import type { HealthResponse, RiskEventSummary, RiskLevel } from '../../types/api';
import { reviewId, reviewLabel } from '../detection/review';
import type { Reviews } from '../detection/review';
import { buildRiskEventQuery, riskLevelMeta } from '../detection/query';
import { buildAlertStatsPath, normalizeRiskEventPage, normalizeRiskStats } from './alertStats';
import './overview.css';

function decodeHealth(value: unknown) {
  const health = value as HealthResponse | null;
  if (!health || !['healthy', 'degraded', 'unhealthy'].includes(health.status) ||
      !Array.isArray(health.modules) || typeof health.database_ok !== 'boolean') {
    throw new Error('安全服务返回的健康状态不完整。');
  }
  return health;
}

function decodeStats(value: unknown) {
  const result = normalizeRiskStats(value);
  if (!result) throw new Error('安全服务返回的风险统计不完整。');
  return result;
}

function decodeRecent(value: unknown) {
  const result = normalizeRiskEventPage(value);
  if (!result) throw new Error('安全服务返回的事件列表不完整。');
  return result;
}

interface OverviewProps {
  reviews?: Reviews;
  onNavigateToAlerts?: (level?: RiskLevel, event?: RiskEventSummary, statistics?: boolean) => void;
  onNavigateToHealth?: () => void;
  showPriority?: boolean;
}

const POLL_MS = 60_000;
const recentPath = buildRiskEventQuery({ limit: 8 });

export default function Overview({ reviews = {}, onNavigateToAlerts, onNavigateToHealth, showPriority = true }: OverviewProps) {
  const [revision, setRevision] = useState(0);
  const health = useServiceData('/api/v1/health', revision, decodeHealth, POLL_MS);
  const stats = useServiceData(buildAlertStatsPath(), revision, decodeStats, POLL_MS);
  const recent = useServiceData(recentPath, revision, decodeRecent, POLL_MS);
  const refresh = () => setRevision((current) => current + 1);
  const loading = health.loading || stats.loading || recent.loading;
  const collector = health.data?.modules.find(({ name }) => name === 'collector-windows');
  const collectorStatus = collector?.status === 'unhealthy' ? '故障'
    : collector?.status === 'starting' ? '启动中' : collector?.status === 'stopped' ? '已停止'
      : collector ? statusMeta(collector.status as Parameters<typeof statusMeta>[0]).label : '暂无状态';
  const events = (recent.data?.items ?? []).filter((event) => reviews[reviewId(event)] !== 'ignored');
  const priority = ['critical', 'high'].map((level) =>
    events.find((item) => item.risk_level === level && !reviews[reviewId(item)])).find(Boolean);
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
          <div className="hero-label"><span className={`status-dot ${healthy ? 'healthy' : ''}`} />此设备 · 本机安全服务</div>
          <h2>{status}</h2>
          <p>{health.failure?.detail ?? '本机服务记录安全活动，并通过检测规则识别风险。'}</p>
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
              return <li key={reviewId(event)}>
                <Tag color={level.color}>{level.label}风险</Tag>
                <button type="button" disabled={!onNavigateToAlerts} onClick={() => onNavigateToAlerts?.(undefined, event)}>
                  <strong>{event.reason || '检测到风险事件'}</strong>
                  <span>{formatTime(event.detected_at)} · {reviewLabel(reviews[reviewId(event)])}</span>
                </button>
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
              <div><dt>今日新增提醒</dt><dd>{stats.data.today_new}</dd></div>
              <div><dt>近 24 小时高风险及以上</dt><dd>{stats.data.by_level.high + stats.data.by_level.critical}</dd></div>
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
