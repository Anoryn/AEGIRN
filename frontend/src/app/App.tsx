import { useEffect, useRef, useState } from 'react';
import {
  ApartmentOutlined, BellOutlined, ClusterOutlined, DesktopOutlined, HomeOutlined,
  LockOutlined, ScanOutlined, SettingOutlined, ThunderboltOutlined,
} from '@ant-design/icons';
import Overview from '../features/dashboard/Overview';
import Alerts from '../features/detection/Alerts';
import { sourceEventWindow } from '../features/detection/query';
import { decodeReviews, REVIEW_KEY } from '../features/detection/review';
import Insights from '../features/insights/Insights';
import QuarantinePage from '../features/quarantine/QuarantinePage';
import type { InvestigationTarget } from '../features/investigation/InvestigationPage';
import type { InsightsContext } from '../features/insights/navigation';
import SmartSecurity from '../features/smart/SmartSecurity';
import ThreatBoardPage from '../features/threatboard/ThreatBoardPage';
import Settings from '../features/settings/Settings';
import type { RiskEventSummary, RiskLevel } from '../types/api';
import { decodeTheme, ProductTheme, useLocalPreference } from './presentation';
import { useAppStore } from '../store/appStore';
import { useRuntimeStore } from '../store/runtimeStore';
import { useHealthQuery } from '../services/queries';
import BackendStatusAlert from '../features/diagnostics/BackendStatusAlert';

const navigation = [
  { key: 'overview', label: '首页', icon: HomeOutlined },
  { key: 'board', label: '态势大屏', icon: ClusterOutlined },
  { key: 'alerts', label: '安全提醒', icon: BellOutlined },
  { key: 'quarantine', label: '隔离区', icon: LockOutlined },
  { key: 'insights', label: '安全洞察', icon: ScanOutlined },
  { key: 'smart', label: '智能安全', icon: ThunderboltOutlined },
  { key: 'settings', label: '设置', icon: SettingOutlined },
] as const;

type Page = (typeof navigation)[number]['key'];
type AlertEntry = { level?: RiskLevel; event?: RiskEventSummary; statistics?: boolean };

export default function App() {
  const [selected, setSelected] = useState<Page>('overview');
  const [alerts, setAlerts] = useState<AlertEntry>({});
  const [openHealth, setOpenHealth] = useState(false);
  const [investigation, setInvestigation] = useState<InvestigationTarget | null>(null);
  const [insightsContext, setInsightsContext] = useState<InsightsContext | null>(null);
  const main = useRef<HTMLElement>(null);
  const appearance = useLocalPreference('aegirn.appearance', 'system', decodeTheme);
  const reviews = useLocalPreference(REVIEW_KEY, {}, decodeReviews);
  const notifications = useLocalPreference('aegirn.priority-reminders', true, (value) => value !== false);
  const setTheme = useAppStore((state) => state.setTheme);
  useEffect(() => { setTheme(appearance.value); }, [appearance.value, setTheme]);

  // 应用级健康探测：任何页面都能判定本机服务是否可用，供离线诊断面板使用。
  const health = useHealthQuery(60_000);
  const setOnline = useRuntimeStore((state) => state.setOnline);
  const setHealthStatus = useRuntimeStore((state) => state.setHealthStatus);
  const setLastSampledAt = useRuntimeStore((state) => state.setLastSampledAt);
  useEffect(() => {
    if (health.data) {
      setOnline(true);
      setHealthStatus(health.data.status);
      setLastSampledAt(health.data.generated_at);
    } else if (health.error) {
      setOnline(false);
      setHealthStatus(null);
    }
  }, [health.data, health.error, setHealthStatus, setLastSampledAt, setOnline]);

  /** 从风险详情等入口跳转到安全洞察的对应页面，并携带真实标识作为初始筛选。 */
  function openInsightsContext(target: InsightsContext) {
    if (target.view === 'investigation' && target.processInstanceId) {
      setInvestigation({ entity: 'process', entityId: target.processInstanceId });
    } else {
      setInvestigation(null);
    }
    setInsightsContext(target);
    navigate('insights');
  }

  function navigate(page: Page) {
    if (selected === page) return;
    setSelected(page);
    window.scrollTo(0, 0);
    main.current?.focus({ preventScroll: true });
  }

  return (
    <ProductTheme preference={appearance.value}>
      <a className="skip-link" href="#main-content">跳到主要内容</a>
      <div className="desktop-shell">
        <aside className="desktop-rail">
          <div className="desktop-brand">
            <span className="brand-symbol"><ApartmentOutlined /></span>
            <div><strong>AEGIRN 安全中枢</strong><small>个人数字安全</small></div>
          </div>
          <nav className="desktop-nav" aria-label="主导航">
            {navigation.map(({ key, label, icon: Icon }) => (
              <button key={key} type="button" aria-current={key === selected ? 'page' : undefined} onClick={() => {
                if (key === 'alerts') setAlerts({});
                if (key === 'settings') setOpenHealth(false);
                if (key === 'insights') {
                  setInvestigation(null);
                  setInsightsContext(null);
                }
                navigate(key);
              }}>
                <Icon />{label}
              </button>
            ))}
          </nav>
          <div className="desktop-device"><DesktopOutlined /> 当前设备 · Windows</div>
        </aside>
        <main className="desktop-content" id="main-content" tabIndex={-1} ref={main}>
          <div className="desktop-context" aria-hidden="true">个人安全工作区 <span>／</span> {navigation.find(({ key }) => selected === key)?.label}</div>
          <div className="desktop-inner">
            <BackendStatusAlert />
            {selected === 'overview' && <Overview reviews={reviews.value} showPriority={notifications.value} onNavigateToAlerts={(level, event, statistics) => {              setAlerts({ level, event, statistics });
              navigate('alerts');
            }} onNavigateToHealth={() => {
              setOpenHealth(true);
              navigate('settings');
            }} />}
            {selected === 'board' && <ThreatBoardPage />}
            {selected === 'alerts' && <Alerts entry={alerts} reviews={reviews} onOpenContext={openInsightsContext}
              onInvestigate={(event) => {
                const window = sourceEventWindow(event.event_time ?? event.detected_at, null);
                setInvestigation({ entity: 'alert', entityId: event.event_id, start: window?.start, end: window?.end });
                navigate('insights');
              }} />}
            {selected === 'quarantine' && <QuarantinePage />}
            {selected === 'insights' && <Insights initialInvestigation={investigation} initialContext={insightsContext} />}
            {selected === 'smart' && <SmartSecurity openAlerts={() => {
              setAlerts({});
              navigate('alerts');
            }} />}
            {selected === 'settings' && <Settings appearance={appearance} notifications={notifications} openHealth={openHealth} />}
          </div>
        </main>
      </div>
    </ProductTheme>
  );
}
