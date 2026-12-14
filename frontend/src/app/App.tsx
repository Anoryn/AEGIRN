import { useRef, useState } from 'react';
import {
  ApartmentOutlined, BellOutlined, DesktopOutlined, HomeOutlined,
  ScanOutlined, SettingOutlined, ThunderboltOutlined,
} from '@ant-design/icons';
import Overview from '../features/dashboard/Overview';
import Alerts from '../features/detection/Alerts';
import { sourceEventWindow } from '../features/detection/query';
import { decodeReviews, REVIEW_KEY } from '../features/detection/review';
import Insights from '../features/insights/Insights';
import type { InvestigationTarget } from '../features/investigation/InvestigationPage';
import SmartSecurity from '../features/smart/SmartSecurity';
import Settings from '../features/settings/Settings';
import type { RiskEventSummary, RiskLevel } from '../types/api';
import { decodeTheme, ProductTheme, useLocalPreference } from './presentation';

const navigation = [
  { key: 'overview', label: '首页', icon: HomeOutlined },
  { key: 'alerts', label: '安全提醒', icon: BellOutlined },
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
  const main = useRef<HTMLElement>(null);
  const appearance = useLocalPreference('aegirn.appearance', 'system', decodeTheme);
  const reviews = useLocalPreference(REVIEW_KEY, {}, decodeReviews);
  const notifications = useLocalPreference('aegirn.priority-reminders', true, (value) => value !== false);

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
                if (key === 'insights') setInvestigation(null);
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
            {selected === 'overview' && <Overview reviews={reviews.value} showPriority={notifications.value} onNavigateToAlerts={(level, event, statistics) => {
              setAlerts({ level, event, statistics });
              navigate('alerts');
            }} onNavigateToHealth={() => {
              setOpenHealth(true);
              navigate('settings');
            }} />}
            {selected === 'alerts' && <Alerts entry={alerts} reviews={reviews}
              onInvestigate={(event) => {
                const window = sourceEventWindow(event.event_time ?? event.detected_at, null);
                setInvestigation({ entity: 'alert', entityId: event.event_id, start: window?.start, end: window?.end });
                navigate('insights');
              }} />}
            {selected === 'insights' && <Insights initialInvestigation={investigation} />}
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
