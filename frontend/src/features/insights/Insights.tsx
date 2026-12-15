import { useState } from 'react';
import { Tabs } from 'antd';
import { PageHeading } from '../../app/presentation';
import DnsMonitor from '../dns/DnsMonitor';
import EventExplorer from '../events/EventExplorer';
import InvestigationPage from '../investigation/InvestigationPage';
import type { InvestigationTarget } from '../investigation/InvestigationPage';
import NetworkMonitor from '../network/NetworkMonitor';
import ProcessesPage from '../processes/ProcessesPage';
import type { InsightsContext, InsightsView } from './navigation';

const tabs: { key: InsightsView; label: string }[] = [
  { key: 'activity', label: '活动时间线' },
  { key: 'apps', label: '应用行为' },
  { key: 'network', label: '网络连接' },
  { key: 'dns', label: 'DNS 查询' },
  { key: 'files', label: '文件活动' },
  { key: 'investigation', label: '关联调查' },
];

export default function Insights({
  initialInvestigation,
  initialContext = null,
  initialView = null,
}: {
  initialInvestigation: InvestigationTarget | null;
  /** 由其他页面（如风险详情关联跳转）带入的视图与筛选条件。 */
  initialContext?: InsightsContext | null;
  /** 外壳导航指定的初始视图（如首页信号通道点击）。 */
  initialView?: InsightsView | null;
}) {
  const [view, setView] = useState<InsightsView>(
    initialContext?.view ?? (initialInvestigation ? 'investigation' : initialView ?? 'activity'),
  );
  const [target, setTarget] = useState(initialInvestigation);
  function investigate(next: InvestigationTarget) {
    setTarget(next);
    setView('investigation');
  }
  return (
    <section className="page-shell">
      <PageHeading title="活动追踪" description="从本机活动时间线追溯应用、文件和网络证据。" />
      <Tabs className="subview-tabs" activeKey={view} onChange={(key) => setView(key as InsightsView)} items={tabs} />
      <div className="embedded-page">
        {view === 'activity' && <EventExplorer key="activity" />}
        {view === 'apps' && <ProcessesPage onInvestigate={investigate} />}
        {view === 'network' && (
          <NetworkMonitor
            key={`network-${initialContext?.ip ?? 'default'}`}
            initialIp={
              initialContext?.ip
                ? { value: initialContext.ip, direction: initialContext.ipDirection ?? 'target' }
                : undefined
            }
            onInvestigate={investigate}
          />
        )}
        {view === 'dns' && (
          <DnsMonitor
            key={`dns-${initialContext?.domain ?? 'default'}`}
            initialQueryName={initialContext?.domain}
            onInvestigate={investigate}
          />
        )}
        {view === 'files' && <EventExplorer key="files" filesOnly />}
        {view === 'investigation' && <InvestigationPage key={target?.entityId} target={target} />}
      </div>
    </section>
  );
}
