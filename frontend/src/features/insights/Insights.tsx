import { useState } from 'react';
import { Tabs } from 'antd';
import { PageHeading } from '../../app/presentation';
import DnsMonitor from '../dns/DnsMonitor';
import EventExplorer from '../events/EventExplorer';
import InvestigationPage from '../investigation/InvestigationPage';
import type { InvestigationTarget } from '../investigation/InvestigationPage';
import NetworkMonitor from '../network/NetworkMonitor';
import ProcessesPage from '../processes/ProcessesPage';

const tabs = [
  { key: 'activity', label: '活动时间线' },
  { key: 'apps', label: '应用行为' },
  { key: 'network', label: '网络连接' },
  { key: 'dns', label: 'DNS 查询' },
  { key: 'files', label: '文件活动' },
  { key: 'investigation', label: '关联调查' },
];

export default function Insights({ initialInvestigation }: { initialInvestigation: InvestigationTarget | null }) {
  const [view, setView] = useState(initialInvestigation ? 'investigation' : 'activity');
  const [target, setTarget] = useState(initialInvestigation);
  function investigate(next: InvestigationTarget) {
    setTarget(next);
    setView('investigation');
  }
  return (
    <section className="page-shell">
      <PageHeading title="安全洞察" description="从本机活动时间线追溯应用、文件和网络证据。" />
      <Tabs className="subview-tabs" activeKey={view} onChange={setView} items={tabs} />
      <div className="embedded-page">
        {view === 'activity' && <EventExplorer key="activity" />}
        {view === 'apps' && <ProcessesPage onInvestigate={investigate} />}
        {view === 'network' && <NetworkMonitor onInvestigate={investigate} />}
        {view === 'dns' && <DnsMonitor onInvestigate={investigate} />}
        {view === 'files' && <EventExplorer key="files" filesOnly />}
        {view === 'investigation' && <InvestigationPage key={target?.entityId} target={target} />}
      </div>
    </section>
  );
}
