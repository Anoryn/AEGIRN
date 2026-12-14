import { useState } from 'react';
import { Tabs } from 'antd';
import { PageHeading } from '../../app/presentation';
import AlertStatsPanel from '../dashboard/AlertStatsPanel';
import type { RiskEventSummary, RiskLevel } from '../../types/api';
import RiskEventsPage from './RiskEventsPage';
import type { Reviews } from './review';
import type { InsightsContext } from '../insights/navigation';

export type ReviewPreferences = { value: Reviews; save: (next: Reviews) => boolean; storageError: boolean };

export default function Alerts({ entry, reviews, onInvestigate, onOpenContext }: {
  entry: { level?: RiskLevel; event?: RiskEventSummary; statistics?: boolean };
  reviews: ReviewPreferences;
  onInvestigate: (event: RiskEventSummary) => void;
  onOpenContext?: (target: InsightsContext) => void;
}) {
  const [view, setView] = useState(entry.statistics ? 'statistics' : 'inbox');
  const [level, setLevel] = useState(entry.level);
  return (
    <section className="page-shell">
      <PageHeading title="安全提醒" description="查看检测到的风险、关联证据与本机阅览状态。" />
      <Tabs className="subview-tabs" activeKey={view} onChange={setView} items={[
        { key: 'inbox', label: '提醒列表' },
        { key: 'statistics', label: '统计与历史' },
      ]} />
      <div className="embedded-page">
        {view === 'statistics'
          ? <AlertStatsPanel onNavigateToAlerts={(value) => { setLevel(value); setView('inbox'); }} />
          : <RiskEventsPage initialLevel={level} initialEvent={entry.event} reviews={reviews} onInvestigate={onInvestigate} onOpenContext={onOpenContext} />}
      </div>
    </section>
  );
}
