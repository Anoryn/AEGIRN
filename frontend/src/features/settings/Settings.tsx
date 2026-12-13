import { useState } from 'react';
import { Alert, Button, Select, Switch, Tabs } from 'antd';
import { PageHeading } from '../../app/presentation';
import type { ThemePreference } from '../../app/presentation';
import SystemHealth from '../health/SystemHealth';
import PipelineDashboard from '../pipeline/PipelineDashboard';

const appearanceOptions = [
  { value: 'system', label: '跟随系统' }, { value: 'light', label: '浅色' }, { value: 'dark', label: '深色' },
];

export default function Settings({ appearance, notifications, openHealth }: {
  appearance: { value: ThemePreference; save: (value: ThemePreference) => boolean; storageError: boolean };
  notifications: { value: boolean; save: (value: boolean) => boolean; storageError: boolean };
  openHealth: boolean;
}) {
  const [view, setView] = useState(openHealth ? 'health' : 'preferences');
  return (
    <section className="page-shell">
      <PageHeading title="设置" description="管理桌面外观，查看监测范围、数据与服务状态。" />
      <Tabs className="subview-tabs" activeKey={view} onChange={setView} items={[
        { key: 'preferences', label: '应用与隐私' }, { key: 'health', label: '服务状态' }, { key: 'pipeline', label: '系统维护' },
      ]} />
      <div className="embedded-page">
        {view === 'preferences' && (
          <section className="surface preference-panel">
            <h2 className="section-title">应用偏好</h2>
            <dl className="preference-rows">
              <div><dt><label htmlFor="appearance">外观主题</label><small>应用于此设备上的安全中枢。</small></dt>
                <dd><Select<ThemePreference> id="appearance" value={appearance.value} options={appearanceOptions}
                  onChange={appearance.save} className="appearance-select" /></dd></div>
              <div><dt>首页高风险提示<small>主动显示尚未查看的高风险或严重提醒。</small></dt>
                <dd><Switch aria-label="首页高风险提示" checked={notifications.value} onChange={notifications.save} /></dd></div>
              <div><dt>监控范围<small>采集范围由本机服务配置管理，可查看采集器状态。</small></dt>
                <dd><Button type="link" onClick={() => setView('health')}>查看状态</Button></dd></div>
              <div><dt>数据存储与保留<small>存储状态可在系统维护中查看。保留策略由服务端管理。</small></dt>
                <dd><Button type="link" onClick={() => setView('pipeline')}>查看存储诊断</Button></dd></div>
              <div><dt>AI 服务与隐私<small>个人画像与提醒阅览状态保存在此应用的本地存储。</small></dt><dd>AI 服务未接入</dd></div>
            </dl>
            {appearance.storageError && <Alert type="error" showIcon message="无法保存外观设置，请重试。" />}
            {notifications.storageError && <Alert type="error" showIcon message="无法保存提醒设置，请重试。" />}
          </section>
        )}
        {view === 'health' && <SystemHealth />}
        {view === 'pipeline' && <PipelineDashboard />}
      </div>
    </section>
  );
}
