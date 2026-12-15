import { useCallback, useEffect, useState } from 'react';
import { Alert, Button, Select, Space, Switch, Tabs, Typography } from 'antd';
import { ApiError } from '../../services/http';
import { useStorageBackendQuery } from '../../services/queries';
import { useStorageBackendMutation } from '../../services/mutations';
import { useAppStore } from '../../store/appStore';
import type { StorageBackend, StorageBackendResponse } from '../../types/api';
import { PageHeading } from '../../app/presentation';
import type { ThemePreference } from '../../app/presentation';
import SystemHealth from '../health/SystemHealth';
import PipelineDashboard from '../pipeline/PipelineDashboard';

const storageOptions = [
  { value: 'sqlite', label: 'SQLite（默认，零配置）' },
  { value: 'mysql', label: 'MySQL（高级，需已配置连接）' },
];

const appearanceOptions = [
  { value: 'system', label: '跟随系统' }, { value: 'light', label: '浅色' }, { value: 'dark', label: '深色' },
];

export default function Settings({ appearance, notifications, openHealth }: {
  appearance: { value: ThemePreference; save: (value: ThemePreference) => boolean; storageError: boolean };
  notifications: { value: boolean; save: (value: boolean) => boolean; storageError: boolean };
  openHealth: boolean;
}) {
  const [view, setView] = useState(openHealth ? 'health' : 'preferences');
  const storageQuery = useStorageBackendQuery();
  const storageMutation = useStorageBackendMutation();
  const storeBackend = useAppStore((state) => state.storageBackend);
  const setStoreBackend = useAppStore((state) => state.setStorageBackend);
  const storage: StorageBackendResponse | null = storageQuery.data ?? null;
  const storageSaving = storageMutation.isPending;
  const mutationError = storageMutation.error
    ? (storageMutation.error instanceof ApiError ? storageMutation.error.message : '保存失败，请重试')
    : null;
  const storageError = storageQuery.error
    ? (storageQuery.error instanceof ApiError ? storageQuery.error.message : '无法读取存储后端设置')
    : mutationError;
  const storageNotice = storageMutation.isSuccess ? '设置已保存，重启 AegirnService 后生效。' : null;

  useEffect(() => {
    if (storage) setStoreBackend(storage.configured_backend);
  }, [storage, setStoreBackend]);

  const loadStorage = useCallback(() => { void storageQuery.refetch(); }, [storageQuery]);

  const changeStorage = (backend: StorageBackend) => {
    storageMutation.reset();
    storageMutation.mutate(backend);
  };
  return (
    <section className="page-shell">
      <PageHeading title="设置" description="管理桌面外观，查看监测范围、数据与服务状态。" />
      <Tabs className="subview-tabs" activeKey={view} onChange={setView} items={[
        { key: 'preferences', label: '应用与隐私' }, { key: 'health', label: '服务状态' }, { key: 'pipeline', label: '系统维护' },
      ]} />
      <div className="embedded-page">
        {view === 'preferences' && (
          <>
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
              <div><dt><label htmlFor="storage-backend">存储后端</label><small>默认 SQLite，零配置；MySQL 为高级选项，需先配置连接。</small></dt>
                <dd><Select<StorageBackend> id="storage-backend" className="appearance-select"
                  loading={storageSaving}
                  value={storage?.configured_backend ?? storeBackend}
                  options={storageOptions}
                  onChange={changeStorage} /></dd></div>
              <div><dt>数据存储与保留<small>SQLite 数据库位于 &lt;data_root&gt;\var\aegirn.db。保留策略由服务端管理。</small></dt>
                <dd><Space size="small"><Button type="link" onClick={() => setView('pipeline')}>查看存储诊断</Button>
                  <Button type="link" onClick={loadStorage}>刷新状态</Button></Space></dd></div>
              <div><dt>AI 服务与隐私<small>个人画像与提醒阅览状态保存在此应用的本地存储。</small></dt><dd>AI 服务未接入</dd></div>
            </dl>
            {appearance.storageError && <Alert type="error" showIcon message="无法保存外观设置，请重试。" />}
            {notifications.storageError && <Alert type="error" showIcon message="无法保存提醒设置，请重试。" />}
            {storageError && <Alert type="error" showIcon message={storageError} />}
            {storageNotice && <Alert type="success" showIcon message={storageNotice} />}
            {storage?.restart_required && <Alert type="warning" showIcon
              message={`当前运行后端为 ${storage.active_backend ?? '未连接'}，已选择 ${storage.configured_backend}；重启 AegirnService 后生效。`}
              description="以管理员身份运行：net stop AegirnService && net start AegirnService" />}
            {storage?.configured_backend === 'mysql' && !storage.mysql_configured && (
              <Alert type="warning" showIcon message="MySQL 连接未配置：请设置 AEGIRN_DATABASE_URL 后再重启服务。" />
            )}
            <Typography.Text type="secondary">切换后端后必须重启本机 AegirnService 才会生效。</Typography.Text>
          </section>
          <section className="surface preference-panel" style={{ marginTop: 16 }}>
            <h2 className="section-title">隐私与数据边界</h2>
            <p className="muted" style={{ marginTop: 10 }}>
              采集（ETW）、规则检测、行为关联与证据存储均在本机 AegirnService 与本地数据库中完成；
              界面通过 127.0.0.1 本机 API（令牌鉴权）读取数据，不连接云端服务。
              外观、提醒阅览状态等偏好保存在本应用 WebView 的本地存储中。
              服务与诊断日志仅写入本机日志目录；如需修改采集范围，请查看服务状态中的采集器配置说明。
            </p>
          </section>
          </>
        )}
        {view === 'health' && <SystemHealth />}
        {view === 'pipeline' && <PipelineDashboard />}
      </div>
    </section>
  );
}
