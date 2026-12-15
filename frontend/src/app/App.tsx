import { useEffect, useMemo, useState } from 'react';
import { buildRiskEventQuery } from '../features/detection/query';
import { decodeReviews, reviewId, REVIEW_KEY } from '../features/detection/review';
import type { ReviewPreferences } from '../features/detection/Alerts';
import HomePage from '../features/shell/HomePage';
import WorkPage from '../features/shell/WorkPage';
import LibraryPage from '../features/shell/LibraryPage';
import { AegirnModal, Btn, NoticeBar, kv, useNotice } from '../features/shell/ui';
import { BrandMark, Icon } from '../lib/icons';
import { WindowControls } from './shell/WindowControls';
import ThreatBoardPage from '../features/threatboard/ThreatBoardPage';
import SmartSecurity from '../features/smart/SmartSecurity';
import type { CapacityMetrics, RiskEventSummary, StorageBackend } from '../types/api';
import { decodeTheme, ProductTheme, useLocalPreference } from './presentation';
import { useDetectionRulesQuery, useHealthQuery, useMonitoringMetricsQuery, useRiskEventListQuery, useStorageBackendQuery } from '../services/queries';
import { useStorageBackendMutation } from '../services/mutations';
import BackendStatusAlert from '../features/diagnostics/BackendStatusAlert';
import { useRuntimeStore } from '../store/runtimeStore';
import { formatBytes, formatCount, formatPercent, formatRate } from '../lib/format';

/**
 * 主壳：与原型（最新的.html）一致的 62px 标题栏 / 主区 / 33px 状态栏三段窗口。
 * 视图状态机：0 防护中心 · 1 安全提醒 · 2 活动追踪 · 3 隔离区 · 4 信任；5 态势大屏 / 6 智能安全为保留页（不在主导航）。
 */
const NAV = [
  { key: 0, label: '防护中心', icon: 'home' },
  { key: 1, label: '安全提醒', icon: 'bell' },
  { key: 2, label: '活动追踪', icon: 'pulse' },
  { key: 3, label: '隔离区', icon: 'vault' },
  { key: 4, label: '信任', icon: 'trust' },
] as const;

const CAPACITY_STATE_LABEL: Record<CapacityMetrics['state'], string> = {
  normal: '正常',
  warning: '预警',
  protect: '保护中',
  recovery: '恢复中',
};

type View = 0 | 1 | 2 | 3 | 4 | 5 | 6;
type ModalKind = null | 'settings' | 'protect' | 'health' | 'storage' | 'privacy';

function useWindowsVersion(): string | null {
  const [label, setLabel] = useState<string | null>(null);
  useEffect(() => {
    const uad = (navigator as unknown as {
      userAgentData?: { getHighEntropyValues: (keys: string[]) => Promise<{ platformVersion?: string }> };
    }).userAgentData;
    if (uad?.getHighEntropyValues) {
      uad.getHighEntropyValues(['platformVersion'])
        .then((v) => {
          const major = Number((v.platformVersion ?? '0').split('.')[0]);
          setLabel(`Windows ${major >= 13 ? 11 : 10}`);
        })
        .catch(() => setLabel(null));
    }
  }, []);
  return label;
}

export default function App() {
  const [view, setView] = useState<View>(0);
  const [kind, setKind] = useState(-1);
  const [focus, setFocus] = useState<string | null>(null);
  const [searchFocusTick, setSearchFocusTick] = useState(0);
  const [modal, setModal] = useState<ModalKind>(null);
  const [advanced, setAdvanced] = useState(false);
  const [advancedTarget, setAdvancedTarget] = useState<{ entity: 'alert'; entityId: string } | null>(null);
  const appearance = useLocalPreference('aegirn.appearance', 'dark', decodeTheme);
  const reviews = useLocalPreference(REVIEW_KEY, {}, decodeReviews);
  // 保留对提醒偏好键的读取：维持 usp.* → aegirn.* 的本地迁移语义（设置页当前不展示该开关）。
  const notifications = useLocalPreference('aegirn.priority-reminders', true, (value) => value !== false);
  void notifications;
  const notice = useNotice((s) => s.show);
  const online = useRuntimeStore((s) => s.online);
  const setOnline = useRuntimeStore((s) => s.setOnline);
  const setHealthStatus = useRuntimeStore((s) => s.setHealthStatus);
  const setLastSampledAt = useRuntimeStore((s) => s.setLastSampledAt);

  const health = useHealthQuery(60_000);
  const metrics = useMonitoringMetricsQuery(10_000);
  const storage = useStorageBackendQuery();
  const storageMutation = useStorageBackendMutation();
  const osVersion = useWindowsVersion();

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

  // 待确认角标：真实提醒列表 × 本机阅览状态。
  const recentQuery = useRiskEventListQuery(buildRiskEventQuery({ limit: 50 }), 60_000);
  const pendingCount = useMemo(
    () => (recentQuery.data?.items ?? []).filter((event) => !reviews.value[reviewId(event)]).length,
    [recentQuery.data, reviews.value],
  );

  function go(next: View, nextKind = -1) {
    setView(next);
    setKind(nextKind);
    if (next !== 1) setFocus(null);
    if (next !== 2) setAdvanced(false);
  }

  function openAlert(event: RiskEventSummary) {
    setFocus(reviewId(event));
    setKind(-1);
    setView(1);
  }

  function openTracking(kindIndex = -1) {
    setView(2);
    setKind(kindIndex);
    setAdvanced(false);
    setSearchFocusTick((t) => t + 1);
  }

  function openInvestigation(target: { entity: 'alert'; entityId: string } | null) {
    if (target) {
      setView(2);
      setAdvanced(true);
      setAdvancedTarget(target);
      notice('已在高级视图打开关联调查');
    }
  }

  function switchStorageBackend(backend: StorageBackend) {
    if (storage.data?.configured_backend === backend || storageMutation.isPending) return;
    storageMutation.mutate(backend, {
      onSuccess: () => notice('设置已保存，重启 AegirnService 后生效。'),
      onError: () => notice('保存失败：请查看服务端错误'),
    });
  }

  // Ctrl+K 聚焦活动追踪搜索（与原型一致）。
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.ctrlKey && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        openTracking();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const healthData = health.data ?? null;
  const serviceLabel = health.isPending ? '正在检查服务'
    : health.error ? '服务离线'
      : healthData ? (healthData.status === 'healthy' ? '服务正常' : healthData.status === 'degraded' ? '服务降级' : '服务异常')
        : '服务未知';
  const rate = metrics.data?.metrics.event_received_per_second;
  const capacity = metrics.data?.metrics.capacity ?? null;
  const capacityText = capacity
    ? capacity.capacity_bytes > 0
      ? `${formatBytes(capacity.used_bytes)} / ${formatBytes(capacity.capacity_bytes)} · ${formatPercent(capacity.percent_used)}`
      : `${formatBytes(capacity.used_bytes)} / 未设置上限`
    : null;
  const storageErrorText = storageMutation.error
    ? (storageMutation.error instanceof Error ? storageMutation.error.message : '保存失败，请稍后重试')
    : null;
  const version = healthData?.version ? `${healthData.version.product} ${healthData.version.version}` : null;

  return (
    <ProductTheme preference={appearance.value}>
      <a className="skip-link" href="#main-content">跳到主要内容</a>
      <div className="win">
        <header className="cap" data-tauri-drag-region>
          <button type="button" className="brand" onClick={() => go(0)} title="防护中心">
            <BrandMark />AEGIRN
          </button>
          <nav aria-label="主导航">
            {NAV.map(({ key, label, icon }) => (
              <button
                key={key}
                type="button"
                className={view === key ? 'chosen' : ''}
                onClick={() => go(key)}
              >
                <Icon name={icon} size={17} />
                {label}
                {key === 1 && pendingCount > 0 && (
                  <span className="bubble" aria-label={`${pendingCount} 条待确认提醒`}>
                    {pendingCount > 99 ? '99+' : pendingCount}
                  </span>
                )}
              </button>
            ))}
          </nav>
          <div className="controls">
            <button type="button" className="icon" title="搜索本机活动 (Ctrl+K)" aria-label="搜索本机活动" onClick={() => openTracking()}>
              <Icon name="search" size={18} />
            </button>
            <button type="button" className="icon" title="设置" aria-label="设置" onClick={() => setModal('settings')}>
              <Icon name="gear" size={18} />
            </button>
            <span className="sep" />
            <WindowControls sysClassName />
          </div>
        </header>
        <main id="main-content">
          {view === 0 && (
            <HomePage
              reviews={reviews.value}
              pendingCount={pendingCount}
              onGo={(next) => go(next as View)}
              onOpenAlert={openAlert}
              onOpenMachine={() => setModal('health')}
            />
          )}
          {(view === 1 || view === 2) && (
            <WorkPage
              view={view as 1 | 2}
              kind={kind}
              onKind={setKind}
              focus={focus}
              reviews={reviews as ReviewPreferences}
              onInvestigate={openInvestigation}
              searchFocusTick={searchFocusTick}
              advanced={advanced}
              onAdvancedChange={setAdvanced}
              advancedTarget={advancedTarget}
            />
          )}
          {(view === 3 || view === 4) && <LibraryPage view={view as 3 | 4} />}
          {view === 5 && <ThreatBoardPage />}
          {view === 6 && <SmartSecurity openAlerts={() => go(1)} />}
        </main>
        <footer>
          <div className="footpart">
            <button type="button" onClick={() => setModal('health')} title="查看服务与诊断">
              <Icon name="pulse" size={15} />{serviceLabel}
            </button>
            <span className="sep" />
            <span className="res">
              {rate != null ? `采集 ${formatRate(rate)} 事件/秒` : '采集速率：暂无样本'}
              {capacityText ? ` · 容量 ${capacityText}` : ''}
            </span>
            <span className="sep extra" />
            <button type="button" className="extra" onClick={() => setModal('storage')} title="查看本地存储">
              <Icon name="data" size={13} />
              {storage.data ? `${storage.data.configured_backend === 'mysql' ? 'MySQL' : 'SQLite'}` : '存储未知'}
            </button>
          </div>
          <div className="footpart">
            <button type="button" onClick={() => setModal('privacy')} title="查看隐私与数据说明">
              <Icon name="lock" size={13} />仅本机存储
            </button>
            <span className="sep" />
            <span>{version ?? 'AEGIRN'}</span>
          </div>
        </footer>
      </div>

      {modal === 'settings' && (
        <AegirnModal title="设置" onClose={() => setModal(null)}>
          <button type="button" className="menuBtn" onClick={() => setModal('protect')}>
            <Icon name="tune" size={20} color="#c1fa71" />
            <span className="grow">防护策略<small>检测与采集运行状态（切换接口未提供）</small></span>
            <Icon name="right" size={16} color="#939aa4" />
          </button>
          <button type="button" className="menuBtn" onClick={() => setModal('health')}>
            <Icon name="pc" size={20} color="#c1fa71" />
            <span className="grow">服务与诊断<small>AegirnService · {serviceLabel}</small></span>
            <Icon name="right" size={16} color="#939aa4" />
          </button>
          <button type="button" className="menuBtn" onClick={() => setModal('storage')}>
            <Icon name="data" size={20} color="#c1fa71" />
            <span className="grow">本地存储<small>{storage.data ? `${storage.data.configured_backend === 'mysql' ? 'MySQL' : 'SQLite'} · 本机数据` : '存储后端未知'}</small></span>
            <Icon name="right" size={16} color="#939aa4" />
          </button>
          <button type="button" className="menuBtn" onClick={() => setModal('privacy')}>
            <Icon name="lock" size={20} color="#c1fa71" />
            <span className="grow">隐私与数据<small>数据留在这台设备上</small></span>
            <Icon name="right" size={16} color="#939aa4" />
          </button>
          <button type="button" className="menuBtn" onClick={() => { setModal(null); go(5); }}>
            <Icon name="spark" size={20} color="#c1fa71" />
            <span className="grow">态势大屏<small>行为关联图谱与高危时间线（保留功能）</small></span>
            <Icon name="right" size={16} color="#939aa4" />
          </button>
          <button type="button" className="menuBtn" onClick={() => { setModal(null); go(6); }}>
            <Icon name="spark" size={20} color="#c1fa71" />
            <span className="grow">智能安全<small>本机个人画像与分析历史（保留功能）</small></span>
            <Icon name="right" size={16} color="#939aa4" />
          </button>
        </AegirnModal>
      )}

      {modal === 'protect' && <ProtectModal onClose={() => setModal('settings')} />}

      {modal === 'health' && (
        <AegirnModal title="服务与诊断" onClose={() => setModal(null)}>
          <p>{osVersion ?? 'Windows'}　·　主机名：接口未提供</p>
          {kv('AegirnService', serviceLabel)}
          {kv('运行身份', '服务 SYSTEM · 界面普通用户')}
          {kv('ETW 采集', healthData ? `${(healthData.modules ?? []).filter((m) => m.status === 'healthy').length} / ${(healthData.modules ?? []).length} 模块在线` : '不可用')}
          {kv('事件管道', healthData?.pipeline ? healthData.pipeline.status : '不可用')}
          {kv('本地 API', '127.0.0.1:8787 · 令牌鉴权')}
          {kv('资源占用', 'CPU / 内存：接口未提供')}
          <p>缺少的接口：主机名与进程资源占用查询。</p>
          <div className="actions">
            <Btn variant="lime" icon="check" onClick={() => setModal(null)}>完成</Btn>
          </div>
        </AegirnModal>
      )}

      {modal === 'storage' && (
        <AegirnModal title="本地存储" onClose={() => setModal(null)}>
          {kv('存储后端', storage.data
            ? `${storage.data.configured_backend === 'mysql' ? 'MySQL' : 'SQLite · WAL'}${storage.data.active_backend ? `（当前运行 ${storage.data.active_backend}）` : ''}`
            : '不可用')}
          {kv('容量上限 / 已用', capacityText ?? '容量数据不可用（监控快照未提供）')}
          {kv('容量状态', capacity
            ? `${CAPACITY_STATE_LABEL[capacity.state] ?? capacity.state}${capacity.protecting ? ' · 保护中' : ''}`
            : '不可用')}
          {kv('保留策略', '接口未提供；由服务端配置管理（普通事件 1 天，重要事件与提醒 90 天）')}
          {kv('容量保护与回收', capacity
            ? `服务端自动执行，已丢弃普通事件 ${formatCount(capacity.dropped_ordinary)}`
            : '服务端自动执行（容量超限时丢弃普通事件）')}
          <div className="wide">
            <div className="grow">
              <h3>切换存储后端</h3>
              <p>保存后需重启 AegirnService 才会生效。</p>
            </div>
            <Btn
              variant={storage.data?.configured_backend === 'sqlite' ? 'lime' : ''}
              disabled={storageMutation.isPending}
              onClick={() => switchStorageBackend('sqlite')}
            >
              SQLite
            </Btn>
            <Btn
              variant={storage.data?.configured_backend === 'mysql' ? 'lime' : ''}
              disabled={storageMutation.isPending}
              onClick={() => switchStorageBackend('mysql')}
            >
              MySQL
            </Btn>
          </div>
          {storageMutation.isSuccess && <p>设置已保存，重启 AegirnService 后生效。</p>}
          {storageErrorText && <p className="amber">保存失败：{storageErrorText}</p>}
          {storage.data?.restart_required && (
            <p className="amber">
              当前运行后端为 {storage.data.active_backend ?? '未连接'}，已选择 {storage.data.configured_backend}；请重启 AegirnService 后生效。
            </p>
          )}
          {storage.data?.configured_backend === 'mysql' && !storage.data.mysql_configured && (
            <p className="amber">MySQL 连接未配置：请设置 AEGIRN_DATABASE_URL 后再重启服务。</p>
          )}
          <p>缺少的接口：保留策略读写。</p>
          <div className="actions">
            <Btn variant="lime" icon="check" onClick={() => setModal(null)}>完成</Btn>
          </div>
        </AegirnModal>
      )}

      {modal === 'privacy' && (
        <AegirnModal title="隐私与数据" onClose={() => setModal(null)}>
          <p>
            采集（ETW）、规则检测、行为关联与证据存储均在本机 AegirnService 与本地数据库中完成；
            界面通过 127.0.0.1 本机 API（令牌鉴权）读取数据，不连接云端服务。
          </p>
          <p>
            外观、提醒阅览状态等偏好保存在本应用 WebView 的本地存储中。
            服务与诊断日志仅写入本机日志目录。隔离文件的恢复与删除由服务端执行并校验 SHA-256。
          </p>
          <div className="actions">
            <Btn variant="lime" icon="check" onClick={() => setModal(null)}>完成</Btn>
          </div>
        </AegirnModal>
      )}

      {online === false && <BackendStatusAlert />}
      <NoticeBar />
    </ProductTheme>
  );
}

/** 防护策略弹层：四类防护的真实运行状态（检测规则启用状态 + 采集器健康）；后端未提供开关接口，因此为只读展示。 */
function ProtectModal({ onClose }: { onClose: () => void }) {
  const notice = useNotice((s) => s.show);
  const health = useHealthQuery(60_000);
  const rulesQuery = useDetectionRulesQuery();
  const rules = rulesQuery.data ?? [];
  const enabledOf = (prefix: string) => {
    const matched = rules.filter((rule) => rule.id.startsWith(prefix));
    if (matched.length === 0) return null;
    return matched.every((rule) => rule.enabled);
  };
  const collector = health.data?.modules.find((module) => module.name === 'collector-windows');
  const rows = [
    {
      icon: 'pulse', label: '行为关联检测', desc: '关联进程、文件与网络证据，合并重复告警',
      on: rules.length === 0 ? null : rules.some((rule) => rule.enabled),
    },
    { icon: 'file', label: '恶意文件落地检测', desc: '异步 SHA-256 本地黑名单核验', on: enabledOf('detect.malicious_file_drop') ?? enabledOf('detect.suspicious_file_drop') },
    { icon: 'layers', label: '持久化监测', desc: '注册表 Run / RunOnce、启动目录、计划任务', on: enabledOf('detect.persistence') },
    {
      icon: 'net', label: '大文件写入与外发监测', desc: '聚合进程写入与外发流量，达到阈值时提醒',
      on: collector ? collector.status === 'healthy' : null,
    },
  ];
  return (
    <AegirnModal title="防护策略" onClose={onClose}>
      {rows.map((row) => (
        <div className="wide" key={row.label}>
          <Icon name={row.icon} size={20} color={row.on === false ? '#848890' : '#c1fa71'} />
          <div className="grow">
            <h3>{row.label}</h3>
            <p>{row.desc}{row.on === null ? ' · 状态未知' : ''}</p>
          </div>
          <button
            type="button"
            role="switch"
            aria-label={row.label}
            aria-checked={row.on === true}
            aria-disabled="true"
            className={`switch${row.on === true ? ' on' : ''}`}
            title="后端未提供策略切换接口，当前为只读状态"
            onClick={() => notice('缺少策略切换接口：该开关由服务端配置管理')}
          />
        </div>
      ))}
      <p>缺少的接口：防护策略读写（GET /api/v1/detection/rules 仅返回规则元数据，无启用状态切换）。</p>
      <div className="actions">
        <Btn variant="lime" icon="check" onClick={onClose}>完成</Btn>
      </div>
    </AegirnModal>
  );
}
