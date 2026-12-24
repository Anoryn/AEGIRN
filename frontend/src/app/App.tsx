import { useEffect, useRef, useState } from 'react';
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
import type { CapacityMetrics, RiskEventSummary } from '../types/api';
import { decodeTheme, ProductTheme, useLocalPreference } from './presentation';
import { useHealthQuery, useMonitoringMetricsQuery } from '../services/queries';
import BackendStatusPopup from '../features/diagnostics/BackendStatusAlert';
import ServiceHealthChecks from '../features/diagnostics/ServiceHealthChecks';
import UpdateChecker from '../features/updates/UpdateChecker';
import ProtectModal from '../features/settings/ProtectModal';
import { useRuntimeStore } from '../store/runtimeStore';
import { formatBytes, formatPercent, formatRate } from '../lib/format';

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
type ModalKind = null | 'settings' | 'protect' | 'health' | 'storage' | 'privacy' | 'diagnostics';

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

  const [diagnosticsDismissed, setDiagnosticsDismissed] = useState(false);
  const lastOnline = useRef(online);

  useEffect(() => {
    if (online === false && lastOnline.current !== false) {
      // 仅在刚转为离线时自动弹出，且不与已有弹层叠加；关闭后不再反复弹出。
      if (!diagnosticsDismissed) {
        setModal((current) => (current === null ? 'diagnostics' : current));
      }
    } else if (online === true) {
      setDiagnosticsDismissed(false);
      setModal((current) => (current === 'diagnostics' ? null : current));
    }
    lastOnline.current = online;
  }, [online, diagnosticsDismissed]);

  function openServiceModal() {
    setDiagnosticsDismissed(false);
    setModal(online === false ? 'diagnostics' : 'health');
  }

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

  // 桌面端托盘通知点击：切换到「安全提醒」并聚焦对应告警（仅 Tauri 运行时）。
  useEffect(() => {
    if (typeof window === 'undefined' || !('__TAURI_INTERNALS__' in window)) return;
    let disposed = false;
    let unlisten: (() => void) | undefined;
    void import('@tauri-apps/api/event')
      .then(({ listen }) =>
        listen<{ event_id?: unknown }>('aegirn://open-alert', (event) => {
          const eventId = event?.payload?.event_id;
          if (typeof eventId !== 'string' || !eventId.trim()) return;
          setView(1);
          setKind(-1);
          setFocus(eventId);
        }),
      )
      .then((stop) => {
        if (disposed) {
          try {
            stop();
          } catch {
            /* ignore */
          }
        } else {
          unlisten = stop;
        }
      })
      .catch(() => {
        /* 非桌面端或事件接口不可用时忽略 */
      });
    return () => {
      disposed = true;
      try {
        unlisten?.();
      } catch {
        /* ignore */
      }
    };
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
              </button>
            ))}
          </nav>
          <div className="controls">
            <UpdateChecker currentVersion={healthData?.version?.version ?? null} />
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
              onGo={(next) => go(next as View)}
              onOpenAlert={openAlert}
              onOpenMachine={openServiceModal}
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
            <button type="button" onClick={openServiceModal} title="查看服务与诊断">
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
              SQLite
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
          <div className="settings-menu">
            <button type="button" className="menuBtn" onClick={() => setModal('protect')}>
              <Icon name="tune" size={20} color="#c1fa71" />
              <span className="grow">防护策略<small>检测与采集防护开关</small></span>
              <Icon name="right" size={16} color="#939aa4" />
            </button>
            <button type="button" className="menuBtn" onClick={openServiceModal}>
              <Icon name="pc" size={20} color="#c1fa71" />
              <span className="grow">服务与诊断<small>AegirnService · {serviceLabel}</small></span>
              <Icon name="right" size={16} color="#939aa4" />
            </button>
            <button type="button" className="menuBtn" onClick={() => setModal('storage')}>
              <Icon name="data" size={20} color="#c1fa71" />
              <span className="grow">本地存储<small>SQLite · 本机数据</small></span>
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
          </div>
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
          <ServiceHealthChecks />
          <div className="actions">
            <Btn variant="lime" icon="check" onClick={() => setModal(null)}>完成</Btn>
          </div>
        </AegirnModal>
      )}

      {modal === 'diagnostics' && (
        <BackendStatusPopup
          onClose={() => {
            setDiagnosticsDismissed(true);
            setModal(null);
          }}
        />
      )}

      {modal === 'storage' && (
        <AegirnModal title="本地存储" onClose={() => setModal(null)}>
          {kv('SQLite 默认路径', '<data_root>\\var\\aegirn.db')}
          {kv('容量上限 / 已用', capacityText ?? '容量数据不可用（监控快照未提供）')}
          {kv('容量状态', capacity
            ? `${CAPACITY_STATE_LABEL[capacity.state] ?? capacity.state}${capacity.protecting ? ' · 保护中' : ''}`
            : '不可用')}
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

      <NoticeBar />
    </ProductTheme>
  );
}
