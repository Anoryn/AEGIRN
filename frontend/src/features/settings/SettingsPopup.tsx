import { useEffect, useState } from 'react';
import type { CSSProperties } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { AegirnModal, Btn, kv, useNotice } from '../shell/ui';
import { Icon } from '../../lib/icons';
import { ApiError } from '../../services/http';
import { updateProtectionPolicy } from '../../services/protection';
import { useHealthQuery, useMonitoringMetricsQuery, useProtectionPolicyQuery } from '../../services/queries';
import { queryKeys } from '../../services/queryKeys';
import ServiceHealthChecks from '../diagnostics/ServiceHealthChecks';
import { formatBytes, formatPercent } from '../../lib/format';
import type { CapacityMetrics, ProtectionPolicy } from '../../types/api';

export type SettingsTab = 'protect' | 'health' | 'storage' | 'privacy' | 'extra';

const TABS: Array<{
  key: SettingsTab;
  label: string;
  icon: string;
  title: string;
  subtitle: string;
}> = [
  { key: 'protect', label: '防护策略', icon: 'tune', title: '防护策略', subtitle: '检测与采集防护开关' },
  { key: 'health', label: '服务与诊断', icon: 'pc', title: '服务与诊断', subtitle: 'AegirnService · 本机运行状态' },
  { key: 'storage', label: '本地存储', icon: 'data', title: '本地存储', subtitle: 'SQLite · 本机数据' },
  { key: 'privacy', label: '隐私与数据', icon: 'lock', title: '隐私与数据', subtitle: '数据留在这台设备上' },
  { key: 'extra', label: '扩展功能', icon: 'spark', title: '扩展功能', subtitle: '保留功能入口' },
];

const EXTRA_ROW_STYLE: CSSProperties = {
  display: 'flex',
  alignItems: 'center',
  gap: 10,
  width: '100%',
  padding: '10px 8px',
  border: 0,
  borderBottom: '1px solid var(--line)',
  background: 'transparent',
  color: 'var(--fg)',
  fontSize: 13,
  textAlign: 'left',
  cursor: 'pointer',
};

const CAPACITY_STATE_LABEL: Record<CapacityMetrics['state'], string> = {
  normal: '正常',
  warning: '预警',
  protect: '保护中',
  recovery: '恢复中',
};

type PolicyField =
  | 'behavior_correlation'
  | 'malicious_file_drop'
  | 'persistence_monitoring'
  | 'large_file_monitoring';

const ROWS: Array<{
  field: PolicyField;
  icon: string;
  label: string;
  desc: string;
  impact: string;
}> = [
  {
    field: 'behavior_correlation',
    icon: 'pulse',
    label: '行为关联检测',
    desc: '关联进程、文件与网络证据，合并重复告警',
    impact: '将不再关联进程、文件与网络证据，重复告警也不会合并。',
  },
  {
    field: 'malicious_file_drop',
    icon: 'file',
    label: '恶意文件落地检测',
    desc: '可疑文件落地与 SHA-256 黑名单核验',
    impact: '可疑文件落地后不再执行 SHA-256 黑名单核验。',
  },
  {
    field: 'persistence_monitoring',
    icon: 'layers',
    label: '持久化监测',
    desc: '注册表 Run / RunOnce、启动目录、计划任务',
    impact: '注册表 Run / RunOnce、启动目录与计划任务的开机自启项不再被监测。',
  },
  {
    field: 'large_file_monitoring',
    icon: 'net',
    label: '大文件写入与外发监测',
    desc: '聚合进程写入与外发流量，达到阈值时提醒',
    impact: '进程写入与外发流量达到阈值时不再提醒。',
  },
];

function describeError(error: unknown): string {
  if (error instanceof ApiError) {
    const base = error.message || `HTTP ${error.status}`;
    return error.requestId ? `${base}（请求 ID：${error.requestId}）` : base;
  }
  if (error instanceof Error && error.message) return error.message;
  return '请求失败，请稍后重试';
}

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

/**
 * 双栏固定尺寸设置窗口：左侧分类导航 + 右侧紧凑内容区，
 * 在 1080x720 固定窗口内切换设置不产生滚动条。
 * 防护策略读写 GET/PUT /api/v1/protection/policy 的四个开关，行为与原 ProtectModal 一致。
 */
export default function SettingsPopup({
  initialTab = 'protect',
  serviceLabel,
  onClose,
  onOpenView,
}: {
  initialTab?: SettingsTab;
  serviceLabel: string;
  onClose: () => void;
  onOpenView: (view: 5 | 6) => void;
}) {
  const [active, setActive] = useState<SettingsTab>(initialTab);
  const notice = useNotice((state) => state.show);
  const queryClient = useQueryClient();
  const policyQuery = useProtectionPolicyQuery(true);
  const policy: ProtectionPolicy | undefined = policyQuery.data;
  const [pendingOff, setPendingOff] = useState<PolicyField | null>(null);
  const [busy, setBusy] = useState<PolicyField | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const health = useHealthQuery(60_000);
  const metrics = useMonitoringMetricsQuery(10_000);
  const osVersion = useWindowsVersion();

  const healthData = health.data ?? null;
  const capacity = metrics.data?.metrics.capacity ?? null;
  const capacityText = capacity
    ? capacity.capacity_bytes > 0
      ? `${formatBytes(capacity.used_bytes)} / ${formatBytes(capacity.capacity_bytes)} · ${formatPercent(capacity.percent_used)}`
      : `${formatBytes(capacity.used_bytes)} / 未设置上限`
    : null;
  const version = healthData?.version ? `${healthData.version.product} ${healthData.version.version}` : null;

  const loading = policyQuery.isPending;
  const disabled = !policy || busy !== null;

  async function submit(field: PolicyField, next: boolean) {
    if (!policy || busy) return;
    setBusy(field);
    setSubmitError(null);
    try {
      const updated = await updateProtectionPolicy({ ...policy, [field]: next });
      queryClient.setQueryData(queryKeys.protection.policy(), updated);
      void queryClient.invalidateQueries({ queryKey: queryKeys.health() });
      void queryClient.invalidateQueries({ queryKey: queryKeys.riskEvents.rules() });
      void queryClient.invalidateQueries({ queryKey: queryKeys.riskEvents.all() });
      const label = ROWS.find((row) => row.field === field)?.label ?? field;
      notice(`已更新：${label} 已${next ? '开启' : '关闭'}`);
    } catch (error) {
      // 失败：不改缓存，界面保持原状态；错误优先展示 API message 与请求 ID。
      setSubmitError(`更新失败：${describeError(error)}`);
    } finally {
      setBusy(null);
      setPendingOff(null);
    }
  }

  function handleToggle(field: PolicyField) {
    if (!policy || busy) return;
    const next = !policy[field];
    if (!next) {
      // 关闭防护属危险操作：先进入内联二次确认，不直接发请求。
      setSubmitError(null);
      setPendingOff(field);
      return;
    }
    void submit(field, true);
  }

  const tab = TABS.find((item) => item.key === active) ?? TABS[0];

  return (
    <AegirnModal title="AEGIRN 设置" onClose={onClose} className="aegirn-modal settings-popup">
      <div className="settings-layout">
        <nav className="settings-nav" aria-label="设置分类">
          <div className="settings-nav-title">设置</div>
          {TABS.map((item) => {
            const isActive = item.key === active;
            return (
              <button
                key={item.key}
                type="button"
                className={`settings-nav-item${isActive ? ' active' : ''}`}
                aria-current={isActive ? 'page' : undefined}
                onClick={() => setActive(item.key)}
              >
                <Icon name={item.icon} size={16} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="settings-pane">
          <div className="settings-pane-head">
            <h3>{tab.title}</h3>
            <small>{tab.subtitle}</small>
          </div>

          <div className="settings-pane-body">
            {active === 'protect' && (
              <>
                {policy?.paused && (
                  <p role="status">防护已暂停（可在系统托盘恢复）</p>
                )}
                {loading && <p role="status">策略读取中…</p>}
                {policyQuery.error && (
                  <p role="alert">策略接口不可用：{describeError(policyQuery.error)}</p>
                )}
                {submitError && (
                  <p role="alert" style={{ color: 'var(--sp-warn-fg)' }}>{submitError}</p>
                )}
                {ROWS.map((row) => {
                  const on = policy ? policy[row.field] : null;
                  const isBusy = busy === row.field;
                  const confirming = pendingOff === row.field && policy !== undefined;
                  return (
                    <div className="settings-policy-row" key={row.field}>
                      <Icon name={row.icon} size={18} color={on === false ? '#848890' : '#c1fa71'} />
                      <div className="settings-policy-info">
                        <h4>{row.label}</h4>
                        <p>
                          {row.desc}
                          {on === null ? (loading ? ' · 策略读取中' : ' · 策略接口不可用') : ''}
                        </p>
                        {confirming && (
                          <div
                            className="settings-policy-confirm"
                            role="group"
                            aria-label={`确认关闭${row.label}`}
                          >
                            <p>
                              关闭「{row.label}」后：{row.impact} 确定要关闭吗？
                            </p>
                            <div className="actions">
                              <Btn
                                variant="danger"
                                onClick={() => void submit(row.field, false)}
                                disabled={busy !== null}
                              >
                                确认关闭
                              </Btn>
                              <Btn onClick={() => setPendingOff(null)} disabled={busy !== null}>
                                取消
                              </Btn>
                            </div>
                          </div>
                        )}
                      </div>
                      <button
                        type="button"
                        role="switch"
                        aria-label={row.label}
                        aria-checked={on === true}
                        aria-busy={isBusy || undefined}
                        disabled={disabled}
                        aria-disabled={disabled ? 'true' : undefined}
                        className={`switch${on === true ? ' on' : ''}`}
                        title={
                          !policy
                            ? loading
                              ? '策略读取中'
                              : '策略接口不可用'
                            : on
                              ? `关闭${row.label}`
                              : `开启${row.label}`
                        }
                        onClick={() => handleToggle(row.field)}
                      />
                    </div>
                  );
                })}
                {policyQuery.error && (
                  <div className="actions" style={{ marginTop: 0 }}>
                    <Btn onClick={() => void policyQuery.refetch()} disabled={policyQuery.isFetching}>
                      重试读取
                    </Btn>
                  </div>
                )}
              </>
            )}

            {active === 'health' && (
              <>
                <p className="settings-os-line" style={{ margin: '0 0 4px' }}>
                  {osVersion ?? 'Windows'}{version ? ` · ${version}` : ''}　·　主机名：接口未提供
                </p>
                {kv('AegirnService', serviceLabel)}
                {kv('运行身份', '服务 SYSTEM · 界面普通用户')}
                {kv('ETW 采集', healthData ? `${(healthData.modules ?? []).filter((m) => m.status === 'healthy').length} / ${(healthData.modules ?? []).length} 模块在线` : '不可用')}
                {kv('事件管道', healthData?.pipeline ? healthData.pipeline.status : '不可用')}
                {kv('本地 API', '127.0.0.1:8787 · 令牌鉴权')}
                {kv('资源占用', 'CPU / 内存：接口未提供')}
                <ServiceHealthChecks />
                <p className="settings-note" style={{ margin: '4px 0 0' }}>
                  缺少的接口：主机名与进程资源占用查询。
                </p>
              </>
            )}

            {active === 'storage' && (
              <>
                {kv('SQLite 默认路径', '<data_root>\\var\\aegirn.db')}
                {kv('容量上限与已用', capacityText ?? '容量数据不可用（监控快照未提供）')}
                {kv('容量状态', capacity
                  ? `${CAPACITY_STATE_LABEL[capacity.state] ?? capacity.state}${capacity.protecting ? ' · 保护中' : ''}`
                  : '不可用')}
              </>
            )}

            {active === 'privacy' && (
              <>
                <p>
                  采集（ETW）、规则检测、行为关联与证据存储均在本机 AegirnService 与本地数据库中完成；
                  界面通过 127.0.0.1 本机 API（令牌鉴权）读取数据，不连接云端服务。
                </p>
                <p>
                  外观、提醒阅览状态等偏好保存在本应用 WebView 的本地存储中。
                  服务与诊断日志仅写入本机日志目录。隔离文件的恢复与删除由服务端执行并校验 SHA-256。
                </p>
              </>
            )}

            {active === 'extra' && (
              <>
                <button
                  type="button"
                  className="settings-extra-row"
                  style={EXTRA_ROW_STYLE}
                  onClick={() => onOpenView(5)}
                >
                  <Icon name="spark" size={16} color="var(--hi)" />
                  <span style={{ flex: 1 }}>
                    态势大屏
                    <small style={{ display: 'block', marginTop: 2, fontSize: 11, color: 'var(--mut)' }}>
                      行为关联图谱与高危时间线（保留功能）
                    </small>
                  </span>
                  <Icon name="right" size={14} />
                </button>
                <button
                  type="button"
                  className="settings-extra-row"
                  style={EXTRA_ROW_STYLE}
                  onClick={() => onOpenView(6)}
                >
                  <Icon name="spark" size={16} color="var(--hi)" />
                  <span style={{ flex: 1 }}>
                    智能安全
                    <small style={{ display: 'block', marginTop: 2, fontSize: 11, color: 'var(--mut)' }}>
                      本机个人画像与分析历史（保留功能）
                    </small>
                  </span>
                  <Icon name="right" size={14} />
                </button>
              </>
            )}
          </div>

          <div className="settings-pane-foot">
            <Btn variant="lime" icon="check" onClick={onClose}>完成</Btn>
          </div>
        </div>
      </div>
    </AegirnModal>
  );
}
