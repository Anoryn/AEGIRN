import { useEffect, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { AegirnModal, Btn, useNotice } from '../shell/ui';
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
          <div className="settings-nav-brand">AEGIRN</div>
          <div className="settings-nav-title">设置分类</div>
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
                  <div className="settings-status tone-warn" role="status">防护已暂停（可在系统托盘恢复）</div>
                )}
                {loading && <div className="settings-status tone-info" role="status">策略读取中…</div>}
                {policyQuery.error && (
                  <div className="settings-status tone-error" role="alert">策略接口不可用：{describeError(policyQuery.error)}</div>
                )}
                {submitError && (
                  <div className="settings-status tone-error" role="alert">{submitError}</div>
                )}
                <div className="settings-section">
                  <div className="settings-section-head">
                    <h4>防护开关</h4>
                    <small>关闭前会二次确认，避免误操作</small>
                  </div>
                  <div className="settings-policy-list">
                    {ROWS.map((row) => {
                      const on = policy ? policy[row.field] : null;
                      const isBusy = busy === row.field;
                      const confirming = pendingOff === row.field && policy !== undefined;
                      return (
                        <div className="settings-policy-row" key={row.field}>
                          <span className="settings-policy-icon">
                            <Icon name={row.icon} size={18} color={on === false ? '#848890' : '#c1fa71'} />
                          </span>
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
                                <div className="settings-policy-confirm-actions">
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
                  </div>
                </div>
                {policyQuery.error && (
                  <div className="actions">
                    <Btn onClick={() => void policyQuery.refetch()} disabled={policyQuery.isFetching}>
                      重试读取
                    </Btn>
                  </div>
                )}
              </>
            )}

            {active === 'health' && (
              <>
                <p className="settings-os-line">
                  {osVersion ?? 'Windows'}{version ? ` · ${version}` : ''}　·　主机名：接口未提供
                </p>
                <div className="settings-health-layout">
                  <div className="settings-section">
                    <div className="settings-section-head"><h4>运行概览</h4></div>
                    <div className="settings-info-grid settings-info-grid-single">
                      <div className="settings-info-card">
                        <span className="settings-info-label">AegirnService</span>
                        <span className="settings-info-value">{serviceLabel}</span>
                      </div>
                      <div className="settings-info-card">
                        <span className="settings-info-label">运行身份</span>
                        <span className="settings-info-value">服务 SYSTEM · 界面普通用户</span>
                      </div>
                      <div className="settings-info-card">
                        <span className="settings-info-label">ETW 采集</span>
                        <span className="settings-info-value">{healthData ? `${(healthData.modules ?? []).filter((m) => m.status === 'healthy').length} / ${(healthData.modules ?? []).length} 模块在线` : '不可用'}</span>
                      </div>
                      <div className="settings-info-card">
                        <span className="settings-info-label">事件管道</span>
                        <span className="settings-info-value">{healthData?.pipeline ? healthData.pipeline.status : '不可用'}</span>
                      </div>
                      <div className="settings-info-card">
                        <span className="settings-info-label">本地 API</span>
                        <span className="settings-info-value">127.0.0.1:8787 · 令牌鉴权</span>
                      </div>
                      <div className="settings-info-card">
                        <span className="settings-info-label">资源占用</span>
                        <span className="settings-info-value">CPU / 内存：接口未提供</span>
                      </div>
                    </div>
                  </div>
                  <div className="settings-section">
                    <div className="settings-section-head"><h4>服务健康自检</h4></div>
                    <ServiceHealthChecks />
                  </div>
                </div>
                <p className="settings-note">缺少的接口：主机名与进程资源占用查询。</p>
              </>
            )}

            {active === 'storage' && (
              <div className="settings-info-grid settings-info-grid-single">
                <div className="settings-info-card">
                  <span className="settings-info-label">SQLite 默认路径</span>
                  <span className="settings-info-value">{'<data_root>\\var\\aegirn.db'}</span>
                </div>
                <div className="settings-info-card">
                  <span className="settings-info-label">容量上限 / 已用</span>
                  <span className="settings-info-value">{capacityText ?? '容量数据不可用（监控快照未提供）'}</span>
                </div>
                <div className="settings-info-card">
                  <span className="settings-info-label">容量状态</span>
                  <span className="settings-info-value">{capacity
                    ? `${CAPACITY_STATE_LABEL[capacity.state] ?? capacity.state}${capacity.protecting ? ' · 保护中' : ''}`
                    : '不可用'}</span>
                </div>
              </div>
            )}

            {active === 'privacy' && (
              <>
                <div className="settings-privacy-card">
                  <h4>本机处理</h4>
                  <p>
                    采集（ETW）、规则检测、行为关联与证据存储均在本机 AegirnService 与本地数据库中完成；
                    界面通过 127.0.0.1 本机 API（令牌鉴权）读取数据，不连接云端服务。
                  </p>
                </div>
                <div className="settings-privacy-card">
                  <h4>本地偏好与日志</h4>
                  <p>
                    外观、提醒阅览状态等偏好保存在本应用 WebView 的本地存储中。
                    服务与诊断日志仅写入本机日志目录。隔离文件的恢复与删除由服务端执行并校验 SHA-256。
                  </p>
                </div>
              </>
            )}

            {active === 'extra' && (
              <>
                <button
                  type="button"
                  className="settings-extra-row"
                  onClick={() => onOpenView(5)}
                >
                  <span className="settings-extra-icon"><Icon name="spark" size={16} color="var(--hi)" /></span>
                  <span className="settings-extra-text">
                    态势大屏
                    <small>行为关联图谱与高危时间线（保留功能）</small>
                  </span>
                  <Icon name="right" size={14} />
                </button>
                <button
                  type="button"
                  className="settings-extra-row"
                  onClick={() => onOpenView(6)}
                >
                  <span className="settings-extra-icon"><Icon name="spark" size={16} color="var(--hi)" /></span>
                  <span className="settings-extra-text">
                    智能安全
                    <small>本机个人画像与分析历史（保留功能）</small>
                  </span>
                  <Icon name="right" size={14} />
                </button>
              </>
            )}
          </div>

          <div className="settings-pane-foot">
            <span className="settings-foot-hint">所有设置仅保存在本机</span>
            <Btn variant="lime" icon="check" onClick={onClose}>完成</Btn>
          </div>
        </div>
      </div>
    </AegirnModal>
  );
}
