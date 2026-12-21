import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { AegirnModal, Btn, useNotice } from '../shell/ui';
import { Icon } from '../../lib/icons';
import { ApiError } from '../../services/http';
import { updateProtectionPolicy } from '../../services/protection';
import { useProtectionPolicyQuery } from '../../services/queries';
import { queryKeys } from '../../services/queryKeys';
import type { ProtectionPolicy } from '../../types/api';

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

/**
 * 防护策略弹层：读写 GET/PUT /api/v1/protection/policy 的四个防护开关。
 * - 读取中/读取失败：开关保持未知（aria-checked=false 且禁用），不误报"已开启"；
 * - 开启：直接 PUT 全量策略；
 * - 关闭：先出现内联二次确认，确认后才 PUT，取消不发请求。
 */
export default function ProtectModal({ onClose }: { onClose: () => void }) {
  const notice = useNotice((state) => state.show);
  const queryClient = useQueryClient();
  const policyQuery = useProtectionPolicyQuery(true);
  const policy: ProtectionPolicy | undefined = policyQuery.data;
  const [pendingOff, setPendingOff] = useState<PolicyField | null>(null);
  const [busy, setBusy] = useState<PolicyField | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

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

  return (
    <AegirnModal title="防护策略" onClose={onClose}>
      {policy?.paused && (
        <p role="status" data-testid="protection-paused-banner">
          防护已暂停（可在系统托盘恢复）
        </p>
      )}
      {loading && <p role="status">策略读取中…</p>}
      {policyQuery.error && (
        <p role="alert" data-testid="protection-policy-error">
          策略接口不可用：{describeError(policyQuery.error)}
        </p>
      )}
      {submitError && (
        <p role="alert" data-testid="protection-submit-error" style={{ color: '#ffb4a2' }}>
          {submitError}
        </p>
      )}
      {ROWS.map((row) => {
        const on = policy ? policy[row.field] : null;
        const isBusy = busy === row.field;
        const confirming = pendingOff === row.field && policy !== undefined;
        return (
          <div className="wide" key={row.field}>
            <Icon name={row.icon} size={20} color={on === false ? '#848890' : '#c1fa71'} />
            <div className="grow">
              <h3>{row.label}</h3>
              <p>
                {row.desc}
                {on === null ? (loading ? ' · 策略读取中' : ' · 策略接口不可用') : ''}
              </p>
              {confirming && (
                <div
                  className="confirm-off"
                  role="group"
                  aria-label={`确认关闭${row.label}`}
                  style={{ marginTop: 8 }}
                >
                  <p style={{ margin: '0 0 8px', fontSize: 12, color: '#ffb4a2' }}>
                    关闭「{row.label}」后：{row.impact} 确定要关闭吗？
                  </p>
                  <div className="actions" style={{ marginTop: 0, gap: 8 }}>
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
      <div className="actions">
        <Btn variant="lime" icon="check" onClick={onClose}>完成</Btn>
      </div>
    </AegirnModal>
  );
}
