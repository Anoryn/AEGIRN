import { useState, type CSSProperties } from 'react';
import dayjs from 'dayjs';
import { useQuarantineQuery, useTrustListQuery } from '../../services/queries';
import { useDeleteQuarantineMutation, useRestoreQuarantineMutation, useAddTrustMutation, useDeleteTrustMutation } from '../../services/mutations';
import type { QuarantineRecord } from '../../services/quarantine';
import { formatBytes } from '../../lib/format';
import type { TrustItem, TrustKind } from '../../services/trust';
import { TRUST_KIND_META } from '../../services/trust';
import { Icon } from '../../lib/icons';
import { AegirnModal, Btn, ConfirmModal, EmptyHint, useNotice } from './ui';

/** 库视图：隔离区（view=3）/ 信任管理（view=4），布局与原型 library() 一致，数据全部真实。 */
export default function LibraryPage({ view }: {
  view: 3 | 4;
}) {
  const isQuarantine = view === 3;
  const notice = useNotice((s) => s.show);
  const [confirm, setConfirm] = useState<
    | { type: 'restore'; record: QuarantineRecord }
    | { type: 'delete'; record: QuarantineRecord }
    | { type: 'remove-trust'; item: TrustItem }
    | null
  >(null);
  const [trustOpen, setTrustOpen] = useState(false);
  const [trustKind, setTrustKind] = useState<TrustKind>('sha256');
  const [trustValue, setTrustValue] = useState('');
  const [trustError, setTrustError] = useState<string | null>(null);

  const quarantineQuery = useQuarantineQuery();
  const trustQuery = useTrustListQuery();
  const restore = useRestoreQuarantineMutation();
  const del = useDeleteQuarantineMutation();
  const addTrust = useAddTrustMutation();
  const removeTrust = useDeleteTrustMutation();

  const records = quarantineQuery.data ?? [];
  const rules = trustQuery.data ?? [];
  const activeRecords = records.filter((r) => r.status !== 'deleted');

  function basename(path: string): string {
    const parts = path.replace(/\\+/g, '\\').split('\\').filter(Boolean);
    return parts[parts.length - 1] ?? path;
  }

  const validators: Record<TrustKind, (v: string) => boolean> = {
    sha256: (v) => /^[0-9a-f]{64}$/i.test(v),
    process_name: (v) => /^[^\\/:*?"<>|]+\.\w+$/i.test(v),
    process_path: (v) => /^[a-z]:\\/i.test(v) || v.startsWith('\\\\'),
    file_path_prefix: (v) => /^[a-z]:\\/i.test(v) || v.startsWith('\\\\'),
  };

  return (
    <section className="work">
      <div className="toolrow">
        <h2>{isQuarantine ? '隔离区' : '信任管理'}</h2>
        <span className="tag">{isQuarantine ? `${activeRecords.length} 项` : `${rules.length} 项`}</span>
        <span className="grow" />
        {!isQuarantine && <Btn icon="add" variant="lime" onClick={() => setTrustOpen(true)}>添加信任</Btn>}
      </div>
      <div className="full">
        {isQuarantine ? (
          <>
            <p>
              文件已从原位置移出。恢复前服务会重新校验 SHA-256；原路径存在同名文件时拒绝覆盖。
            </p>
            {quarantineQuery.isPending && records.length === 0 ? (
              <p>正在读取隔离区…</p>
            ) : quarantineQuery.error ? (
              <p className="amber">隔离区读取失败：{String(quarantineQuery.error)}</p>
            ) : activeRecords.length === 0 ? (
              <EmptyHint text="隔离区为空" />
            ) : activeRecords.map((record) => (
              <div key={record.id}>
                <div className="wide">
                  <span className="node mini" style={{ '--t': '#ffc170' } as CSSProperties}>
                    <Icon name="vault" size={22} color="#ffc170" />
                  </span>
                  <div className="grow">
                    <h3>{basename(record.original_path)}</h3>
                    <p>{record.original_path}　·　{dayjs(record.created_at).format('YYYY-MM-DD HH:mm')}　·　{formatBytes(record.file_size)}</p>
                  </div>
                  <Btn icon="undo" onClick={() => setConfirm({ type: 'restore', record })}>恢复</Btn>
                  <Btn icon="trash" variant="danger" onClick={() => setConfirm({ type: 'delete', record })}>彻底删除</Btn>
                </div>
                <div className="kv"><span>SHA-256</span><span className="mono">{record.sha256 || '未记录'}</span></div>
                <div className="kv"><span>隔离原因</span><span>{record.rule_id ?? '—'}</span></div>
                <div className="kv"><span>状态</span><span>{record.status}</span></div>
              </div>
            ))}
          </>
        ) : (
          <>
            <p>匹配规则后仅抑制后续提醒，不清除原始记录。建议优先信任单一文件的 SHA-256。</p>
            {trustQuery.isPending && rules.length === 0 ? (
              <p>正在读取信任规则…</p>
            ) : trustQuery.error ? (
              <p className="amber">信任规则读取失败：{String(trustQuery.error)}</p>
            ) : rules.length === 0 ? (
              <EmptyHint text="尚未添加信任规则" />
            ) : rules.map((item) => (
              <div className="wide" key={item.id}>
                <span className="node mini" style={{ '--t': '#c1fa71' } as CSSProperties}>
                  <Icon name="trust" size={22} color="#c1fa71" />
                </span>
                <div className="grow">
                  <h3>{TRUST_KIND_META[item.kind]?.label ?? item.kind}</h3>
                  <p>{item.value}</p>
                </div>
                {item.source_rule_id && <span className="tag mono">{item.source_rule_id}</span>}
                <Btn icon="x" onClick={() => setConfirm({ type: 'remove-trust', item })}>移除</Btn>
              </div>
            ))}
          </>
        )}
      </div>

      {confirm?.type === 'restore' && (
        <ConfirmModal
          title="恢复文件"
          description={`${basename(confirm.record.original_path)} 将恢复到 ${confirm.record.original_path}。原路径存在同名文件时服务会拒绝覆盖；该文件曾命中检测规则，请确认风险后再恢复。`}
          onConfirm={() => {
            restore.mutate(confirm.record.id, {
              onSuccess: (updated) => { notice(`已恢复到 ${updated.original_path ?? '原路径'}`); },
              onError: () => notice('恢复失败：服务端拒绝了该操作（详见提示）'),
            });
          }}
          onClose={() => setConfirm(null)}
        />
      )}
      {confirm?.type === 'delete' && (
        <ConfirmModal
          title="彻底删除"
          description={`将永久移除 ${basename(confirm.record.original_path)} 的隔离副本，无法撤销。`}
          onConfirm={() => {
            del.mutate(confirm.record.id, {
              onSuccess: () => notice('隔离副本已移除'),
              onError: () => notice('删除失败：请稍后重试'),
            });
          }}
          onClose={() => setConfirm(null)}
        />
      )}
      {confirm?.type === 'remove-trust' && (
        <ConfirmModal
          title="移除信任"
          description={`此后匹配该规则（${TRUST_KIND_META[confirm.item.kind]?.label ?? confirm.item.kind}）的新行为将正常产生提醒。`}
          onConfirm={() => {
            removeTrust.mutate(confirm.item.id, {
              onSuccess: () => notice('信任规则已移除'),
              onError: () => notice('移除失败：请稍后重试'),
            });
          }}
          onClose={() => setConfirm(null)}
        />
      )}

      {trustOpen && (
        <AegirnModal title="添加信任" onClose={() => setTrustOpen(false)}>
          <p>仅抑制匹配的新告警。进程名和路径前缀可能匹配多个程序。</p>
          <form onSubmit={(e) => { e.preventDefault(); void save(); }}>
            <label className="field">
              匹配方式
              <select value={trustKind} onChange={(e) => { setTrustKind(e.target.value as TrustKind); setTrustValue(''); setTrustError(null); }}>
                <option value="sha256">SHA-256</option>
                <option value="process_name">进程名称</option>
                <option value="process_path">完整路径</option>
                <option value="file_path_prefix">路径前缀</option>
              </select>
            </label>
            <label className="field">
              匹配值
              <input value={trustValue} maxLength={512} required onChange={(e) => { setTrustValue(e.target.value); setTrustError(null); }} />
            </label>
            {trustError && <div className="formError">{trustError}</div>}
            <div className="actions">
              <button type="submit" className="btn lime" disabled={addTrust.isPending}>保存规则</button>
            </div>
          </form>
        </AegirnModal>
      )}
    </section>
  );

  async function save() {
    const value = trustValue.trim();
    if (!validators[trustKind](value)) {
      setTrustError('请输入有效的匹配值');
      return;
    }
    try {
      await addTrust.mutateAsync({ kind: trustKind, value });
      setTrustOpen(false);
      notice('已加入信任 · 仅抑制后续匹配告警');
    } catch {
      setTrustError('保存失败：请稍后重试');
    }
  }
}
