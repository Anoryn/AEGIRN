import { useState } from 'react';
import { Alert, Button, Checkbox, Input, Modal, Radio, Space, Typography, message } from 'antd';
import { useQueryClient } from '@tanstack/react-query';
import { ApiError, apiGetSignal } from '../../services/http';
import { decodeRiskEventDetail } from '../../services/decoders';
import { queryKeys } from '../../services/queryKeys';
import { useAddTrustMutation } from '../../services/mutations';
import { trustCandidates, type TrustCandidate } from '../../services/trust';
import { riskEventDetailPath } from './query';
import type { RiskEventSummary } from '../../types/api';

export interface TrustAlertButtonProps {
  row: RiskEventSummary;
  /** 成功后由父组件刷新自己的列表（Query 失效已由 mutation 统一处理）。 */
  onTrusted?: () => void;
}

/**
 * 告警卡片上的「信任此程序/路径/哈希」入口。
 * 候选值来自告警详情 evidence 中真实出现的路径 / 哈希，不做推断。
 */
export default function TrustAlertButton({ row, onTrusted }: TrustAlertButtonProps) {
  const client = useQueryClient();
  const addMutation = useAddTrustMutation();
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [candidates, setCandidates] = useState<TrustCandidate[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [note, setNote] = useState('');
  const [scopeToRule, setScopeToRule] = useState(true);

  const selectedCandidate = candidates.find(
    (item) => `${item.kind}:${item.value}` === selected,
  ) ?? null;

  const start = async () => {
    if (!row.event_time) {
      void message.warning('列表响应缺少 event_time，无法读取证据后建立信任。');
      return;
    }
    setOpen(true);
    setLoading(true);
    setLoadError(null);
    setCandidates([]);
    setSelected(null);
    setNote('');
    try {
      const detail = await client.fetchQuery({
        queryKey: queryKeys.riskEvents.detail(row.event_id, row.event_time),
        queryFn: async ({ signal }) =>
          decodeRiskEventDetail(
            await apiGetSignal<unknown>(riskEventDetailPath(row.event_id, row.event_time as string), signal),
          ),
      });
      const found = trustCandidates(detail.evidence);
      if (found.length === 0) {
        setOpen(false);
        void message.info('该告警证据未包含可信任的路径或哈希，请在设置页的信任管理中手动添加。');
        return;
      }
      setCandidates(found);
      setSelected(`${found[0].kind}:${found[0].value}`);
    } catch (cause) {
      setLoadError(
        cause instanceof ApiError
          ? cause.message
          : '读取告警详情失败，无法建立信任。',
      );
    } finally {
      setLoading(false);
    }
  };

  const confirm = () => {
    if (!selectedCandidate) return;
    addMutation.mutate(
      {
        kind: selectedCandidate.kind,
        value: selectedCandidate.value,
        note: note.trim() || null,
        source_rule_id: scopeToRule ? row.rule_id : null,
      },
      {
        onSuccess: () => {
          setOpen(false);
          void message.success('已添加信任：之后不再对该对象触发同类告警');
          onTrusted?.();
        },
      },
    );
  };

  return (
    <>
      <Button
        size="small"
        type="link"
        aria-label="信任此对象"
        onClick={() => void start()}
      >
        信任
      </Button>
      <Modal
        title="信任该对象，减少同类告警"
        open={open}
        onCancel={() => setOpen(false)}
        onOk={confirm}
        okText="确认信任"
        cancelText="取消"
        confirmLoading={addMutation.isPending}
        okButtonProps={{ disabled: !selectedCandidate || loading }}
        destroyOnHidden
      >
        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          <Alert
            type="warning"
            showIcon
            message="信任后将不再对该对象触发同类告警"
            description="仅在确认该程序 / 路径 / 哈希确实无害时操作。历史告警不会被删除；删除信任项后新告警会恢复。"
          />
          {loadError && <Alert type="error" showIcon message="无法读取告警证据" description={loadError} />}
          {loading && <Typography.Text type="secondary">正在读取告警证据…</Typography.Text>}
          {candidates.length > 0 && (
            <Radio.Group
              value={selected}
              onChange={(event) => setSelected(event.target.value as string)}
            >
              <Space direction="vertical" size={6}>
                {candidates.map((candidate) => {
                  const key = `${candidate.kind}:${candidate.value}`;
                  return (
                    <Radio key={key} value={key}>
                      <Typography.Text code>{candidate.label}</Typography.Text>
                    </Radio>
                  );
                })}
              </Space>
            </Radio.Group>
          )}
          <Input
            aria-label="信任说明"
            placeholder="说明（可选，例如：公司内部工具）"
            value={note}
            onChange={(event) => setNote(event.target.value)}
          />
          <Checkbox
            checked={scopeToRule}
            onChange={(event) => setScopeToRule(event.target.checked)}
          >
            仅对当前规则（{row.rule_id}）生效
          </Checkbox>
        </Space>
      </Modal>
    </>
  );
}
