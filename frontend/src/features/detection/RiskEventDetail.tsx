import type { CSSProperties } from 'react';
import { Alert, Card, Descriptions, Space, Tag, Typography } from 'antd';
import type { DetectionRule, RiskEventDetail as RiskEventDetailModel, RiskEventSummary } from '../../types/api';
import { formatTime, severityMeta } from '../../lib/format';
import ContextLinks from './ContextLinks';
import EvidencePanel, { type EvidenceViewState } from './EvidencePanel';
import type { InsightsContext } from '../insights/navigation';
import {
  formatConfidence,
  hasAddresses,
  riskLevelMeta,
  summarizeEvidenceAddresses,
} from './query';

const jsonBoxStyle: CSSProperties = {
  background: '#1f1f1f',
  border: '1px solid #303030',
  borderRadius: 6,
  padding: 12,
  marginTop: 8,
  maxHeight: 260,
  overflow: 'auto',
};

/** 证据中的 IP / 域名分组，全部来自接口返回字段；为空时明确说明，不做补全。 */
function AddressBlock({ evidence }: { evidence: Record<string, unknown> | null }) {
  const addresses = summarizeEvidenceAddresses(evidence);
  const rows: { label: string; values: string[] }[] = [
    { label: '源 IP', values: addresses.sourceIps },
    { label: '目标 IP', values: addresses.targetIps },
    { label: '其他 IP（键名未体现方向）', values: addresses.otherIps },
    { label: '域名 / DNS 查询名', values: addresses.domains },
  ];

  return (
    <div>
      <Typography.Text strong>源 / 目标 IP 与域名（evidence）</Typography.Text>
      <div style={{ marginTop: 8 }}>
        <Descriptions size="small" column={1} bordered>
          {rows.map((row) => (
            <Descriptions.Item key={row.label} label={row.label}>
              {row.values.length > 0 ? (
                <Space wrap size={4}>
                  {row.values.map((value) => (
                    <Typography.Text key={value} code copyable>
                      {value}
                    </Typography.Text>
                  ))}
                </Space>
              ) : (
                <Typography.Text type="secondary">证据未提供</Typography.Text>
              )}
            </Descriptions.Item>
          ))}
        </Descriptions>
      </div>
      {!hasAddresses(addresses) && (
        <Alert
          type="warning"
          showIcon
          message="证据中未发现 IP 或域名"
          description="当前 evidence 不含可识别的 IP / 域名字段；界面不做推导或补全。"
          style={{ marginTop: 8 }}
        />
      )}
      <Typography.Text type="secondary" style={{ fontSize: 12 }}>
        方向依据 evidence 键名判定：src / local / listen → 源，dst / remote / target / answer → 目标，其余归入“其他”。
      </Typography.Text>
    </div>
  );
}

export interface RiskEventDetailProps {
  /** 列表行数据（接口返回的真实摘要），详情未到达时先按它展示确定字段。 */
  row: RiskEventSummary;
  detail: RiskEventDetailModel | null;
  loading: boolean;
  error: string | null;
  rules: DetectionRule[];
  rulesError: string | null;
  onOpenSourceEvent: (eventId: string) => void;
  /** 跳转到安全洞察的已交付页面（进程 / 网络 / DNS）。 */
  onOpenContext?: ((target: InsightsContext) => void) | null;
  /** 证据端点查询状态（由页面层用 TanStack Query 提供）。 */
  evidenceView?: EvidenceViewState | null;
}

/**
 * 风险事件详情全集：事件 ID、等级、规则名称+版本、命中时间、命中原因、置信度、
 * 原始事件 ID、进程实例、证据与上下文，并挂载四类关联跳转面板。
 */
export default function RiskEventDetail({
  row,
  detail,
  loading,
  error,
  rules,
  rulesError,
  onOpenSourceEvent,
  onOpenContext = null,
  evidenceView = null,
}: RiskEventDetailProps) {
  const level = riskLevelMeta(row.risk_level);
  const matchedRule = rules.find((rule) => rule.id === row.rule_id);
  const sourceEventIds = detail?.source_event_ids ?? [];
  const sourceEventTime = detail?.source_event_time || row.source_event_time;
  const processInstanceId = detail?.process_instance_id ?? row.process_instance_id;
  const addresses = summarizeEvidenceAddresses(detail?.evidence ?? null);

  return (
    <Space direction="vertical" size={14} style={{ width: '100%' }} data-testid="risk-event-detail">
      <Descriptions size="small" column={1} bordered>
        <Descriptions.Item label="事件 ID">
          <Typography.Text code copyable>
            {row.event_id}
          </Typography.Text>
        </Descriptions.Item>
        <Descriptions.Item label="风险等级">
          <Tag color={level.color}>{level.label}</Tag>
        </Descriptions.Item>
        <Descriptions.Item label="命中规则">
          {matchedRule ? (
            <Space wrap size={6}>
              <span>{matchedRule.name}</span>
              <Typography.Text type="secondary">
                {matchedRule.id} v{matchedRule.version}
              </Typography.Text>
              <Tag color={matchedRule.enabled ? 'green' : 'default'}>
                {matchedRule.enabled ? '已启用' : '未启用'}
              </Tag>
            </Space>
          ) : (
            <Space wrap size={6}>
              <span>{row.rule_id}</span>
              <Typography.Text type="secondary">v{row.rule_version}</Typography.Text>
              <Tag>规则名称未加载</Tag>
            </Space>
          )}
        </Descriptions.Item>
        <Descriptions.Item label="规则版本">
          <Typography.Text code>
            {row.rule_id} v{row.rule_version}
          </Typography.Text>
        </Descriptions.Item>
        <Descriptions.Item label="命中原因">{row.reason || '—'}</Descriptions.Item>
        <Descriptions.Item label="置信度">{formatConfidence(row.confidence)}</Descriptions.Item>
        <Descriptions.Item label="检测时间（命中）">{formatTime(row.detected_at)}</Descriptions.Item>
        <Descriptions.Item label="源事件时间">{formatTime(row.source_event_time)}</Descriptions.Item>
        <Descriptions.Item label="事件时间（复合主键 event_time）">
          {formatTime(detail?.event_time)}
        </Descriptions.Item>
        <Descriptions.Item label="进程实例">
          {processInstanceId ? (
            <Typography.Text code copyable>
              {processInstanceId}
            </Typography.Text>
          ) : (
            <Typography.Text type="secondary">未关联进程实例</Typography.Text>
          )}
        </Descriptions.Item>
        <Descriptions.Item label="来源设备">
          {detail?.device_id ?? <Typography.Text type="secondary">—</Typography.Text>}
        </Descriptions.Item>
        <Descriptions.Item label="事件来源">
          {detail?.source ?? <Typography.Text type="secondary">—</Typography.Text>}
        </Descriptions.Item>
        <Descriptions.Item label="严重程度">
          {detail?.severity != null ? (
            <Tag color={severityMeta(detail.severity).color}>{severityMeta(detail.severity).label}</Tag>
          ) : (
            <Typography.Text type="secondary">—</Typography.Text>
          )}
        </Descriptions.Item>
      </Descriptions>

      {error && <Alert type="error" showIcon message="详情不可用" description={error} />}
      {loading && <Card loading data-testid="risk-event-detail-loading" />}

      {detail && !loading && (
        <>
          <AddressBlock evidence={detail.evidence} />

          {evidenceView && (
            <EvidencePanel
              integrity={detail.evidence_integrity ?? null}
              sourceEventIds={sourceEventIds}
              state={evidenceView}
              onOpenSourceEvent={onOpenSourceEvent}
            />
          )}

          <div>
            <Typography.Text strong>证据字段（evidence 结构化）</Typography.Text>
            {Object.keys(detail.evidence).length > 0 ? (
              <pre className="payload-view" style={jsonBoxStyle}>
                {JSON.stringify(detail.evidence, null, 2)}
              </pre>
            ) : (
              <Alert
                type="warning"
                showIcon
                message="证据载荷为空"
                description="接口返回的 evidence 为空对象；界面不展示推测的证据内容。"
                style={{ marginTop: 8 }}
              />
            )}
          </div>

          <Space direction="vertical" size={4} style={{ width: '100%' }}>
            <Typography.Text strong>原始事件 IDs（source_event_ids）</Typography.Text>
            {sourceEventIds.length > 0 ? (
              <Typography.Text type="secondary">共 {sourceEventIds.length} 条，逐条可打开详情</Typography.Text>
            ) : (
              <Typography.Text type="secondary">接口未返回 source_event_ids</Typography.Text>
            )}
          </Space>

          <ContextLinks
            processInstanceId={processInstanceId}
            sourceIps={addresses.sourceIps}
            targetIps={addresses.targetIps}
            domains={addresses.domains}
            sourceEventIds={sourceEventIds}
            onOpenSourceEvent={onOpenSourceEvent}
            onOpenContext={onOpenContext}
            sourceEventBlockedReason={
              sourceEventIds.length > 0 && !sourceEventTime
                ? '缺少 source_event_time，无法确定来源事件检索窗口。'
                : null
            }
          />
        </>
      )}

      {!detail && !loading && !error && (
        <Alert
          type="warning"
          showIcon
          message="详情未加载"
          description="尚未取得 /api/v1/risk-events/{event_id}?event_time=… 的响应；下方关联信息不做展示。"
        />
      )}

      {!detail && !loading && (
        <ContextLinks
          processInstanceId={processInstanceId}
          sourceIps={[]}
          targetIps={[]}
          domains={[]}
          sourceEventIds={[]}
          onOpenSourceEvent={onOpenSourceEvent}
          onOpenContext={onOpenContext}
        />
      )}

      {rulesError && !matchedRule && (
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          规则清单未加载：{rulesError}
        </Typography.Text>
      )}
    </Space>
  );
}
