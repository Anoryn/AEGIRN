import { Alert, Button, Descriptions, Drawer, Empty, Space, Tag, message } from 'antd';
import {
  BlockOutlined,
  FileProtectOutlined,
  LockOutlined,
  SafetyOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';
import {
  useAddTrustMutation,
  useBlockProcessNetworkMutation,
  useQuarantineFileMutation,
  useTerminateProcessMutation,
} from '../../services/mutations';
import {
  useCorrelationBundleQuery,
  useEventDetailQuery,
  useRiskEventDetailQuery,
} from '../../services/queries';
import { riskLevelMeta } from '../detection/query';
import { formatTime, shortId } from '../../lib/format';
import { domainBundlePath, ipBundlePath } from '../investigation/query';
import { trustCandidates } from '../../services/trust';
import { defaultRuleName } from '../../services/response';
import { nodeKindLabel } from './graph';
import type { BoardNodeRef } from './graph';
import type { EvidenceIntegrityStatus } from '../../types/api';

interface Props {
  selection: BoardNodeRef | null;
  window: { start: string; end: string };
  onClose: () => void;
}

/** 证据完整性展示口径；unknown/缺失一律标注"未核对"，不冒充完整。 */
const INTEGRITY_LABEL: Record<EvidenceIntegrityStatus, string> = {
  complete: '完整',
  partial: '部分缺失',
  missing: '缺失',
  unknown: '未核对',
};

/** 节点引用的稳定 key，用于抽屉内容重置查询状态。 */
function selectionKey(ref: BoardNodeRef): string {
  if (ref.kind === 'alert') return `alert:${ref.alert?.event_id ?? ''}`;
  if (ref.kind === 'process') return `process:${ref.process?.instance_id ?? ''}`;
  if (ref.kind === 'file') return `file:${ref.event?.event_id ?? ''}`;
  if (ref.kind === 'ip') return `ip:${ref.ip ?? ''}`;
  return `domain:${ref.domain ?? ''}`;
}

/** 信任候选按钮组：复用 trustCandidates，仅展示证据中真实出现的路径 / 哈希。 */
function TrustCandidates({ evidence }: { evidence: Record<string, unknown> | null | undefined }) {
  const addTrust = useAddTrustMutation();
  const candidates = trustCandidates(evidence);
  if (candidates.length === 0) return null;
  return (
    <Space wrap style={{ marginTop: 12 }}>
      {candidates.slice(0, 4).map((candidate) => (
        <Button
          key={`${candidate.kind}:${candidate.value}`}
          size="small"
          icon={<SafetyOutlined />}
          loading={addTrust.isPending}
          onClick={() => {
            addTrust.mutate(
              { kind: candidate.kind, value: candidate.value, note: '态势大屏节点添加' },
              {
                onSuccess: () => void message.success('已添加信任：之后不再对该对象触发同类告警'),
                onError: (cause) => void message.error(`添加信任失败：${cause.message}`),
              },
            );
          }}
        >
          信任 {candidate.label.length > 26 ? `${candidate.label.slice(0, 25)}…` : candidate.label}
        </Button>
      ))}
    </Space>
  );
}

function AlertDetail({ ref0 }: { ref0: BoardNodeRef & { alert: NonNullable<BoardNodeRef['alert']> } }) {
  const alert = ref0.alert;
  // 详情接口以 (event_id, event_time) 为复合主键；列表缺 event_time 时如实提示，不猜时间。
  const canFetchDetail = Boolean(alert.event_time);
  const detail = useRiskEventDetailQuery(
    canFetchDetail ? alert.event_id : null,
    canFetchDetail ? (alert.event_time as string) : null,
    canFetchDetail,
  );
  const level = riskLevelMeta(alert.risk_level);

  return (
    <div data-testid="board-node-detail">
      <Space wrap style={{ marginBottom: 12 }}>
        <Tag color={level.color}>{level.label}风险</Tag>
        <Tag>{nodeKindLabel('alert')}</Tag>
      </Space>
      <Descriptions size="small" column={1} bordered>
        <Descriptions.Item label="命中规则">{alert.rule_id}（v{alert.rule_version}）</Descriptions.Item>
        <Descriptions.Item label="原因">{alert.reason || '—'}</Descriptions.Item>
        <Descriptions.Item label="置信度">{alert.confidence.toFixed(2)}</Descriptions.Item>
        <Descriptions.Item label="检测时间">{formatTime(alert.detected_at)}</Descriptions.Item>
        <Descriptions.Item label="来源事件时间">{formatTime(alert.source_event_time)}</Descriptions.Item>
        <Descriptions.Item label="进程实例">
          {alert.process_instance_id ? shortId(alert.process_instance_id) : '未关联进程'}
        </Descriptions.Item>
      </Descriptions>
      {!canFetchDetail && (
        <Alert
          style={{ marginTop: 12 }}
          type="warning"
          showIcon
          message="无法读取详情与证据"
          description="列表响应缺少 event_time，无法按复合主键读取详情。"
        />
      )}
      {canFetchDetail && detail.isError && (
        <Alert style={{ marginTop: 12 }} type="error" showIcon message="详情读取失败" description={String(detail.error)} />
      )}
      {canFetchDetail && detail.data && (
        <>
          {detail.data.evidence_integrity && (
            <Alert
              style={{ marginTop: 12 }}
              type={detail.data.evidence_integrity.status === 'complete' ? 'success' : 'warning'}
              showIcon
              message={`证据完整性：${INTEGRITY_LABEL[detail.data.evidence_integrity.status]}`}
              description={`引用 ${detail.data.evidence_integrity.referenced} · 命中 ${detail.data.evidence_integrity.found} · 缺失 ${detail.data.evidence_integrity.missing}`}
            />
          )}
          <TrustCandidates evidence={detail.data.evidence} />
        </>
      )}
    </div>
  );
}

/** 进程节点：仅在存在真实 image_path / pid 时展示对应响应操作。 */
function ProcessDetail({
  ref0,
  onClose,
}: {
  ref0: BoardNodeRef & { process: NonNullable<BoardNodeRef['process']> };
  onClose: () => void;
}) {
  const process = ref0.process;
  const terminate = useTerminateProcessMutation();
  const quarantine = useQuarantineFileMutation();
  const block = useBlockProcessNetworkMutation();
  const hasPath = Boolean(process.image_path);
  const canTerminate = process.status === 'running' && process.pid > 0;

  return (
    <div data-testid="board-node-detail">
      <Space wrap style={{ marginBottom: 12 }}>
        <Tag>{nodeKindLabel('process')}</Tag>
        <Tag color={process.status === 'running' ? 'green' : 'default'}>
          {process.status === 'running' ? '运行中' : '已退出'}
        </Tag>
      </Space>
      <Descriptions size="small" column={1} bordered>
        <Descriptions.Item label="进程名">{process.process_name}</Descriptions.Item>
        <Descriptions.Item label="PID">{process.pid}</Descriptions.Item>
        <Descriptions.Item label="实例标识">{process.instance_id}</Descriptions.Item>
        <Descriptions.Item label="进程路径">{process.image_path ?? '不可用（后端未返回）'}</Descriptions.Item>
        <Descriptions.Item label="创建时间">{formatTime(process.create_time)}</Descriptions.Item>
        <Descriptions.Item label="退出时间">{formatTime(process.exit_time)}</Descriptions.Item>
        <Descriptions.Item label="事件数">{process.event_count}</Descriptions.Item>
      </Descriptions>
      <Space wrap style={{ marginTop: 12 }}>
        {canTerminate && (
          <Button
            size="small"
            danger
            icon={<ThunderboltOutlined />}
            loading={terminate.isPending}
            onClick={() => {
              terminate.mutate(process.pid, {
                onSuccess: () => void message.success(`已终止进程 PID ${process.pid}`),
                onError: (cause) => void message.error(`终止进程失败：${cause.message}`),
              });
            }}
          >
            终止进程
          </Button>
        )}
        {hasPath && (
          <>
            <Button
              size="small"
              icon={<LockOutlined />}
              loading={quarantine.isPending}
              onClick={() => {
                quarantine.mutate(
                  { path: process.image_path as string },
                  {
                    onSuccess: () => void message.success('文件已移至隔离区'),
                    onError: (cause) => void message.error(`隔离失败：${cause.message}`),
                  },
                );
              }}
            >
              隔离文件
            </Button>
            <Button
              size="small"
              danger
              icon={<BlockOutlined />}
              loading={block.isPending}
              onClick={() => {
                block.mutate(
                  { path: process.image_path as string, ruleName: defaultRuleName(process.image_path as string) },
                  {
                    onSuccess: () => void message.success('已创建防火墙出站阻断规则'),
                    onError: (cause) => void message.error(`阻断失败：${cause.message}`),
                  },
                );
              }}
            >
              阻断网络
            </Button>
          </>
        )}
      </Space>
      {hasPath && <TrustCandidates evidence={{ image_path: process.image_path as string }} />}
      {!hasPath && (
        <Alert
          style={{ marginTop: 12 }}
          type="info"
          showIcon
          message="无进程路径，响应操作不可用"
          description="后端未返回 image_path，无法执行隔离 / 信任 / 阻断。"
        />
      )}
      <Button type="link" size="small" style={{ marginTop: 8 }} onClick={onClose}>关闭</Button>
    </div>
  );
}

/** 文件节点：详情接口提供真实 path / operation / sha256 后才展示响应操作。 */
function FileDetail({ ref0 }: { ref0: BoardNodeRef & { event: NonNullable<BoardNodeRef['event']> } }) {
  const event = ref0.event;
  const detail = useEventDetailQuery(event.event_id, event.event_time, true);
  const quarantine = useQuarantineFileMutation();

  const payload = detail.data?.payload ?? null;
  const flat: Record<string, unknown> = {};
  if (payload && typeof payload === 'object') {
    for (const [key, value] of Object.entries(payload)) {
      flat[key] = value;
      if (value && typeof value === 'object' && !Array.isArray(value)) {
        for (const [childKey, child] of Object.entries(value as Record<string, unknown>)) {
          if (flat[childKey] == null) flat[childKey] = child;
        }
      }
    }
  }
  const filePath = typeof flat.path === 'string' && flat.path ? flat.path : null;
  const operation = typeof flat.operation === 'string' ? flat.operation : null;
  const sha256 = typeof flat.sha256 === 'string' && flat.sha256 ? flat.sha256 : null;

  return (
    <div data-testid="board-node-detail">
      <Space wrap style={{ marginBottom: 12 }}>
        <Tag>{nodeKindLabel('file')}</Tag>
      </Space>
      <Descriptions size="small" column={1} bordered>
        <Descriptions.Item label="事件时间">{formatTime(event.event_time)}</Descriptions.Item>
        <Descriptions.Item label="文件路径">{filePath ?? '读取详情后可用'}</Descriptions.Item>
        <Descriptions.Item label="操作类型">{operation ?? '—'}</Descriptions.Item>
        <Descriptions.Item label="SHA-256">{sha256 ?? '不可用（载荷未提供）'}</Descriptions.Item>
      </Descriptions>
      {detail.isError && (
        <Alert style={{ marginTop: 12 }} type="error" showIcon message="详情读取失败" description={String(detail.error)} />
      )}
      {filePath && (
        <Space wrap style={{ marginTop: 12 }}>
          <Button
            size="small"
            icon={<LockOutlined />}
            loading={quarantine.isPending}
            onClick={() => {
              quarantine.mutate(
                { path: filePath },
                {
                  onSuccess: () => void message.success('文件已移至隔离区'),
                  onError: (cause) => void message.error(`隔离失败：${cause.message}`),
                },
              );
            }}
          >
            隔离文件
          </Button>
        </Space>
      )}
      {filePath && <TrustCandidates evidence={{ path: filePath, ...(sha256 ? { sha256 } : {}) }} />}
      {!detail.isPending && !filePath && (
        <Alert style={{ marginTop: 12 }} type="info" showIcon message="无真实文件路径" description="详情未返回 path，响应操作不可用。" />
      )}
    </div>
  );
}

/** IP / 域名节点：复用 correlation 包络展示汇总与关联进程；网络阻断按进程执行，此处不提供按钮。 */
function EntityDetail({
  kind,
  value,
  window,
}: {
  kind: 'ip' | 'domain';
  value: string;
  window: { start: string; end: string };
}) {
  const path = kind === 'ip'
    ? ipBundlePath(value, { start: window.start, end: window.end, limit: 20 })
    : domainBundlePath(value, { start: window.start, end: window.end, limit: 20 });
  const bundle = useCorrelationBundleQuery(path, true);

  return (
    <div data-testid="board-node-detail">
      <Space wrap style={{ marginBottom: 12 }}>
        <Tag>{nodeKindLabel(kind)}</Tag>
        <Tag>{value}</Tag>
      </Space>
      {bundle.isPending && <Alert type="info" showIcon message="正在读取关联数据" />}
      {bundle.isError && (
        <Alert type="error" showIcon message="关联数据读取失败" description={String(bundle.error)} />
      )}
      {bundle.data && (
        <>
          <Descriptions size="small" column={1} bordered>
            {kind === 'ip' ? (
              <>
                <Descriptions.Item label="网络事件数">
                  {(bundle.data as { summary?: { network_event_count?: number } }).summary?.network_event_count ?? '—'}
                </Descriptions.Item>
                <Descriptions.Item label="DNS 查询数">
                  {(bundle.data as { summary?: { dns_query_count?: number } }).summary?.dns_query_count ?? '—'}
                </Descriptions.Item>
              </>
            ) : (
              <>
                <Descriptions.Item label="DNS 查询数">
                  {(bundle.data as { summary?: { dns_query_count?: number } }).summary?.dns_query_count ?? '—'}
                </Descriptions.Item>
                <Descriptions.Item label="应答地址">
                  {((bundle.data as { summary?: { answer_ips?: string[] } }).summary?.answer_ips ?? []).join('、') || '未采集到应答'}
                </Descriptions.Item>
              </>
            )}
            <Descriptions.Item label="时间线条数">{(bundle.data as { timeline?: { items?: unknown[] } }).timeline?.items?.length ?? 0}</Descriptions.Item>
          </Descriptions>
          {Array.isArray((bundle.data as { processes?: Array<{ instance_id: string; process_name: string | null; pid: number | null }> }).processes)
            && (bundle.data as { processes?: Array<{ instance_id: string; process_name: string | null; pid: number | null }> }).processes!.length > 0 && (
            <Alert
              style={{ marginTop: 12 }}
              type="info"
              showIcon
              icon={<FileProtectOutlined />}
              message={`关联进程 ${(bundle.data as { processes?: unknown[] }).processes!.length} 个`}
              description={(bundle.data as { processes?: Array<{ process_name: string | null; pid: number | null }> }).processes!
                .slice(0, 5)
                .map((p) => `${p.process_name ?? '未知进程'}${p.pid != null ? ` (PID ${p.pid})` : ''}`)
                .join('、')}
            />
          )}
          <Alert
            style={{ marginTop: 12 }}
            type="info"
            showIcon
            message="网络阻断按进程路径执行"
            description="请从关联进程节点执行阻断 / 隔离等响应操作。"
          />
        </>
      )}
    </div>
  );
}

export default function NodeDrawer({ selection, window, onClose }: Props) {
  return (
    <Drawer
      open={selection != null}
      onClose={onClose}
      title="节点详情"
      width={480}
      destroyOnClose
    >
      {selection?.kind === 'alert' && selection.alert && (
        <AlertDetail key={selectionKey(selection)} ref0={selection as BoardNodeRef & { alert: NonNullable<BoardNodeRef['alert']> }} />
      )}
      {selection?.kind === 'process' && selection.process && (
        <ProcessDetail key={selectionKey(selection)} ref0={selection as BoardNodeRef & { process: NonNullable<BoardNodeRef['process']> }} onClose={onClose} />
      )}
      {selection?.kind === 'file' && selection.event && (
        <FileDetail key={selectionKey(selection)} ref0={selection as BoardNodeRef & { event: NonNullable<BoardNodeRef['event']> }} />
      )}
      {selection?.kind === 'ip' && selection.ip && (
        <EntityDetail key={selectionKey(selection)} kind="ip" value={selection.ip} window={window} />
      )}
      {selection?.kind === 'domain' && selection.domain && (
        <EntityDetail key={selectionKey(selection)} kind="domain" value={selection.domain} window={window} />
      )}
      {selection && !selectionKeyHasData(selection) && (
        <Empty description="节点缺少真实数据引用，无法展示详情" />
      )}
    </Drawer>
  );
}

function selectionKeyHasData(ref: BoardNodeRef): boolean {
  if (ref.kind === 'alert') return Boolean(ref.alert);
  if (ref.kind === 'process') return Boolean(ref.process);
  if (ref.kind === 'file') return Boolean(ref.event);
  if (ref.kind === 'ip') return Boolean(ref.ip);
  return Boolean(ref.domain);
}
