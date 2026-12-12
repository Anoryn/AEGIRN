import type { Dayjs } from 'dayjs';
import dayjs from 'dayjs';
import type {
  CorrelationEvidence,
  EvidenceLevel,
  CorrelationGap,
} from '../../types/api';

/** 与后端契约一致：关联查询时间跨度上限 7 天。 */
export const MAX_WINDOW_DAYS = 7;
export const DEFAULT_WINDOW_HOURS = 24;
export const MAX_LIMIT = 100;

export type CorrelationEntityType = 'process' | 'ip' | 'domain' | 'alert';

export interface CorrelationQueryWindow {
  start: string;
  end: string;
  limit?: number;
  after?: string;
  deviceId?: string;
}

function appendWindow(params: URLSearchParams, input: CorrelationQueryWindow): void {
  params.set('start', input.start);
  params.set('end', input.end);
  if (input.limit != null) params.set('limit', String(input.limit));
  if (input.after) params.set('after', input.after);
  if (input.deviceId) params.set('device_id', input.deviceId);
}

/** GET /api/v1/correlation/processes/{instance_id} */
export function processBundlePath(instanceId: string, input: CorrelationQueryWindow): string {
  const params = new URLSearchParams();
  appendWindow(params, input);
  return `/api/v1/correlation/processes/${encodeURIComponent(instanceId)}?${params.toString()}`;
}

/** GET /api/v1/correlation/processes?pid=&device_id=（PID 只在单设备命名空间内有意义） */
export function pidHistoryPath(
  pid: number,
  deviceId: string | null,
  start: string,
  end: string,
): string {
  const params = new URLSearchParams({ pid: String(pid), start, end });
  if (deviceId) params.set('device_id', deviceId);
  return `/api/v1/correlation/processes?${params.toString()}`;
}

/**
 * GET /api/v1/correlation/events/{event_id}?event_time=
 * 事件主键为 (event_id, event_time)，事件时间必须一并给出，不做推测。
 */
export function eventProcessPath(eventId: string, eventTime: string): string {
  const params = new URLSearchParams({ event_time: eventTime });
  return `/api/v1/correlation/events/${encodeURIComponent(eventId)}?${params.toString()}`;
}

export function ipBundlePath(address: string, input: CorrelationQueryWindow): string {
  const params = new URLSearchParams();
  appendWindow(params, input);
  return `/api/v1/correlation/ip/${encodeURIComponent(address)}?${params.toString()}`;
}

export function domainBundlePath(domain: string, input: CorrelationQueryWindow): string {
  const params = new URLSearchParams();
  appendWindow(params, input);
  return `/api/v1/correlation/domains/${encodeURIComponent(domain)}?${params.toString()}`;
}

export function alertBundlePath(eventId: string, input: CorrelationQueryWindow): string {
  const params = new URLSearchParams();
  appendWindow(params, input);
  return `/api/v1/correlation/alerts/${encodeURIComponent(eventId)}?${params.toString()}`;
}

export function unifiedTimelinePath(
  entity: CorrelationEntityType,
  entityId: string,
  input: CorrelationQueryWindow,
): string {
  const params = new URLSearchParams({ entity, entity_id: entityId });
  appendWindow(params, input);
  return `/api/v1/correlation/timeline?${params.toString()}`;
}

/** 默认窗口：最近 24 小时。JSON 检索型关联在更大窗口下会显著变慢，默认保守。 */
export function defaultWindow(now: Dayjs = dayjs()): [Dayjs, Dayjs] {
  return [now.subtract(DEFAULT_WINDOW_HOURS, 'hour'), now];
}

/** 本地先行校验，避免把必然失败的请求送到后端。 */
export function validateWindow(start: Dayjs, end: Dayjs): string | null {
  if (!start.isBefore(end)) return '开始时间必须早于结束时间';
  if (end.diff(start, 'day', true) > MAX_WINDOW_DAYS) return `时间跨度不得超过 ${MAX_WINDOW_DAYS} 天`;
  return null;
}

export interface EvidencePresentation {
  label: string;
  /** antd Tag 的语义色。 */
  color: string;
  /** 是否必须显式标注为推测。 */
  speculative: boolean;
  /** 一句话口径，用于 tooltip。 */
  description: string;
}

const EVIDENCE_META: Record<EvidenceLevel, EvidencePresentation> = {
  exact: {
    label: '确定',
    color: 'green',
    speculative: false,
    description: '唯一标识直接匹配，可作为确定事实。',
  },
  strong: {
    label: '强证据',
    color: 'cyan',
    speculative: false,
    description: '多个可靠字段共同匹配，可作为确定事实。',
  },
  probable: {
    label: '较可能（推测）',
    color: 'gold',
    speculative: true,
    description: '时间与上下文支持，但缺少唯一标识，属推测性关联。',
  },
  weak: {
    label: '弱证据（推测）',
    color: 'orange',
    speculative: true,
    description: '仅有有限的时间或地址相似性，不得当作事实。',
  },
  unconfirmed: {
    label: '证据不足',
    color: 'default',
    speculative: true,
    description: '证据不足，不构成正式关联。',
  },
};

export function evidenceMeta(evidence: CorrelationEvidence | null | undefined): EvidencePresentation {
  if (!evidence) return EVIDENCE_META.unconfirmed;
  // 服务端结论优先：conclusive=false 一律按推测展示，前端不得提升等级。
  const base = EVIDENCE_META[evidence.level] ?? EVIDENCE_META.unconfirmed;
  if (!evidence.conclusive && !base.speculative) {
    return { ...base, label: `${base.label}（推测）`, color: 'gold', speculative: true };
  }
  return base;
}

/** 关联关系的中文口径。未知关系原样透传，不臆造语义。 */
export function relationLabel(relation: string): string {
  const map: Record<string, string> = {
    process_parent: '父进程',
    process_child: '子进程',
    process_network: '网络连接',
    process_dns: 'DNS 查询',
    network_remote_ip: '远程 IP',
    dns_domain: '域名',
    dns_answer_to_connection: 'DNS→连接证据',
    alert_to_event: '关联告警',
    domain_dns_history: '域名查询历史',
    ip_network_event: 'IP 网络事件',
  };
  return map[relation] ?? relation;
}

/** 关联依据的中文说明。未知依据原样透传。 */
export function basisLabel(basis: string): string {
  const map: Record<string, string> = {
    instance_id_match: '实例标识完全一致',
    same_device: '同一设备',
    same_pid: 'PID 相同',
    within_process_lifetime: '落在进程存活窗口内',
    collector_live_instance: '采集器归因到存活实例',
    collector_recent_exit: '采集器归因到刚退出实例',
    same_connection_id: '同一内核连接标识',
    same_tuple: '五元组相同',
    dns_answer_contains_remote: 'DNS 应答包含目标地址',
    dns_precedes_connection: 'DNS 查询早于连接',
    same_normalized_domain: '域名规范化后一致',
    same_process_instance: '同一进程实例',
    alert_references_event: '告警显式引用该事件',
    same_correlation_id: '共享关联标识',
    same_parent_pid: '父进程 PID 相同',
    parent_lifetime_covers_child: '父进程存活覆盖子进程创建',
    entity_field_match: '事件字段与调查实体一致',
  };
  return map[basis] ?? basis;
}

/** 数据缺口的展示口径。缺口必须显式呈现，不得静默忽略。 */
export function gapLabel(gap: CorrelationGap): { title: string; detail: string } {
  const map: Record<string, string> = {
    network_instance_attribution: '网络事件进程归因',
    dns_ttl_unavailable: 'DNS TTL 未采集',
    incomplete_process_lifecycle: '进程生命周期不完整',
    missing_pid: '缺少 PID',
    pid_reuse_detected: '检测到 PID 复用',
    no_exact_network_link: '无精确网络关联',
    collector_unmatched: '采集器未匹配到实例',
    pid_based_attribution: '基于 PID 的推断',
    no_reliable_process: '无可靠进程归属',
    ip_sharing: 'IP 共享',
    no_network_events: '无网络事件',
    no_process_attribution: '无进程归属',
    dns_cache_and_cdn: 'DNS 缓存与 CDN',
    no_dns_answer: '无 DNS 应答',
    dns_status_mixed: 'DNS 状态混合',
    alert_link_is_explicit_only: '告警关联仅依据显式引用',
    no_referenced_events: '无被引用事件',
    empty_timeline: '时间线为空',
    no_instance_in_window: '窗口内无实例',
  };
  return { title: map[gap.code] ?? gap.code, detail: gap.message };
}

/**
 * 分页游标推进：返回新数组，不原地修改，避免渲染期泄漏。
 * 索引 = 当前页码（下一页读取 cursors[pageNumber]）。
 */
export function advanceCursor(cursors: string[], pageNumber: number, nextCursor: string): string[] {
  const updated = [...cursors];
  while (updated.length < pageNumber) updated.push('');
  updated[pageNumber] = nextCursor;
  return updated;
}

/** 实体类型的中文标签。 */
export function entityTypeLabel(entity: CorrelationEntityType): string {
  const map: Record<CorrelationEntityType, string> = {
    process: '进程实例',
    ip: 'IP 地址',
    domain: '域名',
    alert: '风险告警',
  };
  return map[entity];
}

/** 域名/IP 输入的基本校验（与后端一致的最小集合）。 */
export function isValidIp(value: string): boolean {
  const text = value.trim();
  if (!text || text.length > 64) return false;
  if (text.includes(':')) {
    // IPv6：只做字符集检查，具体格式由后端判定
    return /^[0-9a-fA-F:.]+$/.test(text);
  }
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(text) && text.split('.').every((p) => Number(p) <= 255);
}

export function isValidDomain(value: string): boolean {
  const text = value.trim().replace(/\.$/, '');
  if (!text || text.length > 254 || text.startsWith('.')) return false;
  return text.split('.').every((label) => label.length > 0 && /^[A-Za-z0-9_-]+$/.test(label));
}
