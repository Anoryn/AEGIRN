import type {
  CorrelationAlertBundle,
  CorrelationDomainBundle,
  CorrelationIpBundle,
  CorrelationProcessBundle,
  DetectionRule,
  DnsEventPage,
  DnsStatsResponse,
  EventDetail,
  EventPage,
  NetworkEventPage,
  NetworkStatsResponse,
  ProcessDetail,
  HealthResponse,
  MonitoringSnapshot,
  PipelineStatusResponse,
  ProcessPage,
  RiskEventDetail,
  RiskEventEvidence,
  RiskEventPage,
  RiskStatsResponse,
  StorageBackendResponse,
} from '../types/api';
import { normalizeRiskEventPage, normalizeRiskStats } from '../features/dashboard/alertStats';
import { normalizeRiskEventDetail } from '../features/detection/query';
import { normalizeEvidence, normalizeRules } from '../features/detection/query';
import type { QuarantineRecord } from './quarantine';
import type { TrustItem } from './trust';

export function decodeHealth(value: unknown): HealthResponse {
  const health = value as HealthResponse | null;
  if (!health || !['healthy', 'degraded', 'unhealthy'].includes(health.status) ||
      !Array.isArray(health.modules) || typeof health.database_ok !== 'boolean') {
    throw new Error('安全服务返回的健康状态不完整。');
  }
  return health;
}

export function decodeMonitoringSnapshot(value: unknown): MonitoringSnapshot {
  const snapshot = value as MonitoringSnapshot | null;
  if (!snapshot || typeof snapshot !== 'object') {
    throw new Error('监控指标响应不完整。');
  }
  return snapshot;
}

export function decodePipelineStatus(value: unknown): PipelineStatusResponse {
  const status = value as PipelineStatusResponse | null;
  if (!status || typeof status !== 'object') {
    throw new Error('流水线状态响应不完整。');
  }
  return status;
}

export function decodeRiskStats(value: unknown): RiskStatsResponse {
  const result = normalizeRiskStats(value);
  if (!result) throw new Error('安全服务返回的风险统计不完整。');
  return result;
}

export function decodeRiskEventPage(value: unknown): RiskEventPage {
  const result = normalizeRiskEventPage(value);
  if (!result) throw new Error('安全服务返回的风险事件列表不完整。');
  return result;
}

export function decodeRules(value: unknown): DetectionRule[] {
  return normalizeRules(value);
}

export function decodeProcessPage(value: unknown): ProcessPage {
  const page = value as ProcessPage | null;
  if (!page || !Array.isArray(page.items)) {
    throw new Error('进程列表响应不完整。');
  }
  return page;
}

export function decodeStorageBackend(value: unknown): StorageBackendResponse {
  const response = value as StorageBackendResponse | null;
  if (!response || !['sqlite', 'mysql'].includes(response.configured_backend)) {
    throw new Error('存储后端设置响应不完整。');
  }
  return response;
}

export function decodeQuarantineList(value: unknown): QuarantineRecord[] {
  const response = value as { items?: QuarantineRecord[] } | null;
  if (!response || !Array.isArray(response.items)) {
    throw new Error('隔离区响应不完整。');
  }
  return response.items;
}

export function decodeRiskEventEvidence(value: unknown): RiskEventEvidence {
  const result = normalizeEvidence(value);
  if (!result) throw new Error('证据响应不完整（缺少 event_id 或 evidence）。');
  return result;
}

function requireObject(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label}响应不完整。`);
  }
  return value as Record<string, unknown>;
}

function requireArrayField(source: Record<string, unknown>, field: string, label: string): unknown[] {
  const items = source[field];
  if (!Array.isArray(items)) throw new Error(`${label}响应不完整。`);
  return items;
}

export function decodeEventPage(value: unknown): EventPage {
  const page = requireObject(value, '事件列表');
  requireArrayField(page, 'items', '事件列表');
  return page as unknown as EventPage;
}

export function decodeEventDetail(value: unknown): EventDetail {
  const detail = requireObject(value, '事件详情');
  if (typeof detail.event_id !== 'string' || typeof detail.event_time !== 'string') {
    throw new Error('事件详情响应缺少复合主键。');
  }
  return detail as unknown as EventDetail;
}

export function decodeNetworkEventPage(value: unknown): NetworkEventPage {
  const page = requireObject(value, '网络事件列表');
  requireArrayField(page, 'items', '网络事件列表');
  return page as unknown as NetworkEventPage;
}

export function decodeNetworkStats(value: unknown): NetworkStatsResponse {
  const stats = requireObject(value, '网络统计');
  requireArrayField(stats, 'trend', '网络统计');
  return stats as unknown as NetworkStatsResponse;
}

export function decodeDnsEventPage(value: unknown): DnsEventPage {
  const page = requireObject(value, 'DNS 事件列表');
  requireArrayField(page, 'items', 'DNS 事件列表');
  return page as unknown as DnsEventPage;
}

export function decodeDnsStats(value: unknown): DnsStatsResponse {
  const stats = requireObject(value, 'DNS 统计');
  requireArrayField(stats, 'trend', 'DNS 统计');
  return stats as unknown as DnsStatsResponse;
}

export function decodeProcessDetail(value: unknown): ProcessDetail {
  const detail = requireObject(value, '进程详情');
  if (typeof detail.instance_id !== 'string') throw new Error('进程详情响应不完整。');
  requireArrayField(detail, 'timeline', '进程详情');
  return detail as unknown as ProcessDetail;
}

export function decodeRiskEventDetail(value: unknown): RiskEventDetail {
  const detail = normalizeRiskEventDetail(value);
  if (!detail) throw new Error('详情响应缺少必需字段（event_id / rule_id / risk_level / confidence）。');
  return detail;
}

type CorrelationBundle =
  | CorrelationProcessBundle
  | CorrelationIpBundle
  | CorrelationDomainBundle
  | CorrelationAlertBundle;

export function decodeCorrelationBundle(value: unknown): CorrelationBundle {
  const bundle = requireObject(value, '关联调查');
  if (!bundle.entity || typeof bundle.entity !== 'object') {
    throw new Error('关联调查响应缺少实体信息。');
  }
  return bundle as unknown as CorrelationBundle;
}

export function decodeTrustList(value: unknown): TrustItem[] {
  const response = value as { items?: TrustItem[] } | null;
  if (!response || !Array.isArray(response.items)) {
    throw new Error('信任名单响应不完整。');
  }
  return response.items;
}
