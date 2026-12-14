import type {
  DetectionRule,
  HealthResponse,
  MonitoringSnapshot,
  PipelineStatusResponse,
  ProcessPage,
  RiskEventEvidence,
  RiskEventPage,
  RiskStatsResponse,
  StorageBackendResponse,
} from '../types/api';
import { normalizeRiskEventPage, normalizeRiskStats } from '../features/dashboard/alertStats';
import { normalizeEvidence, normalizeRules } from '../features/detection/query';
import type { QuarantineRecord } from './quarantine';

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
