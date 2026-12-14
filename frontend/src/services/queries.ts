import { keepPreviousData, useQuery, type QueryKey } from '@tanstack/react-query';
import { apiGetSignal } from './http';
import {
  decodeHealth,
  decodeMonitoringSnapshot,
  decodePipelineStatus,
  decodeProcessPage,
  decodeQuarantineList,
  decodeRiskEventEvidence,
  decodeRiskEventPage,
  decodeRiskStats,
  decodeRules,
  decodeStorageBackend,
} from './decoders';
import { fetchBackendStatus } from './backendStatus';
import { riskEventEvidencePath } from '../features/detection/query';
import { queryKeys } from './queryKeys';

export interface ApiQueryOptions {
  refetchInterval?: number | false;
  enabled?: boolean;
  keepPrevious?: boolean;
}

function polling(interval: number | false | undefined) {
  if (!interval) return false;
  // 失败后停止轮询，等待用户手动重试或下一次过滤条件变化，避免重试风暴。
  return (query: { state: { status: string } }) =>
    query.state.status === 'error' ? false : interval;
}

/** 统一 Query 入口：仍走 http.ts 的令牌、并发闸门与 ApiError 归一化。 */
export function useApiQuery<T>(
  key: QueryKey,
  path: string,
  decode: (value: unknown) => T,
  options: ApiQueryOptions = {},
) {
  return useQuery({
    queryKey: key,
    queryFn: async ({ signal }) => decode(await apiGetSignal<unknown>(path, signal)),
    refetchInterval: polling(options.refetchInterval),
    enabled: options.enabled ?? true,
    placeholderData: options.keepPrevious ? keepPreviousData : undefined,
  });
}

export function useHealthQuery(refetchInterval: number | false = 60_000) {
  return useApiQuery(queryKeys.health(), '/api/v1/health', decodeHealth, { refetchInterval });
}

export function useMonitoringMetricsQuery(refetchInterval: number | false = 5_000) {
  const path = '/api/v1/pipeline/metrics';
  return useApiQuery(queryKeys.monitoring.metrics(path), path, decodeMonitoringSnapshot, {
    refetchInterval,
  });
}

export function usePipelineStatusQuery(refetchInterval: number | false = 5_000) {
  const path = '/api/v1/pipeline/status';
  return useApiQuery(queryKeys.monitoring.status(path), path, decodePipelineStatus, {
    refetchInterval,
  });
}

export function useRiskEventListQuery(
  path: string,
  refetchInterval: number | false = false,
  keepPrevious = true,
) {
  return useApiQuery(queryKeys.riskEvents.list(path), path, decodeRiskEventPage, {
    refetchInterval,
    keepPrevious,
  });
}

export function useRiskStatsQuery(path: string, refetchInterval: number | false = false) {
  return useApiQuery(queryKeys.riskEvents.stats(path), path, decodeRiskStats, {
    refetchInterval,
    keepPrevious: true,
  });
}

export function useRiskEventEvidenceQuery(
  eventId: string | null | undefined,
  eventTime: string | null | undefined,
  enabled = true,
) {
  const ready = Boolean(eventId && eventTime);
  const path = ready ? riskEventEvidencePath(eventId as string, eventTime as string) : '';
  return useApiQuery(
    queryKeys.riskEvents.evidence(eventId ?? '', eventTime ?? ''),
    path,
    decodeRiskEventEvidence,
    { enabled: enabled && ready },
  );
}

export function useDetectionRulesQuery() {
  return useApiQuery(queryKeys.riskEvents.rules(), '/api/v1/detection/rules', decodeRules);
}

export function useProcessListQuery(
  path: string,
  refetchInterval: number | false = false,
  enabled = true,
) {
  return useApiQuery(queryKeys.processes.list(path), path, decodeProcessPage, {
    refetchInterval,
    enabled,
    keepPrevious: true,
  });
}

export function useStorageBackendQuery() {
  return useApiQuery(
    queryKeys.settings.storageBackend(),
    '/api/v1/settings/storage-backend',
    decodeStorageBackend,
  );
}

export function useQuarantineQuery() {
  return useApiQuery(queryKeys.quarantine.list(), '/api/v1/response/quarantine', decodeQuarantineList);
}

/**
 * 桌面端后端状态诊断：仅在离线/启动异常时按需开启。
 * 非 Tauri 或 IPC 失败时 `fetchBackendStatus` 返回降级结果而非抛错，
 * 因此不会进入 Query 重试，也不会造成重试风暴。
 */
export function useBackendStatusQuery(enabled: boolean) {
  return useQuery({
    queryKey: queryKeys.diagnostics.backendStatus(),
    queryFn: fetchBackendStatus,
    enabled,
    staleTime: 10_000,
    retry: false,
  });
}
