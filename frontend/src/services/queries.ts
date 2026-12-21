import { keepPreviousData, useQuery, type QueryKey } from '@tanstack/react-query';
import { apiGetSignal } from './http';
import {
  decodeCorrelationBundle,
  decodeDnsEventPage,
  decodeDnsStats,
  decodeEventDetail,
  decodeEventPage,
  decodeHealth,
  decodeNetworkEventPage,
  decodeNetworkStats,
  decodeProcessDetail,
  decodeRiskEventDetail,
  decodeMonitoringSnapshot,
  decodePipelineStatus,
  decodeProcessPage,
  decodeQuarantineList,
  decodeRiskEventEvidence,
  decodeRiskEventPage,
  decodeRiskStats,
  decodeRules,
  decodeTrustList,
} from './decoders';
import { fetchBackendStatus } from './backendStatus';
import { decodeProtectionPolicy, PROTECTION_POLICY_PATH } from './protection';
import { fetchServiceDiagnostics } from './serviceDiagnostics';
import { linkedEventQuery, riskEventEvidencePath } from '../features/detection/query';
import { eventDetailPath } from '../features/events/query';
import { rawEventDetailPath as networkRawEventPath } from '../features/network/query';
import { rawEventDetailPath as dnsRawEventPath } from '../features/dns/query';
import { processDetailPath } from '../features/processes/query';
import { queryKeys } from './queryKeys';
import type { EventDetail } from '../types/api';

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

/**
 * 桌面端服务诊断（服务状态 / 8787 端口 / 360·火绒冲突）。
 * 与 useBackendStatusQuery 同语义：非 Tauri 或 IPC 失败返回降级结果，不触发重试风暴。
 */
export function useServiceDiagnosticsQuery(enabled = true) {
  return useQuery({
    queryKey: queryKeys.diagnostics.service(),
    queryFn: fetchServiceDiagnostics,
    enabled,
    staleTime: 10_000,
    retry: false,
  });
}

/** 防护策略读取：15s 轮询便于托盘暂停/恢复后同步；失败后停止轮询等待手动重试。 */
export function useProtectionPolicyQuery(enabled = true) {
  return useApiQuery(queryKeys.protection.policy(), PROTECTION_POLICY_PATH, decodeProtectionPolicy, {
    refetchInterval: 15_000,
    enabled,
  });
}

export function useEventListQuery(
  path: string,
  refetchInterval: number | false = false,
  enabled = true,
) {
  return useApiQuery(queryKeys.events.list(path), path, decodeEventPage, {
    refetchInterval,
    enabled,
    keepPrevious: true,
  });
}

export function useEventDetailQuery(
  eventId: string | null | undefined,
  eventTime: string | null | undefined,
  enabled = true,
) {
  const ready = Boolean(eventId && eventTime);
  const path = ready ? eventDetailPath({ event_id: eventId as string, event_time: eventTime as string }) : '';
  return useApiQuery(
    queryKeys.events.detail(eventId ?? '', eventTime ?? ''),
    path,
    decodeEventDetail,
    { enabled: enabled && ready },
  );
}

/** 网络 / DNS 详情抽屉里复用同一原始事件端点，路径与 key 共用 events.detail。 */
export function useRawEventDetailQuery(
  source: 'network' | 'dns',
  eventId: string | null | undefined,
  eventTime: string | null | undefined,
  enabled = true,
) {
  const ready = Boolean(eventId && eventTime);
  const path = ready
    ? source === 'network'
      ? networkRawEventPath(eventId as string, eventTime as string)
      : dnsRawEventPath(eventId as string, eventTime as string)
    : '';
  return useApiQuery(
    queryKeys.events.detail(eventId ?? '', eventTime ?? ''),
    path,
    decodeEventDetail,
    { enabled: enabled && ready },
  );
}

export type LinkedEventResult =
  | { status: 'not-found' }
  | { status: 'ready'; event: EventDetail };

/**
 * 原始事件检索：先在来源窗口内按 event_id 找到真实事件，再以真实 event_time 读取详情。
 * 两步共用同一个 Query 缓存，重复打开同一事件不重复请求。
 */
export function useLinkedEventQuery(
  eventId: string,
  start: string,
  end: string,
  enabled = true,
) {
  const listPath = linkedEventQuery({ eventId, start, end });
  return useQuery<LinkedEventResult>({
    queryKey: queryKeys.events.linked(listPath, eventId),
    queryFn: async ({ signal }) => {
      const page = decodeEventPage(await apiGetSignal<unknown>(listPath, signal));
      const found = page.items.find((item) => item.event_id === eventId);
      if (!found) return { status: 'not-found' };
      const event = decodeEventDetail(await apiGetSignal<unknown>(eventDetailPath(found), signal));
      return { status: 'ready', event };
    },
    enabled,
  });
}

export function useNetworkEventsQuery(
  path: string,
  refetchInterval: number | false = false,
  enabled = true,
) {
  return useApiQuery(queryKeys.network.events(path), path, decodeNetworkEventPage, {
    refetchInterval,
    enabled,
    keepPrevious: true,
  });
}

export function useNetworkStatsQuery(
  path: string,
  refetchInterval: number | false = false,
  enabled = true,
) {
  return useApiQuery(queryKeys.network.stats(path), path, decodeNetworkStats, {
    refetchInterval,
    enabled,
    keepPrevious: true,
  });
}

export function useDnsEventsQuery(
  path: string,
  refetchInterval: number | false = false,
  enabled = true,
) {
  return useApiQuery(queryKeys.dns.events(path), path, decodeDnsEventPage, {
    refetchInterval,
    enabled,
    keepPrevious: true,
  });
}

export function useDnsStatsQuery(
  path: string,
  refetchInterval: number | false = false,
  enabled = true,
) {
  return useApiQuery(queryKeys.dns.stats(path), path, decodeDnsStats, {
    refetchInterval,
    enabled,
    keepPrevious: true,
  });
}

export function useProcessDetailQuery(
  instanceId: string | null | undefined,
  start: string | null | undefined,
  end: string | null | undefined,
  enabled = true,
) {
  const ready = Boolean(instanceId && start && end);
  const path = ready
    ? processDetailPath(instanceId as string, start as string, end as string)
    : '';
  return useApiQuery(
    queryKeys.processes.detail(instanceId ?? '', start ?? '', end ?? ''),
    path,
    decodeProcessDetail,
    { enabled: enabled && ready },
  );
}

export function useRiskEventDetailQuery(
  eventId: string | null | undefined,
  eventTime: string | null | undefined,
  enabled = true,
) {
  const ready = Boolean(eventId && eventTime);
  const path = ready
    ? `/api/v1/risk-events/${encodeURIComponent(eventId as string)}?event_time=${encodeURIComponent(eventTime as string)}`
    : '';
  return useApiQuery(
    queryKeys.riskEvents.detail(eventId ?? '', eventTime ?? ''),
    path,
    decodeRiskEventDetail,
    { enabled: enabled && ready },
  );
}

export function useCorrelationBundleQuery(path: string, enabled = true) {
  return useApiQuery(queryKeys.correlation.bundle(path), path, decodeCorrelationBundle, {
    enabled,
  });
}

export function useTrustListQuery() {
  return useApiQuery(queryKeys.settings.trustList(), '/api/v1/settings/trust', decodeTrustList);
}
