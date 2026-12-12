import type { MonitoringSnapshot, PipelineStatusResponse } from '../../types/api';
import type { CollectorHealth, HealthData, HealthSnapshotWithCollectors } from './types';

/** 健康态归一化：Unknown 永远不是 Healthy。 */
export type HealthTone =
  | 'healthy'
  | 'degraded'
  | 'failed'
  | 'recovering'
  | 'stopping'
  | 'unknown';

export interface StatusView {
  tone: HealthTone;
  label: string;
  /** antd Tag 预设色；unknown 用 default，绝不染绿。 */
  color: string;
  /** styles.css 中 .status-dot 的修饰类。 */
  dotClass: string;
  raw: string | null;
}

const TONE_META: Record<HealthTone, { label: string; color: string; dotClass: string }> = {
  healthy: { label: '正常', color: 'green', dotClass: 'healthy' },
  degraded: { label: '降级', color: 'gold', dotClass: 'degraded' },
  failed: { label: '故障', color: 'red', dotClass: 'failed' },
  recovering: { label: '恢复中', color: 'blue', dotClass: 'recovering' },
  stopping: { label: '停止中', color: 'default', dotClass: 'stopping' },
  unknown: { label: '未知', color: 'default', dotClass: 'unknown' },
};

/** 把后端任意状态字符串折叠到 6 种展示态；null / 非法值一律 unknown。 */
export function normalizeStatus(status: string | null | undefined): HealthTone {
  switch (status) {
    case 'healthy':
      return 'healthy';
    case 'degraded':
      return 'degraded';
    case 'failed':
    case 'unhealthy':
      return 'failed';
    case 'recovering':
      return 'recovering';
    case 'stopping':
      return 'stopping';
    default:
      return 'unknown';
  }
}

/** 组件与断言共用的唯一状态展示口径。 */
export function describeStatus(status: string | null | undefined): StatusView {
  const tone = normalizeStatus(status);
  const meta = TONE_META[tone];
  const label = status === 'unhealthy' ? '不健康' : meta.label;
  return {
    tone,
    label,
    color: meta.color,
    dotClass: meta.dotClass,
    raw: status ?? null,
  };
}

/**
 * 总体健康：任一 failed 优先，其次 degraded / recovering / stopping；
 * 只要有一个 unknown 就不允许判定为 healthy。
 */
export function deriveOverallTone(statuses: Array<string | null | undefined>): HealthTone {
  const tones = statuses.map(normalizeStatus);
  if (tones.length === 0) return 'unknown';
  if (tones.includes('failed')) return 'failed';
  if (tones.includes('degraded')) return 'degraded';
  if (tones.includes('recovering')) return 'recovering';
  if (tones.includes('stopping')) return 'stopping';
  if (tones.includes('unknown')) return 'unknown';
  return 'healthy';
}

/** 优先取最新鲜的 metrics.health，其次 /health.pipeline，最后 status.health。 */
export function healthSnapshotOf(data: HealthData): HealthSnapshotWithCollectors | null {
  const candidate =
    data.metrics?.health ?? data.health?.pipeline ?? data.status?.health ?? null;
  return (candidate as HealthSnapshotWithCollectors | null) ?? null;
}

export type CollectorViewState = 'available' | 'missing' | 'empty';

export interface CollectorView {
  state: CollectorViewState;
  items: CollectorHealth[];
}

/** collectors 字段缺失或空数组都不补造数据，交给页面显示 Not Implemented。 */
export function collectorView(health: HealthSnapshotWithCollectors | null): CollectorView {
  const raw = health?.collectors;
  if (!Array.isArray(raw)) return { state: 'missing', items: [] };
  if (raw.length === 0) return { state: 'empty', items: [] };
  return { state: 'available', items: raw };
}

export interface QueueDepthView {
  depth: number | null;
  capacity: number | null;
  utilization: number | null;
}

export function queueDepthView(
  metrics: MonitoringSnapshot | null,
  status: PipelineStatusResponse | null,
): QueueDepthView {
  const queue = metrics?.metrics.queue ?? status?.queue ?? null;
  return {
    depth: queue?.queue_len ?? null,
    capacity: queue?.queue_capacity ?? null,
    utilization: queue?.utilization_pct ?? null,
  };
}

/** 丢弃事件总数：优先 drops.by_reason 聚合，回退聚合队列 dropped；无样本返回 null。 */
export function sumDropEvents(
  metrics: MonitoringSnapshot | null,
  status: PipelineStatusResponse | null,
): number | null {
  const byReason = metrics?.metrics.drops?.by_reason;
  if (byReason) return Object.values(byReason).reduce((sum, value) => sum + value, 0);
  return metrics?.metrics.queue?.dropped ?? status?.queue?.dropped ?? null;
}

/** MySQL 连接状态：/health 的真实探测优先，其次监控快照。 */
export function databaseStatus(data: HealthData): boolean | null {
  return (
    data.health?.database_ok ??
    data.metrics?.metrics.database.connected ??
    data.status?.database_connected ??
    null
  );
}

export interface HealthTimes {
  sampledAt: string | null;
  generatedAt: string | null;
}

export function healthTimes(data: HealthData): HealthTimes {
  return {
    sampledAt: healthSnapshotOf(data)?.sampled_at ?? null,
    generatedAt: data.health?.generated_at ?? null,
  };
}

/** 把后端稳定的英文降级/故障码翻译成中文；未登记码原样展示，不掩盖问题。 */
const REASON_LABELS: Record<string, string> = {
  queue_backpressure: '队列背压',
  collector_event_loss: '采集器事件丢失',
  collector_backpressure: '采集器背压',
  collector_protection_failed: '采集器保护失败',
  event_protection_failed: '事件保护失败',
  pipeline_unavailable: '流水线不可用',
  persistence_scheduler_failures: '持久化调度失败',
  persistence_scheduler_stopped: '持久化调度器已停止',
  wal_space_warning: 'WAL 空间告警',
  wal_io_failure: 'WAL 读写失败',
  wal_open_failed: 'WAL 打开失败',
  wal_disk_space_low: 'WAL 磁盘空间不足',
  wal_space_unavailable: 'WAL 空间信息不可用',
  wal_sample_unavailable: 'WAL 采样缺失',
  mysql_unavailable: 'MySQL 不可用',
  mysql_status_unavailable: 'MySQL 状态未知',
  batch_persistence_failed: '批量持久化失败',
  wal_pending_after_persistence_failure: '持久化失败后 WAL 仍有积压',
  wal_replay_failed: 'WAL 重放失败',
  monitor_sample_stale: '监控采样过期',
};

export function describeReasons(codes: string[]): string[] {
  return codes.map((code) => REASON_LABELS[code] ?? code);
}

/** 统一数据状态机：Initial / Refreshing / Success / Empty / Error / Partial。 */
export type LoadPhase = 'initial' | 'refreshing' | 'success' | 'empty' | 'error' | 'partial';

export interface LoadInput {
  hasLoadedOnce: boolean;
  loading: boolean;
  /** 已 settle 的接口数（成功 + 失败）。 */
  settled: number;
  succeeded: number;
  hasData: boolean;
}

export function classifyLoadState(input: LoadInput): LoadPhase {
  if (!input.hasLoadedOnce && input.loading) return 'initial';
  if (input.settled === 0) return 'initial';
  if (input.succeeded === 0) return 'error';
  if (input.succeeded < input.settled) return 'partial';
  if (input.loading) return 'refreshing';
  if (!input.hasData) return 'empty';
  return 'success';
}

/** 供测试断言：确认 unknown 不会被标为绿。 */
export function toneColor(tone: HealthTone): string {
  return TONE_META[tone].color;
}
