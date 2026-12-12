import type {
  HealthResponse,
  MonitoringSnapshot,
  PipelineHealthSnapshot,
  PipelineStatusResponse,
  RuntimeStatus,
} from '../../types/api';

/**
 * 后端 `CollectorHealth`（backend/crates/app-api/src/monitoring.rs）的真实字段镜像。
 *
 * 前端公共类型 `types/api.ts` 尚未同步 `collectors` / `scheduler`，而本代理禁止修改公共文件，
 * 因此在本目录内做只读镜像；字段缺失时按 "Not Implemented" 处理，绝不补 0。
 */
export interface CollectorHealth {
  /** process / file / network / dns */
  lane: string;
  status: RuntimeStatus;
  depth: number;
  capacity: number;
  utilization_pct: number;
  watermark: string;
  dropped: number;
  protection_failures: number;
  persist_failures: number;
  /** 入队 → 落盘 p99（毫秒）；后端采样缺失时为 null。 */
  persist_p99_ms: number | null;
}

/** 在公共 PipelineHealthSnapshot 之上补充后端已返回、前端类型未同步的字段。 */
export interface HealthSnapshotWithCollectors extends PipelineHealthSnapshot {
  collectors?: CollectorHealth[];
  scheduler?: RuntimeStatus | null;
}

/** 三个只读接口的一次独立采样结果。 */
export interface HealthData {
  health: HealthResponse | null;
  metrics: MonitoringSnapshot | null;
  status: PipelineStatusResponse | null;
}
