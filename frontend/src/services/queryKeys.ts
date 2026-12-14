import type { QueryKey } from '@tanstack/react-query';

/**
 * 集中式 query key。所有 key 必须从这里产生，避免字符串散落导致缓存失配。
 * `path` 参数使用已构造好的完整查询串，天然包含筛选与分页条件。
 */
export const queryKeys = {
  health: (): QueryKey => ['health'],
  monitoring: {
    all: (): QueryKey => ['monitoring'],
    metrics: (path: string): QueryKey => ['monitoring', 'metrics', path],
    status: (path: string): QueryKey => ['monitoring', 'status', path],
  },
  metrics: (): QueryKey => ['metrics'],
  riskEvents: {
    all: (): QueryKey => ['riskEvents'],
    list: (path: string): QueryKey => ['riskEvents', 'list', path],
    stats: (path: string): QueryKey => ['riskEvents', 'stats', path],
    detail: (eventId: string, eventTime: string): QueryKey =>
      ['riskEvents', 'detail', eventId, eventTime],
    evidence: (eventId: string, eventTime: string): QueryKey =>
      ['riskEvents', 'evidence', eventId, eventTime],
    rules: (): QueryKey => ['riskEvents', 'rules'],
  },
  processes: {
    all: (): QueryKey => ['processes'],
    list: (path: string): QueryKey => ['processes', 'list', path],
    detail: (instanceId: string, start: string, end: string): QueryKey =>
      ['processes', 'detail', instanceId, start, end],
  },
  quarantine: {
    all: (): QueryKey => ['quarantine'],
    list: (): QueryKey => ['quarantine', 'list'],
  },
  settings: {
    all: (): QueryKey => ['settings'],
    storageBackend: (): QueryKey => ['settings', 'storageBackend'],
  },
  diagnostics: {
    all: (): QueryKey => ['diagnostics'],
    backendStatus: (): QueryKey => ['diagnostics', 'backendStatus'],
  },
};
