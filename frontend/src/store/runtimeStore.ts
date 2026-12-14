import { create } from 'zustand';

interface RuntimeState {
  /** 本机服务是否可达；null 表示尚未探测。 */
  online: boolean | null;
  setOnline: (online: boolean | null) => void;

  /** 健康状态（healthy / degraded / unhealthy）。 */
  healthStatus: string | null;
  setHealthStatus: (status: string | null) => void;

  /** 最后一次健康/监控采样时间（ISO 字符串）。 */
  lastSampledAt: string | null;
  setLastSampledAt: (sampledAt: string | null) => void;

  /** 首页提醒未读数（仅客户端展示状态，不存 API 列表）。 */
  unreadAlerts: number;
  setUnreadAlerts: (count: number) => void;

  /** 全局刷新版本号：跨页面触发失效/重新拉取。 */
  refreshVersion: number;
  bumpRefreshVersion: () => void;
}

export const useRuntimeStore = create<RuntimeState>((set) => ({
  online: null,
  setOnline: (online) => set({ online }),
  healthStatus: null,
  setHealthStatus: (healthStatus) => set({ healthStatus }),
  lastSampledAt: null,
  setLastSampledAt: (lastSampledAt) => set({ lastSampledAt }),
  unreadAlerts: 0,
  setUnreadAlerts: (unreadAlerts) => set({ unreadAlerts }),
  refreshVersion: 0,
  bumpRefreshVersion: () => set((state) => ({ refreshVersion: state.refreshVersion + 1 })),
}));
