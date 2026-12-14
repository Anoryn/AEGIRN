import { create } from 'zustand';

export type StorageBackend = 'sqlite' | 'mysql';
export type ThemePreference = 'system' | 'light' | 'dark';

export interface RiskFilters {
  level?: string;
  ruleId?: string;
  ip?: string;
  domain?: string;
}

interface AppState {
  /** 当前存储后端（由设置查询同步，供跨页面展示/切换提示）。 */
  storageBackend: StorageBackend;
  setStorageBackend: (backend: StorageBackend) => void;

  /** 侧边栏折叠状态与主题。 */
  sidebarCollapsed: boolean;
  setSidebarCollapsed: (collapsed: boolean) => void;
  theme: ThemePreference;
  setTheme: (theme: ThemePreference) => void;

  /** 全局弹窗开关标识；null 表示无全局弹窗。 */
  globalModal: string | null;
  openGlobalModal: (id: string) => void;
  closeGlobalModal: () => void;

  /** 跨页面共享的风险筛选条件（列表页可读取/写回）。 */
  riskFilters: RiskFilters;
  setRiskFilters: (filters: RiskFilters) => void;
  resetRiskFilters: () => void;
}

export const useAppStore = create<AppState>((set) => ({
  storageBackend: 'sqlite',
  setStorageBackend: (storageBackend) => set({ storageBackend }),

  sidebarCollapsed: false,
  setSidebarCollapsed: (sidebarCollapsed) => set({ sidebarCollapsed }),
  theme: 'system',
  setTheme: (theme) => set({ theme }),

  globalModal: null,
  openGlobalModal: (globalModal) => set({ globalModal }),
  closeGlobalModal: () => set({ globalModal: null }),

  riskFilters: {},
  setRiskFilters: (riskFilters) => set({ riskFilters }),
  resetRiskFilters: () => set({ riskFilters: {} }),
}));
