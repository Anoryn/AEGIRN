import { useEffect, type ReactNode } from 'react';
import { QueryClientProvider, useQueryClient } from '@tanstack/react-query';
import { queryClient } from '../services/queryClient';
import { useRuntimeStore } from '../store/runtimeStore';

/** 全局刷新版本号变化时统一失效查询，供跨页面刷新使用。 */
function GlobalRefreshBridge() {
  const refreshVersion = useRuntimeStore((state) => state.refreshVersion);
  const client = useQueryClient();
  useEffect(() => {
    if (refreshVersion > 0) void client.invalidateQueries();
  }, [client, refreshVersion]);
  return null;
}

/** 应用级 Provider 组合。桌面入口与测试可复用同一结构。 */
export function AppProviders({ children }: { children: ReactNode }) {
  return (
    <QueryClientProvider client={queryClient}>
      <GlobalRefreshBridge />
      {children}
    </QueryClientProvider>
  );
}
