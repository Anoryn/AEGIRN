import { QueryClient } from '@tanstack/react-query';

/** 统一 QueryClient 默认值：桌面端避免聚焦惊群，失败只重试一次。 */
export function makeQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 30_000,
        gcTime: 5 * 60_000,
        retry: 1,
        refetchOnWindowFocus: false,
      },
      mutations: {
        retry: 0,
      },
    },
  });
}

/** 应用运行时共享实例；测试使用独立实例避免缓存串扰。 */
export const queryClient = makeQueryClient();
