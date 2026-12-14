import { useState, type ReactElement, type ReactNode } from 'react';
import { render as rtlRender, type RenderOptions } from '@testing-library/react';
export * from '@testing-library/react';
import { QueryClientProvider } from '@tanstack/react-query';
import { makeQueryClient } from '../services/queryClient';

/** 每个测试使用独立 QueryClient，避免缓存与重试跨用例串扰。 */
export function TestProviders({ children }: { children: ReactNode }) {
  const [client] = useState(() => {
    const instance = makeQueryClient();
    // 测试按“每次进入都请求”的旧语义断言网络调用，关闭 staleTime 缓存。
    instance.setDefaultOptions({ queries: { retry: false, staleTime: 0 } });
    return instance;
  });
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
}

export function render(ui: ReactElement, options?: Omit<RenderOptions, 'wrapper'>) {
  return rtlRender(ui, { wrapper: TestProviders, ...options });
}

export { rtlRender };
