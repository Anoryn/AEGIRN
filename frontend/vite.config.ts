import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

const host = process.env.TAURI_DEV_HOST;

export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    host: host || false,
    hmr: host ? { protocol: 'ws', host, port: 1421 } : undefined,
    watch: { ignored: ['**/src-tauri/**'] },
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
    restoreMocks: true,
    // antd + jsdom 全量用例并行时，少数整页集成测试在 CPU 挤占下会超过 30s；
    // 60s 仅放宽超时，不改变断言。
    testTimeout: 60_000,
    hookTimeout: 30_000,
    // 组件测试会同时加载 antd 与 jsdom；限制并发避免 CPU 挤占导致假超时。
    maxWorkers: 2,
    minWorkers: 1,
    include: ['src/**/*.test.{ts,tsx}'],
    // 依赖预打包 + 关闭 CJS default 互操作：antd / icons / dayjs 的上千个 ESM 小文件
    // 每次冷启动都要重新 resolve+transform，`collect` 固定吃掉 5~7 秒；预打包后实测
    // 降到 ~0.4 秒。interopDefault=false 是必需的：否则 `vi.mock('antd', importOriginal)`
    // 会因为预打包产物没有 default 导出而直接报 "No default export is defined on the antd mock"。
    deps: {
      interopDefault: false,
      optimizer: { web: { enabled: true, include: ['antd', '@ant-design/icons', 'dayjs'] } },
    },
  },
});
