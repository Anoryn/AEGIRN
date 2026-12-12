import { defineConfig } from 'vitest/config';

/**
 * 纯逻辑（无 DOM）单元测试专用配置。
 *
 * 与 `vite.config.ts` 的 jsdom 配置完全隔离：这里跑 node 环境，不加载 `@testing-library`、
 * 不建 jsdom 实例、不预置 antd 的 polyfill。原先这些用例被塞进 jsdom 一起跑，每个文件都要
 * 白付一次 ~1s 的环境构建 + ~5s 的 antd 模块图 collect；分离后单文件命令稳定在 1~2 秒。
 *
 * 边界：只放**不 import React / 不读 DOM** 的用例（query 解析、HTTP 客户端等）。
 * 组件测试仍走 `vite.config.ts` 的 jsdom 配置。
 */
export default defineConfig({
  test: {
    environment: 'node',
    include: ['src/features/**/query.test.ts', 'src/services/**/*.test.ts', 'src/lib/**/*.test.ts'],
    restoreMocks: true,
  },
});
