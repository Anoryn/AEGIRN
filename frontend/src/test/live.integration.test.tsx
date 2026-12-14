import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import PipelineDashboard from '../features/pipeline/PipelineDashboard';
import EventExplorer from '../features/events/EventExplorer';

/**
 * 前后端集成测试：直接访问真实运行的本地 API（Axum + MySQL）。
 *
 * 需要在启动本地服务后运行：
 *   AEGIRN_M9_LIVE_API=1 AEGIRN_M9_API_TOKEN=<token> npx vitest run src/test/live.integration.test.tsx
 * 未设置 AEGIRN_M9_LIVE_API 时整组跳过，避免在无服务的环境中产生假失败。
 */
const live = process.env.AEGIRN_M9_LIVE_API === '1';

vi.mock('echarts', () => ({
  init: () => ({ setOption: vi.fn(), resize: vi.fn(), dispose: vi.fn() }),
}));

describe.skipIf(!live)('live API integration', () => {
  afterEach(() => cleanup());

  it('流水线监控页读取真实运行时快照', async () => {
    vi.stubEnv('VITE_AEGIRN_API_TOKEN', process.env.AEGIRN_M9_API_TOKEN ?? '');
    render(<PipelineDashboard />);

    await waitFor(() => expect(screen.getByText('流水线监控')).toBeInTheDocument());
    await waitFor(
      () => {
        const error = screen.queryByText('监控数据不可用');
        expect(error).toBeNull();
      },
      { timeout: 10000 },
    );
    const status = await waitFor(() => {
      const matched = ['正常', '降级', '故障', '恢复中', '停止中'].find(
        (label) => screen.queryAllByText(label).length > 0,
      );
      expect(matched).toBeDefined();
      return matched as string;
    });
    expect(['正常', '降级', '故障', '恢复中', '停止中']).toContain(status);
    expect(screen.getByText('MySQL 连接')).toBeInTheDocument();
  });

  it('事件页读取真实 MySQL 事件并可打开详情', async () => {
    vi.stubEnv('VITE_AEGIRN_API_TOKEN', process.env.AEGIRN_M9_API_TOKEN ?? '');
    render(<EventExplorer />);

    await waitFor(() => expect(screen.getByText('系统事件')).toBeInTheDocument());
    const rows = await waitFor(
      () => {
        const table = document.querySelectorAll('tbody tr.ant-table-row');
        expect(table.length).toBeGreaterThan(0);
        return Array.from(table);
      },
      { timeout: 10000 },
    );

    fireEvent.click(rows[0]);
    expect(await screen.findByText('事件详情', {}, { timeout: 10000 })).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText('处理状态')).toBeInTheDocument());
    expect(screen.getByText('persisted')).toBeInTheDocument();
  });
});
