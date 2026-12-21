import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '../../test/render';
import { riskEventPage, riskEventSummary } from '../../test/fixtures';
import { ApiError } from '../../services/http';
import type { LlmAnalyzeResponse, LlmStatus, LlmVerdict } from '../../types/api';
import SmartSecurity from './SmartSecurity';

// 拦截 services/llm.ts 的两个网络入口；保留其余导出（展示用元数据）由原模块提供。
const { fetchLlmStatusMock, analyzeLlmMock } = vi.hoisted(() => ({
  fetchLlmStatusMock: vi.fn(),
  analyzeLlmMock: vi.fn(),
}));

vi.mock('../../services/llm', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../services/llm')>();
  return {
    ...actual,
    fetchLlmStatus: fetchLlmStatusMock,
    analyzeLlm: analyzeLlmMock,
  };
});

const ALERT_ID = 'evt-llm-1';

const onlineStatus: LlmStatus = {
  enabled: true,
  configured: true,
  model: 'local-llm-v1',
  endpoint_host: '127.0.0.1:11434',
  available: true,
  detail: '推理服务在线',
};

const offlineStatus: LlmStatus = {
  enabled: false,
  configured: false,
  model: '',
  endpoint_host: '',
  available: false,
  detail: '服务未接入',
};

const verdict: LlmVerdict = {
  risk_level: 'high',
  reasons: ['短时间内大量外联', '命中高风险规则'],
  suggested_actions: ['隔离涉事进程', '人工核查网络连接'],
  confidence: 0.88,
  evidence_refs: ['evt-ref-1', 'evt-ref-2'],
};

const successResponse: LlmAnalyzeResponse = {
  request_id: 'req-llm-1',
  alert_id: ALERT_ID,
  verdict,
  needs_review: false,
  review_flags: [],
  model: 'local-llm-v1',
  duration_ms: 213,
};

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

async function openAnalysisTab() {
  render(<SmartSecurity openAlerts={vi.fn()} />);
  fireEvent.click(screen.getByRole('tab', { name: '分析历史' }));
}

async function clickAnalyze() {
  fireEvent.click(await screen.findByRole('button', { name: '分析最近告警' }));
}

beforeEach(() => {
  fetchLlmStatusMock.mockReset();
  analyzeLlmMock.mockReset();
  fetchLlmStatusMock.mockResolvedValue(onlineStatus);
  analyzeLlmMock.mockResolvedValue(successResponse);
  // runAnalysis 先取最近一条告警，再调用 analyzeLlm；该请求走真实 http 层，用 fetch 桩提供数据。
  vi.stubGlobal('fetch', vi.fn(async () => json(riskEventPage([riskEventSummary({ event_id: ALERT_ID })]))));
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('SmartSecurity AI 研判 Tab', () => {
  it('状态请求 pending：展示“检测中”加载态，不提供分析按钮', async () => {
    fetchLlmStatusMock.mockReturnValue(new Promise<LlmStatus>(() => {}));

    await openAnalysisTab();

    expect(screen.getByText('检测中')).toBeInTheDocument();
    expect(screen.getByText('正在检测本地推理服务…')).toBeInTheDocument();
    expect(screen.getByText('暂无分析记录')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '分析最近告警' })).not.toBeInTheDocument();
    expect(fetchLlmStatusMock).toHaveBeenCalledTimes(1);
  });

  it('服务可用：点分析按钮后展示风险等级、理由、建议与证据引用', async () => {
    await openAnalysisTab();
    await clickAnalyze();

    expect(await screen.findByText('研判结果')).toBeInTheDocument();
    expect(screen.getByText('高风险')).toBeInTheDocument();
    expect(screen.getByText('置信度 88.0%')).toBeInTheDocument();
    expect(screen.getByText('短时间内大量外联')).toBeInTheDocument();
    expect(screen.getByText('命中高风险规则')).toBeInTheDocument();
    expect(screen.getByText('隔离涉事进程')).toBeInTheDocument();
    expect(screen.getByText('人工核查网络连接')).toBeInTheDocument();
    expect(screen.getByText('evt-ref-1')).toBeInTheDocument();
    expect(screen.getByText('evt-ref-2')).toBeInTheDocument();
    expect(analyzeLlmMock).toHaveBeenCalledTimes(1);
    expect(analyzeLlmMock).toHaveBeenCalledWith(
      expect.objectContaining({ alert_id: ALERT_ID }),
      expect.any(AbortSignal),
    );
    expect(screen.queryByText('需人工复核')).not.toBeInTheDocument();
  });

  it('模型未接入：展示“服务未接入”，不白屏且不可发起研判', async () => {
    fetchLlmStatusMock.mockResolvedValue(offlineStatus);

    await openAnalysisTab();

    expect(await screen.findByText('服务未接入')).toBeInTheDocument();
    expect(screen.getByText(/当前没有可用的 AI 模型/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '查看安全提醒' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '分析最近告警' })).not.toBeInTheDocument();
    expect(analyzeLlmMock).not.toHaveBeenCalled();
  });

  it('schema 失败：E_LLM_INVALID_OUTPUT 展示错误降级，不崩溃', async () => {
    analyzeLlmMock.mockRejectedValue(
      new ApiError(502, 'E_LLM_INVALID_OUTPUT', '模型输出未通过校验'),
    );

    await openAnalysisTab();
    await clickAnalyze();

    expect(await screen.findByText('研判失败')).toBeInTheDocument();
    expect(screen.getByText('模型输出未通过校验，本次结果已丢弃。')).toBeInTheDocument();
    expect(screen.queryByText('研判结果')).not.toBeInTheDocument();
  });

  it('低置信复核：needs_review + low_confidence 展示“需人工复核”警告', async () => {
    analyzeLlmMock.mockResolvedValue({
      ...successResponse,
      needs_review: true,
      review_flags: ['low_confidence'],
      verdict: { ...verdict, confidence: 0.55 },
    });

    await openAnalysisTab();
    await clickAnalyze();

    expect(await screen.findByText('需人工复核')).toBeInTheDocument();
    expect(screen.getByText('置信度低于 70%，结论不稳定，需人工研判。')).toBeInTheDocument();
    expect(screen.getByText('置信度 55.0%')).toBeInTheDocument();
  });
});
