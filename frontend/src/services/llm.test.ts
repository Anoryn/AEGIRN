import { describe, expect, it } from 'vitest';
import { decodeAnalyzeResponse, decodeLlmStatus } from './llm';
import type { LlmAnalyzeResponse, LlmStatus, LlmVerdict } from '../types/api';

/** 构造“字段缺失”样本，避免测试里残留无用的解构变量。 */
function withoutField<T extends object>(source: T, field: keyof T): Record<string, unknown> {
  const copy = { ...source } as unknown as Record<string, unknown>;
  delete copy[field as string];
  return copy;
}

const status: LlmStatus = {
  enabled: true,
  configured: true,
  model: 'local-llm-v1',
  endpoint_host: '127.0.0.1:11434',
  available: true,
  detail: '推理服务在线',
};

const verdict: LlmVerdict = {
  risk_level: 'high',
  reasons: ['短时间内大量外联', '命中高风险规则'],
  suggested_actions: ['隔离涉事进程', '人工核查网络连接'],
  confidence: 0.88,
  evidence_refs: ['evt-ref-1', 'evt-ref-2'],
};

const analyze: LlmAnalyzeResponse = {
  request_id: 'req-llm-1',
  alert_id: 'alert-llm-1',
  verdict,
  needs_review: false,
  review_flags: [],
  model: 'local-llm-v1',
  duration_ms: 213,
};

describe('decodeLlmStatus', () => {
  it('合法状态完整解码', () => {
    expect(decodeLlmStatus(status)).toEqual(status);
  });

  it.each<[string, unknown]>([
    ['字段缺失', withoutField(status, 'available')],
    ['类型错误', { ...status, enabled: 'true' }],
    ['顶层为 null', null],
    ['顶层为数组', []],
    ['顶层为字符串', 'unavailable'],
  ])('%s 时抛错，交由调用方降级展示', (_label, raw) => {
    expect(() => decodeLlmStatus(raw)).toThrow();
  });
});

describe('decodeAnalyzeResponse', () => {
  it('合法研判结果完整解码', () => {
    expect(decodeAnalyzeResponse(analyze)).toEqual(analyze);
  });

  it.each<[string, unknown]>([
    ['缺少 verdict', withoutField(analyze, 'verdict')],
    ['缺少 request_id', withoutField(analyze, 'request_id')],
    ['缺少 needs_review', withoutField(analyze, 'needs_review')],
    ['缺少 review_flags', withoutField(analyze, 'review_flags')],
    ['缺少 duration_ms', withoutField(analyze, 'duration_ms')],
    ['verdict 缺少 reasons', { ...analyze, verdict: withoutField(verdict, 'reasons') }],
    ['顶层为 null', null],
    ['顶层为数组', []],
  ])('%s 时抛错，交由调用方降级展示', (_label, raw) => {
    expect(() => decodeAnalyzeResponse(raw)).toThrow();
  });

  it.each<[string, unknown]>([
    ['needs_review 类型错误', { ...analyze, needs_review: 'yes' }],
    ['reasons 非数组', { ...analyze, verdict: { ...verdict, reasons: 'not-an-array' } }],
    ['duration_ms 非数值', { ...analyze, duration_ms: '213' }],
    ['duration_ms 为负', { ...analyze, duration_ms: -1 }],
    ['risk_level 非法枚举', { ...analyze, verdict: { ...verdict, risk_level: 'critical' } }],
    ['confidence 低于 0', { ...analyze, verdict: { ...verdict, confidence: -0.1 } }],
    ['confidence 高于 1', { ...analyze, verdict: { ...verdict, confidence: 1.1 } }],
    ['confidence 为 NaN', { ...analyze, verdict: { ...verdict, confidence: Number.NaN } }],
  ])('%s 时抛错', (_label, raw) => {
    expect(() => decodeAnalyzeResponse(raw)).toThrow();
  });

  it('接受置信度边界值 0 与 1', () => {
    expect(decodeAnalyzeResponse({ ...analyze, verdict: { ...verdict, confidence: 0 } }).verdict.confidence).toBe(0);
    expect(decodeAnalyzeResponse({ ...analyze, verdict: { ...verdict, confidence: 1 } }).verdict.confidence).toBe(1);
  });

  it('过滤数组中的非字符串元素与未知复核标记', () => {
    const decoded = decodeAnalyzeResponse({
      ...analyze,
      verdict: {
        ...verdict,
        reasons: ['有效理由', 12, null, '第二条理由', { bad: true }],
        suggested_actions: [false, '有效建议'],
        evidence_refs: ['evt-ref-1', 7],
      },
      review_flags: ['low_confidence', 'unknown_flag', 7, null],
    });
    expect(decoded.verdict.reasons).toEqual(['有效理由', '第二条理由']);
    expect(decoded.verdict.suggested_actions).toEqual(['有效建议']);
    expect(decoded.verdict.evidence_refs).toEqual(['evt-ref-1']);
    expect(decoded.review_flags).toEqual(['low_confidence']);
  });

  it('字符串数组保留前 32 项，避免异常载荷放大', () => {
    const many = Array.from({ length: 40 }, (_, index) => `理由-${index}`);
    const decoded = decodeAnalyzeResponse({
      ...analyze,
      verdict: { ...verdict, reasons: many },
    });
    expect(decoded.verdict.reasons).toHaveLength(32);
    expect(decoded.verdict.reasons[0]).toBe('理由-0');
    expect(decoded.verdict.reasons[31]).toBe('理由-31');
  });
});
