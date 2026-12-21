import { apiGet, apiGetSignal, apiPost } from './http';
import type {
  AnalysisHistoryItem,
  LlmAnalyzeRequest,
  LlmAnalyzeResponse,
  LlmReviewFlag,
  LlmRiskLevel,
  LlmStatus,
  LlmVerdict,
} from '../types/api';

/**
 * 本地 LLM 研判服务。
 *
 * 后端：GET /api/v1/llm/status、POST /api/v1/llm/analyze、GET /api/v1/llm/history。
 * 令牌与并发闸门由 http.ts 统一处理；本模块只做响应解码与错误归一化。
 * 研判结果仅供参考，不驱动任何自动处置。
 */

const STATUS_PATH = '/api/v1/llm/status';
const ANALYZE_PATH = '/api/v1/llm/analyze';
const HISTORY_PATH = '/api/v1/llm/history';
const DEFAULT_HISTORY_LIMIT = 20;
const MAX_HISTORY_LIMIT = 100;
/** 单项文本上限（字符数）；与后端理由摘要口径一致，超出以省略号结尾。 */
const MAX_ITEM_CHARS = 500;
/** 数组项数与历史条数上限，防止异常载荷放大 DOM。 */
const MAX_ARRAY_ITEMS = 32;
const MAX_HISTORY_ITEMS = 100;

/** 风险等级展示口径：通用安全语义色（非股票涨跌色）。 */
export const LLM_RISK_LEVEL_META: Record<LlmRiskLevel, { label: string; color: string }> = {
  high: { label: '高风险', color: 'red' },
  medium: { label: '中风险', color: 'orange' },
  low: { label: '低风险', color: 'green' },
  info: { label: '提示信息', color: 'green' },
};

/** 复核标记中文说明；未知标记由解码器过滤，不进入展示。 */
export const LLM_REVIEW_FLAG_META: Record<LlmReviewFlag, string> = {
  low_confidence: '置信度低于 70%，结论不稳定，需人工研判。',
  fabricated_evidence_ref: '模型引用了输入中不存在的证据 ID。',
  contradictory: '风险等级与判定理由存在矛盾。',
  suspected_injection: '输出疑似受到提示注入影响。',
};

const RISK_LEVELS: LlmRiskLevel[] = ['high', 'medium', 'low', 'info'];
const REVIEW_FLAGS: LlmReviewFlag[] = [
  'low_confidence',
  'fabricated_evidence_ref',
  'contradictory',
  'suspected_injection',
];

function requireObject(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label}响应不完整。`);
  }
  return value as Record<string, unknown>;
}

function requireString(source: Record<string, unknown>, field: string, label: string): string {
  const value = source[field];
  if (typeof value !== 'string') throw new Error(`${label}响应缺少 ${field}。`);
  return value;
}

function requireBoolean(source: Record<string, unknown>, field: string, label: string): boolean {
  const value = source[field];
  if (typeof value !== 'boolean') throw new Error(`${label}响应缺少 ${field}。`);
  return value;
}

function requireNumber(source: Record<string, unknown>, field: string, label: string): number {
  const value = source[field];
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw new Error(`${label}响应缺少 ${field}。`);
  }
  return value;
}

/** 按 Unicode 字符数截断单项文本，保持纯文本，不做任何 HTML 处理。 */
function truncateItem(value: string): string {
  const chars = Array.from(value);
  return chars.length <= MAX_ITEM_CHARS ? value : `${chars.slice(0, MAX_ITEM_CHARS).join('')}…`;
}

/** 非法元素直接丢弃，避免畸形数组导致渲染崩溃；单项字符级截断 + 项数上限防止异常载荷放大。 */
function stringArray(source: Record<string, unknown>, field: string, label = '研判结果'): string[] {
  const value = source[field];
  if (!Array.isArray(value)) throw new Error(`${label}响应缺少 ${field}。`);
  return value
    .filter((item): item is string => typeof item === 'string')
    .slice(0, MAX_ARRAY_ITEMS)
    .map(truncateItem);
}

/** 防御性解码：字段类型不符即抛错，由调用方降级展示。 */
export function decodeLlmStatus(value: unknown): LlmStatus {
  const status = requireObject(value, 'AI 研判状态');
  return {
    enabled: requireBoolean(status, 'enabled', 'AI 研判状态'),
    configured: requireBoolean(status, 'configured', 'AI 研判状态'),
    model: requireString(status, 'model', 'AI 研判状态'),
    endpoint_host: requireString(status, 'endpoint_host', 'AI 研判状态'),
    available: requireBoolean(status, 'available', 'AI 研判状态'),
    detail: requireString(status, 'detail', 'AI 研判状态'),
  };
}

/** 防御性解码：风险等级 / 置信度非法整条丢弃，字符串数组过滤畸形元素。 */
export function decodeAnalyzeResponse(value: unknown): LlmAnalyzeResponse {
  const root = requireObject(value, '研判结果');
  const rawVerdict = requireObject(root.verdict, '研判结果');
  const level = rawVerdict.risk_level;
  if (typeof level !== 'string' || !RISK_LEVELS.includes(level as LlmRiskLevel)) {
    throw new Error('研判结果的风险等级无效。');
  }
  const confidence = requireNumber(rawVerdict, 'confidence', '研判结果');
  if (confidence < 0 || confidence > 1) throw new Error('研判结果的置信度超出范围。');

  const verdict: LlmVerdict = {
    risk_level: level as LlmRiskLevel,
    reasons: stringArray(rawVerdict, 'reasons'),
    suggested_actions: stringArray(rawVerdict, 'suggested_actions'),
    confidence,
    evidence_refs: stringArray(rawVerdict, 'evidence_refs'),
  };

  const flags = root.review_flags;
  if (!Array.isArray(flags)) throw new Error('研判结果响应缺少 review_flags。');
  const durationMs = requireNumber(root, 'duration_ms', '研判结果');
  if (durationMs < 0) throw new Error('研判结果的耗时无效。');

  return {
    request_id: requireString(root, 'request_id', '研判结果'),
    alert_id: requireString(root, 'alert_id', '研判结果'),
    verdict,
    needs_review: requireBoolean(root, 'needs_review', '研判结果'),
    review_flags: flags.filter((flag): flag is LlmReviewFlag =>
      REVIEW_FLAGS.includes(flag as LlmReviewFlag)),
    model: requireString(root, 'model', '研判结果'),
    duration_ms: durationMs,
  };
}

function decodeHistoryItem(value: unknown): AnalysisHistoryItem {
  const item = requireObject(value, '研判历史');
  const level = item.risk_level;
  if (typeof level !== 'string' || !RISK_LEVELS.includes(level as LlmRiskLevel)) {
    throw new Error('研判历史的风险等级无效。');
  }
  const confidence = requireNumber(item, 'confidence', '研判历史');
  if (confidence < 0 || confidence > 1) throw new Error('研判历史的置信度超出范围。');
  const durationMs = requireNumber(item, 'duration_ms', '研判历史');
  if (durationMs < 0) throw new Error('研判历史的耗时无效。');
  const flags = item.review_flags;
  if (!Array.isArray(flags)) throw new Error('研判历史响应缺少 review_flags。');

  return {
    request_id: requireString(item, 'request_id', '研判历史'),
    alert_id: requireString(item, 'alert_id', '研判历史'),
    model: requireString(item, 'model', '研判历史'),
    risk_level: level as LlmRiskLevel,
    confidence,
    reasons_summary: truncateItem(requireString(item, 'reasons_summary', '研判历史')),
    evidence_refs: stringArray(item, 'evidence_refs', '研判历史'),
    needs_review: requireBoolean(item, 'needs_review', '研判历史'),
    review_flags: flags.filter((flag): flag is LlmReviewFlag =>
      REVIEW_FLAGS.includes(flag as LlmReviewFlag)),
    duration_ms: durationMs,
    created_at: requireString(item, 'created_at', '研判历史'),
  };
}

/** 防御性解码历史列表：顶层必须是数组；单条畸形丢弃而非整页失败，另设条数上限。 */
export function decodeAnalysisHistory(value: unknown): AnalysisHistoryItem[] {
  if (!Array.isArray(value)) throw new Error('研判历史响应格式不正确。');
  return value.slice(0, MAX_HISTORY_ITEMS).flatMap((item) => {
    try {
      return [decodeHistoryItem(item)];
    } catch {
      return [];
    }
  });
}

/** 查询推理服务状态；请求失败或响应畸形时抛错，由调用方降级展示。 */
export async function fetchLlmStatus(signal?: AbortSignal): Promise<LlmStatus> {
  const raw = signal
    ? await apiGetSignal<unknown>(STATUS_PATH, signal)
    : await apiGet<unknown>(STATUS_PATH);
  return decodeLlmStatus(raw);
}

/** 发起一次研判；请求体先做本地校验，避免可预见的 E_INVALID_INPUT。 */
export async function analyzeLlm(
  req: LlmAnalyzeRequest,
  signal?: AbortSignal,
): Promise<LlmAnalyzeResponse> {
  if (!req.alert_id.trim()) throw new Error('缺少告警 ID，无法发起研判。');
  if (!Array.isArray(req.evidence) || req.evidence.length < 1 || req.evidence.length > 32) {
    throw new Error('证据数量必须在 1 到 32 条之间。');
  }
  return decodeAnalyzeResponse(await apiPost<unknown>(ANALYZE_PATH, req, signal));
}

/**
 * 读取已落库的研判历史；服务未接入/数据库不可用时后端返回空数组，此处原样降级。
 * limit 缺省 20，非法值回退缺省值，并夹到 1..100。
 */
export async function fetchLlmHistory(
  limit: number = DEFAULT_HISTORY_LIMIT,
  signal?: AbortSignal,
): Promise<AnalysisHistoryItem[]> {
  const normalized = typeof limit === 'number' && Number.isFinite(limit)
    ? Math.max(1, Math.min(MAX_HISTORY_LIMIT, Math.floor(limit)))
    : DEFAULT_HISTORY_LIMIT;
  const path = `${HISTORY_PATH}?limit=${normalized}`;
  const raw = signal
    ? await apiGetSignal<unknown>(path, signal)
    : await apiGet<unknown>(path);
  return decodeAnalysisHistory(raw);
}
