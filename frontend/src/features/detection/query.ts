import type { DetectionRule, RiskLevel } from '../../types/api';

/** 风险等级顺序，与后端 RiskLevel 枚举一致。 */
export const RISK_LEVELS: RiskLevel[] = ['low', 'medium', 'high', 'critical'];

/**
 * 风险等级颜色语义：
 * - low/低 → blue（信息提示，不渲染成危险色）
 * - medium/中 → gold（提醒）
 * - high/高 → orange（高危）
 * - critical/严重 → red（最高优先级）
 */
export const RISK_LEVEL_META: Record<RiskLevel, { label: string; color: string }> = {
  low: { label: '低', color: 'blue' },
  medium: { label: '中', color: 'gold' },
  high: { label: '高', color: 'orange' },
  critical: { label: '严重', color: 'red' },
};

export interface RiskEventQueryInput {
  level?: RiskLevel;
  ruleId?: string;
  ip?: string;
  domain?: string;
  /** ISO 8601 时间字符串，由 DatePicker 转换后传入。 */
  from?: string;
  to?: string;
  limit: number;
  after?: string;
}

/** 构造 GET /api/v1/risk-events 查询串；空过滤项不写入 URL。 */
export function buildRiskEventQuery(input: RiskEventQueryInput): string {
  const params = new URLSearchParams({ limit: String(input.limit) });
  if (input.level) params.set('level', input.level);
  if (input.ruleId) params.set('rule_id', input.ruleId);
  if (input.ip) params.set('ip', input.ip);
  if (input.domain) params.set('domain', input.domain);
  if (input.from) params.set('from', input.from);
  if (input.to) params.set('to', input.to);
  if (input.after) params.set('after', input.after);
  return `/api/v1/risk-events?${params.toString()}`;
}

/** GET /api/v1/risk-events/:event_id/evidence 路径，事件 ID 做 URI 编码。 */
export function evidencePath(eventId: string): string {
  return `/api/v1/risk-events/${encodeURIComponent(eventId)}/evidence`;
}

/** GET /api/v1/detection/rules 路径。 */
export const DETECTION_RULES_PATH = '/api/v1/detection/rules';

/**
 * 后端规则接口可能返回裸数组或 { rules: [...] }；兼容两种形态，其他情况返回空数组，
 * 由调用方展示“规则信息未加载”，不返回伪造规则。
 */
export function normalizeRules(body: unknown): DetectionRule[] {
  if (Array.isArray(body)) return body as DetectionRule[];
  if (body && typeof body === 'object') {
    const rules = (body as { rules?: unknown }).rules;
    if (Array.isArray(rules)) return rules as DetectionRule[];
  }
  return [];
}

/**
 * 归一化证据响应，兼容直接返回证据对象或包裹在 payload 中的两种形态。
 * 缺失字段一律返回空值，交由组件展示“未实现/为空”，不使用占位假数据。
 */
export function normalizeEvidence(body: unknown): {
  evidence: Record<string, unknown>;
  sourceEventIds: string[];
  processContext: Record<string, unknown> | null;
  networkContext: Record<string, unknown> | null;
} {
  const root = body && typeof body === 'object' ? (body as Record<string, unknown>) : {};
  const nested = root.payload && typeof root.payload === 'object'
    ? (root.payload as Record<string, unknown>)
    : root;
  const evidence = nested.evidence && typeof nested.evidence === 'object'
    ? (nested.evidence as Record<string, unknown>)
    : {};
  const sourceEventIds = Array.isArray(nested.source_event_ids)
    ? nested.source_event_ids.filter((id): id is string => typeof id === 'string')
    : [];
  const asObject = (value: unknown): Record<string, unknown> | null =>
    value && typeof value === 'object' ? (value as Record<string, unknown>) : null;
  return {
    evidence,
    sourceEventIds,
    processContext: asObject(nested.process_context),
    networkContext: asObject(nested.network_context),
  };
}
