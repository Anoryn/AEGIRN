import dayjs from 'dayjs';
import type {
  DetectionRule,
  EvidenceIntegrity,
  RiskEventDetail,
  RiskEventEvidence,
  RiskLevel,
} from '../../types/api';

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

/** 风险等级元数据；未知取值原样展示，不映射成某个真实等级。 */
export function riskLevelMeta(value: string | null | undefined): { label: string; color: string } {
  if (!value) return { label: '—', color: 'default' };
  const meta = RISK_LEVEL_META[value as RiskLevel];
  return meta ?? { label: value, color: 'default' };
}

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

/**
 * GET /api/v1/risk-events/:event_id 详情路径。
 * 后端以 `(event_id, event_time)` 为复合主键，`event_time` 必填（见 api-design §2.2）。
 */
export function riskEventDetailPath(eventId: string, eventTime: string): string {
  const params = new URLSearchParams({ event_time: eventTime });
  return `/api/v1/risk-events/${encodeURIComponent(eventId)}?${params.toString()}`;
}

/**
 * GET /api/v1/risk-events/:event_id/evidence 路径。
 * 与详情接口同用复合主键，`event_time` 必填。
 */
export function riskEventEvidencePath(eventId: string, eventTime: string): string {
  const params = new URLSearchParams({ event_time: eventTime });
  return `/api/v1/risk-events/${encodeURIComponent(eventId)}/evidence?${params.toString()}`;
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

function asObject(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function asStringArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((id): id is string => typeof id === 'string') : [];
}

/**
 * 归一化证据端点响应（`{ event_id, rule_id, evidence }`）。
 * 缺少 event_id 或 evidence 对象时返回 null，由调用方提示“响应不完整”，不伪造证据。
 */
export function normalizeEvidence(body: unknown): RiskEventEvidence | null {
  const root = asObject(body);
  if (!root) return null;
  const flat = asObject(root.payload) ?? root;
  const eventId = typeof flat.event_id === 'string' ? flat.event_id : null;
  const evidence = asObject(flat.evidence);
  if (!eventId || !evidence) return null;
  return {
    event_id: eventId,
    rule_id: typeof flat.rule_id === 'string' ? flat.rule_id : '',
    evidence,
  };
}

/** 证据完整性响应归一化：只接受契约枚举，其余视为未核对。 */
export function normalizeEvidenceIntegrity(value: unknown): EvidenceIntegrity | null {
  const raw = asObject(value);
  if (!raw) return null;
  const status = raw.status;
  if (status !== 'complete' && status !== 'partial' && status !== 'missing' && status !== 'unknown') {
    return null;
  }
  const count = (input: unknown) =>
    typeof input === 'number' && Number.isFinite(input) && input >= 0 ? Math.trunc(input) : 0;
  return {
    status,
    referenced: count(raw.referenced),
    found: count(raw.found),
    missing: count(raw.missing),
    declared: count(raw.declared),
    references_truncated: raw.references_truncated === true,
  };
}

/**
 * 归一化详情响应（`RiskEventDetail`）。
 *
 * 只有 `event_id` / `rule_id` / 合法 `risk_level` / 数值 `confidence` 齐备时才返回详情；
 * 任一缺失返回 null，由页面提示“详情响应字段不完整”，不填充默认值冒充真实命中。
 */
export function normalizeRiskEventDetail(body: unknown): RiskEventDetail | null {
  const root = asObject(body);
  if (!root) return null;
  const flat = (asObject(root.payload) ?? root) as Record<string, unknown>;

  const eventId = typeof flat.event_id === 'string' ? flat.event_id : null;
  const ruleId = typeof flat.rule_id === 'string' ? flat.rule_id : null;
  const level = typeof flat.risk_level === 'string' ? flat.risk_level : null;
  const confidence = typeof flat.confidence === 'number' && Number.isFinite(flat.confidence)
    ? flat.confidence
    : null;
  if (!eventId || !ruleId || !level || !RISK_LEVELS.includes(level as RiskLevel) || confidence === null) {
    return null;
  }

  const text = (value: unknown): string => (typeof value === 'string' ? value : '');
  const deviceId = flat.device_id;
  return {
    event_id: eventId,
    event_time: typeof flat.event_time === 'string' ? flat.event_time : undefined,
    rule_id: ruleId,
    rule_version: text(flat.rule_version),
    risk_level: level as RiskLevel,
    reason: text(flat.reason),
    confidence,
    source_event_time: text(flat.source_event_time),
    detected_at: text(flat.detected_at),
    process_instance_id: typeof flat.process_instance_id === 'string' ? flat.process_instance_id : null,
    device_id: typeof deviceId === 'string' ? deviceId : null,
    source: typeof flat.source === 'string' ? flat.source : undefined,
    severity: typeof flat.severity === 'number' && Number.isFinite(flat.severity) ? flat.severity : undefined,
    evidence: asObject(flat.evidence) ?? {},
    source_event_ids: asStringArray(flat.source_event_ids),
    evidence_integrity: normalizeEvidenceIntegrity(flat.evidence_integrity),
  };
}

// ---- 统一展示格式 ----

/** 置信度：固定两位小数；非法值明确标注，不当作 0。 */
export function formatConfidence(value: number | null | undefined): string {
  return typeof value === 'number' && Number.isFinite(value) ? value.toFixed(2) : '—';
}

const IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/;
const IPV6 = /^[0-9a-f:.%]+$/i;

/** 是否为 IP 字面量（IPv4 / 含冒号的 IPv6，均附带数值范围校验）。 */
export function isIpAddress(value: string): boolean {
  const text = value.trim();
  if (IPV4.test(text)) {
    return text.split('.').every((part) => Number(part) <= 255);
  }
  return text.includes(':') && IPV6.test(text) && text.split(':').length >= 3;
}

/** IP 统一小写去空白；非 IP 原样返回。 */
export function formatIp(value: string): string {
  return isIpAddress(value) ? value.trim().toLowerCase() : value.trim();
}

/** 域名统一小写并去掉末尾点（与后端 NetworkEventFilter 的 DNS 口径一致）。 */
export function formatDomain(value: string): string {
  return value.trim().toLowerCase().replace(/\.+$/, '');
}

/** 域名形状校验：至少一个点、无空白、非 IP。 */
export function isDomainLike(value: string): boolean {
  const text = formatDomain(value);
  if (!text || text.length > 253 || isIpAddress(text) || /\s/.test(text)) return false;
  return /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(text);
}

const SOURCE_IP_KEY = /(^|_)(src|source|local|listen)(_|$)|local_add?r|src_ip/i;
const TARGET_IP_KEY = /dst|dest|target|remote|answer|peer|server_ip/i;
const DOMAIN_KEY = /domain|qname|query_name|hostname|fqdn|host_name/i;

export interface EvidenceAddressSummary {
  /** 键名表明来源方向的 IP（src/local/listen）。 */
  sourceIps: string[];
  /** 键名表明目标方向的 IP（dst/dest/target/remote/answer）。 */
  targetIps: string[];
  /** 证据中出现但键名无法判断方向的 IP。 */
  otherIps: string[];
  /** 证据中的域名 / DNS 查询名。 */
  domains: string[];
}

interface Leaf {
  key: string;
  value: string;
}

/** 递归收集字符串叶子（含字符串数组），限制深度避免异常载荷放大。 */
function collectStringLeaves(value: unknown, key: string, out: Leaf[], depth = 0): void {
  if (depth > 4 || out.length > 500) return;
  if (typeof value === 'string') {
    out.push({ key, value });
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectStringLeaves(item, key, out, depth + 1);
    return;
  }
  const object = asObject(value);
  if (object) {
    for (const [childKey, child] of Object.entries(object)) {
      collectStringLeaves(child, childKey, out, depth + 1);
    }
  }
}

function pushUnique(list: string[], value: string): void {
  if (value && !list.includes(value)) list.push(value);
}

/**
 * 从证据中提取 IP 与域名。全部来自接口返回的 evidence 字符串叶子，
 * 方向信息仅依据键名（src/local → 源；dst/remote/target/answer → 目标），不做推断或补全。
 */
export function summarizeEvidenceAddresses(
  evidence: Record<string, unknown> | null | undefined,
): EvidenceAddressSummary {
  const summary: EvidenceAddressSummary = { sourceIps: [], targetIps: [], otherIps: [], domains: [] };
  if (!evidence) return summary;
  const leaves: Leaf[] = [];
  for (const [key, value] of Object.entries(evidence)) collectStringLeaves(value, key, leaves);

  for (const leaf of leaves) {
    if (isIpAddress(leaf.value)) {
      const ip = formatIp(leaf.value);
      if (SOURCE_IP_KEY.test(leaf.key)) pushUnique(summary.sourceIps, ip);
      else if (TARGET_IP_KEY.test(leaf.key)) pushUnique(summary.targetIps, ip);
      else pushUnique(summary.otherIps, ip);
      continue;
    }
    if (DOMAIN_KEY.test(leaf.key) && isDomainLike(leaf.value)) {
      pushUnique(summary.domains, formatDomain(leaf.value));
    }
  }
  return summary;
}

export function hasAddresses(summary: EvidenceAddressSummary): boolean {
  return (
    summary.sourceIps.length > 0 ||
    summary.targetIps.length > 0 ||
    summary.otherIps.length > 0 ||
    summary.domains.length > 0
  );
}

// ---- 原始事件关联（跳转到 /api/v1/events 的真实数据）----

/** evidence 未给出 window_secs 时的检索窗口长度（秒）。仅用于查询范围，不用于展示数据。 */
export const DEFAULT_SOURCE_WINDOW_SECONDS = 600;

export interface SourceEventWindow {
  start: string;
  end: string;
  /** 实际使用的窗口长度（秒）。 */
  windowSeconds: number;
  /** true = 取自 evidence.window_secs；false = 使用 DEFAULT_SOURCE_WINDOW_SECONDS。 */
  derived: boolean;
}

/**
 * 由风险事件的 `source_event_time`（= 窗口内最早来源事件时间）推导来源事件检索窗口。
 * 时间无效时返回 null，由界面提示无法检索，不猜测时间。
 */
export function sourceEventWindow(
  sourceEventTime: string | null | undefined,
  windowSeconds: number | null | undefined,
): SourceEventWindow | null {
  if (!sourceEventTime) return null;
  const anchor = dayjs(sourceEventTime);
  if (!anchor.isValid()) return null;
  const derived = typeof windowSeconds === 'number' && Number.isFinite(windowSeconds) && windowSeconds > 0;
  const span = derived ? Math.min(Math.ceil(windowSeconds as number), 6 * 24 * 60 * 60) : DEFAULT_SOURCE_WINDOW_SECONDS;
  return {
    start: anchor.subtract(1, 'second').toISOString(),
    end: anchor.add(span + 1, 'second').toISOString(),
    windowSeconds: span,
    derived,
  };
}

/** 从 evidence 读取检测窗口长度（秒）；缺失或非法返回 null，由调用方说明默认检索窗口。 */
export function evidenceWindowSeconds(evidence: Record<string, unknown> | null | undefined): number | null {
  const value = evidence?.window_secs;
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : null;
}

/** 按事件 ID 检索来源事件（服务端 event_id 过滤，只读）。 */
export function linkedEventQuery(input: { eventId: string; start: string; end: string }): string {
  const params = new URLSearchParams({
    event_id: input.eventId,
    start: input.start,
    end: input.end,
    page_size: '1',
    order: 'desc',
  });
  return `/api/v1/events?${params.toString()}`;
}
