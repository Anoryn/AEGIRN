import dayjs, { type Dayjs } from 'dayjs';
import type {
  DnsEventRow,
  EventSummary,
  NetworkEventRow,
  ProcessSummary,
  RiskEventSummary,
} from '../../types/api';

// ---------------------------------------------------------------------------
// 态势大屏（ThreatBoard）：把窗口内的真实接口数据组装成"告警-进程-文件-IP-域名"
// 关联图谱。全部节点/边都来自接口返回字段，不推断、不补全、不伪造关系。
// ---------------------------------------------------------------------------

export type BoardNodeKind = 'alert' | 'process' | 'file' | 'ip' | 'domain';

/**
 * 节点着色口径（按严重度）：
 * critical 红、high 橙、medium 黄、其余（low/无风险实体）灰绿。
 */
export type BoardSeverity = 'critical' | 'high' | 'medium' | 'normal';

export const SEVERITY_COLOR: Record<BoardSeverity, string> = {
  critical: '#e0524f',
  high: '#e8863a',
  medium: '#d3b23f',
  normal: '#6f9c8a',
};

/** 风险等级 → 节点严重度；low 与未知等级一律按正常实体着色，不夸大。 */
export function riskLevelToSeverity(level: string | null | undefined): BoardSeverity {
  if (level === 'critical') return 'critical';
  if (level === 'high') return 'high';
  if (level === 'medium') return 'medium';
  return 'normal';
}

/**
 * 事件 severity 数值（0-4，与 lib/format.ts 的口径一致）→ 节点严重度。
 * 非法/缺失值按 normal 处理。
 */
export function numberToSeverity(severity: number | null | undefined): BoardSeverity {
  if (severity === 4) return 'critical';
  if (severity === 3) return 'high';
  if (severity === 2) return 'medium';
  return 'normal';
}

const SEVERITY_ORDER: Record<BoardSeverity, number> = { normal: 0, medium: 1, high: 2, critical: 3 };

/** 取两者中更严重的等级；实体节点颜色取"附着告警中的最高等级"，来源仍为真实告警数据。 */
export function escalateSeverity(a: BoardSeverity, b: BoardSeverity): BoardSeverity {
  return SEVERITY_ORDER[a] >= SEVERITY_ORDER[b] ? a : b;
}

// ---- 节点 / 边数据模型 ----

/** 节点携带的真实数据引用；详情抽屉据此展示并决定可用的响应操作。 */
export interface BoardNodeRef {
  kind: BoardNodeKind;
  alert?: RiskEventSummary;
  process?: ProcessSummary;
  /** 文件节点对应的原始事件（详情接口据此取路径 / 操作 / SHA-256）。 */
  event?: EventSummary;
  ip?: string;
  domain?: string;
}

export interface BoardNode {
  id: string;
  kind: BoardNodeKind;
  label: string;
  severity: BoardSeverity;
  ref: BoardNodeRef;
}

export type BoardRelation = 'trigger' | 'connect' | 'resolve' | 'create' | 'write';

/** 边类型中文口径：触发 / 连接 / 解析 / 创建 / 写入；未知关系原样透传。 */
export function relationLabel(relation: string): string {
  const map: Record<BoardRelation, string> = {
    trigger: '触发',
    connect: '连接',
    resolve: '解析',
    create: '创建',
    write: '写入',
  };
  return map[relation as BoardRelation] ?? relation;
}

export interface BoardEdge {
  /** 去重键：source|target|relation。 */
  id: string;
  source: string;
  target: string;
  relation: BoardRelation;
}

export interface GraphCaps {
  maxNodes: number;
  maxEdges: number;
}

/** 图规模上限：节点 60、边 120，超出按优先级截断并在界面上如实标注。 */
export const DEFAULT_GRAPH_CAPS: GraphCaps = { maxNodes: 60, maxEdges: 120 };

/** 列表条数上限：每个数据源一次拉取的最大条数（不做游标翻页，避免大 payload）。 */
export const BOARD_LIST_LIMITS = {
  alerts: 50,
  processes: 60,
  network: 60,
  dns: 60,
  fileEvents: 40,
  timeline: 10,
} as const;

// ---- 节点 ID 与标签 ----

export const alertNodeId = (eventId: string): string => `alert:${eventId}`;
export const processNodeId = (instanceId: string): string => `proc:${instanceId}`;
export const ipNodeId = (address: string): string => `ip:${address.trim().toLowerCase()}`;
export const domainNodeId = (name: string): string => `domain:${name.trim().toLowerCase().replace(/\.+$/, '')}`;

/**
 * 文件节点 ID：摘要携带路径形状文本时以路径为键（同一文件的去重键）；
 * 否则退回事件 ID（每个事件独立节点），不以猜测的路径合并不同事件。
 */
export function fileNodeId(event: Pick<EventSummary, 'event_id' | 'summary'>): string {
  const summary = event.summary?.trim();
  const looksLikePath = Boolean(
    summary && summary.length >= 4 && !/\s/.test(summary) && (summary.includes(':\\') || summary.startsWith('\\\\') || summary.includes('/')),
  );
  return looksLikePath ? `file:${summary}` : `file:${event.event_id}`;
}

/** 图上标签截断，避免文字溢出；详情抽屉展示完整值。 */
export function truncateLabel(text: string, max = 28): string {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

// ---- 时间窗 ----

export type WindowKey = '24h' | '7d';

export const WINDOW_PRESETS: Array<{ key: WindowKey; label: string; hours: number }> = [
  { key: '24h', label: '最近 24 小时', hours: 24 },
  { key: '7d', label: '最近 7 天', hours: 7 * 24 },
];

/**
 * 由锚点时间（挂载 / 切换窗口 / 手动刷新时固定）推导查询窗。
 * 固定锚点保证轮询期间查询串稳定，不会每轮生成新缓存键。
 */
export function boardWindow(anchor: Dayjs, key: WindowKey): { start: string; end: string; hours: number } {
  const preset = WINDOW_PRESETS.find((item) => item.key === key) ?? WINDOW_PRESETS[0];
  return {
    start: anchor.subtract(preset.hours, 'hour').toISOString(),
    end: anchor.toISOString(),
    hours: preset.hours,
  };
}

/** 文件事件列表路径：服务端按 operation 过滤，边类型（创建/写入）因此来自真实筛选而非前端猜测。 */
export function fileEventsPath(
  start: string,
  end: string,
  operation: 'create' | 'write',
  pageSize: number = BOARD_LIST_LIMITS.fileEvents,
): string {
  const params = new URLSearchParams({
    start,
    end,
    event_type: 'file',
    operation,
    page_size: String(pageSize),
    order: 'desc',
  });
  return `/api/v1/events?${params.toString()}`;
}

// ---- 图谱组装 ----

export interface GraphInput {
  alerts: RiskEventSummary[];
  processes: ProcessSummary[];
  network: NetworkEventRow[];
  dns: DnsEventRow[];
  /** 服务端 operation=create 筛选出的文件事件。 */
  filesCreated: EventSummary[];
  /** 服务端 operation=write 筛选出的文件事件。 */
  filesWritten: EventSummary[];
  caps?: GraphCaps;
}

export interface ThreatGraphModel {
  nodes: BoardNode[];
  edges: BoardEdge[];
  /** 因上限被丢弃的节点 / 边数量，界面如实标注截断。 */
  truncatedNodes: number;
  truncatedEdges: number;
}

/**
 * 组装关联图谱。
 *
 * 节点优先级（上限截断顺序）：告警 → 进程 → 文件 → IP → 域名；
 * 边规则（全部基于接口真实字段）：
 * - 告警 → 进程（risk_events.process_instance_id）＝ 触发
 * - 进程 → IP（network events.process_instance_id + remote_addr）＝ 连接
 * - 进程 → 域名（dns events.process_instance_id + query_name）＝ 解析
 * - 进程 → 文件（file events.process_instance_id + 服务端 operation 筛选）＝ 创建 / 写入
 * 实体节点颜色取附着告警的最高风险等级；无告警附着时按事件 severity 着色，否则灰绿。
 */
export function buildThreatGraph(input: GraphInput): ThreatGraphModel {
  const caps = input.caps ?? DEFAULT_GRAPH_CAPS;
  const nodes = new Map<string, BoardNode>();
  const edges = new Map<string, BoardEdge>();
  let truncatedNodes = 0;
  let truncatedEdges = 0;

  function addNode(node: BoardNode): boolean {
    const existing = nodes.get(node.id);
    if (existing) {
      existing.severity = escalateSeverity(existing.severity, node.severity);
      return true;
    }
    if (nodes.size >= caps.maxNodes) {
      truncatedNodes += 1;
      return false;
    }
    nodes.set(node.id, node);
    return true;
  }

  function addEdge(source: string, target: string, relation: BoardRelation): void {
    if (source === target) return;
    if (!nodes.has(source) || !nodes.has(target)) return;
    const id = `${source}|${target}|${relation}`;
    if (edges.has(id)) return;
    if (edges.size >= caps.maxEdges) {
      truncatedEdges += 1;
      return;
    }
    edges.set(id, { id, source, target, relation });
  }

  // 1) 告警节点（优先保留）
  for (const alert of input.alerts) {
    addNode({
      id: alertNodeId(alert.event_id),
      kind: 'alert',
      label: truncateLabel(alert.rule_id),
      severity: riskLevelToSeverity(alert.risk_level),
      ref: { kind: 'alert', alert },
    });
  }

  // 2) 进程节点（颜色取引用它的告警最高等级）
  for (const process of input.processes) {
    const attached = input.alerts
      .filter((alert) => alert.process_instance_id === process.instance_id)
      .map((alert) => riskLevelToSeverity(alert.risk_level));
    const severity = attached.reduce<BoardSeverity>(
      (acc, level) => escalateSeverity(acc, level),
      'normal',
    );
    const label = process.pid > 0
      ? truncateLabel(`${process.process_name} (${process.pid})`)
      : truncateLabel(process.process_name);
    addNode({
      id: processNodeId(process.instance_id),
      kind: 'process',
      label,
      severity,
      ref: { kind: 'process', process },
    });
  }

  // 3) 文件节点（创建优先于写入作为代表事件）
  const fileEvents: Array<{ event: EventSummary; relation: BoardRelation }> = [
    ...input.filesCreated.map((event) => ({ event, relation: 'create' as const })),
    ...input.filesWritten.map((event) => ({ event, relation: 'write' as const })),
  ];
  for (const { event } of fileEvents) {
    addNode({
      id: fileNodeId(event),
      kind: 'file',
      label: truncateLabel(event.summary?.trim() || event.event_id),
      severity: 'normal',
      ref: { kind: 'file', event },
    });
  }

  // 4) IP 节点（颜色按事件 severity）
  for (const row of input.network) {
    if (!row.remote_addr) continue;
    addNode({
      id: ipNodeId(row.remote_addr),
      kind: 'ip',
      label: truncateLabel(row.remote_addr.trim().toLowerCase()),
      severity: numberToSeverity(row.severity),
      ref: { kind: 'ip', ip: row.remote_addr.trim() },
    });
  }

  // 5) 域名节点
  for (const row of input.dns) {
    if (!row.query_name) continue;
    addNode({
      id: domainNodeId(row.query_name),
      kind: 'domain',
      label: truncateLabel(row.query_name.trim().toLowerCase()),
      severity: numberToSeverity(row.severity),
      ref: { kind: 'domain', domain: row.query_name.trim() },
    });
  }

  // ---- 边 ----
  for (const alert of input.alerts) {
    if (alert.process_instance_id) {
      addEdge(alertNodeId(alert.event_id), processNodeId(alert.process_instance_id), 'trigger');
    }
  }
  for (const row of input.network) {
    if (row.process_instance_id && row.remote_addr) {
      addEdge(processNodeId(row.process_instance_id), ipNodeId(row.remote_addr), 'connect');
    }
  }
  for (const row of input.dns) {
    if (row.process_instance_id && row.query_name) {
      addEdge(processNodeId(row.process_instance_id), domainNodeId(row.query_name), 'resolve');
    }
  }
  for (const { event, relation } of fileEvents) {
    if (event.process_instance_id) {
      addEdge(processNodeId(event.process_instance_id), fileNodeId(event), relation);
    }
  }

  return {
    nodes: [...nodes.values()],
    edges: [...edges.values()],
    truncatedNodes,
    truncatedEdges,
  };
}

/**
 * 最近高危告警时间线：仅 critical / high，按 detected_at 降序，取前 max 条。
 * 时间无效的条目不参与排序也不丢弃（排到有效条目之后），不伪造时间。
 */
export function timelineAlerts(alerts: RiskEventSummary[], max: number = BOARD_LIST_LIMITS.timeline): RiskEventSummary[] {
  const high = alerts.filter((alert) => alert.risk_level === 'critical' || alert.risk_level === 'high');
  const withTime = high.filter((alert) => {
    const parsed = dayjs(alert.detected_at);
    return parsed.isValid();
  });
  const withoutTime = high.filter((alert) => !dayjs(alert.detected_at).isValid());
  withTime.sort((a, b) => dayjs(b.detected_at).valueOf() - dayjs(a.detected_at).valueOf());
  return [...withTime, ...withoutTime].slice(0, max);
}

/** 节点类型中文标签。 */
export function nodeKindLabel(kind: BoardNodeKind): string {
  const map: Record<BoardNodeKind, string> = {
    alert: '风险告警',
    process: '进程',
    file: '文件',
    ip: 'IP 地址',
    domain: '域名',
  };
  return map[kind];
}
