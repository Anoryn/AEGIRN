import { describe, expect, it } from 'vitest';
import dayjs from 'dayjs';
import type {
  DnsEventRow,
  EventSummary,
  NetworkEventRow,
  ProcessSummary,
  RiskEventSummary,
} from '../../types/api';
import {
  BOARD_LIST_LIMITS,
  boardWindow,
  buildThreatGraph,
  DEFAULT_GRAPH_CAPS,
  escalateSeverity,
  fileNodeId,
  fileEventsPath,
  ipNodeId,
  numberToSeverity,
  processNodeId,
  relationLabel,
  riskLevelToSeverity,
  timelineAlerts,
} from './graph';

function alert(overrides: Partial<RiskEventSummary> = {}): RiskEventSummary {
  return {
    event_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
    event_time: '2026-12-14T10:00:05.000000Z',
    rule_id: 'net.high_conn_rate.v1',
    rule_version: '1.0.0',
    risk_level: 'high',
    reason: '60 秒内连接数 321',
    confidence: 0.82,
    source_event_time: '2026-12-14T10:00:00.000000Z',
    detected_at: '2026-12-14T10:00:05.000000Z',
    process_instance_id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
    ...overrides,
  };
}

function process(overrides: Partial<ProcessSummary> = {}): ProcessSummary {
  return {
    instance_id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
    device_id: 'dev',
    pid: 1234,
    process_name: 'evil.exe',
    image_path: 'C:\\tmp\\evil.exe',
    parent_pid: null,
    parent_instance_id: null,
    create_time: '2026-12-14T09:00:00.000000Z',
    exit_time: null,
    last_event_time: '2026-12-14T10:00:00.000000Z',
    event_count: 3,
    status: 'running',
    command_line_available: false,
    completeness: [],
    ...overrides,
  };
}

function networkRow(overrides: Partial<NetworkEventRow> = {}): NetworkEventRow {
  return {
    event_id: 'c1',
    event_time: '2026-12-14T10:00:01.000000Z',
    process_instance_id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
    severity: 3,
    protocol: 'tcp',
    local_addr: '10.0.0.2',
    local_port: 4422,
    remote_addr: '203.0.113.9',
    remote_port: 443,
    direction: 'outbound',
    state: 'established',
    pid: 1234,
    completeness: [],
    ...overrides,
  };
}

function dnsRow(overrides: Partial<DnsEventRow> = {}): DnsEventRow {
  return {
    event_id: 'd1',
    event_time: '2026-12-14T09:59:00.000000Z',
    process_instance_id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
    severity: 2,
    query_name: 'evil.example.com',
    query_type: 'A',
    query_status: 'success',
    response_code: 0,
    duration_ms: 12,
    answer_ips: ['203.0.113.9'],
    has_response: true,
    pid: 1234,
    completeness: [],
    ...overrides,
  };
}

function fileEvent(overrides: Partial<EventSummary> = {}): EventSummary {
  return {
    event_id: 'f1',
    device_id: 'dev',
    event_type: 'file',
    event_time: '2026-12-14T09:58:00.000000Z',
    ingest_time: '2026-12-14T09:58:01.000000Z',
    source: 'collector-windows',
    process_instance_id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
    severity: 1,
    correlation_id: null,
    schema_version: 1,
    summary: 'C:\\tmp\\dropped.dll',
    ...overrides,
  };
}

const baseInput = () => ({
  alerts: [alert()],
  processes: [process()],
  network: [networkRow()],
  dns: [dnsRow()],
  filesCreated: [fileEvent()],
  filesWritten: [fileEvent({ event_id: 'f2', event_time: '2026-12-14T09:58:30.000000Z' })],
});

describe('buildThreatGraph 节点与边', () => {
  it('按真实字段建立五类节点与五种边', () => {
    const model = buildThreatGraph(baseInput());
    const kinds = model.nodes.map((node) => node.kind).sort();
    expect(kinds).toEqual(['alert', 'domain', 'file', 'ip', 'process']);
    expect(model.nodes.map((node) => node.id)).toContain(ipNodeId('203.0.113.9'));

    const relations = model.edges.map((edge) => edge.relation).sort();
    expect(relations).toEqual(['connect', 'create', 'resolve', 'trigger', 'write']);
    // 边两端必须都是图内真实节点
    const ids = new Set(model.nodes.map((node) => node.id));
    for (const edge of model.edges) {
      expect(ids.has(edge.source)).toBe(true);
      expect(ids.has(edge.target)).toBe(true);
    }
  });

  it('边类型标签为中文口径', () => {
    expect(relationLabel('trigger')).toBe('触发');
    expect(relationLabel('connect')).toBe('连接');
    expect(relationLabel('resolve')).toBe('解析');
    expect(relationLabel('create')).toBe('创建');
    expect(relationLabel('write')).toBe('写入');
    expect(relationLabel('unknown_rel')).toBe('unknown_rel');
  });

  it('同一文件创建+写入合并为单节点、两条边；同一 IP 多行合并为单节点', () => {
    const model = buildThreatGraph({
      ...baseInput(),
      network: [networkRow(), networkRow({ event_id: 'c2', remote_port: 8080 })],
    });
    const fileNodes = model.nodes.filter((node) => node.kind === 'file');
    expect(fileNodes).toHaveLength(1);
    expect(fileNodes[0].id).toBe(fileNodeId(fileEvent()));
    const fileEdges = model.edges.filter((edge) => edge.target === fileNodes[0].id);
    expect(fileEdges.map((edge) => edge.relation).sort()).toEqual(['create', 'write']);

    const ipNodes = model.nodes.filter((node) => node.kind === 'ip');
    expect(ipNodes).toHaveLength(1);
  });

  it('节点上限截断：告警优先保留，溢出节点如实计数', () => {
    const model = buildThreatGraph({
      alerts: Array.from({ length: 3 }, (_, index) => alert({ event_id: `a${index}` })),
      processes: [process()],
      network: [networkRow(), networkRow({ event_id: 'c2', remote_addr: '198.51.100.7' })],
      dns: [dnsRow()],
      filesCreated: [],
      filesWritten: [],
      caps: { maxNodes: 4, maxEdges: DEFAULT_GRAPH_CAPS.maxEdges },
    });
    expect(model.nodes).toHaveLength(4);
    expect(model.truncatedNodes).toBe(3);
    // 告警节点全部保留
    expect(model.nodes.filter((node) => node.kind === 'alert')).toHaveLength(3);
  });

  it('边上限截断且不产生悬挂边', () => {
    const model = buildThreatGraph({
      ...baseInput(),
      dns: [dnsRow(), dnsRow({ event_id: 'd2', query_name: 'alt.example.com' })],
      filesCreated: [],
      filesWritten: [],
      caps: { maxNodes: DEFAULT_GRAPH_CAPS.maxNodes, maxEdges: 2 },
    });
    expect(model.edges).toHaveLength(2);
    expect(model.truncatedEdges).toBe(2);
  });

  it('自环与指向缺失节点的边被丢弃', () => {
    const model = buildThreatGraph({
      alerts: [],
      processes: [process()],
      network: [networkRow({ process_instance_id: null })],
      dns: [],
      filesCreated: [],
      filesWritten: [],
    });
    expect(model.edges).toHaveLength(0);
    // 无进程归属的网络事件仍产生 IP 节点，但不建边
    expect(model.nodes.some((node) => node.kind === 'ip')).toBe(true);
  });
});

describe('节点严重度着色', () => {
  it('风险等级映射：critical 红 / high 橙 / medium 黄 / 其余灰绿', () => {
    expect(riskLevelToSeverity('critical')).toBe('critical');
    expect(riskLevelToSeverity('high')).toBe('high');
    expect(riskLevelToSeverity('medium')).toBe('medium');
    expect(riskLevelToSeverity('low')).toBe('normal');
    expect(riskLevelToSeverity(undefined)).toBe('normal');
  });

  it('事件 severity 数值映射', () => {
    expect(numberToSeverity(4)).toBe('critical');
    expect(numberToSeverity(3)).toBe('high');
    expect(numberToSeverity(2)).toBe('medium');
    expect(numberToSeverity(1)).toBe('normal');
    expect(numberToSeverity(null)).toBe('normal');
  });

  it('进程节点取附着告警的最高等级', () => {
    const model = buildThreatGraph({
      alerts: [
        alert({ risk_level: 'medium' }),
        alert({ event_id: 'a2', risk_level: 'critical' }),
      ],
      processes: [process()],
      network: [],
      dns: [],
      filesCreated: [],
      filesWritten: [],
    });
    const procNode = model.nodes.find((node) => node.id === processNodeId(process().instance_id));
    expect(procNode?.severity).toBe('critical');
  });

  it('escalateSeverity 取更严重一侧', () => {
    expect(escalateSeverity('normal', 'high')).toBe('high');
    expect(escalateSeverity('critical', 'medium')).toBe('critical');
    expect(escalateSeverity('normal', 'normal')).toBe('normal');
  });
});

describe('timelineAlerts 高危时间线', () => {
  it('仅保留 critical / high，按检测时间降序并截断', () => {
    const items = [
      alert({ risk_level: 'low' }),
      alert({ detected_at: '2026-12-14T08:00:00.000000Z' }),
      alert({ event_id: 'a2', detected_at: '2026-12-14T09:00:00.000000Z' }),
      alert({ event_id: 'a3', risk_level: 'critical', detected_at: '2026-12-14T07:00:00.000000Z' }),
    ];
    const timeline = timelineAlerts(items, 2);
    expect(timeline).toHaveLength(2);
    expect(timeline[0].event_id).toBe('a2');
    expect(timeline[1].event_id).toBe('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa');
  });

  it('时间无效的条目不丢弃也不参与排序', () => {
    const timeline = timelineAlerts([alert({ detected_at: 'not-a-time' })]);
    expect(timeline).toHaveLength(1);
  });
});

describe('时间窗与路径', () => {
  it('boardWindow 由锚点推导 24h / 7d 窗口', () => {
    const anchor = dayjs('2026-12-14T12:00:00.000Z');
    const day = boardWindow(anchor, '24h');
    expect(day.hours).toBe(24);
    expect(dayjs(day.end).isSame(anchor)).toBe(true);
    expect(dayjs(day.start).diff(anchor, 'hour')).toBe(-24);
    const week = boardWindow(anchor, '7d');
    expect(week.hours).toBe(168);
  });

  it('fileEventsPath 携带 event_type=file 与 operation 过滤', () => {
    const path = fileEventsPath('2026-12-14T00:00:00.000Z', '2026-12-14T12:00:00.000Z', 'create');
    expect(path).toContain('event_type=file');
    expect(path).toContain('operation=create');
    expect(path).toContain('start=2026-12-14T00%3A00%3A00.000Z');
  });

  it('列表上限默认值符合限制策略', () => {
    expect(BOARD_LIST_LIMITS.alerts).toBe(50);
    expect(BOARD_LIST_LIMITS.processes).toBe(60);
    expect(DEFAULT_GRAPH_CAPS.maxNodes).toBe(60);
    expect(DEFAULT_GRAPH_CAPS.maxEdges).toBe(120);
  });
});
