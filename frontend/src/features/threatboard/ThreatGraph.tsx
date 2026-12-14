import { useEffect, useMemo, useRef, useState } from 'react';
import * as echarts from 'echarts';
import { Empty } from 'antd';
import {
  relationLabel,
  SEVERITY_COLOR,
  truncateLabel,
  type BoardNodeRef,
  type ThreatGraphModel,
} from './graph';

/**
 * 当前环境是否支持 canvas 绘制。
 * jsdom 等无 canvas 实现的环境下不初始化 ECharts，显式降级提示，不伪造图形。
 */
function canvasAvailable(): boolean {
  try {
    const canvas = document.createElement('canvas');
    return typeof canvas.getContext === 'function' && canvas.getContext('2d') != null;
  } catch {
    return false;
  }
}

const NODE_SYMBOL_SIZE: Record<string, number> = {
  alert: 34,
  process: 26,
  file: 20,
  ip: 20,
  domain: 20,
};

interface Props {
  model: ThreatGraphModel;
  height?: number;
  onSelectNode: (ref: BoardNodeRef) => void;
}

const KIND_LABEL: Record<string, string> = {
  alert: '风险告警',
  process: '进程',
  file: '文件',
  ip: 'IP 地址',
  domain: '域名',
};

/**
 * 行为关联图谱（force 布局）。只绘制图谱模型中的真实节点与边；
 * 点击节点回调详情抽屉；推测性/缺失关系一律不补线。
 */
export default function ThreatGraph({ model, height = 480, onSelectNode }: Props) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [canvasOk] = useState(() => canvasAvailable());
  const onSelectRef = useRef(onSelectNode);
  onSelectRef.current = onSelectNode;

  const option = useMemo(() => ({
    backgroundColor: 'transparent',
    animation: false,
    tooltip: {
      formatter: (params: { dataType?: string; data?: Record<string, unknown> }) => {
        const data = params.data as { name?: string; kind?: string } | undefined;
        if (params.dataType === 'node' && data) {
          const kind = KIND_LABEL[data.kind ?? ''] ?? '';
          return kind ? `${kind} · ${String(data.name ?? '')}` : String(data.name ?? '');
        }
        return String(data?.name ?? '');
      },
    },
    series: [
      {
        type: 'graph',
        layout: 'force',
        roam: true,
        draggable: true,
        force: { repulsion: 220, edgeLength: [70, 150] },
        label: {
          show: true,
          color: '#dbe4ea',
          fontSize: 11,
          position: 'bottom',
          formatter: (params: { data?: { name?: string } }) => truncateLabel(String(params.data?.name ?? ''), 24),
        },
        edgeSymbol: ['none', 'arrow'],
        edgeSymbolSize: 7,
        data: model.nodes.map((node) => ({
          id: node.id,
          name: node.label,
          kind: node.kind,
          ref: node.ref,
          symbolSize: NODE_SYMBOL_SIZE[node.kind] ?? 20,
          itemStyle: { color: SEVERITY_COLOR[node.severity] },
        })),
        links: model.edges.map((edge) => ({
          source: edge.source,
          target: edge.target,
          label: {
            show: true,
            fontSize: 10,
            color: '#93a7b3',
            formatter: relationLabel(edge.relation),
          },
          lineStyle: { color: '#42535e', width: 1.5 },
        })),
      },
    ],
  }), [model]);

  useEffect(() => {
    if (!containerRef.current || !canvasOk || model.nodes.length === 0) return;
    const chart = echarts.init(containerRef.current, undefined, { renderer: 'canvas' });
    chart.setOption(option);
    const onClick = (params: unknown) => {
      const event = params as { dataType?: string; data?: { ref?: BoardNodeRef } };
      if (event.dataType === 'node' && event.data?.ref) {
        onSelectRef.current(event.data.ref);
      }
    };
    chart.on('click', onClick);
    const resize = () => chart.resize();
    window.addEventListener('resize', resize);
    return () => {
      window.removeEventListener('resize', resize);
      chart.dispose();
    };
  }, [option, canvasOk, model.nodes.length]);

  if (model.nodes.length === 0) {
    return (
      <Empty
        description="当前时间窗内没有可展示的关联数据"
        image={Empty.PRESENTED_IMAGE_SIMPLE}
        data-testid="threat-graph-empty"
      />
    );
  }

  if (!canvasOk) {
    return (
      <Empty
        description="当前环境不支持 canvas，关系图不可用；下方告警时间线与节点详情仍可使用"
        image={Empty.PRESENTED_IMAGE_SIMPLE}
        data-testid="threat-graph-unavailable"
      />
    );
  }

  return (
    <div>
      <div
        ref={containerRef}
        style={{ width: '100%', height }}
        data-testid="threat-graph"
      />
      <div className="graph-caption">
        节点颜色：红=严重、橙=高、黄=中、灰绿=正常/低；连线为接口真实字段建立的
        触发 / 连接 / 解析 / 创建 / 写入 关系，不补全不存在的关系。
        {model.truncatedNodes > 0 || model.truncatedEdges > 0
          ? ` 规模上限截断：节点 ${model.truncatedNodes} 个、边 ${model.truncatedEdges} 条未展示。`
          : ''}
      </div>
    </div>
  );
}
