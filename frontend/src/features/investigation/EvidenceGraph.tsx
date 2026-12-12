import { useEffect, useMemo, useRef, useState } from 'react';
import * as echarts from 'echarts';
import { Empty } from 'antd';
import { evidenceMeta, relationLabel } from './query';
import type { CorrelationLink } from '../../types/api';

const NODE_COLOR: Record<string, string> = {
  process_instance: '#4da3ff',
  ip: '#7ec699',
  domain: '#c792ea',
  alert: '#ff7b72',
};

/**
 * 当前环境是否支持 canvas 绘制。
 *
 * jsdom 等无 canvas 实现的环境下 `getContext` 返回 null，ECharts/zrender 会在
 * 异步渲染阶段抛错。此时不初始化图表，改为显式降级提示 —— 不伪造图形。
 */
function canvasAvailable(): boolean {
  try {
    const canvas = document.createElement('canvas');
    return typeof canvas.getContext === 'function' && canvas.getContext('2d') != null;
  } catch {
    return false;
  }
}

const LEVEL_COLOR: Record<string, string> = {
  exact: '#3ddc97',
  strong: '#3ba7d8',
  probable: '#e0b341',
  weak: '#e07b39',
  unconfirmed: '#6b7280',
};

interface Props {
  entityType: string;
  entityId: string;
  entityLabel?: string | null;
  links: CorrelationLink[];
  height?: number;
}

/**
 * 关联关系可视化。
 *
 * 只绘制**接口真实返回的关系**：不补全、不推断、不为视觉效果造边。
 * 每条边标注关系类型与证据等级；推测性关系使用虚线并标注"推测"。
 */
export default function EvidenceGraph({
  entityType,
  entityId,
  entityLabel,
  links,
  height = 320,
}: Props) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [ready, setReady] = useState(false);
  const [canvasOk] = useState(() => canvasAvailable());

  const graph = useMemo(() => {
    const nodes = [
      {
        id: 'root',
        name: entityLabel ? `${entityLabel}` : entityId,
        category: 0,
        symbolSize: 46,
        itemStyle: { color: NODE_COLOR[entityType] ?? '#8ab4f8' },
      },
    ];
    const edges: Array<Record<string, unknown>> = [];
    const seen = new Set<string>();
    let index = 0;
    for (const link of links) {
      index += 1;
      const nodeId = `n${index}`;
      if (!seen.has(`${link.target_type}:${link.target_id}`)) {
        seen.add(`${link.target_type}:${link.target_id}`);
        nodes.push({
          id: nodeId,
          name: link.label ?? link.target_id,
          category: 0,
          symbolSize: 30,
          itemStyle: { color: NODE_COLOR[link.target_type] ?? '#8ab4f8' },
        } as never);
      }
      const meta = evidenceMeta(link.evidence);
      edges.push({
        source: 'root',
        target: nodeId,
        label: {
          show: true,
          formatter: `${relationLabel(link.relation)}\n${meta.label}`,
          color: '#c9d6e4',
          fontSize: 10,
        },
        lineStyle: {
          color: LEVEL_COLOR[link.evidence.level] ?? '#6b7280',
          width: meta.speculative ? 1 : 2,
          type: meta.speculative ? 'dashed' : 'solid',
        },
      });
    }
    return { nodes, edges };
  }, [entityId, entityLabel, entityType, links]);

  const hasData = links.length > 0;

  useEffect(() => {
    if (!containerRef.current || !hasData || !canvasOk) {
      setReady(false);
      return;
    }
    const chart = echarts.init(containerRef.current, undefined, { renderer: 'canvas' });
    chart.setOption({
      backgroundColor: 'transparent',
      animation: false,
      tooltip: {
        formatter: (params: { dataType?: string; data?: Record<string, unknown> }) => {
          if (params.dataType === 'edge') {
            const data = params.data as { label?: { formatter?: string } } | undefined;
            return String(data?.label?.formatter ?? '').replace('\n', ' · ');
          }
          return String((params.data as { name?: string } | undefined)?.name ?? '');
        },
      },
      series: [
        {
          type: 'graph',
          layout: 'force',
          roam: true,
          draggable: true,
          force: { repulsion: 240, edgeLength: [90, 160] },
          label: { show: true, color: '#c9d6e4', fontSize: 11, position: 'bottom' },
          edgeSymbol: ['none', 'arrow'],
          edgeSymbolSize: 8,
          data: graph.nodes,
          links: graph.edges,
        },
      ],
    });
    setReady(true);
    return () => chart.dispose();
  }, [graph, hasData, canvasOk]);

  if (!hasData) {
    return (
      <Empty
        description="没有可展示的关联关系（接口未返回任何已建立的关联）"
        image={Empty.PRESENTED_IMAGE_SIMPLE}
      />
    );
  }

  if (!canvasOk) {
    return (
      <Empty
        description="当前环境不支持 canvas，关系图不可用；关联明细与时间线仍完整可用"
        image={Empty.PRESENTED_IMAGE_SIMPLE}
        data-testid="correlation-graph-unavailable"
      />
    );
  }

  return (
    <div>
      <div
        ref={containerRef}
        style={{ width: '100%', height }}
        data-testid="correlation-graph"
        data-ready={ready ? 'true' : 'false'}
      />
      <div style={{ color: '#7186a6', fontSize: 12, marginTop: 8 }}>
        实线=确定/强证据，虚线=推测性关联；连线颜色对应证据等级，不补全不存在的关系。
      </div>
    </div>
  );
}
