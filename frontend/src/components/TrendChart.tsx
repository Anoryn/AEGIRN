import { useEffect, useRef } from 'react';
import * as echarts from 'echarts';
import { Empty } from 'antd';
export interface TrendSeries {
  name: string;
  data: Array<number | null>;
  color: string;
  /** 该系列使用的 Y 轴索引，默认 0。 */
  axis?: number;
}

interface Props {
  categories: string[];
  series: TrendSeries[];
  height?: number;
  emptyText: string;
  yAxisName?: [string, string];
}

/** 真实历史采样折线图。无历史点时显示空状态，不生成模拟数据。 */
export default function TrendChart({ categories, series, height = 240, emptyText, yAxisName }: Props) {
  const containerRef = useRef<HTMLDivElement>(null);
  const hasData = categories.length > 0 && series.some((item) => item.data.some((value) => value != null));

  useEffect(() => {
    if (!containerRef.current || !hasData) return;
    const styles = getComputedStyle(containerRef.current);
    const muted = styles.getPropertyValue('--muted').trim() || '#52646e';
    const line = styles.getPropertyValue('--line').trim() || '#d7e0e3';
    const chart = echarts.init(containerRef.current, undefined, { renderer: 'canvas' });
    chart.setOption({
      backgroundColor: 'transparent',
      animation: false,
      grid: { left: 52, right: 52, top: 36, bottom: 28 },
      tooltip: { trigger: 'axis' },
      legend: { top: 0, textStyle: { color: muted }, icon: 'roundRect', itemHeight: 8 },
      xAxis: {
        type: 'category',
        data: categories,
        boundaryGap: false,
        axisLine: { lineStyle: { color: line } },
        axisLabel: { color: muted, fontSize: 11 },
      },
      yAxis: [
        {
          type: 'value',
          name: yAxisName?.[0],
          nameTextStyle: { color: muted, fontSize: 11 },
          axisLabel: { color: muted, fontSize: 11 },
          splitLine: { lineStyle: { color: line } },
        },
        {
          type: 'value',
          name: yAxisName?.[1],
          show: series.some((item) => item.axis === 1),
          nameTextStyle: { color: muted, fontSize: 11 },
          axisLabel: { color: muted, fontSize: 11 },
          splitLine: { show: false },
        },
      ],
      series: series.map((item) => ({
        name: item.name,
        type: 'line',
        yAxisIndex: item.axis ?? 0,
        showSymbol: false,
        smooth: false,
        connectNulls: false,
        lineStyle: { width: 1.6, color: item.color },
        itemStyle: { color: item.color },
        data: item.data,
      })),
    });

    const resize = () => chart.resize();
    window.addEventListener('resize', resize);
    return () => {
      window.removeEventListener('resize', resize);
      chart.dispose();
    };
  }, [categories, series, yAxisName, hasData]);

  if (!hasData) {
    return <Empty description={emptyText} image={Empty.PRESENTED_IMAGE_SIMPLE} />;
  }

  return <div ref={containerRef} style={{ height, width: '100%' }} data-testid="trend-chart" />;
}
