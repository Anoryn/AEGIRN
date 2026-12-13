import { useEffect, useRef } from 'react';
import * as echarts from 'echarts';
import { Empty } from 'antd';

interface Props {
  timestamps: string[];
  values: number[];
}

/** 风险趋势图。第一阶段没有真实事件数据时明确显示空状态，不生成模拟数据。 */
export default function RiskTrendChart({ timestamps, values }: Props) {
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!containerRef.current || values.length === 0) {
      return;
    }

    const styles = getComputedStyle(containerRef.current);
    const muted = styles.getPropertyValue('--muted').trim() || '#52646e';
    const line = styles.getPropertyValue('--line').trim() || '#d7e0e3';
    const chart = echarts.init(containerRef.current, undefined, { renderer: 'canvas' });
    chart.setOption({
      backgroundColor: 'transparent',
      xAxis: { type: 'category', data: timestamps, axisLabel: { color: muted }, axisLine: { lineStyle: { color: line } } },
      yAxis: { type: 'value', min: 0, axisLabel: { color: muted }, splitLine: { lineStyle: { color: line } } },
      series: [{ type: 'line', smooth: true, data: values, itemStyle: { color: muted }, lineStyle: { color: muted } }],
    });

    const resize = () => chart.resize();
    window.addEventListener('resize', resize);
    return () => {
      window.removeEventListener('resize', resize);
      chart.dispose();
    };
  }, [timestamps, values]);

  if (values.length === 0) {
    return (
      <Empty
        description="暂无事件数据，风险趋势图未启用 Mock 数据"
        image={Empty.PRESENTED_IMAGE_SIMPLE}
      />
    );
  }

  return <div ref={containerRef} style={{ height: 240, width: '100%' }} />;
}
