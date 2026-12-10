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

    const chart = echarts.init(containerRef.current, 'dark');
    chart.setOption({
      backgroundColor: 'transparent',
      xAxis: { type: 'category', data: timestamps },
      yAxis: { type: 'value', min: 0 },
      series: [{ type: 'line', smooth: true, data: values }],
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
