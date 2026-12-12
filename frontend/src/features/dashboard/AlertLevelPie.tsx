import { useEffect, useRef } from 'react';
import { Empty } from 'antd';
import * as echarts from 'echarts';
import type { RiskLevel } from '../../types/api';
import { RISK_LEVEL_META } from '../detection/query';
import type { LevelCount } from './alertStats';

const LEVEL_COLORS: Record<RiskLevel, string> = {
  critical: '#ff4d4f',
  high: '#fa8c16',
  medium: '#faad14',
  low: '#52c41a',
};

interface Props {
  counts: LevelCount[];
}

/** 告警严重程度分布（ECharts 饼图）。真实空数据显示 Empty，不生成 Mock 扇区。 */
export default function AlertLevelPie({ counts }: Props) {
  const containerRef = useRef<HTMLDivElement>(null);
  const data = counts.filter((item) => item.count > 0);
  const signature = data.map((item) => `${item.level}:${item.count}`).join('|');

  useEffect(() => {
    if (!containerRef.current || data.length === 0) return;
    const chart = echarts.init(containerRef.current, 'dark');
    chart.setOption({
      backgroundColor: 'transparent',
      tooltip: { trigger: 'item' },
      legend: { bottom: 0, textStyle: { color: '#a9b7ca' } },
      series: [
        {
          type: 'pie',
          radius: ['38%', '66%'],
          label: { color: '#e7edf7' },
          data: data.map((item) => ({
            name: RISK_LEVEL_META[item.level].label,
            value: item.count,
            itemStyle: { color: LEVEL_COLORS[item.level] },
          })),
        },
      ],
    });
    const resize = () => chart.resize();
    window.addEventListener('resize', resize);
    return () => {
      window.removeEventListener('resize', resize);
      chart.dispose();
    };
    // signature 由真实计数派生，计数不变时不重建图表。
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [signature]);

  if (data.length === 0) {
    return (
      <Empty
        description="所选时间范围内没有告警，分布图为空"
        image={Empty.PRESENTED_IMAGE_SIMPLE}
      />
    );
  }

  return <div ref={containerRef} style={{ height: 240, width: '100%' }} />;
}
