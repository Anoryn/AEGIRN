import { useCallback, useEffect, useRef, useState } from 'react';
import { Alert, Button, Card, Col, Row, Space, Statistic, Table, Tag, Typography } from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { ApiError, apiGetSignal } from '../../services/http';
import type {
  HealthResponse,
  ModuleHealth,
  RiskLevel,
  SystemStatusResponse,
  VersionResponse,
} from '../../types/api';
import { describeError } from '../../lib/format';
import RiskTrendChart from '../../components/RiskTrendChart';
import AlertStatsPanel from './AlertStatsPanel';

const statusColor = (status: string) => {
  if (status === 'healthy') return 'green';
  if (status === 'degraded' || status === 'starting') return 'orange';
  return 'red';
};

function describeFailure(cause: unknown): string {
  if (cause instanceof ApiError) {
    return describeError(cause.status, cause.code, cause.message, cause.requestId);
  }
  return cause instanceof Error ? cause.message : '未知错误';
}

export interface OverviewProps {
  /** 由主代理在 App.tsx 挂载告警中心导航；未传时统计卡片给出明确提示。 */
  onNavigateToAlerts?: (level: RiskLevel) => void;
}

export default function Overview({ onNavigateToAlerts }: OverviewProps) {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [system, setSystem] = useState<SystemStatusResponse | null>(null);
  const [version, setVersion] = useState<VersionResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const controllerRef = useRef<AbortController | null>(null);

  const load = useCallback(async () => {
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setLoading(true);
    setError(null);
    try {
      const [healthResult, systemResult, versionResult] = await Promise.allSettled([
        apiGetSignal<HealthResponse>('/api/v1/health', controller.signal),
        apiGetSignal<SystemStatusResponse>('/api/v1/system/status', controller.signal),
        apiGetSignal<VersionResponse>('/api/v1/version', controller.signal),
      ]);
      if (controller.signal.aborted) return;

      const failures: string[] = [];
      if (healthResult.status === 'fulfilled') setHealth(healthResult.value);
      else failures.push(`健康状态（${describeFailure(healthResult.reason)}）`);
      if (systemResult.status === 'fulfilled') setSystem(systemResult.value);
      else failures.push(`系统状态（${describeFailure(systemResult.reason)}）`);
      if (versionResult.status === 'fulfilled') setVersion(versionResult.value);
      else failures.push(`版本信息（${describeFailure(versionResult.reason)}）`);
      if (failures.length) setError(failures.join('；'));
    } finally {
      if (controllerRef.current === controller) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    return () => {
      controllerRef.current?.abort();
      controllerRef.current = null;
    };
  }, [load]);

  const columns: ColumnsType<ModuleHealth> = [
    { title: '模块', dataIndex: 'name', key: 'name' },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      render: (value: string) => <Tag color={statusColor(value)}>{value}</Tag>,
    },
    { title: '说明', dataIndex: 'message', key: 'message', render: (v: string | null) => v ?? '-' },
  ];

  const partial = Boolean(error && (health || system || version));

  return (
    <div className="page-shell">
      <Space direction="vertical" size="middle" style={{ width: '100%' }}>
        <div className="page-heading">
          <div>
            <Typography.Text className="eyebrow">SECURITY OVERVIEW / READ-ONLY</Typography.Text>
            <Typography.Title level={2} style={{ marginBottom: 4 }}>
              安全总览
            </Typography.Title>
            <Typography.Text type="secondary">
              数据来自本机核心服务真实接口。采集与事件分析能力按阶段逐步启用。
            </Typography.Text>
          </div>
        </div>

        {error && (
          <Alert
            type={partial ? 'warning' : 'error'}
            showIcon
            message={partial ? '部分系统信息不可用' : '无法连接核心服务'}
            description={`${error}。请确认服务已启动、令牌已配置。`}
            action={
              <Button size="small" onClick={() => void load()}>
                重试
              </Button>
            }
          />
        )}

        <Row gutter={[16, 16]}>
          <Col xs={24} sm={12} lg={6}>
            <Card loading={loading}>
              <span
                className={`status-dot ${health?.status ?? ''}`}
                style={{ display: 'inline-block', marginBottom: 8 }}
              />
              <Statistic
                title="系统状态"
                value={health?.status ?? '—'}
                valueStyle={{ color: health?.status === 'healthy' ? '#52c41a' : '#faad14' }}
              />
            </Card>
          </Col>
          <Col xs={24} sm={12} lg={6}>
            <Card loading={loading}>
              <Statistic
                title="数据库"
                value={health ? (health.database_ok ? '已连接' : '未连接') : '—'}
              />
            </Card>
          </Col>
          <Col xs={24} sm={12} lg={6}>
            <Card loading={loading}>
              <Statistic title="运行时长（秒）" value={system ? system.uptime_seconds : '—'} />
            </Card>
          </Col>
          <Col xs={24} sm={12} lg={6}>
            <Card loading={loading}>
              <Statistic title="版本" value={version?.version ?? '—'} />
            </Card>
          </Col>
        </Row>

        <AlertStatsPanel onNavigateToAlerts={onNavigateToAlerts} />

        <Row gutter={[16, 16]}>
          <Col xs={24} lg={14}>
            <Card title="采集服务状态">
              <Table
                rowKey="name"
                size="small"
                columns={columns}
                dataSource={health?.modules ?? []}
                pagination={false}
                loading={loading}
              />
              <Typography.Text type="secondary">
                CPU / 内存 / 磁盘占用：当前接口未提供，暂不可用。
              </Typography.Text>
            </Card>
          </Col>
          <Col xs={24} lg={10}>
            <Card title="风险趋势">
              <RiskTrendChart timestamps={[]} values={[]} />
              <Typography.Text type="secondary">
                数据包捕获：{system?.capture_enabled ? '已启用' : '未启用（V1 范围外）'}
                <br />
                主动网络阻断：{system?.network_block_enabled ? '已启用' : '未启用（V1 范围外）'}
              </Typography.Text>
            </Card>
          </Col>
        </Row>
      </Space>
    </div>
  );
}
