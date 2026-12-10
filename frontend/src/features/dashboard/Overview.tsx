import { useCallback, useEffect, useState } from 'react';
import { Alert, Button, Card, Col, Row, Space, Statistic, Table, Tag, Typography } from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { apiGet, ApiError } from '../../services/http';
import type {
  HealthResponse,
  ModuleHealth,
  SystemStatusResponse,
  VersionResponse,
} from '../../types/api';
import RiskTrendChart from '../../components/RiskTrendChart';

const statusColor = (status: string) => {
  if (status === 'healthy') return 'green';
  if (status === 'degraded' || status === 'starting') return 'orange';
  return 'red';
};

export default function Overview() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [system, setSystem] = useState<SystemStatusResponse | null>(null);
  const [version, setVersion] = useState<VersionResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [healthResult, systemResult, versionResult] = await Promise.all([
        apiGet<HealthResponse>('/api/v1/health'),
        apiGet<SystemStatusResponse>('/api/v1/system/status'),
        apiGet<VersionResponse>('/api/v1/version'),
      ]);
      setHealth(healthResult);
      setSystem(systemResult);
      setVersion(versionResult);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.code}: ${err.message}`);
      } else {
        setError(err instanceof Error ? err.message : '未知错误');
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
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

  return (
    <div style={{ padding: 24 }}>
      <Space direction="vertical" size="middle" style={{ width: '100%' }}>
        <div>
          <Typography.Title level={3} style={{ marginBottom: 4 }}>
            安全总览
          </Typography.Title>
          <Typography.Text type="secondary">
            数据来自本机核心服务真实接口。采集与事件分析能力按阶段逐步启用。
          </Typography.Text>
        </div>

        {error && (
          <Alert
            type="error"
            showIcon
            message="无法连接核心服务"
            description={`${error}。请确认服务已启动、令牌已配置。`}
            action={<Button size="small" onClick={() => void load()}>重试</Button>}
          />
        )}

        <Row gutter={[16, 16]}>
          <Col xs={24} sm={12} lg={6}>
            <Card loading={loading}>
              <Statistic
                title="系统状态"
                value={health?.status ?? 'unknown'}
                valueStyle={{ color: health?.status === 'healthy' ? '#52c41a' : '#faad14' }}
              />
            </Card>
          </Col>
          <Col xs={24} sm={12} lg={6}>
            <Card loading={loading}>
              <Statistic title="数据库" value={health?.database_ok ? '已连接' : '未连接'} />
            </Card>
          </Col>
          <Col xs={24} sm={12} lg={6}>
            <Card loading={loading}>
              <Statistic title="运行时长（秒）" value={system?.uptime_seconds ?? 0} />
            </Card>
          </Col>
          <Col xs={24} sm={12} lg={6}>
            <Card loading={loading}>
              <Statistic title="版本" value={version?.version ?? '-'} />
            </Card>
          </Col>
        </Row>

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
