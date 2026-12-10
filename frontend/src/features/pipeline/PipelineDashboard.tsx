import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Alert, Badge, Button, Card, Col, Progress, Row, Space, Statistic, Tag, Typography } from 'antd';
import { PauseCircleOutlined, PlayCircleOutlined, ReloadOutlined } from '@ant-design/icons';
import { ApiError, apiGetSignal } from '../../services/http';
import type { MonitoringSnapshot, PipelineStatusResponse } from '../../types/api';
import TrendChart from '../../components/TrendChart';
import {
  describeError,
  formatBytes,
  formatClock,
  formatCount,
  formatMicros,
  formatPercent,
  formatRate,
  statusMeta,
} from '../../lib/format';

const REFRESH_INTERVAL_MS = 5000;

function describeFailure(cause: unknown): string {
  if (cause instanceof ApiError) {
    return describeError(cause.status, cause.code, cause.message, cause.requestId);
  }
  return '无法连接本地服务：请求被中断或服务未启动';
}

/** 持久化速率由相邻两个真实采样点的持久化计数差推导，样本不足时返回 null。 */
function persistedRate(snapshot: MonitoringSnapshot | null): number | null {
  const history = snapshot?.history ?? [];
  if (history.length < 2) return null;
  const previous = history[history.length - 2];
  const current = history[history.length - 1];
  if (previous.event_persisted == null || current.event_persisted == null) return null;
  const elapsed = (Date.parse(current.sampled_at) - Date.parse(previous.sampled_at)) / 1000;
  if (!(elapsed > 0)) return null;
  return Math.max(0, current.event_persisted - previous.event_persisted) / elapsed;
}

export default function PipelineDashboard() {
  const [snapshot, setSnapshot] = useState<MonitoringSnapshot | null>(null);
  const [status, setStatus] = useState<PipelineStatusResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const controllerRef = useRef<AbortController | null>(null);

  const load = useCallback(async () => {
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setLoading(true);
    const [metricsResult, statusResult] = await Promise.allSettled([
      apiGetSignal<MonitoringSnapshot>('/api/v1/pipeline/metrics', controller.signal),
      apiGetSignal<PipelineStatusResponse>('/api/v1/pipeline/status', controller.signal),
    ]);
    if (controller.signal.aborted) return;
    if (metricsResult.status === 'fulfilled') {
      setSnapshot(metricsResult.value);
      setError(null);
    } else {
      setError(describeFailure(metricsResult.reason));
    }
    if (statusResult.status === 'fulfilled') {
      setStatus(statusResult.value);
      setStatusError(null);
    } else {
      setStatusError(describeFailure(statusResult.reason));
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    void load();
    return () => controllerRef.current?.abort();
  }, [load]);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = window.setInterval(() => void load(), REFRESH_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [autoRefresh, load]);

  const health = snapshot?.health ?? status?.health ?? null;
  const metrics = snapshot?.metrics;
  const queue = metrics?.queue ?? status?.queue ?? null;
  const consumers = status?.consumers ?? null;
  const databaseConnected = metrics?.database.connected ?? status?.database_connected ?? null;
  const persistRate = useMemo(() => persistedRate(snapshot), [snapshot]);
  const healthMeta = statusMeta(health?.status);

  const history = snapshot?.history ?? [];
  const categories = useMemo(
    () => history.map((point) => formatClock(point.sampled_at)),
    [history],
  );
  const rateSeries = useMemo(
    () => [
      {
        name: '接收速率 (events/s)',
        color: '#4c8bf5',
        data: history.map((point) => point.event_received_per_second),
      },
      {
        name: '队列长度',
        color: '#faad14',
        axis: 1,
        data: history.map((point) => point.queue_length),
      },
    ],
    [history],
  );

  return (
    <div className="page-shell">
      <div className="page-heading">
        <div>
          <Typography.Text className="eyebrow">PIPELINE / TELEMETRY</Typography.Text>
          <Typography.Title level={2}>流水线监控</Typography.Title>
          <Typography.Text type="secondary">
            数据来源 /api/v1/pipeline/status 与 /api/v1/pipeline/metrics · 每 5 秒刷新 · 可随时停止
          </Typography.Text>
        </div>
        <Space>
          <Button
            icon={autoRefresh ? <PauseCircleOutlined /> : <PlayCircleOutlined />}
            onClick={() => setAutoRefresh((value) => !value)}
          >
            {autoRefresh ? '暂停自动刷新' : '恢复自动刷新'}
          </Button>
          <Button icon={<ReloadOutlined />} loading={loading} onClick={() => void load()}>
            立即刷新
          </Button>
        </Space>
      </div>

      {error && (
        <Alert
          type="error"
          showIcon
          message={snapshot ? '监控刷新失败，以下为上一次成功采样的数据' : '监控数据不可用'}
          description={error}
          style={{ marginBottom: 16 }}
        />
      )}
      {statusError && !error && (
        <Alert
          type="warning"
          showIcon
          message="运行状态接口不可用，消费者信息暂缺"
          description={statusError}
          style={{ marginBottom: 16 }}
        />
      )}
      {!snapshot && !error && <Card loading={loading} />}

      {snapshot && (
        <Space direction="vertical" size={16} style={{ width: '100%' }}>
          <Card className="status-hero">
            <div className="status-line">
              <span className={`status-dot ${health?.status ?? 'degraded'}`} />
              <div>
                <Typography.Text type="secondary">PIPELINE 总体状态</Typography.Text>
                <Typography.Title level={3}>{healthMeta.label}</Typography.Title>
              </div>
              <Tag color={healthMeta.color}>{health?.status.toUpperCase() ?? 'UNAVAILABLE'}</Tag>
              <Typography.Text type="secondary" className="status-time">
                采样于 {formatClock(health?.sampled_at)} · 刷新于 {formatClock(metrics?.sampled_at)}
              </Typography.Text>
            </div>
            {health?.critical_faults.length ? (
              <Alert
                type="error"
                showIcon
                message={`关键故障：${health.critical_faults.join('、')}`}
                style={{ marginBottom: 8 }}
              />
            ) : null}
            {health?.degradation_reasons.length ? (
              <Alert type="warning" showIcon message={`降级原因：${health.degradation_reasons.join('、')}`} />
            ) : null}
          </Card>

          <Row gutter={[16, 16]}>
            <Col xs={24} sm={12} lg={6}>
              <Card>
                <Statistic
                  title="事件接收速率"
                  value={formatRate(metrics?.event_received_per_second)}
                  suffix={metrics?.event_received_per_second == null ? '' : 'e/s'}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card>
                <Statistic
                  title="事件持久化速率"
                  value={formatRate(persistRate)}
                  suffix={persistRate == null ? '' : 'e/s'}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card>
                <Statistic
                  title="队列长度"
                  value={formatCount(queue?.queue_len)}
                  suffix={queue ? `/ ${queue.queue_capacity}` : ''}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card>
                <Statistic title="WAL 未确认事件" value={formatCount(metrics?.wal?.unacked_events)} />
              </Card>
            </Col>
          </Row>

          <Row gutter={[16, 16]}>
            <Col xs={24} sm={12} lg={6}>
              <Card>
                <Typography.Text type="secondary">队列利用率</Typography.Text>
                <div style={{ fontSize: 22, fontWeight: 600 }}>
                  {formatPercent(queue?.utilization_pct)}
                </div>
                <Progress
                  percent={queue?.utilization_pct ?? 0}
                  showInfo={false}
                  status={(queue?.utilization_pct ?? 0) >= 90 ? 'exception' : 'active'}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card>
                <Typography.Text type="secondary">背压等级</Typography.Text>
                <div style={{ marginTop: 8 }}>
                  <Tag color={!queue ? 'default' : queue.watermark === 'normal' ? 'green' : queue.watermark === 'high' ? 'orange' : 'red'}>
                    {queue?.watermark ?? '暂无样本'}
                  </Tag>
                </div>
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                  丢弃 {formatCount(metrics?.drops ? Object.values(metrics.drops.by_reason).reduce((a, b) => a + b, 0) : null)}
                </Typography.Text>
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card>
                <Typography.Text type="secondary">WAL 使用空间</Typography.Text>
                <div style={{ fontSize: 22, fontWeight: 600 }}>{formatBytes(metrics?.wal?.space?.wal_bytes)}</div>
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                  配额 {formatBytes(metrics?.wal?.space?.quota_bytes)} · {metrics?.wal?.space?.segments ?? '—'} 段
                </Typography.Text>
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card>
                <Typography.Text type="secondary">批量写入延迟 P95</Typography.Text>
                <div style={{ fontSize: 22, fontWeight: 600 }}>
                  {formatMicros(metrics?.batch_writer?.write_latency?.p95_us)}
                </div>
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                  P99 {formatMicros(metrics?.batch_writer?.write_latency?.p99_us)}
                </Typography.Text>
              </Card>
            </Col>
          </Row>

          <Row gutter={[16, 16]}>
            <Col xs={24} lg={14}>
              <Card title="事件统计" extra={<Typography.Text type="secondary">本次进程生命周期累计</Typography.Text>}>
                <Row gutter={[12, 16]}>
                  <Col span={8}>
                    <Statistic title="接收" value={formatCount(queue?.received)} />
                  </Col>
                  <Col span={8}>
                    <Statistic title="过滤" value={formatCount(metrics?.processing?.event_filtered)} />
                  </Col>
                  <Col span={8}>
                    <Statistic title="去重" value={formatCount(metrics?.processing?.event_deduplicated)} />
                  </Col>
                  <Col span={8}>
                    <Statistic title="丢弃" value={formatCount(queue?.dropped)} />
                  </Col>
                  <Col span={8}>
                    <Statistic title="持久化成功" value={formatCount(metrics?.batch_writer?.event_persisted)} />
                  </Col>
                  <Col span={8}>
                    <Statistic
                      title="持久化失败"
                      value={formatCount(metrics?.batch_writer?.event_persist_failed)}
                      valueStyle={
                        (metrics?.batch_writer?.event_persist_failed ?? 0) > 0 ? { color: '#ff4d4f' } : undefined
                      }
                    />
                  </Col>
                  <Col span={8}>
                    <Statistic
                      title="高危保护失败"
                      value={formatCount(queue?.protection_failures)}
                      valueStyle={(queue?.protection_failures ?? 0) > 0 ? { color: '#ff4d4f' } : undefined}
                    />
                  </Col>
                  <Col span={8}>
                    <Statistic
                      title="隔离事件（死信）"
                      value={formatCount(metrics?.persistence?.event_quarantined)}
                      valueStyle={
                        (metrics?.persistence?.event_quarantined ?? 0) > 0 ? { color: '#faad14' } : undefined
                      }
                    />
                  </Col>
                </Row>
              </Card>
            </Col>
            <Col xs={24} lg={10}>
              <Card title="系统状态">
                <Space direction="vertical" size={10} style={{ width: '100%' }}>
                  <div className="state-row">
                    <span>MySQL 连接</span>
                    <Tag color={databaseConnected === true ? 'green' : databaseConnected === false ? 'red' : 'default'}>
                      {databaseConnected === true ? '已连接' : databaseConnected === false ? '不可用' : '暂无样本'}
                    </Tag>
                  </div>
                  <div className="state-row">
                    <span>WAL 状态</span>
                    <Tag color={statusMeta(metrics?.wal?.status).color}>{statusMeta(metrics?.wal?.status).label}</Tag>
                  </div>
                  <div className="state-row">
                    <span>BatchWriter 状态</span>
                    <Tag color={statusMeta(health?.batch_writer).color}>{statusMeta(health?.batch_writer).label}</Tag>
                  </div>
                  <div className="state-row">
                    <span>队列 / 背压状态</span>
                    <Space size={4}>
                      <Tag color={statusMeta(health?.queue).color}>{statusMeta(health?.queue).label}</Tag>
                      <Tag color={statusMeta(health?.backpressure).color}>{statusMeta(health?.backpressure).label}</Tag>
                    </Space>
                  </div>
                  <div className="state-row">
                    <span>消费者</span>
                    <strong>
                      {consumers
                        ? `${consumers.alive}/${consumers.configured} 存活 · ${consumers.busy} 处理中 · ${consumers.backing_off} 退避`
                        : '暂无样本'}
                    </strong>
                  </div>
                  <div className="state-row">
                    <span>最近成功持久化</span>
                    <strong>{formatClock(health?.last_persisted_at)}</strong>
                  </div>
                  <div className="state-row">
                    <span>最近错误</span>
                    <strong>
                      {health?.last_error_at ? formatClock(health.last_error_at) : '无'}
                    </strong>
                  </div>
                  <div className="state-row">
                    <span>WAL 重放</span>
                    <strong>
                      {formatCount(metrics?.persistence?.event_replay)} 成功 /{' '}
                      {formatCount(metrics?.persistence?.event_replay_failed)} 失败
                    </strong>
                  </div>
                </Space>
              </Card>
            </Col>
          </Row>

          <Card
            title="运行趋势"
            extra={
              <Badge
                status={autoRefresh ? 'processing' : 'default'}
                text={autoRefresh ? '自动刷新中' : '自动刷新已暂停'}
              />
            }
          >
            <TrendChart
              categories={categories}
              series={rateSeries}
              yAxisName={['events/s', '队列']}
              emptyText="尚无历史采样点，趋势图将在下一次采样后出现"
            />
          </Card>
        </Space>
      )}
    </div>
  );
}
