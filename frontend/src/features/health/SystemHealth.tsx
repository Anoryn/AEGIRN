import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Alert,
  Badge,
  Button,
  Card,
  Col,
  Collapse,
  Progress,
  Row,
  Space,
  Statistic,
  Tag,
  Typography,
} from 'antd';
import { PauseCircleOutlined, PlayCircleOutlined, ReloadOutlined } from '@ant-design/icons';
import { ApiError, apiGetSignal } from '../../services/http';
import type { HealthResponse, MonitoringSnapshot, PipelineStatusResponse } from '../../types/api';
import { describeError, formatCount, formatPercent, formatTime } from '../../lib/format';
import {
  classifyLoadState,
  collectorView,
  databaseStatus,
  deriveOverallTone,
  describeReasons,
  describeStatus,
  healthSnapshotOf,
  healthTimes,
  queueDepthView,
  sumDropEvents,
} from './query';
import type { HealthData } from './types';

const REFRESH_INTERVAL_MS = 5000;

type EndpointErrors = { health: string | null; metrics: string | null; status: string | null };

const EMPTY_ERRORS: EndpointErrors = { health: null, metrics: null, status: null };

function describeFailure(cause: unknown): string {
  if (cause instanceof ApiError) {
    return describeError(cause.status, cause.code, cause.message, cause.requestId);
  }
  return '无法连接本地服务：请求被中断或服务未启动';
}

function StatusCard({
  title,
  status,
  note,
}: {
  title: string;
  status: string | null | undefined;
  note: string;
}) {
  const view = describeStatus(status);
  return (
    <Card size="small">
      <div className="state-row">
        <Typography.Text type="secondary">{title}</Typography.Text>
        <Tag color={view.color}>{view.label}</Tag>
      </div>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 10 }}>
        <span className={`status-dot ${view.dotClass}`} />
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {note}
        </Typography.Text>
      </div>
    </Card>
  );
}

export default function SystemHealth() {
  const [data, setData] = useState<HealthData>({ health: null, metrics: null, status: null });
  const [errors, setErrors] = useState<EndpointErrors>(EMPTY_ERRORS);
  const [loading, setLoading] = useState(true);
  const [hasLoadedOnce, setHasLoadedOnce] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const controllerRef = useRef<AbortController | null>(null);
  /** 自动刷新与手动刷新共用：同一时刻只允许一个在途采样。 */
  const inFlightRef = useRef(false);

  const load = useCallback(async () => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setLoading(true);

    try {
      // 三接口独立错误处理：一个失败不抹掉其他接口的真实数据。
      const [healthResult, metricsResult, statusResult] = await Promise.allSettled([
        apiGetSignal<HealthResponse>('/api/v1/health', controller.signal),
        apiGetSignal<MonitoringSnapshot>('/api/v1/pipeline/metrics', controller.signal),
        apiGetSignal<PipelineStatusResponse>('/api/v1/pipeline/status', controller.signal),
      ]);
      if (controller.signal.aborted) return;

      setData({
        health: healthResult.status === 'fulfilled' ? healthResult.value : null,
        metrics: metricsResult.status === 'fulfilled' ? metricsResult.value : null,
        status: statusResult.status === 'fulfilled' ? statusResult.value : null,
      });
      setErrors({
        health: healthResult.status === 'rejected' ? describeFailure(healthResult.reason) : null,
        metrics: metricsResult.status === 'rejected' ? describeFailure(metricsResult.reason) : null,
        status: statusResult.status === 'rejected' ? describeFailure(statusResult.reason) : null,
      });
      setHasLoadedOnce(true);
    } finally {
      // aborted 后不触发任何 setState。
      if (!controller.signal.aborted) setLoading(false);
      inFlightRef.current = false;
    }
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

  const snapshot = useMemo(() => healthSnapshotOf(data), [data]);
  const collectors = useMemo(() => collectorView(snapshot), [snapshot]);
  const times = useMemo(() => healthTimes(data), [data]);
  const depth = useMemo(() => queueDepthView(data.metrics, data.status), [data]);
  const drops = useMemo(() => sumDropEvents(data.metrics, data.status), [data]);

  const dbValue = databaseStatus(data);
  const errorList = [errors.health, errors.metrics, errors.status].filter(
    (message): message is string => Boolean(message),
  );
  const succeededCount = [data.health, data.metrics, data.status].filter(Boolean).length;
  const phase = classifyLoadState({
    hasLoadedOnce,
    loading,
    settled: 3,
    succeeded: succeededCount,
    hasData: succeededCount > 0,
  });

  const overallTone =
    phase === 'error'
      ? 'unknown'
      : deriveOverallTone([
          data.health?.status,
          snapshot?.status,
          snapshot?.scheduler,
          ...collectors.items.map((item) => item.status),
          dbValue === false ? 'degraded' : null,
        ]);
  const overallView = describeStatus(overallTone);

  const apiStatus = errors.health ? 'failed' : data.health ? 'healthy' : null;
  const criticalFaults = snapshot?.critical_faults ?? [];
  const degradationReasons = snapshot?.degradation_reasons ?? [];
  const schedulerView = describeStatus(snapshot?.scheduler);

  return (
    <div className="page-shell">
      <div className="page-heading">
        <div>
          <Typography.Text className="eyebrow">SYSTEM / HEALTH MONITOR</Typography.Text>
          <Typography.Title level={2}>系统健康监控</Typography.Title>
          <Typography.Text type="secondary">
            数据来源 /api/v1/health · /api/v1/pipeline/metrics · /api/v1/pipeline/status · 每 5 秒刷新 · 可随时停止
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
            手动刷新
          </Button>
        </Space>
      </div>

      {phase === 'initial' && <Card loading />}

      {phase === 'error' && (
        <>
          <Alert
            type="error"
            showIcon
            message="系统健康数据不可用"
            description={
              <Space direction="vertical" size={2}>
                {errorList.map((message, index) => (
                  <span key={`${index}-${message}`}>{message}</span>
                ))}
              </Space>
            }
            style={{ marginBottom: 16 }}
          />
          <Button onClick={() => void load()} style={{ marginBottom: 16 }}>
            重试
          </Button>
        </>
      )}
      {phase === 'partial' && (
        <Alert
          type="warning"
          showIcon
          message="部分健康接口不可用，以下仅展示已成功获取的数据"
          description={errorList.join('；')}
          style={{ marginBottom: 16 }}
        />
      )}
      {phase === 'empty' && (
        <Alert
          type="info"
          showIcon
          message="健康接口已返回，但暂无可展示的快照"
          description="所有字段按 Unknown 处理，不使用 0 或固定值冒充采样。"
          style={{ marginBottom: 16 }}
        />
      )}

      {hasLoadedOnce && (
        <Space direction="vertical" size={16} style={{ width: '100%' }}>
          <Card className="status-hero">
            <div className="status-line">
              <span className={`status-dot ${overallView.dotClass}`} />
              <div>
                <Typography.Text type="secondary">SYSTEM 总体运行状态</Typography.Text>
                <Typography.Title level={3}>{overallView.label}</Typography.Title>
              </div>
              <Tag color={overallView.color}>{overallTone.toUpperCase()}</Tag>
              <Typography.Text type="secondary" className="status-time">
                采样于 {formatTime(times.sampledAt)} · 报告生成于 {formatTime(times.generatedAt)}
              </Typography.Text>
            </div>
            {criticalFaults.length > 0 && (
              <Alert
                type="error"
                showIcon
                message={`关键故障：${describeReasons(criticalFaults).join('、')}`}
                style={{ marginBottom: 8 }}
              />
            )}
            {degradationReasons.length > 0 && (
              <Alert
                type="warning"
                showIcon
                message={`降级原因：${describeReasons(degradationReasons).join('、')}`}
              />
            )}
            {criticalFaults.length === 0 && degradationReasons.length === 0 && (
              <Typography.Text type="secondary">无降级原因或关键故障上报</Typography.Text>
            )}
          </Card>

          <Row gutter={[16, 16]}>
            <Col xs={24} sm={12} lg={6}>
              <StatusCard title="总体健康" status={overallTone} note="综合服务 / 流水线 / 采集器状态" />
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <StatusCard
                title="Rust 服务健康"
                status={data.health?.status}
                note={`/health 报告生成于 ${formatTime(times.generatedAt)}`}
              />
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <StatusCard title="API 健康" status={apiStatus} note="GET /api/v1/health 可达性" />
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <StatusCard
                title="MySQL 连接"
                status={dbValue === true ? 'healthy' : dbValue === false ? 'failed' : null}
                note="database_ok / metrics.database.connected"
              />
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <StatusCard
                title="流水线状态"
                status={snapshot?.status}
                note={`health.sampled_at ${formatTime(times.sampledAt)}`}
              />
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <StatusCard title="WAL 状态" status={data.metrics?.metrics.wal?.status} note="metrics.wal.status" />
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <StatusCard title="BatchWriter" status={snapshot?.batch_writer} note="health.batch_writer" />
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <StatusCard
                title="持久化调度器"
                status={snapshot?.scheduler}
                note="health.scheduler（旧接口无此字段时为未知）"
              />
            </Col>
          </Row>

          <Row gutter={[16, 16]}>
            <Col xs={24} sm={12} lg={6}>
              <Card>
                <Statistic
                  title="队列深度"
                  value={formatCount(depth.depth)}
                  suffix={depth.capacity == null ? '' : `/ ${depth.capacity}`}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card>
                <Statistic title="丢弃事件总数" value={formatCount(drops)} />
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card>
                <Statistic title="最近健康更新时间" value={formatTime(times.sampledAt)} />
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card title="队列利用率">
                <div style={{ fontSize: 22, fontWeight: 600 }}>{formatPercent(depth.utilization)}</div>
                {depth.utilization == null ? (
                  <Typography.Text type="secondary">暂不可用</Typography.Text>
                ) : (
                  <Progress
                    percent={depth.utilization}
                    showInfo={false}
                    status={depth.utilization >= 90 ? 'exception' : 'active'}
                  />
                )}
                <div style={{ marginTop: 6 }}>
                  <Tag color={schedulerView.color}>调度器 {schedulerView.label}</Tag>
                </div>
              </Card>
            </Col>
          </Row>

          <Card
            title="主机资源（CPU / 内存 / 磁盘）"
            extra={<Tag color="default">Not Implemented</Tag>}
          >
            <Alert
              type="info"
              showIcon
              message="后端未采集真实主机资源指标，以下三项暂不可用；不使用浏览器性能 API 或固定值替代。"
              style={{ marginBottom: 12 }}
            />
            <Space direction="vertical" size={8} style={{ width: '100%' }}>
              <div className="state-row">
                <span>CPU 使用率</span>
                <Tag color="default">未接入/暂不可用</Tag>
              </div>
              <div className="state-row">
                <span>内存使用率</span>
                <Tag color="default">未接入/暂不可用</Tag>
              </div>
              <div className="state-row">
                <span>磁盘使用率</span>
                <Tag color="default">未接入/暂不可用</Tag>
              </div>
            </Space>
          </Card>

          <Card
            title={collectors.state === 'available' ? `采集器健康 · ${collectors.items.length} lane` : '采集器健康'}
            extra={
              <Badge
                status={autoRefresh ? 'processing' : 'default'}
                text={autoRefresh ? '自动刷新中' : '自动刷新已暂停'}
              />
            }
          >
            {collectors.state === 'available' ? (
              <Collapse
                items={collectors.items.map((item) => {
                  const view = describeStatus(item.status);
                  return {
                    key: item.lane,
                    label: (
                      <Space wrap>
                        <strong>{item.lane}</strong>
                        <Tag color={view.color}>{view.label}</Tag>
                        <Typography.Text type="secondary">
                          深度 {formatCount(item.depth)} / {formatCount(item.capacity)} · 丢弃{' '}
                          {formatCount(item.dropped)}
                        </Typography.Text>
                      </Space>
                    ),
                    children: (
                      <div className="detail-grid">
                        <span>状态</span>
                        <strong>{view.label}</strong>
                        <span>队列深度 / 容量</span>
                        <strong>
                          {formatCount(item.depth)} / {formatCount(item.capacity)}
                        </strong>
                        <span>队列利用率</span>
                        <strong>{formatPercent(item.utilization_pct)}</strong>
                        <span>背压水位</span>
                        <strong>{item.watermark || '暂无样本'}</strong>
                        <span>丢弃事件</span>
                        <strong>{formatCount(item.dropped)}</strong>
                        <span>保护失败</span>
                        <strong>{formatCount(item.protection_failures)}</strong>
                        <span>持久化失败</span>
                        <strong>{formatCount(item.persist_failures)}</strong>
                        <span>入队 → 落盘 P99</span>
                        <strong>
                          {item.persist_p99_ms == null ? '暂无样本' : `${item.persist_p99_ms} ms`}
                        </strong>
                      </div>
                    ),
                  };
                })}
              />
            ) : (
              <Alert
                type="info"
                showIcon
                message="采集器明细未接入"
                description={
                  collectors.state === 'missing'
                    ? '当前接口未返回 collectors 字段（旧版本接口），不显示占位数据。'
                    : '流水线未启用采集器隔离队列，暂无逐 lane 明细；不以聚合值伪造单点状态。'
                }
              />
            )}
          </Card>
        </Space>
      )}
    </div>
  );
}
