import { Alert, Button, Descriptions, Space, Tag, Typography } from 'antd';
import { ArrowLeftOutlined, ReloadOutlined } from '@ant-design/icons';
import { ApiError } from '../../services/http';
import { useEventDetailQuery } from '../../services/queries';
import { describeError, formatTime, severityMeta, shortId } from '../../lib/format';

function describeFailure(cause: unknown, fallback: string): string {
  if (cause instanceof ApiError) {
    return describeError(cause.status, cause.code, cause.message, cause.requestId);
  }
  return `${fallback}：请求被中断或本地服务未启动`;
}

export interface RawEventViewProps {
  eventId: string;
  /** 时间线条目携带的真实事件时间；详情接口要求携带该参数。 */
  eventTime: string;
  onBack: () => void;
}

/** 从进程时间线条目跳转到真实原始事件详情（GET /api/v1/events/{id}?event_time=）。 */
export default function RawEventView({ eventId, eventTime, onBack }: RawEventViewProps) {
  const query = useEventDetailQuery(eventId, eventTime);
  const loading = query.isFetching;
  const error = query.error ? describeFailure(query.error, '原始事件详情不可用') : null;
  const event = query.data ?? null;

  return (
    <Space direction="vertical" size={12} style={{ width: '100%' }} data-testid="raw-event-view">
      <Space wrap>
        <Button size="small" icon={<ArrowLeftOutlined />} onClick={onBack}>
          返回进程详情
        </Button>
        <Button
          size="small"
          icon={<ReloadOutlined />}
          loading={loading}
          onClick={() => void query.refetch()}
        >
          重新加载
        </Button>
      </Space>

      <Descriptions size="small" column={1} bordered>
        <Descriptions.Item label="原始事件 ID">
          <Typography.Text code copyable>
            {eventId}
          </Typography.Text>
        </Descriptions.Item>
        <Descriptions.Item label="事件时间">{formatTime(eventTime)}</Descriptions.Item>
      </Descriptions>

      {loading && (
        <Typography.Text type="secondary" data-testid="raw-event-loading">
          正在读取原始事件详情…
        </Typography.Text>
      )}

      {error && (
        <Alert type="error" showIcon message="原始事件详情不可用" description={error} />
      )}

      {event && (
        <>
          <Descriptions size="small" column={1} bordered>
            <Descriptions.Item label="事件 ID">
              <Typography.Text code copyable>
                {event.event_id}
              </Typography.Text>
            </Descriptions.Item>
            <Descriptions.Item label="事件时间">{formatTime(event.event_time)}</Descriptions.Item>
            <Descriptions.Item label="接收时间">{formatTime(event.ingest_time)}</Descriptions.Item>
            <Descriptions.Item label="事件类型">{event.event_type}</Descriptions.Item>
            <Descriptions.Item label="严重程度">
              <Tag color={severityMeta(event.severity).color}>
                {severityMeta(event.severity).label}
              </Tag>
            </Descriptions.Item>
            <Descriptions.Item label="来源设备">{shortId(event.device_id)}</Descriptions.Item>
            <Descriptions.Item label="进程实例">{shortId(event.process_instance_id)}</Descriptions.Item>
            <Descriptions.Item label="事件来源">{event.source}</Descriptions.Item>
            <Descriptions.Item label="事件摘要">
              {event.summary ?? '载荷无可用标识'}
            </Descriptions.Item>
          </Descriptions>
          <div>
            <Typography.Text type="secondary">
              载荷经字段策略脱敏后返回；命令行等敏感字段不在此展示。
            </Typography.Text>
            <pre className="payload-view">
              {event.payload
                ? JSON.stringify(event.payload, null, 2)
                : '载荷不可用或已按字段策略隐藏。'}
            </pre>
          </div>
        </>
      )}
    </Space>
  );
}
