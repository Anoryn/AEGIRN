import { useCallback, useEffect, useRef, useState } from 'react';
import { Alert, Button, Descriptions, Space, Tag, Typography } from 'antd';
import { ArrowLeftOutlined, ReloadOutlined } from '@ant-design/icons';
import { ApiError, apiGetSignal } from '../../services/http';
import type { EventDetail } from '../../types/api';
import { describeError, formatTime, severityMeta, shortId } from '../../lib/format';
import { rawEventDetailPath } from './query';

type State =
  | { status: 'loading' }
  | { status: 'ready'; event: EventDetail }
  | { status: 'error'; message: string };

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
  const [state, setState] = useState<State>({ status: 'loading' });
  const controllerRef = useRef<AbortController | null>(null);

  const load = useCallback(async () => {
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setState({ status: 'loading' });
    try {
      const event = await apiGetSignal<EventDetail>(
        rawEventDetailPath(eventId, eventTime),
        controller.signal,
      );
      if (controller.signal.aborted) return;
      setState({ status: 'ready', event });
    } catch (cause) {
      if (controller.signal.aborted) return;
      setState({ status: 'error', message: describeFailure(cause, '原始事件详情不可用') });
    }
  }, [eventId, eventTime]);

  useEffect(() => {
    void load();
    return () => controllerRef.current?.abort();
  }, [load]);

  return (
    <Space direction="vertical" size={12} style={{ width: '100%' }} data-testid="raw-event-view">
      <Space wrap>
        <Button size="small" icon={<ArrowLeftOutlined />} onClick={onBack}>
          返回进程详情
        </Button>
        <Button
          size="small"
          icon={<ReloadOutlined />}
          loading={state.status === 'loading'}
          onClick={() => void load()}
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

      {state.status === 'loading' && (
        <Typography.Text type="secondary" data-testid="raw-event-loading">
          正在读取原始事件详情…
        </Typography.Text>
      )}

      {state.status === 'error' && (
        <Alert type="error" showIcon message="原始事件详情不可用" description={state.message} />
      )}

      {state.status === 'ready' && (
        <>
          <Descriptions size="small" column={1} bordered>
            <Descriptions.Item label="事件 ID">
              <Typography.Text code copyable>
                {state.event.event_id}
              </Typography.Text>
            </Descriptions.Item>
            <Descriptions.Item label="事件时间">{formatTime(state.event.event_time)}</Descriptions.Item>
            <Descriptions.Item label="接收时间">{formatTime(state.event.ingest_time)}</Descriptions.Item>
            <Descriptions.Item label="事件类型">{state.event.event_type}</Descriptions.Item>
            <Descriptions.Item label="严重程度">
              <Tag color={severityMeta(state.event.severity).color}>
                {severityMeta(state.event.severity).label}
              </Tag>
            </Descriptions.Item>
            <Descriptions.Item label="来源设备">{shortId(state.event.device_id)}</Descriptions.Item>
            <Descriptions.Item label="进程实例">{shortId(state.event.process_instance_id)}</Descriptions.Item>
            <Descriptions.Item label="事件来源">{state.event.source}</Descriptions.Item>
            <Descriptions.Item label="事件摘要">
              {state.event.summary ?? '载荷无可用标识'}
            </Descriptions.Item>
          </Descriptions>
          <div>
            <Typography.Text type="secondary">
              载荷经字段策略脱敏后返回；命令行等敏感字段不在此展示。
            </Typography.Text>
            <pre className="payload-view">
              {state.event.payload
                ? JSON.stringify(state.event.payload, null, 2)
                : '载荷不可用或已按字段策略隐藏。'}
            </pre>
          </div>
        </>
      )}
    </Space>
  );
}
