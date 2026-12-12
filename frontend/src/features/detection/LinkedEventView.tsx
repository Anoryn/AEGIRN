import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Alert, Button, Card, Descriptions, Space, Tag, Typography } from 'antd';
import { ArrowLeftOutlined, ReloadOutlined } from '@ant-design/icons';
import { ApiError, apiGetSignal } from '../../services/http';
import type { EventDetail, EventPage } from '../../types/api';
import { describeError, formatTime, severityMeta } from '../../lib/format';
import { eventDetailPath } from '../events/query';
import { linkedEventQuery, sourceEventWindow } from './query';

const jsonBoxStyle = {
  background: '#1f1f1f',
  border: '1px solid #303030',
  borderRadius: 6,
  padding: 12,
  marginTop: 8,
  maxHeight: 220,
  overflow: 'auto',
} as const;

type State =
  | { status: 'loading' }
  | { status: 'ready'; event: EventDetail }
  | { status: 'not-found' }
  | { status: 'error'; message: string };

function describeFailure(cause: unknown, fallback: string): string {
  if (cause instanceof ApiError) {
    return describeError(cause.status, cause.code, cause.message, cause.requestId);
  }
  return `${fallback}：请求被中断或本地服务未启动`;
}

export interface LinkedEventViewProps {
  eventId: string;
  /** 风险事件的 source_event_time（= 窗口内最早来源事件时间），用于构造检索窗口。 */
  sourceEventTime: string | null | undefined;
  /** evidence.window_secs；缺失时使用固定检索窗口并在界面说明。 */
  windowSeconds: number | null;
  onBack: () => void;
}

/**
 * 原始事件详情：先用 GET /api/v1/events?event_id=… 在来源时间窗口内检索真实事件，
 * 再以其真实 event_time 调用 GET /api/v1/events/{event_id} 读取详情。
 * 检索不到或失败一律明确提示，不构造推测事件；返回按钮回到风险事件详情（列表筛选与页码不丢失）。
 */
export default function LinkedEventView({
  eventId,
  sourceEventTime,
  windowSeconds,
  onBack,
}: LinkedEventViewProps) {
  const [state, setState] = useState<State>({ status: 'loading' });
  const controllerRef = useRef<AbortController | null>(null);
  // 窗口对象必须稳定：否则每次渲染都会改变 load 的依赖并触发重复请求。
  const searchWindow = useMemo(
    () => sourceEventWindow(sourceEventTime, windowSeconds),
    [sourceEventTime, windowSeconds],
  );

  const load = useCallback(async () => {
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setState({ status: 'loading' });
    if (!searchWindow) {
      setState({ status: 'error', message: '缺少有效的 source_event_time，无法构造来源事件检索窗口。' });
      return;
    }
    try {
      const page = await apiGetSignal<EventPage>(
        linkedEventQuery({ eventId, start: searchWindow.start, end: searchWindow.end }),
        controller.signal,
      );
      if (controller.signal.aborted) return;
      const found = (page.items ?? []).find((item) => item.event_id === eventId);
      if (!found) {
        setState({ status: 'not-found' });
        return;
      }
      const detail = await apiGetSignal<EventDetail>(eventDetailPath(found), controller.signal);
      if (controller.signal.aborted) return;
      setState({ status: 'ready', event: detail });
    } catch (cause) {
      if (controller.signal.aborted) return;
      setState({ status: 'error', message: describeFailure(cause, '原始事件读取失败') });
    }
  }, [eventId, searchWindow]);

  useEffect(() => {
    void load();
    return () => controllerRef.current?.abort();
  }, [load]);

  return (
    <Space direction="vertical" size={12} style={{ width: '100%' }} data-testid="linked-event-view">
      <Space wrap>
        <Button size="small" icon={<ArrowLeftOutlined />} onClick={onBack}>
          返回风险事件详情
        </Button>
        <Button size="small" icon={<ReloadOutlined />} onClick={() => void load()} loading={state.status === 'loading'}>
          重新检索
        </Button>
      </Space>

      <Descriptions size="small" column={1} bordered>
        <Descriptions.Item label="关联事件 ID">
          <Typography.Text code copyable>
            {eventId}
          </Typography.Text>
        </Descriptions.Item>
        <Descriptions.Item label="检索窗口">
          {searchWindow
            ? `${formatTime(searchWindow.start)} — ${formatTime(searchWindow.end)}（窗口 ${
                searchWindow.windowSeconds
              } 秒，${searchWindow.derived ? '取自 evidence.window_secs' : 'evidence 未给出 window_secs，使用默认检索窗口'}）`
            : '时间无效，无法构造检索窗口'}
        </Descriptions.Item>
      </Descriptions>

      {state.status === 'loading' && <Card loading data-testid="linked-event-loading" />}

      {state.status === 'not-found' && (
        <Alert
          type="warning"
          showIcon
          message="未找到原始事件"
          description="GET /api/v1/events?event_id=… 在检索窗口内未返回该事件：可能已过期、被保留策略清理，或超出本次检索窗口。界面不构造推测事件。"
        />
      )}

      {state.status === 'error' && (
        <Alert type="error" showIcon message="原始事件不可用" description={state.message} />
      )}

      {state.status === 'ready' && (
        <>
          <Descriptions size="small" column={1} bordered>
            <Descriptions.Item label="事件 ID">{state.event.event_id}</Descriptions.Item>
            <Descriptions.Item label="事件时间">{formatTime(state.event.event_time)}</Descriptions.Item>
            <Descriptions.Item label="接收时间">{formatTime(state.event.ingest_time)}</Descriptions.Item>
            <Descriptions.Item label="事件类型">{state.event.event_type}</Descriptions.Item>
            <Descriptions.Item label="严重程度">
              <Tag color={severityMeta(state.event.severity).color}>
                {severityMeta(state.event.severity).label}
              </Tag>
            </Descriptions.Item>
            <Descriptions.Item label="来源设备">{state.event.device_id ?? '—'}</Descriptions.Item>
            <Descriptions.Item label="进程实例">{state.event.process_instance_id ?? '无关联进程'}</Descriptions.Item>
            <Descriptions.Item label="事件来源">{state.event.source}</Descriptions.Item>
            <Descriptions.Item label="事件摘要">
              {state.event.summary ?? '载荷无可用标识'}
            </Descriptions.Item>
          </Descriptions>
          <div>
            <Typography.Text type="secondary">
              载荷经字段策略过滤后返回；命令行为敏感字段时不在此展示。
            </Typography.Text>
            <pre className="payload-view" style={jsonBoxStyle}>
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
