import { useEffect, useMemo, useState } from 'react';
import { Alert, Button, Card, DatePicker, Empty, Input, Segmented, Space, Typography } from 'antd';
import dayjs, { type Dayjs } from 'dayjs';
import { ApiError } from '../../services/http';
import { useCorrelationBundleQuery } from '../../services/queries';
import { describeError } from '../../lib/format';
import type {
  CorrelationAlertBundle,
  CorrelationDomainBundle,
  CorrelationIpBundle,
  CorrelationLink,
  CorrelationProcessBundle,
  CorrelationTimelinePage,
  CorrelationGap,
} from '../../types/api';
import CorrelationPanel from './CorrelationPanel';
import {
  alertBundlePath,
  defaultWindow,
  domainBundlePath,
  entityTypeLabel,
  ipBundlePath,
  isValidDomain,
  isValidIp,
  processBundlePath,
  validateWindow,
  type CorrelationEntityType,
} from './query';

const PAGE_SIZE = 50;

/** 从其他页面跳转带入的调查目标（均由真实数据提供，不含推测值）。 */
export interface InvestigationTarget {
  entity: CorrelationEntityType;
  entityId: string;
  start?: string;
  end?: string;
}

interface ViewModel {
  entityType: string;
  entityId: string;
  entityLabel: string | null;
  links: CorrelationLink[];
  timeline: CorrelationTimelinePage | null;
  gaps: CorrelationGap[];
  extra?: React.ReactNode;
}

function describeFailure(cause: unknown, fallback: string): string {
  if (cause instanceof ApiError) {
    return describeError(cause.status, cause.code, cause.message, cause.requestId);
  }
  return `${fallback}：请求被中断或本地服务未启动`;
}

function processViewModel(bundle: CorrelationProcessBundle): ViewModel {
  const process = bundle.process;
  const summary = (
    <Card size="small" title="进程基础信息">
      <Space direction="vertical" size={4}>
        <Typography.Text>
          InstanceId：<Typography.Text code copyable>{process.instance_id}</Typography.Text>
        </Typography.Text>
        <Typography.Text>
          PID：{process.pid ?? '不可用'} · 名称：{process.process_name ?? '不可用'}
        </Typography.Text>
        <Typography.Text>状态：{process.status === 'exited' ? '已退出' : '未观测到退出（不代表仍在运行）'}</Typography.Text>
        <Typography.Text>
          生命周期完整性：{process.completeness}
          {` · 事件数 ${process.event_count}（进程事件 ${process.process_event_count}）`}
        </Typography.Text>
        <Typography.Text>
          父进程解析：{bundle.parent.state}（{bundle.parent.evidence.level}）
          {bundle.parent.candidates.length > 0
            ? ` · 候选 ${bundle.parent.candidates.map((c) => c.pid ?? c.instance_id.slice(0, 8)).join('、')}`
            : ''}
        </Typography.Text>
        <Typography.Text>
          子进程解析：{bundle.children.state}（{bundle.children.evidence.level}） · 子进程 {bundle.children.candidates.length}
        </Typography.Text>
      </Space>
    </Card>
  );
  return {
    entityType: 'process_instance',
    entityId: process.instance_id,
    entityLabel: process.process_name,
    links: bundle.links,
    timeline: bundle.timeline,
    gaps: bundle.gaps,
    extra: summary,
  };
}

function buildPath(
  entity: CorrelationEntityType,
  entityId: string,
  start: string,
  end: string,
  after?: string,
): string {
  const window = { start, end, limit: PAGE_SIZE, after };
  switch (entity) {
    case 'process':
      return processBundlePath(entityId, window);
    case 'ip':
      return ipBundlePath(entityId, window);
    case 'domain':
      return domainBundlePath(entityId, window);
    case 'alert':
      return alertBundlePath(entityId, window);
  }
}

type Bundle =
  | { kind: 'process'; data: CorrelationProcessBundle }
  | { kind: 'ip'; data: CorrelationIpBundle }
  | { kind: 'domain'; data: CorrelationDomainBundle }
  | { kind: 'alert'; data: CorrelationAlertBundle };

function viewModel(bundle: Bundle): ViewModel {
  switch (bundle.kind) {
    case 'process':
      return processViewModel(bundle.data);
    case 'ip': {
      const data = bundle.data;
      return {
        entityType: 'ip',
        entityId: data.entity.id,
        entityLabel: data.entity.id,
        links: data.dns_evidence,
        timeline: data.timeline,
        gaps: data.gaps,
        extra: (
          <Card size="small" title="IP 概要">
            <Typography.Text>
              网络事件 {data.summary.network_event_count} · DNS 查询 {data.summary.dns_query_count} · 涉及进程
              {' '}{data.summary.distinct_process_instances}
            </Typography.Text>
            {data.processes.length > 0 && (
              <Typography.Text style={{ display: 'block', marginTop: 6 }}>
                进程：
                {data.processes
                  .map((item) => item.process_name ?? item.instance_id.slice(0, 8))
                  .join('、')}
              </Typography.Text>
            )}
          </Card>
        ),
      };
    }
    case 'domain': {
      const data = bundle.data;
      const status = Object.entries(data.summary.status_breakdown)
        .map(([key, value]) => `${key} ${value}`)
        .join(' · ');
      return {
        entityType: 'domain',
        entityId: data.entity.id,
        entityLabel: data.entity.id,
        links: data.ips,
        timeline: data.timeline,
        gaps: data.gaps,
        extra: (
          <Card size="small" title="域名概要">
            <Space direction="vertical" size={4}>
              <Typography.Text>
                查询 {data.summary.dns_query_count} · 有应答 {data.summary.queries_with_response}
              </Typography.Text>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                状态分布（四态保留）：{status || '无'}
              </Typography.Text>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                应答地址：{data.summary.answer_ips.join('、') || '未采集到真实应答'}
              </Typography.Text>
            </Space>
          </Card>
        ),
      };
    }
    case 'alert': {
      const data = bundle.data;
      return {
        entityType: 'alert',
        entityId: data.entity.id,
        entityLabel: data.alert.rule_id,
        links: [],
        timeline: data.timeline,
        gaps: data.gaps,
        extra: (
          <Card size="small" title="告警概要">
            <Space direction="vertical" size={4}>
              <Typography.Text>
                规则：{data.alert.rule_id ?? '不可用'} · 风险等级：{data.alert.risk_level ?? '不可用'}
              </Typography.Text>
              <Typography.Text>原因：{data.alert.reason ?? '不可用'}</Typography.Text>
              <Typography.Text>
                置信度：{data.alert.confidence ?? '未提供'} · 显式引用事件 {data.alert.evidence_event_count}
              </Typography.Text>
              {data.referenced_events.length === 0 && (
                <Typography.Text type="secondary">
                  该告警未被任何事件显式引用，事件级关联为空（不按时间近似猜测）。
                </Typography.Text>
              )}
            </Space>
          </Card>
        ),
      };
    }
  }
}

/**
 * 统一关联调查页。
 *
 * 以进程实例 / IP / 域名 / 告警为中心展示真实关联。所有关联判定来自后端
 * `aegirn-correlation`，本页只做展示与状态呈现，不提升证据等级、不生成模拟关系。
 */
export default function InvestigationPage({ target }: { target?: InvestigationTarget | null }) {
  const [entity, setEntity] = useState<CorrelationEntityType>(target?.entity ?? 'process');
  const [input, setInput] = useState(target?.entityId ?? '');
  const [range, setRange] = useState<[Dayjs, Dayjs]>(() =>
    target?.start && target?.end ? [dayjs(target.start), dayjs(target.end)] : defaultWindow(),
  );
  const [after, setAfter] = useState<string | undefined>(undefined);
  const [submitted, setSubmitted] = useState<{
    entity: CorrelationEntityType;
    entityId: string;
    start: string;
    end: string;
  } | null>(null);
  const [pages, setPages] = useState<Array<{ cursor?: string; bundle: Bundle }>>([]);

  const windowError = validateWindow(range[0], range[1]);
  const trimmed = input.trim();
  const inputError = useMemo(() => {
    if (!trimmed) return null;
    if (entity === 'process' || entity === 'alert') {
      return /^[0-9a-fA-F-]{36}$/.test(trimmed) ? null : '请输入 36 位 UUID';
    }
    if (entity === 'ip') return isValidIp(trimmed) ? null : '请输入合法 IP 地址';
    return isValidDomain(trimmed) ? null : '请输入合法域名';
  }, [entity, trimmed]);

  const queryPath = submitted
    ? buildPath(submitted.entity, submitted.entityId, submitted.start, submitted.end, after)
    : '';
  const bundleQuery = useCorrelationBundleQuery(queryPath, Boolean(submitted));

  // 分页结果按游标累积：首次/重试替换，加载更多追加，避免重复渲染同一页。
  useEffect(() => {
    if (!bundleQuery.data || !submitted) return;
    const kind: Bundle['kind'] =
      submitted.entity === 'process'
        ? 'process'
        : submitted.entity === 'ip'
          ? 'ip'
          : submitted.entity === 'domain'
            ? 'domain'
            : 'alert';
    const nextBundle = { kind, data: bundleQuery.data } as Bundle;
    setPages((previous) => {
      if (!after) return [{ cursor: undefined, bundle: nextBundle }];
      if (previous.some((page) => page.cursor === after)) return previous;
      return [...previous, { cursor: after, bundle: nextBundle }];
    });
  }, [after, bundleQuery.data, submitted]);

  const bundle = useMemo<Bundle | null>(() => {
    if (pages.length === 0) return null;
    const last = pages[pages.length - 1].bundle;
    if (pages.length === 1) return last;
    const timelineItems = pages.flatMap((page) => viewModel(page.bundle).timeline?.items ?? []);
    const lastTimeline = viewModel(last).timeline;
    return {
      ...last,
      data: {
        ...(last.data as CorrelationProcessBundle),
        timeline: {
          items: timelineItems,
          limit: lastTimeline?.limit ?? PAGE_SIZE,
          next_cursor: lastTimeline?.next_cursor ?? null,
        },
      } as never,
    };
  }, [pages]);

  const loading = bundleQuery.isFetching && pages.length === 0;
  const refreshing = bundleQuery.isFetching && pages.length > 0;
  const error = bundleQuery.error ? describeFailure(bundleQuery.error, '无法读取关联数据') : null;

  const submit = () => {
    if (windowError || inputError || !trimmed) return;
    const next = {
      entity,
      entityId: trimmed,
      start: range[0].toISOString(),
      end: range[1].toISOString(),
    };
    setAfter(undefined);
    // 参数未变时手动重查（不新建 key），避免相同查询重复缓存。
    if (
      submitted &&
      submitted.entity === next.entity &&
      submitted.entityId === next.entityId &&
      submitted.start === next.start &&
      submitted.end === next.end
    ) {
      void bundleQuery.refetch();
      return;
    }
    setPages([]);
    setSubmitted(next);
  };

  function clearResult() {
    setPages([]);
    setSubmitted(null);
    setAfter(undefined);
  }

  const model = bundle ? viewModel(bundle) : null;

  return (
    <Space direction="vertical" size={16} style={{ width: '100%' }}>
      <Card>
        <Space wrap className="filter-bar">
          <Segmented<CorrelationEntityType>
            value={entity}
            onChange={(value) => {
              setEntity(value);
              clearResult();
            }}
            options={[
              { label: entityTypeLabel('process'), value: 'process' },
              { label: entityTypeLabel('ip'), value: 'ip' },
              { label: entityTypeLabel('domain'), value: 'domain' },
              { label: entityTypeLabel('alert'), value: 'alert' },
            ]}
          />
          <Input
            allowClear
            aria-label="调查实体"
            placeholder={
              entity === 'process'
                ? '进程实例 UUID'
                : entity === 'alert'
                  ? '告警事件 UUID'
                  : entity === 'ip'
                    ? 'IP 地址'
                    : '域名'
            }
            style={{ width: 340 }}
            value={input}
            onChange={(event) => {
              setInput(event.target.value);
              clearResult();
            }}
          />
          <DatePicker.RangePicker
            showTime
            value={range}
            allowClear={false}
            onChange={(value) => {
              if (value?.[0] && value[1]) {
                setRange([value[0], value[1]]);
                clearResult();
              }
            }}
          />
          <Button
            type="primary"
            loading={loading}
            onClick={submit}
            disabled={Boolean(windowError || inputError || !trimmed)}
          >
            调查
          </Button>
        </Space>

        {windowError && <Alert type="warning" showIcon message={windowError} style={{ marginTop: 12 }} />}
        {inputError && <Alert type="warning" showIcon message={inputError} style={{ marginTop: 12 }} />}
        {entity === 'process' && (
          <Typography.Text type="secondary" style={{ display: 'block', marginTop: 12, fontSize: 12 }}>
            进程实例以 InstanceId 为唯一标识（PID 可复用，不能作为标识）。可在进程监控页的详情抽屉中直接跳转。
          </Typography.Text>
        )}
      </Card>

      {!bundle && !loading && !error && (
        <Empty description="输入调查对象后开始关联分析" image={Empty.PRESENTED_IMAGE_SIMPLE} />
      )}

      {(bundle || loading || error) && (
        <CorrelationPanel
          entityType={model?.entityType ?? entity}
          entityId={model?.entityId ?? trimmed}
          entityLabel={model?.entityLabel ?? null}
          links={model?.links ?? []}
          timeline={model?.timeline ?? null}
          gaps={model?.gaps ?? []}
          loading={loading}
          refreshing={refreshing}
          error={error}
          extra={model?.extra}
          onRetry={() => void bundleQuery.refetch()}
          onLoadMore={() => {
            const cursor = model?.timeline?.next_cursor ?? null;
            if (!cursor) return;
            setAfter(cursor);
          }}
        />
      )}
    </Space>
  );
}

