import type { CSSProperties } from 'react';
import { Alert, Button, Space, Tag, Tooltip, Typography } from 'antd';
import {
  FileSearchOutlined,
  GlobalOutlined,
  NodeIndexOutlined,
  ReloadOutlined,
} from '@ant-design/icons';
import type { InsightsContext } from '../insights/navigation';

/**
 * 关联跳转面板：四类入口都对应已交付的真实页面/接口，不存在“未实现”占位。
 * - 进程实例 → 安全洞察 · 关联调查（按 process_instance_id）
 * - 源/目标 IP → 安全洞察 · 网络连接（按方向预填 local/remote address）
 * - 域名 → 安全洞察 · DNS 查询（预填查询名）
 * - 原始事件 → 既有事件详情接口
 */
const rowStyle: CSSProperties = {
  border: '1px solid #303030',
  borderRadius: 6,
  padding: '10px 12px',
  background: '#1a1a1a',
};

function IdentifierList({
  values,
  emptyLabel,
  onOpen,
  openHint,
}: {
  values: string[];
  emptyLabel: string;
  onOpen?: (value: string) => void;
  openHint?: string;
}) {
  if (values.length === 0) {
    return <Typography.Text type="secondary">{emptyLabel}</Typography.Text>;
  }
  return (
    <Space wrap size={6}>
      {values.map((value) => (
        <Space key={value} size={4}>
          <Typography.Text code copyable>
            {value}
          </Typography.Text>
          {onOpen && (
            <Tooltip title={openHint}>
              <Button
                size="small"
                type="link"
                aria-label={`${openHint ?? '打开关联页面'}：${value}`}
                onClick={() => onOpen(value)}
              >
                查看
              </Button>
            </Tooltip>
          )}
        </Space>
      ))}
    </Space>
  );
}

export interface ContextLinksProps {
  processInstanceId: string | null | undefined;
  sourceIps: string[];
  targetIps: string[];
  domains: string[];
  sourceEventIds: string[];
  /** 打开原始事件详情（真实调用 /api/v1/events）。 */
  onOpenSourceEvent?: ((eventId: string) => void) | null;
  /** 原始事件不可检索的原因（如缺少 source_event_time）；为 null 表示可检索。 */
  sourceEventBlockedReason?: string | null;
  /** 跳转到安全洞察的已交付页面；缺省时按钮禁用并说明原因。 */
  onOpenContext?: ((target: InsightsContext) => void) | null;
}

export default function ContextLinks({
  processInstanceId,
  sourceIps,
  targetIps,
  domains,
  sourceEventIds,
  onOpenSourceEvent,
  sourceEventBlockedReason = null,
  onOpenContext = null,
}: ContextLinksProps) {
  const processReady = Boolean(processInstanceId) && Boolean(onOpenContext);
  const networkReady = (sourceIps.length > 0 || targetIps.length > 0) && Boolean(onOpenContext);
  const dnsReady = domains.length > 0 && Boolean(onOpenContext);
  const sourceEventReady = sourceEventIds.length > 0 && Boolean(onOpenSourceEvent);

  const openProcess = () => {
    if (!processInstanceId) return;
    onOpenContext?.({ view: 'investigation', processInstanceId });
  };
  const openIp = (value: string, ipDirection: 'source' | 'target') => {
    onOpenContext?.({ view: 'network', ip: value, ipDirection });
  };
  const openDomain = (value: string) => {
    onOpenContext?.({ view: 'dns', domain: value });
  };

  return (
    <Space direction="vertical" size={10} style={{ width: '100%' }}>
      <Typography.Text strong>关联跳转</Typography.Text>
      {!onOpenContext && (
        <Alert
          type="info"
          showIcon
          message="关联页面入口不可用"
          description="当前上下文未提供跳转能力，只能查看接口返回的关联标识。"
        />
      )}

      <div style={rowStyle} data-testid="context-link-process">
        <Space direction="vertical" size={6} style={{ width: '100%' }}>
          <Space wrap size={6}>
            <NodeIndexOutlined />
            <Typography.Text strong>进程实例</Typography.Text>
            {processReady ? <Tag color="green">可跳转</Tag> : <Tag>无关联目标</Tag>}
            <Typography.Text type="secondary">按 process_instance_id</Typography.Text>
          </Space>
          <IdentifierList
            values={processInstanceId ? [processInstanceId] : []}
            emptyLabel="接口未返回 process_instance_id"
          />
          <Space wrap size={8}>
            <Tooltip
              title={
                processReady
                  ? '在安全洞察 · 关联调查中按该进程实例查看关联事件'
                  : '缺少 process_instance_id 或跳转入口'
              }
            >
              <Button
                size="small"
                icon={processReady ? <NodeIndexOutlined /> : <ReloadOutlined />}
                disabled={!processReady}
                onClick={openProcess}
              >
                打开关联调查
              </Button>
            </Tooltip>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {processReady
                ? '进程实例由关联调查页按 instance_id 展示；应用行为页仅支持 PID 检索。'
                : '缺少进程实例标识，无法定位关联事件。'}
            </Typography.Text>
          </Space>
        </Space>
      </div>

      <div style={rowStyle} data-testid="context-link-network">
        <Space direction="vertical" size={6} style={{ width: '100%' }}>
          <Space wrap size={6}>
            <GlobalOutlined />
            <Typography.Text strong>网络连接详情</Typography.Text>
            {networkReady ? <Tag color="green">可跳转</Tag> : <Tag>无关联目标</Tag>}
            <Typography.Text type="secondary">按证据中的源 / 目标 IP</Typography.Text>
          </Space>
          {sourceIps.length > 0 && (
            <Space direction="vertical" size={4} style={{ width: '100%' }}>
              <Typography.Text type="secondary">源 IP</Typography.Text>
              <IdentifierList
                values={sourceIps}
                emptyLabel="证据未提供源 IP"
                onOpen={(value) => openIp(value, 'source')}
                openHint="在网络连接中按本地地址筛选"
              />
            </Space>
          )}
          {targetIps.length > 0 && (
            <Space direction="vertical" size={4} style={{ width: '100%' }}>
              <Typography.Text type="secondary">目标 IP</Typography.Text>
              <IdentifierList
                values={targetIps}
                emptyLabel="证据未提供目标 IP"
                onOpen={(value) => openIp(value, 'target')}
                openHint="在网络连接中按远端地址筛选"
              />
            </Space>
          )}
          {sourceIps.length === 0 && targetIps.length === 0 && (
            <IdentifierList values={[]} emptyLabel="证据未提供 IP 字段" />
          )}
          <Space wrap size={8}>
            <Button
              size="small"
              icon={<GlobalOutlined />}
              disabled={!networkReady}
              onClick={() => openIp(targetIps[0] ?? sourceIps[0], targetIps.length > 0 ? 'target' : 'source')}
            >
              打开网络连接
            </Button>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {networkReady
                ? '使用第一个 IP 预填筛选：目标 IP → 远端地址，源 IP → 本地地址。'
                : '证据未提供 IP，无法按地址定位连接明细。'}
            </Typography.Text>
          </Space>
        </Space>
      </div>

      <div style={rowStyle} data-testid="context-link-dns">
        <Space direction="vertical" size={6} style={{ width: '100%' }}>
          <Space wrap size={6}>
            <FileSearchOutlined />
            <Typography.Text strong>DNS 查询详情</Typography.Text>
            {dnsReady ? <Tag color="green">可跳转</Tag> : <Tag>无关联目标</Tag>}
            <Typography.Text type="secondary">按证据中的域名 / 查询名</Typography.Text>
          </Space>
          <IdentifierList
            values={domains}
            emptyLabel="证据未提供域名 / 查询名字段"
            onOpen={dnsReady ? openDomain : undefined}
            openHint="在 DNS 查询中按查询名筛选"
          />
          <Space wrap size={8}>
            <Button
              size="small"
              icon={<FileSearchOutlined />}
              disabled={!dnsReady}
              onClick={() => openDomain(domains[0])}
            >
              打开 DNS 查询
            </Button>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {dnsReady
                ? '使用第一个域名预填查询名筛选。'
                : '证据未提供域名，无法按查询名定位 DNS 记录。'}
            </Typography.Text>
          </Space>
        </Space>
      </div>

      <div style={rowStyle} data-testid="context-link-source-event">
        <Space direction="vertical" size={6} style={{ width: '100%' }}>
          <Space wrap size={6}>
            <FileSearchOutlined />
            <Typography.Text strong>原始事件详情</Typography.Text>
            {sourceEventReady ? <Tag color="green">可跳转</Tag> : <Tag>无关联目标</Tag>}
            <Typography.Text type="secondary">按 source_event_ids</Typography.Text>
          </Space>
          {sourceEventIds.length > 0 ? (
            <Space direction="vertical" size={6} style={{ width: '100%' }}>
              {sourceEventIds.map((id) => (
                <Space key={id} wrap size={8}>
                  <Typography.Text code copyable>
                    {id}
                  </Typography.Text>
                  <Button
                    size="small"
                    type="link"
                    disabled={!sourceEventReady}
                    onClick={() => onOpenSourceEvent?.(id)}
                  >
                    打开原始事件详情
                  </Button>
                </Space>
              ))}
            </Space>
          ) : (
            <Typography.Text type="secondary">
              接口未返回 source_event_ids，无法关联原始事件（不构造推测关联）。
            </Typography.Text>
          )}
          {sourceEventBlockedReason && (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {sourceEventBlockedReason}
            </Typography.Text>
          )}
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            打开方式：GET /api/v1/events?event_id=… 在风险事件来源时间窗口内检索，再以其真实 event_time 读取
            GET /api/v1/events/&#123;event_id&#125; 详情；检索不到时明确提示，不伪造事件。
          </Typography.Text>
        </Space>
      </div>
    </Space>
  );
}
