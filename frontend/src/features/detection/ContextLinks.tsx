import type { CSSProperties } from 'react';
import { Alert, Button, Space, Tag, Tooltip, Typography } from 'antd';
import {
  DisconnectOutlined,
  FileSearchOutlined,
  GlobalOutlined,
  NodeIndexOutlined,
} from '@ant-design/icons';

/**
 * 关联跳转的落地状态。仅当目标页面/接口真实存在时才标记为可跳转；
 * 其余一律显式“未实现”并禁用按钮，不产生无效跳转。
 */
export const CONTEXT_LINK_STATUS = {
  process: {
    implemented: false,
    reason:
      '未实现：控制台没有进程详情页面，后端也未提供 /api/v1/processes 接口（routes.rs 仅注册 events、risk-events、detection/rules、pipeline、health、system）。',
  },
  network: {
    implemented: false,
    reason:
      '未实现：控制台没有网络连接详情页面，后端也未提供 /api/v1/network 接口，无法按目标 IP 定位连接明细。',
  },
  dns: {
    implemented: false,
    reason:
      '未实现：控制台没有 DNS 查询详情页面，后端也未提供 DNS 查询明细接口，无法按域名定位查询记录。',
  },
} as const;

const rowStyle: CSSProperties = {
  border: '1px solid #303030',
  borderRadius: 6,
  padding: '10px 12px',
  background: '#1a1a1a',
};

function IdentifierList({ values, emptyLabel }: { values: string[]; emptyLabel: string }) {
  if (values.length === 0) {
    return <Typography.Text type="secondary">{emptyLabel}</Typography.Text>;
  }
  return (
    <Space wrap size={6}>
      {values.map((value) => (
        <Typography.Text key={value} code copyable>
          {value}
        </Typography.Text>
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
}

/**
 * 四类关联跳转面板：进程 / 网络连接 / DNS 查询 / 原始事件。
 * 前三类的页面与接口均未交付，按钮禁用并注明原因；原始事件调用既有事件接口打开详情。
 */
export default function ContextLinks({
  processInstanceId,
  sourceIps,
  targetIps,
  domains,
  sourceEventIds,
  onOpenSourceEvent,
  sourceEventBlockedReason = null,
}: ContextLinksProps) {
  const processTargets = processInstanceId ? [processInstanceId] : [];
  const networkTargets = [...sourceIps, ...targetIps];
  const sourceEventReady = sourceEventIds.length > 0 && Boolean(onOpenSourceEvent);

  return (
    <Space direction="vertical" size={10} style={{ width: '100%' }}>
      <Typography.Text strong>关联跳转</Typography.Text>
      <Alert
        type="warning"
        showIcon
        message="进程 / 网络连接 / DNS 三类关联跳转未实现"
        description="对应页面与后端接口均未交付，按钮已禁用；界面只展示接口返回的关联标识，供人工在已交付的页面核查。"
      />

      <div style={rowStyle} data-testid="context-link-process">
        <Space direction="vertical" size={6} style={{ width: '100%' }}>
          <Space wrap size={6}>
            <NodeIndexOutlined />
            <Typography.Text strong>进程详情</Typography.Text>
            <Tag>未实现</Tag>
            <Typography.Text type="secondary">按 process_instance_id</Typography.Text>
          </Space>
          <IdentifierList values={processTargets} emptyLabel="接口未返回 process_instance_id" />
          <Space wrap size={8}>
            <Tooltip title={CONTEXT_LINK_STATUS.process.reason}>
              <Button size="small" icon={<DisconnectOutlined />} disabled>
                打开进程详情（未实现）
              </Button>
            </Tooltip>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {CONTEXT_LINK_STATUS.process.reason}
            </Typography.Text>
          </Space>
        </Space>
      </div>

      <div style={rowStyle} data-testid="context-link-network">
        <Space direction="vertical" size={6} style={{ width: '100%' }}>
          <Space wrap size={6}>
            <GlobalOutlined />
            <Typography.Text strong>网络连接详情</Typography.Text>
            <Tag>未实现</Tag>
            <Typography.Text type="secondary">按证据中的源 / 目标 IP</Typography.Text>
          </Space>
          <IdentifierList values={networkTargets} emptyLabel="证据未提供 IP 字段" />
          <Space wrap size={8}>
            <Tooltip title={CONTEXT_LINK_STATUS.network.reason}>
              <Button size="small" icon={<DisconnectOutlined />} disabled>
                打开网络连接详情（未实现）
              </Button>
            </Tooltip>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {CONTEXT_LINK_STATUS.network.reason}
            </Typography.Text>
          </Space>
        </Space>
      </div>

      <div style={rowStyle} data-testid="context-link-dns">
        <Space direction="vertical" size={6} style={{ width: '100%' }}>
          <Space wrap size={6}>
            <FileSearchOutlined />
            <Typography.Text strong>DNS 查询详情</Typography.Text>
            <Tag>未实现</Tag>
            <Typography.Text type="secondary">按证据中的域名 / 查询名</Typography.Text>
          </Space>
          <IdentifierList values={domains} emptyLabel="证据未提供域名 / 查询名字段" />
          <Space wrap size={8}>
            <Tooltip title={CONTEXT_LINK_STATUS.dns.reason}>
              <Button size="small" icon={<DisconnectOutlined />} disabled>
                打开 DNS 查询详情（未实现）
              </Button>
            </Tooltip>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {CONTEXT_LINK_STATUS.dns.reason}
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
