import { Alert, Button, Descriptions, Space, Tag, Typography } from 'antd';
import { DisconnectOutlined, ReloadOutlined } from '@ant-design/icons';
import { useBackendStatusQuery } from '../../services/queries';
import type { BackendState } from '../../services/backendStatus';
import { useRuntimeStore } from '../../store/runtimeStore';

const STATE_META: Record<BackendState, { label: string; color: string }> = {
  running: { label: '运行中', color: 'green' },
  unauthorized: { label: '令牌未授权', color: 'orange' },
  offline: { label: '离线', color: 'red' },
};

/**
 * 本机服务离线时的桌面端诊断面板。
 * 仅在运行时标记 offline 时挂载；非 Tauri 环境展示降级说明而不是报错。
 */
export default function BackendStatusAlert() {
  const online = useRuntimeStore((state) => state.online);
  const offline = online === false;
  const query = useBackendStatusQuery(offline);
  if (!offline) return null;

  const retry = (
    <Button size="small" icon={<ReloadOutlined />} loading={query.isFetching} onClick={() => void query.refetch()}>
      重新诊断
    </Button>
  );

  if (query.isPending) {
    return (
      <Alert
        type="warning"
        showIcon
        icon={<DisconnectOutlined />}
        message="本机服务离线"
        description="正在读取桌面端进程状态…"
        action={retry}
        style={{ marginBottom: 16 }}
        data-testid="backend-status-alert"
      />
    );
  }

  const diagnostics = query.data;
  if (!diagnostics || !diagnostics.available) {
    return (
      <Alert
        type="warning"
        showIcon
        icon={<DisconnectOutlined />}
        message="本机服务离线"
        description={
          <Space direction="vertical" size={4}>
            <Typography.Text>
              {diagnostics?.reason ?? '桌面端诊断不可用。'}
            </Typography.Text>
            <Typography.Text type="secondary">
              请确认 Windows 服务 AegirnService 已启动（管理员执行 net start AegirnService），并检查 API 令牌配置。
            </Typography.Text>
          </Space>
        }
        action={retry}
        style={{ marginBottom: 16 }}
        data-testid="backend-status-alert"
      />
    );
  }

  const status = diagnostics.status;
  const meta = STATE_META[status.state];
  return (
    <Alert
      type={status.state === 'running' ? 'info' : 'warning'}
      showIcon
      icon={<DisconnectOutlined />}
      message={
        <Space size={8} wrap>
          <span>本机服务诊断</span>
          <Tag color={meta.color}>{meta.label}</Tag>
          <Typography.Text type="secondary">{status.message}</Typography.Text>
        </Space>
      }
      description={
        <Descriptions size="small" column={1} bordered data-testid="backend-status-detail">
          <Descriptions.Item label="state">
            <Typography.Text code>{status.state}</Typography.Text>
          </Descriptions.Item>
          <Descriptions.Item label="端口">
            <Typography.Text code>127.0.0.1:{status.port}</Typography.Text>
          </Descriptions.Item>
          <Descriptions.Item label="last_error">
            {status.last_error ?? <Typography.Text type="secondary">无</Typography.Text>}
          </Descriptions.Item>
          <Descriptions.Item label="exit_code">
            {status.exit_code === null ? (
              <Typography.Text type="secondary">未知（桌面端不托管服务进程）</Typography.Text>
            ) : (
              <Typography.Text code>{status.exit_code}</Typography.Text>
            )}
          </Descriptions.Item>
        </Descriptions>
      }
      action={retry}
      style={{ marginBottom: 16 }}
      data-testid="backend-status-alert"
    />
  );
}
