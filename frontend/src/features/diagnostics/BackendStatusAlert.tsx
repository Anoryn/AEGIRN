import { Alert, Button, Descriptions, Space, Tag, Typography } from 'antd';
import { DisconnectOutlined, ReloadOutlined } from '@ant-design/icons';
import { useQueryClient } from '@tanstack/react-query';
import { useBackendStatusQuery } from '../../services/queries';
import type { BackendState } from '../../services/backendStatus';
import { useRuntimeStore } from '../../store/runtimeStore';
import ServiceHealthChecks from './ServiceHealthChecks';

const STATE_META: Record<BackendState, { label: string; color: string }> = {
  running: { label: '运行中', color: 'green' },
  unauthorized: { label: '令牌未授权', color: 'orange' },
  offline: { label: '离线', color: 'red' },
};

/**
 * 本机服务离线时的桌面端诊断面板。
 * 仅在运行时标记 offline 时挂载；非 Tauri 环境展示降级说明而不是报错。
 *
 * 与页面状态同源：诊断用的是桌面端原生 HTTP 探测（不走 WebView fetch），
 * 因此当探测为 running 而页面请求失败时，说明服务本身可达，问题出在
 * WebView 请求层（CSP/CORS）——此时明确指出矛盾，并触发全局查询重试。
 */
export default function BackendStatusAlert() {
  const online = useRuntimeStore((state) => state.online);
  const queryClient = useQueryClient();
  const offline = online === false;
  const query = useBackendStatusQuery(offline);
  if (!offline) return null;

  const diagnostics = query.data;
  const nativeProbeRunning = diagnostics?.available === true && diagnostics.status.state === 'running';

  function retryAll() {
    void query.refetch();
    // 服务可达（原生探测成功）但页面请求失败：失效全部查询立即重试，
    // 若请求层仍失败，页面会显示具体错误原因而不是停留在外观上的"离线"。
    if (nativeProbeRunning) {
      void queryClient.invalidateQueries();
    }
  }

  const retry = (
    <Button size="small" icon={<ReloadOutlined />} loading={query.isFetching} onClick={retryAll}>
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

  if (!diagnostics || !diagnostics.available) {
    return (
      <Alert
        type="warning"
        showIcon
        icon={<DisconnectOutlined />}
        message="本机服务离线"
        description={
          <Space direction="vertical" size={8} style={{ width: '100%' }}>
            <Typography.Text>
              {diagnostics?.reason ?? '桌面端诊断不可用。'}
            </Typography.Text>
            <Typography.Text type="secondary">
              请确认 Windows 服务 AegirnService 已启动（管理员执行 net start AegirnService），并检查 API 令牌配置。
            </Typography.Text>
            <ServiceHealthChecks />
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
  // 页面请求失败但原生探测可达：矛盾状态必须显式解释，不得继续说"服务未启动"。
  const mismatch = nativeProbeRunning ? (
    <Alert
      type="info"
      showIcon
      message="服务可达，但页面请求失败"
      description="原生探测显示本机服务正常响应（含令牌校验）。页面数据读取失败属于 WebView 请求层问题（CSP/CORS 配置），已触发页面查询重试；若持续失败，请检查 tauri.conf.json 的 connect-src 与后端 CORS 白名单是否覆盖当前页面 origin。"
      style={{ marginBottom: 8 }}
      data-testid="backend-probe-mismatch"
    />
  ) : null;

  return (
    <div>
      {mismatch}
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
          <Space direction="vertical" size={8} style={{ width: '100%' }}>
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
            <ServiceHealthChecks />
          </Space>
        }
        action={retry}
        style={{ marginBottom: 16 }}
        data-testid="backend-status-alert"
      />
    </div>
  );
}
