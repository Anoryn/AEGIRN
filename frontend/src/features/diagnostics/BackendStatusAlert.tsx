import type { ReactNode } from 'react';
import { Tag } from 'antd';
import { useQueryClient } from '@tanstack/react-query';
import { useBackendStatusQuery } from '../../services/queries';
import type { BackendState } from '../../services/backendStatus';
import { useRuntimeStore } from '../../store/runtimeStore';
import { AegirnModal, Btn, kv } from '../shell/ui';
import ServiceHealthChecks from './ServiceHealthChecks';

const STATE_META: Record<BackendState, { label: string; color: string }> = {
  running: { label: '运行中', color: 'green' },
  unauthorized: { label: '令牌未授权', color: 'orange' },
  offline: { label: '离线', color: 'red' },
};

/**
 * 本机服务离线时的紧凑弹出式诊断窗口。
 * 仅在运行时标记 offline 时挂载；非 Tauri 环境展示降级说明而不是报错。
 *
 * 与页面状态同源：诊断用的是桌面端原生 HTTP 探测（不走 WebView fetch），
 * 因此当探测为 running 而页面请求失败时，说明服务本身可达，问题出在
 * WebView 请求层（CSP/CORS）——此时明确指出矛盾，并触发全局查询重试。
 */
export default function BackendStatusPopup({ onClose }: { onClose: () => void }) {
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

  let body: ReactNode;
  if (query.isPending) {
    body = <p className="diagnostics-note">正在读取桌面端进程状态…</p>;
  } else if (!diagnostics || !diagnostics.available) {
    body = (
      <>
        <p className="diagnostics-note">{diagnostics?.reason ?? '桌面端诊断不可用。'}</p>
        <p className="diagnostics-hint">
          请确认 Windows 服务 AegirnService 已启动（管理员执行 net start AegirnService），并检查 API 令牌配置。
        </p>
        <ServiceHealthChecks />
      </>
    );
  } else {
    const status = diagnostics.status;
    const meta = STATE_META[status.state];
    body = (
      <>
        <div className="diagnostics-status">
          <Tag color={meta.color}>{meta.label}</Tag>
          <span className="diagnostics-message">{status.message}</span>
        </div>
        {nativeProbeRunning && (
          <p className="diagnostics-mismatch">
            <strong>服务可达，但页面请求失败：</strong>
            原生探测（含令牌校验）正常，问题在 WebView 请求层（CSP/CORS），已触发页面查询重试；
            若持续失败，请检查 tauri.conf.json 的 connect-src 与后端 CORS 白名单是否覆盖当前页面 origin。
          </p>
        )}
        <div className="diagnostics-kv">
          {kv('state', <span className="mono">{status.state}</span>)}
          {kv('端口', <span className="mono">127.0.0.1:{status.port}</span>)}
          {kv('last_error', status.last_error ?? <span className="mut">无</span>)}
          {kv('exit_code', status.exit_code === null
            ? <span className="mut">未知（桌面端不托管服务进程）</span>
            : <span className="mono">{status.exit_code}</span>)}
        </div>
        <ServiceHealthChecks />
      </>
    );
  }

  return (
    <AegirnModal title="本机服务诊断" onClose={onClose} className="diagnostics-modal">
      <div className="diagnostics-body">
        {body}
        <div className="actions diagnostics-actions">
          <Btn variant="slim" icon="undo" onClick={retryAll} disabled={query.isFetching}>
            {query.isFetching ? '诊断中…' : '重新诊断'}
          </Btn>
          <Btn variant="lime" icon="check" onClick={onClose}>关闭</Btn>
        </div>
      </div>
    </AegirnModal>
  );
}
