import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { Btn } from '../shell/ui';
import { useBackendStatusQuery, useHealthQuery, useServiceDiagnosticsQuery } from '../../services/queries';
import { queryKeys } from '../../services/queryKeys';
import { MANUAL_RESTART_HINT, restartBackendService } from '../../services/serviceDiagnostics';
import { ApiError } from '../../services/http';
import { useRuntimeStore } from '../../store/runtimeStore';

type CheckStatus = 'ok' | 'warn' | 'unknown';

interface HealthCheckItem {
  id: string;
  label: string;
  status: CheckStatus;
  detail: string;
}

const STATUS_META: Record<CheckStatus, { mark: string; label: string; color: string }> = {
  ok: { mark: '✓', label: '正常', color: '#c1fa71' },
  warn: { mark: '!', label: '警告', color: '#ffb86b' },
  unknown: { mark: '?', label: '未知', color: '#939aa4' },
};

function errorText(error: unknown): string {
  if (error instanceof ApiError) {
    const base = error.message || `HTTP ${error.status}`;
    return error.requestId ? `${base}（请求 ID：${error.requestId}）` : base;
  }
  if (error instanceof Error && error.message) return error.message;
  return '未知错误';
}

/**
 * 服务健康自检：服务运行 / 8787 端口 / 数据库 / ETW 采集降级 / 360·火绒冲突，附一键重启。
 * 供「服务与诊断」弹层与 BackendStatusAlert 复用；非 Tauri 或 IPC 失败时优雅降级。
 */
export default function ServiceHealthChecks() {
  const queryClient = useQueryClient();
  const online = useRuntimeStore((state) => state.online);
  const health = useHealthQuery(60_000);
  const backendQuery = useBackendStatusQuery(true);
  const diagQuery = useServiceDiagnosticsQuery(true);
  const [restarting, setRestarting] = useState(false);
  const [feedback, setFeedback] = useState<{ tone: 'ok' | 'warn' | 'error'; text: string } | null>(null);

  const backend = backendQuery.data;
  const diag = diagQuery.data;

  // 1. 服务运行
  let serviceCheck: Pick<HealthCheckItem, 'status' | 'detail'>;
  if (backend?.available) {
    const status = backend.status;
    if (status.state === 'running') {
      if (diag?.available && diag.data.service_state !== 'running') {
        serviceCheck = {
          status: 'warn',
          detail: `后端 API 可达，但 Windows 服务状态为 ${diag.data.service_state}`,
        };
      } else {
        serviceCheck = { status: 'ok', detail: `AegirnService 运行中（${status.message}）` };
      }
    } else if (status.state === 'unauthorized') {
      serviceCheck = { status: 'warn', detail: `令牌未授权：${status.message}` };
    } else {
      serviceCheck = { status: 'warn', detail: `服务离线：${status.message}` };
    }
  } else if (backend && !backend.available) {
    // 具体原因由 BackendStatusAlert 展示；此处避免重复同一句文案，只区分页面探测结果。
    if (online === true) {
      serviceCheck = { status: 'ok', detail: '页面健康探测可达；桌面端进程状态不可读（非桌面端运行或诊断接口不可用）' };
    } else if (online === false) {
      serviceCheck = { status: 'warn', detail: '页面健康探测不可达；桌面端进程状态不可读（非桌面端运行或诊断接口不可用）' };
    } else {
      serviceCheck = { status: 'unknown', detail: '桌面端进程状态不可读（非桌面端运行或诊断接口不可用）' };
    }
  } else {
    serviceCheck = { status: 'unknown', detail: '正在读取服务状态…' };
  }

  // 2. 127.0.0.1:8787 端口
  let portCheck: Pick<HealthCheckItem, 'status' | 'detail'>;
  if (diag?.available && diag.data.port_open) {
    portCheck = { status: 'ok', detail: '127.0.0.1:8787 端口可连接（服务诊断确认端口开放）' };
  } else if (backend?.available && backend.status.state === 'running') {
    portCheck = { status: 'ok', detail: `127.0.0.1:8787 可连接（桌面端探测：${backend.status.message}）` };
  } else if (health.data) {
    portCheck = { status: 'ok', detail: '127.0.0.1:8787 可连接（健康检查成功）' };
  } else if (diag?.available && !diag.data.port_open) {
    portCheck = { status: 'warn', detail: '无法连接 127.0.0.1:8787（服务诊断显示端口未开放）' };
  } else if (health.error) {
    portCheck = { status: 'warn', detail: `无法连接 127.0.0.1:8787（健康检查失败：${errorText(health.error)}）` };
  } else if (backend?.available) {
    portCheck = { status: 'warn', detail: `无法连接 127.0.0.1:8787（服务状态：${backend.status.state}）` };
  } else if (health.isPending || backendQuery.isPending || diagQuery.isPending) {
    portCheck = { status: 'unknown', detail: '正在探测 127.0.0.1:8787…' };
  } else {
    portCheck = { status: 'unknown', detail: '尚未探测 127.0.0.1:8787' };
  }

  // 3. 数据库
  let databaseCheck: Pick<HealthCheckItem, 'status' | 'detail'>;
  if (health.data) {
    databaseCheck = health.data.database_ok
      ? { status: 'ok', detail: '数据库连接正常（database_ok=true）' }
      : { status: 'warn', detail: '数据库不可用（health.database_ok=false）' };
  } else if (health.error) {
    databaseCheck = { status: 'unknown', detail: '未知：健康检查不可用' };
  } else {
    databaseCheck = { status: 'unknown', detail: '等待健康检查结果…' };
  }

  // 4. ETW 采集降级
  let etwCheck: Pick<HealthCheckItem, 'status' | 'detail'>;
  if (health.data) {
    const modules = Array.isArray(health.data.modules) ? health.data.modules : [];
    const collectors = modules.filter(
      (module) => typeof module?.name === 'string' && module.name.startsWith('collector-'),
    );
    if (collectors.length === 0) {
      etwCheck = { status: 'unknown', detail: '无采集器（collector-*）模块信息' };
    } else {
      const degraded = collectors.filter((module) => module.status !== 'healthy');
      if (degraded.length > 0) {
        etwCheck = {
          status: 'warn',
          detail: `采集降级：${degraded.map((module) => `${module.name}=${module.status}`).join('、')}`,
        };
      } else {
        etwCheck = { status: 'ok', detail: `${collectors.length} 个采集器模块全部正常（healthy）` };
      }
    }
  } else if (health.error) {
    etwCheck = { status: 'unknown', detail: '未知：健康检查不可用' };
  } else {
    etwCheck = { status: 'unknown', detail: '等待健康检查结果…' };
  }

  // 5. 360 / 火绒冲突
  let conflictCheck: Pick<HealthCheckItem, 'status' | 'detail'>;
  if (diag?.available) {
    if (diag.data.conflicts.length === 0) {
      conflictCheck = { status: 'ok', detail: '未发现 360/火绒进程冲突' };
    } else {
      const list = diag.data.conflicts
        .map((conflict) => `${conflict.label}（${conflict.processes.join('、') || '进程名不可用'}）`)
        .join('；');
      conflictCheck = {
        status: 'warn',
        detail: `发现冲突：${list}。可能抢占 ETW/驱动资源，建议将 AEGIRN 加入信任/白名单或排查采集降级。`,
      };
    }
  } else if (diag && !diag.available) {
    conflictCheck = { status: 'unknown', detail: '仅桌面端检测（非桌面端运行或诊断接口不可用）' };
  } else {
    conflictCheck = { status: 'unknown', detail: '正在检测 360/火绒进程冲突…' };
  }

  const checks: HealthCheckItem[] = [
    { id: 'service', label: '服务运行', ...serviceCheck },
    { id: 'port', label: '8787 端口', ...portCheck },
    { id: 'database', label: '数据库', ...databaseCheck },
    { id: 'etw', label: 'ETW 采集', ...etwCheck },
    { id: 'conflicts', label: '360/火绒冲突', ...conflictCheck },
  ];

  async function restart() {
    if (restarting) return;
    setRestarting(true);
    setFeedback(null);
    try {
      const result = await restartBackendService();
      if (result.ok) {
        setFeedback({ tone: 'ok', text: '服务已重启' });
        void Promise.all([
          queryClient.invalidateQueries({ queryKey: queryKeys.health() }),
          queryClient.invalidateQueries({ queryKey: queryKeys.diagnostics.all() }),
        ]);
      } else if (result.needs_admin) {
        const extra = result.message && !result.message.includes('net stop') ? `${result.message} ` : '';
        setFeedback({ tone: 'warn', text: `需要管理员权限重启服务。${extra}${MANUAL_RESTART_HINT}` });
      } else {
        setFeedback({ tone: 'error', text: `重启服务失败：${result.message || '未知错误'}` });
      }
    } catch {
      setFeedback({ tone: 'warn', text: `重启服务调用异常，${MANUAL_RESTART_HINT}` });
    } finally {
      setRestarting(false);
    }
  }

  return (
    <section className="service-checks" data-testid="service-health-checks" aria-label="服务健康自检">
      <h3 style={{ margin: '0 0 6px' }}>服务健康自检</h3>
      <ul style={{ listStyle: 'none', padding: 0, margin: '0 0 10px' }}>
        {checks.map((check) => {
          const meta = STATUS_META[check.status];
          return (
            <li
              key={check.id}
              data-testid={`health-check-${check.id}`}
              data-status={check.status}
              style={{ display: 'flex', gap: 8, alignItems: 'flex-start', padding: '4px 0' }}
            >
              <span aria-hidden="true" style={{ color: meta.color, fontWeight: 700, width: 14, flexShrink: 0 }}>
                {meta.mark}
              </span>
              <div style={{ minWidth: 0 }}>
                <strong>{check.label}</strong>
                <span style={{ marginLeft: 8, color: meta.color }}>{meta.label}</span>
                <p style={{ margin: '2px 0 0', fontSize: 12, overflowWrap: 'anywhere' }}>{check.detail}</p>
              </div>
            </li>
          );
        })}
      </ul>
      <div className="actions" style={{ marginTop: 0, alignItems: 'center' }}>
        <Btn variant="lime" icon="pulse" onClick={() => void restart()} disabled={restarting}>
          {restarting ? '正在重启服务…' : '重启服务'}
        </Btn>
      </div>
      {feedback && (
        <p
          role={feedback.tone === 'ok' ? 'status' : 'alert'}
          data-testid="restart-feedback"
          data-tone={feedback.tone}
          style={{
            margin: '8px 0 0',
            fontSize: 12,
            color: feedback.tone === 'ok' ? '#c1fa71' : feedback.tone === 'warn' ? '#ffb86b' : '#ff8a80',
            overflowWrap: 'anywhere',
          }}
        >
          {feedback.text}
        </p>
      )}
    </section>
  );
}
