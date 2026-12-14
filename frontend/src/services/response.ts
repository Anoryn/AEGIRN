import { apiPost } from './http';

/**
 * 响应处置接口（Windows 防火墙进程网络阻断）。
 *
 * 后端：POST /api/v1/response/block、POST /api/v1/response/unblock
 * 需要令牌具备 ModifyNetworkAccess 权限（高风险写能力，后端强制校验）。
 */

export interface ResponseActionResult {
  ok: boolean;
  rule_name: string;
}

/** 后端缺省规则名前缀：`AEGIRN block <文件名>`（见 app-api/src/firewall.rs）。 */
export const RULE_NAME_PREFIX = 'AEGIRN block';

/** 与后端 default_rule_name 逻辑一致的本地派生，用于按钮状态判断。 */
export function defaultRuleName(processPath: string): string {
  const fileName = processPath.split(/[\\/]/).pop() || 'process';
  return `${RULE_NAME_PREFIX} ${fileName}`;
}

/** 阻断指定进程的出站网络访问（Windows 防火墙 OUT Block 规则）。 */
export function blockProcessNetwork(
  processPath: string,
  ruleName?: string,
): Promise<ResponseActionResult> {
  return apiPost<ResponseActionResult>('/api/v1/response/block', {
    process_path: processPath,
    rule_name: ruleName ?? null,
  });
}

/** 按规则名解除进程网络阻断。 */
export function unblockProcessNetwork(ruleName: string): Promise<ResponseActionResult> {
  return apiPost<ResponseActionResult>('/api/v1/response/unblock', {
    rule_name: ruleName,
  });
}

/** 进程终止结果。 */
export interface TerminateResult {
  ok: boolean;
  pid: number;
}

/**
 * 按 PID 强制终止进程（高风险能力，需 KillProcess 权限）。
 * 后端拒绝 PID<=4 / AEGIRN 自身 / System32 核心系统进程。
 */
export function terminateProcess(pid: number): Promise<TerminateResult> {
  return apiPost<TerminateResult>('/api/v1/response/terminate', { pid });
}
