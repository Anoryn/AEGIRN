import dayjs from 'dayjs';
import type { RuntimeStatus } from '../types/api';

/** 严重程度显示口径。数值来自 aegirn_event_model::Severity，前端不做重排。 */
const SEVERITY_LABELS: Record<number, { label: string; color: string }> = {
  0: { label: '信息', color: 'default' },
  1: { label: '低', color: 'blue' },
  2: { label: '中', color: 'gold' },
  3: { label: '高', color: 'orange' },
  4: { label: '严重', color: 'red' },
};

export function severityMeta(severity: number): { label: string; color: string } {
  return SEVERITY_LABELS[severity] ?? { label: `未知(${severity})`, color: 'default' };
}

const STATUS_LABELS: Record<RuntimeStatus, { label: string; color: string }> = {
  healthy: { label: '正常', color: 'green' },
  degraded: { label: '降级', color: 'gold' },
  failed: { label: '故障', color: 'red' },
  recovering: { label: '恢复中', color: 'blue' },
  stopping: { label: '停止中', color: 'default' },
};

export function statusMeta(status: RuntimeStatus | null | undefined) {
  if (!status) return { label: '暂无样本', color: 'default' };
  return STATUS_LABELS[status] ?? { label: status, color: 'default' };
}

/** 统一使用本地时区展示时间，精确到秒；无效值明确标注。 */
export function formatTime(value: string | null | undefined): string {
  if (!value) return '—';
  const parsed = dayjs(value);
  return parsed.isValid() ? parsed.format('YYYY-MM-DD HH:mm:ss') : '时间无效';
}

export function formatClock(value: string | null | undefined): string {
  if (!value) return '—';
  const parsed = dayjs(value);
  return parsed.isValid() ? parsed.format('HH:mm:ss') : '时间无效';
}

export function formatCount(value: number | null | undefined): string {
  return value == null ? '暂无样本' : String(value);
}

export function formatRate(value: number | null | undefined): string {
  return value == null ? '暂无样本' : value.toFixed(1);
}

export function formatPercent(value: number | null | undefined, digits = 1): string {
  return value == null ? '暂无样本' : `${value.toFixed(digits)}%`;
}

/**
 * 字节数的人类可读格式化（1024 进制，最多 2 位小数并去掉多余的 0）。
 *
 * 与后端 `collector-core::size_format::format_bytes` 保持同一语义：
 * < 1024 显示 B，依次换算 KB/MB/GB/TB；`52428800 -> "50 MB"`、
 * `52432840 -> "50 MB"`（第三位四舍五入）、`1536 -> "1.5 KB"`。
 * 展示层禁止直接拼接原始字节数。
 */
export function formatBytes(value: number | null | undefined): string {
  if (value == null) return '暂无样本';
  if (!Number.isFinite(value) || value < 0) return '暂无样本';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'] as const;
  let scaled = value;
  let unit = 0;
  while (scaled >= 1024 && unit < units.length - 1) {
    scaled /= 1024;
    unit += 1;
  }
  if (unit === 0) return `${Math.trunc(scaled)} B`;
  const text = scaled.toFixed(2).replace(/\.?0+$/, '');
  return `${text} ${units[unit]}`;
}

export function formatMicros(value: number | null | undefined): string {
  if (value == null) return '暂无样本';
  if (value < 1000) return `${value} µs`;
  return `${(value / 1000).toFixed(2)} ms`;
}

export function shortId(value: string | null | undefined): string {
  return value ? value.slice(0, 8) : '—';
}

/**
 * DNS 查询状态四态语义（与 aegirn_event_model::DnsPayload.query_status 一致）。
 * 严格区分：timeout 不是 NXDOMAIN；no_records 不是解析成功；未知值原样展示。
 */
const DNS_STATUS_META: Record<string, { label: string; color: string; hint: string }> = {
  success: { label: '解析成功', color: 'green', hint: '已采集到应答地址' },
  no_records: { label: '无记录', color: 'blue', hint: '查询成功但无应答记录，不等于失败' },
  failure: { label: '查询失败', color: 'red', hint: '解析过程报错' },
  timeout: { label: '查询超时', color: 'orange', hint: '超时，不代表域名不存在' },
};

export function dnsStatusMeta(status: string | null | undefined): {
  label: string;
  color: string;
  hint: string;
} {
  if (!status) return { label: '未采集状态', color: 'default', hint: '载荷未提供查询状态' };
  return DNS_STATUS_META[status] ?? { label: status, color: 'default', hint: '未知状态，原样展示' };
}

/** 进程运行状态：仅依据真实 status 字段，不以 PID 或缓存推断。 */
export function processStatusMeta(status: string | null | undefined): {
  label: string;
  color: string;
} {
  if (status === 'running') return { label: '运行中', color: 'green' };
  if (status === 'exited') return { label: '已退出', color: 'default' };
  return { label: '未知', color: 'default' };
}

/**
 * 后端错误码到可读说明的映射；判断依据只使用 `code`，不使用英文 message 文本。
 * 未登记的码原样展示，避免掩盖问题。
 */
const ERROR_HINTS: Record<string, string> = {
  E_UNAUTHORIZED: '接口令牌无效或缺失',
  E_FORBIDDEN: '当前角色缺少该接口权限',
  E_INVALID_INPUT: '查询参数不合法',
  E_EVENT_NOT_FOUND: '事件不存在或已被清理',
  E_DATABASE: '事件数据库不可用',
  E_QUERY_BUSY: '查询并发已满，请稍后重试',
  E_QUERY_TIMEOUT: '查询超时，请缩小时间范围',
  E_MONITOR_UNAVAILABLE: '监控快照不可用，后台采样可能未启动',
  E_REQUEST_TIMEOUT: '请求处理超时，请稍后重试',
  E_INTERNAL: '服务内部错误，请联系管理员并提供关联编号',
  E_HTTP: '服务返回了非预期响应',
};

export function describeError(
  status: number | undefined,
  code: string,
  message: string,
  requestId?: string,
): string {
  const hint = ERROR_HINTS[code];
  const layout = status ? `HTTP ${status}` : '请求失败';
  const detail = hint ? `${code}（${hint}）` : code;
  const correlation = requestId ? ` · 关联编号 ${requestId}` : '';
  return `${detail} · ${layout} · ${message}${correlation}`;
}
