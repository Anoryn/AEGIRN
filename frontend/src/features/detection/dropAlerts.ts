/**
 * 文件落地类告警（采集器落盘查杀）的前端识别与展示。
 *
 * 后端契约（backend/crates/collector-core/src/file_pipeline_sink.rs）：
 * - detect.suspicious_file_drop：Medium，reason = "发现可疑文件落地：<完整路径>"；
 * - detect.malicious_file_drop：Critical，reason = "拦截恶意文件！<完整路径>（SHA-256: <64位摘要>）"。
 * 列表摘要（RiskEventSummary）不含 evidence，因此文件名与摘要前缀从 reason 解析；
 * 解析失败时回退展示原始 reason，绝不猜测或伪造。
 *
 * 展示原则（Less is More）：正文只保留「标签 + 文件名」，完整路径与 SHA-256
 * 放入 Tooltip，避免长路径撑爆列表行。
 */

import { message } from 'antd';
import { ApiError } from '../../services/http';
import type { RiskEventSummary } from '../../types/api';

export const SUSPICIOUS_FILE_DROP_RULE = 'detect.suspicious_file_drop';
export const MALICIOUS_FILE_DROP_RULE = 'detect.malicious_file_drop';

export type FileDropKind = 'suspicious' | 'malicious';

/** 命中文件落地检测时返回类别；其它规则返回 null（走通用渲染）。 */
export function fileDropKind(ruleId: string): FileDropKind | null {
  if (ruleId === SUSPICIOUS_FILE_DROP_RULE) return 'suspicious';
  if (ruleId === MALICIOUS_FILE_DROP_RULE) return 'malicious';
  return null;
}

/** 从 reason 提取落地文件的完整路径。找不到 "：" / "！" 标签分隔符时视为解析失败。 */
export function filePathFromReason(reason: string): string | null {
  // 后端两类 reason 的标签分隔符不同：可疑落地为 "……："，恶意落地为 "……！"。
  let separator = -1;
  for (const mark of ['：', '！']) {
    const index = reason.indexOf(mark);
    if (index >= 0 && (separator < 0 || index < separator)) separator = index;
  }
  if (separator < 0) return null;
  // 恶意落地 reason 的路径段以全角括号（SHA-256 段）结尾，截断之。
  const candidate = reason.slice(separator + 1).split('（')[0].trim();
  return candidate.length > 0 ? candidate : null;
}

/** 从 reason 提取落地文件名（路径最后一段）。 */
export function fileNameFromReason(reason: string): string | null {
  const path = filePathFromReason(reason);
  if (!path) return null;
  const segments = path.split(/[\\/]/);
  const name = segments[segments.length - 1];
  return name.length > 0 ? name : null;
}

/** 从 reason 提取 SHA-256 摘要前缀（前 12 位）。 */
export function hashPrefixFromReason(reason: string): string | null {
  const match = reason.match(/[0-9a-f]{64}/i);
  return match ? `${match[0].slice(0, 12)}…` : null;
}

export interface FileDropDisplay {
  kind: FileDropKind;
  /** Tag 颜色：可疑落地为橙黄，恶意落地为深红。 */
  tagColor: string;
  /** 标签文案，即 Badge 上的短词。 */
  tagLabel: string;
  /** 短句正文：只保留文件名，完整事实放 Tooltip。 */
  text: string;
  /** 悬浮展示完整事实：完整路径（恶意另附 SHA-256 前缀）。 */
  tooltip: string;
}

/** 文件落地告警的专属展示元数据；解析失败时回退到"未知文件"措辞。 */
export function fileDropDisplay(reason: string, kind: FileDropKind): FileDropDisplay {
  const path = filePathFromReason(reason);
  const name = (path ? path.split(/[\\/]/).pop() : '') || '未知文件';
  if (kind === 'suspicious') {
    return {
      kind,
      tagColor: 'gold',
      tagLabel: '可疑落地',
      text: name,
      tooltip: path ?? reason,
    };
  }
  const hash = hashPrefixFromReason(reason);
  return {
    kind,
    tagColor: '#8b0000',
    tagLabel: '恶意落地',
    text: name,
    tooltip: hash ? `${path ?? reason} · SHA-256 ${hash}` : (path ?? reason),
  };
}

/** 从告警 reason 解析文件路径并调用真实隔离 API；失败必须明确提示，绝不假装成功。 */
export async function requestFileDropQuarantine(
  event: RiskEventSummary,
  quarantine: (input: { path: string; ruleId?: string | null }) => Promise<unknown>,
  onSuccess?: () => void,
): Promise<void> {
  const path = filePathFromReason(event.reason);
  const name = fileNameFromReason(event.reason) ?? event.reason;
  if (!path) {
    void message.error(`无法从告警中解析文件路径，未执行隔离：${name}`);
    return;
  }
  try {
    await quarantine({ path, ruleId: event.rule_id });
    void message.success(`已移至隔离区：${name}`);
    onSuccess?.();
  } catch (cause) {
    const detail = cause instanceof ApiError ? cause.message : '本地服务不可用';
    void message.error(`隔离失败：${name} · ${detail}`);
  }
}
