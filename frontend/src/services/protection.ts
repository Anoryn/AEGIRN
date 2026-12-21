import type { ProtectionPolicy } from '../types/api';
import { apiGet, apiPut } from './http';

export const PROTECTION_POLICY_PATH = '/api/v1/protection/policy';

const POLICY_FIELDS = [
  'paused',
  'behavior_correlation',
  'malicious_file_drop',
  'persistence_monitoring',
  'large_file_monitoring',
] as const;

/**
 * 防御式解码：响应必须是对象且 5 个开关字段均为布尔值。
 * 字段缺失或类型不符时直接拒绝，避免把「读到一半的响应」当作已开启展示。
 */
export function decodeProtectionPolicy(value: unknown): ProtectionPolicy {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('防护策略响应格式无法识别');
  }
  const raw = value as Record<string, unknown>;
  for (const field of POLICY_FIELDS) {
    if (typeof raw[field] !== 'boolean') {
      throw new Error('防护策略响应格式无法识别');
    }
  }
  return {
    paused: raw.paused as boolean,
    behavior_correlation: raw.behavior_correlation as boolean,
    malicious_file_drop: raw.malicious_file_drop as boolean,
    persistence_monitoring: raw.persistence_monitoring as boolean,
    large_file_monitoring: raw.large_file_monitoring as boolean,
  };
}

/** 只提交契约规定的 5 个布尔字段，绝不透传未知字段。 */
function toRequestBody(policy: ProtectionPolicy): ProtectionPolicy {
  const decoded = decodeProtectionPolicy(policy);
  return decoded;
}

export async function fetchProtectionPolicy(): Promise<ProtectionPolicy> {
  return decodeProtectionPolicy(await apiGet<unknown>(PROTECTION_POLICY_PATH));
}

export async function updateProtectionPolicy(policy: ProtectionPolicy): Promise<ProtectionPolicy> {
  const body = toRequestBody(policy);
  return decodeProtectionPolicy(await apiPut<unknown>(PROTECTION_POLICY_PATH, body));
}
