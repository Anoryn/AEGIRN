import { apiDelete, apiGet, apiPost } from './http';

export type TrustKind = 'process_path' | 'process_name' | 'sha256' | 'file_path_prefix';

export interface TrustItem {
  id: string;
  kind: TrustKind;
  value: string;
  note: string | null;
  created_at: string;
  source_rule_id: string | null;
}

export interface AddTrustInput {
  kind: TrustKind;
  value: string;
  note?: string | null;
  source_rule_id?: string | null;
}

export const TRUST_KIND_META: Record<TrustKind, { label: string; hint: string }> = {
  process_path: { label: '进程路径', hint: '完全匹配规范化后的镜像路径' },
  process_name: { label: '进程名称', hint: '按文件名匹配（不含目录）' },
  sha256: { label: 'SHA-256', hint: '64 位十六进制文件哈希' },
  file_path_prefix: { label: '路径前缀', hint: '匹配该目录及其子目录下的文件' },
};

export const TRUST_KINDS: TrustKind[] = [
  'process_path',
  'process_name',
  'sha256',
  'file_path_prefix',
];

export async function listTrust(): Promise<TrustItem[]> {
  const response = await apiGet<{ items?: TrustItem[] }>('/api/v1/settings/trust');
  if (!Array.isArray(response.items)) throw new Error('信任名单响应不完整。');
  return response.items;
}

export function addTrust(input: AddTrustInput): Promise<TrustItem> {
  return apiPost<TrustItem>('/api/v1/settings/trust', {
    kind: input.kind,
    value: input.value,
    note: input.note ?? undefined,
    source_rule_id: input.source_rule_id ?? undefined,
  });
}

export function deleteTrust(id: string): Promise<{ deleted: boolean }> {
  return apiDelete<{ deleted: boolean }>(
    `/api/v1/settings/trust?id=${encodeURIComponent(id)}`,
  );
}

export interface TrustCandidate {
  kind: TrustKind;
  value: string;
  label: string;
}

const SHA256 = /^[0-9a-f]{64}$/i;

function normalizePath(input: string): string {
  return input
    .trim()
    .replace(/\//g, '\\')
    .replace(/\\{2,}/g, (_match, offset: number) => (offset === 0 ? '\\\\' : '\\'))
    .replace(/\\+$/, '')
    .toLowerCase();
}

function looksLikePath(value: string): boolean {
  const text = value.trim();
  return text.length >= 4 && !/\s/.test(text) &&
    (text.includes(':\\') || text.startsWith('\\\\') || text.includes('/'));
}

function basename(path: string): string {
  const parts = path.split(/[\\/]/).filter(Boolean);
  return (parts[parts.length - 1] ?? path).toLowerCase();
}

function collect(value: unknown, paths: Set<string>, hashes: Set<string>) {
  if (typeof value === 'string') {
    if (SHA256.test(value.trim())) hashes.add(value.trim().toLowerCase());
    else if (looksLikePath(value)) paths.add(normalizePath(value));
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collect(item, paths, hashes);
    return;
  }
  if (value && typeof value === 'object') {
    for (const item of Object.values(value as Record<string, unknown>)) {
      collect(item, paths, hashes);
    }
  }
}

/**
 * 从告警证据中派生可信任对象。只使用证据里真实出现的路径 / 哈希，不猜测。
 * 最多返回 8 个候选，避免弹窗过长。
 */
export function trustCandidates(evidence: Record<string, unknown> | null | undefined): TrustCandidate[] {
  const paths = new Set<string>();
  const hashes = new Set<string>();
  collect(evidence ?? {}, paths, hashes);

  const candidates: TrustCandidate[] = [];
  const seen = new Set<string>();
  const push = (candidate: TrustCandidate) => {
    const key = `${candidate.kind}:${candidate.value}`;
    if (seen.has(key) || candidates.length >= 8) return;
    seen.add(key);
    candidates.push(candidate);
  };

  for (const path of paths) {
    push({ kind: 'process_path', value: path, label: `进程路径：${path}` });
    const name = basename(path);
    if (name) push({ kind: 'process_name', value: name, label: `进程名称：${name}` });
    const separator = path.lastIndexOf('\\');
    if (separator > 2) {
      push({
        kind: 'file_path_prefix',
        value: path.slice(0, separator),
        label: `目录前缀：${path.slice(0, separator)}`,
      });
    }
  }
  for (const hash of hashes) {
    push({ kind: 'sha256', value: hash, label: `SHA-256：${hash}` });
  }
  return candidates;
}
