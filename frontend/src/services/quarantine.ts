import { apiGet, apiPost } from './http';

export type QuarantineStatus = 'quarantined' | 'restored' | 'deleted';

export interface QuarantineRecord {
  id: string;
  original_path: string;
  quarantine_path: string;
  sha256: string;
  file_size: number;
  rule_id: string | null;
  created_at: string;
  status: QuarantineStatus;
}

const BASE = '/api/v1/response/quarantine';

export function listQuarantine(): Promise<{ items: QuarantineRecord[] }> {
  return apiGet<{ items: QuarantineRecord[] }>(BASE);
}

export function quarantineFile(filePath: string, ruleId?: string | null): Promise<QuarantineRecord> {
  return apiPost<QuarantineRecord>(BASE, {
    file_path: filePath,
    rule_id: ruleId ?? null,
  });
}

export function restoreQuarantined(id: string): Promise<QuarantineRecord> {
  return apiPost<QuarantineRecord>(`${BASE}/restore`, { id });
}

export function deleteQuarantined(id: string): Promise<QuarantineRecord> {
  return apiPost<QuarantineRecord>(`${BASE}/delete`, { id });
}
