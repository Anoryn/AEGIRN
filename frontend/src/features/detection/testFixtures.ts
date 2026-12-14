import type { RiskEventDetail } from '../../types/api';
import { riskEventSummary } from '../../test/fixtures';

/**
 * 测试 fixture（确定性数据，非真实告警）。
 * 字段结构与后端 `RiskEventDetail`（`backend/crates/app-api/src/risk_events.rs`）对齐：
 * 摘要字段 + device_id / source / severity / evidence / source_event_ids。
 */
export function riskEventDetailFixture(overrides: Partial<RiskEventDetail> = {}): RiskEventDetail {
  return {
    ...riskEventSummary(),
    event_time: '2026-12-10T11:30:00.000000Z',
    device_id: '22222222-2222-2222-2222-222222222222',
    source: 'collector-windows',
    severity: 3,
    evidence: {
      window_secs: 60,
      connection_count: 321,
      threshold: 200,
      sample_remote_addrs: ['203.0.113.7', '2001:DB8::7'],
      sample_domains: ['Example.COM.', 'a.example.com'],
    },
    source_event_ids: [
      'cccccccc-cccc-cccc-cccc-cccccccccccc',
      'dddddddd-dddd-dddd-dddd-dddddddddddd',
    ],
    evidence_integrity: {
      status: 'complete',
      referenced: 2,
      found: 2,
      missing: 0,
      declared: 2,
      references_truncated: false,
    },
    ...overrides,
  };
}
