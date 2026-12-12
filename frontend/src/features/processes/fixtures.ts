import type {
  EventDetail,
  ProcessDetail,
  ProcessPage,
  ProcessSummary,
} from '../../types/api';

/** 确定性测试数据（非真实进程），仅用于组件测试。 */
export function processSummary(overrides: Partial<ProcessSummary> = {}): ProcessSummary {
  return {
    instance_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
    device_id: '22222222-2222-2222-2222-222222222222',
    pid: 4242,
    process_name: 'cmd.exe',
    image_path: 'C:\\Windows\\System32\\cmd.exe',
    parent_pid: 4,
    parent_instance_id: null,
    create_time: '2026-12-10T11:00:00.000000Z',
    exit_time: null,
    last_event_time: '2026-12-10T11:30:00.000000Z',
    event_count: 7,
    status: 'running',
    command_line_available: false,
    completeness: ['command_line'],
    ...overrides,
  };
}

export function processPage(items: ProcessSummary[], nextCursor: string | null = null): ProcessPage {
  return {
    items,
    start: '2026-12-10T11:00:00.000000Z',
    end: '2026-12-10T12:00:00.000000Z',
    limit: 25,
    next_cursor: nextCursor,
  };
}

export function processDetail(overrides: Partial<ProcessDetail> = {}): ProcessDetail {
  return {
    ...processSummary(),
    timeline: [
      {
        event_id: '11111111-1111-1111-1111-111111111111',
        event_time: '2026-12-10T11:00:00.000000Z',
        action: 'start',
        source: 'etw.kernel_process',
      },
      {
        event_id: '22222222-2222-2222-2222-222222222222',
        event_time: '2026-12-10T11:30:00.000000Z',
        action: 'exit',
        source: 'etw.kernel_process',
      },
    ],
    ...overrides,
  };
}

export function rawEventDetail(overrides: Partial<EventDetail> = {}): EventDetail {
  return {
    event_id: '11111111-1111-1111-1111-111111111111',
    device_id: '22222222-2222-2222-2222-222222222222',
    event_type: 'process',
    event_time: '2026-12-10T11:00:00.000000Z',
    ingest_time: '2026-12-10T11:00:01.000000Z',
    source: 'etw.kernel_process',
    process_instance_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
    severity: 0,
    correlation_id: null,
    schema_version: 1,
    summary: 'cmd.exe start',
    processing_status: 'persisted',
    payload_status: 'available',
    payload: { action: 'start', pid: 4242 },
    ...overrides,
  };
}

export function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}
