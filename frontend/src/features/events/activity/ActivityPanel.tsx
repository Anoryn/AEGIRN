import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties } from 'react';
import dayjs, { type Dayjs } from 'dayjs';
import { ApiError, apiGetSignal } from '../../../services/http';
import type { EventDetail, EventPage, EventSummary } from '../../../types/api';
import { describeError, formatClock, formatTime, severityMeta } from '../../../lib/format';
import { eventDetailPath } from '../query';
import {
  ACTIVITY_REFRESH_MS,
  ACTIVITY_STATE_LABELS,
  ACTIVITY_TYPES,
  NOT_IMPLEMENTED_LABEL,
  UNSUPPORTED_FILTER_NOTE,
  activityTypeLabel,
  buildActivityQuery,
  deriveViewState,
  parseActivityFields,
  validateActivityWindow,
  type ActivityViewState,
} from './query';

export interface ActivityPanelProps {
  /** 由外层按需激活（滚动进入视口）；单独使用时默认立即加载。 */
  enabled?: boolean;
  /** 跳转到主事件详情抽屉；详情路径复用 ../query.ts 的 eventDetailPath。 */
  onOpenRawDetail?: (row: EventSummary) => void;
}

type LoadPolicy = 'skip' | 'replace';

const NO_FIELD = '列表接口未提供，请打开详情查看';
const CELL: CSSProperties = {
  padding: '8px 10px',
  borderBottom: '1px solid #1f2b3d',
  textAlign: 'left',
  color: '#cbd5e1',
  fontSize: 12,
};
const TH: CSSProperties = { ...CELL, color: '#7f9bb5', fontWeight: 600, background: '#111c2b' };
const BUTTON: CSSProperties = {
  background: '#16243a',
  color: '#dbeafe',
  border: '1px solid #2b4766',
  borderRadius: 4,
  padding: '5px 12px',
  cursor: 'pointer',
  fontSize: 12,
};
const SELECT: CSSProperties = {
  background: '#111c2b',
  color: '#dbeafe',
  border: '1px solid #2b4766',
  borderRadius: 4,
  padding: '5px 8px',
  fontSize: 12,
};

function describeFailure(cause: unknown): string {
  if (cause instanceof ApiError) {
    return describeError(cause.status, cause.code, cause.message, cause.requestId);
  }
  return '实时动态请求被中断或本地服务未启动（非真实空数据）';
}

function StateChip({ state }: { state: ActivityViewState }) {
  return (
    <span
      data-testid="activity-state"
      style={{
        border: '1px solid #2b4766',
        borderRadius: 12,
        padding: '2px 10px',
        color: '#7dd3fc',
        fontSize: 11,
        whiteSpace: 'nowrap',
      }}
    >
      {ACTIVITY_STATE_LABELS[state]}
    </span>
  );
}

function DetailField({ label, value }: { label: string; value: string | null }) {
  return (
    <tr>
      <th style={TH}>{label}</th>
      <td style={CELL}>{value ?? NOT_IMPLEMENTED_LABEL}</td>
    </tr>
  );
}

export default function ActivityPanel({ enabled = true, onOpenRawDetail }: ActivityPanelProps) {
  const [manualEnabled, setManualEnabled] = useState(false);
  const active = enabled || manualEnabled;
  const [range, setRange] = useState<[Dayjs, Dayjs]>(() => [dayjs().subtract(1, 'hour'), dayjs()]);
  const [eventType, setEventType] = useState<string | undefined>();
  const [severity, setSeverity] = useState<number | undefined>();
  const [action, setAction] = useState<string | undefined>();
  const [order, setOrder] = useState<'asc' | 'desc'>('desc');
  const [pageSize, setPageSize] = useState(25);
  const [page, setPage] = useState<EventPage | null>(null);
  const [cursors, setCursors] = useState<string[]>([]);
  const [pageNumber, setPageNumber] = useState(1);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [detailRow, setDetailRow] = useState<EventSummary | null>(null);
  const [detail, setDetail] = useState<EventDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const listController = useRef<AbortController | null>(null);
  const detailController = useRef<AbortController | null>(null);
  const inFlight = useRef(false);
  const loadRef = useRef<(policy?: LoadPolicy) => void>(() => {});

  const cursor = cursors[pageNumber - 1];
  const windowError = useMemo(() => validateActivityWindow(range[0], range[1]), [range]);
  const viewState = deriveViewState({ loading, error, page });
  const queryPath = useMemo(
    () =>
      buildActivityQuery({
        start: range[0],
        end: range[1],
        eventType,
        severity,
        action: eventType === 'process' ? action : undefined,
        order,
        pageSize,
        cursor,
      }),
    [range, eventType, severity, action, order, pageSize, cursor],
  );

  const load = useCallback(
    (policy: LoadPolicy = 'replace') => {
      if (!active) return;
      if (windowError) {
        setError(windowError);
        setLoading(false);
        return;
      }
      // 自动刷新遇到在途请求直接跳过；手动刷新/筛选变更才允许替换。
      if (inFlight.current) {
        if (policy === 'skip') return;
        listController.current?.abort();
      }
      const controller = new AbortController();
      listController.current = controller;
      inFlight.current = true;
      setError(null);
      setLoading(true);
      // 统一状态由 loading / error / page 派生，避免多份状态互相矛盾。
      void apiGetSignal<EventPage>(queryPath, controller.signal)
        .then((result) => {
          if (controller.signal.aborted) return;
          setPage(result);
          setError(null);
        })
        .catch((cause: unknown) => {
          if (controller.signal.aborted) return;
          setError(describeFailure(cause));
        })
        .finally(() => {
          if (controller.signal.aborted) return;
          inFlight.current = false;
          setLoading(false);
        });
    },
    [active, windowError, queryPath],
  );

  // 始终指向最新一次 load，避免定时器因筛选条件变化而重建。
  loadRef.current = load;

  useEffect(() => {
    if (!active) return;
    load('replace');
    // load 的 identity 随 page 变化，这里只按查询串/激活状态驱动首次加载与筛选变更。
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active, queryPath]);

  useEffect(() => {
    if (!active || !autoRefresh) return;
    const timer = window.setInterval(() => loadRef.current('skip'), ACTIVITY_REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [active, autoRefresh]);

  useEffect(
    () => () => {
      listController.current?.abort();
      detailController.current?.abort();
      inFlight.current = false;
    },
    [],
  );

  const resetPaging = () => {
    setCursors([]);
    setPageNumber(1);
  };

  const openDetail = (row: EventSummary) => {
    detailController.current?.abort();
    const controller = new AbortController();
    detailController.current = controller;
    setDetailRow(row);
    setDetail(null);
    setDetailError(null);
    setDetailLoading(true);
    void apiGetSignal<EventDetail>(eventDetailPath(row), controller.signal)
      .then((result) => {
        if (controller.signal.aborted) return;
        setDetail(result);
      })
      .catch((cause: unknown) => {
        if (controller.signal.aborted) return;
        setDetailError(describeFailure(cause));
      })
      .finally(() => {
        if (controller.signal.aborted) return;
        setDetailLoading(false);
      });
  };

  const closeDetail = () => {
    detailController.current?.abort();
    setDetailRow(null);
    setDetail(null);
    setDetailError(null);
    setDetailLoading(false);
  };

  const fields = useMemo(
    () => parseActivityFields(detailRow?.event_type ?? '', detail?.payload ?? null, detail?.processing_status),
    [detail, detailRow],
  );

  const hasNext = Boolean(page?.next_cursor);

  return (
    <section className="page-shell" style={{ padding: 0, marginBottom: 16 }}>
      <div className="page-heading" style={{ marginBottom: 10 }}>
        <div>
          <div className="eyebrow">LIVE ACTIVITY / EVENT STREAM</div>
          <h2 style={{ margin: '6px 0', fontSize: 18, color: '#e6edf3' }}>安全事件实时动态</h2>
          <div style={{ color: '#8da5bd', fontSize: 12 }}>
            进程 / 文件 / 网络 / DNS / 告警五类事件同源来自 GET /api/v1/events · 最长 7 天窗口 ·
            最新优先 · 复合游标分页
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <StateChip state={manualEnabled || active ? viewState : 'not-implemented'} />
          <button type="button" style={BUTTON} onClick={() => setAutoRefresh((value) => !value)}>
            {autoRefresh ? '暂停动态刷新' : '恢复动态刷新'}
          </button>
          <button type="button" style={BUTTON} onClick={() => load('replace')} disabled={!active}>
            刷新动态
          </button>
        </div>
      </div>

      {!active && (
        <div
          style={{
            border: '1px solid #1f2b3d',
            borderRadius: 6,
            background: '#0d1726',
            padding: 16,
            color: '#8da5bd',
            fontSize: 13,
          }}
        >
          动态区待激活：滚动到此处后自动加载，也可{' '}
          <button type="button" style={BUTTON} onClick={() => setManualEnabled(true)}>
            立即加载动态
          </button>
        </div>
      )}

      {active && (
        <div style={{ border: '1px solid #1f2b3d', borderRadius: 6, background: '#0d1726' }}>
          <div className="filter-bar" style={{ padding: 12, display: 'flex', flexWrap: 'wrap', gap: 8 }}>
            <label style={{ color: '#8da5bd', fontSize: 12 }}>
              起始{' '}
              <input
                type="datetime-local"
                aria-label="动态起始时间"
                style={SELECT}
                value={range[0].format('YYYY-MM-DDTHH:mm')}
                onChange={(event) => {
                  if (!event.target.value) return;
                  setRange([dayjs(event.target.value), range[1]]);
                  resetPaging();
                }}
              />
            </label>
            <label style={{ color: '#8da5bd', fontSize: 12 }}>
              结束{' '}
              <input
                type="datetime-local"
                aria-label="动态结束时间"
                style={SELECT}
                value={range[1].format('YYYY-MM-DDTHH:mm')}
                onChange={(event) => {
                  if (!event.target.value) return;
                  setRange([range[0], dayjs(event.target.value)]);
                  resetPaging();
                }}
              />
            </label>
            <select
              aria-label="动态事件类型"
              style={SELECT}
              value={eventType ?? ''}
              onChange={(event) => {
                setEventType(event.target.value || undefined);
                setAction(undefined);
                resetPaging();
              }}
            >
              <option value="">全部类型</option>
              {ACTIVITY_TYPES.map((item) => (
                <option key={item.value} value={item.value}>
                  {item.label}（{item.value}）
                </option>
              ))}
            </select>
            <select
              aria-label="动态严重程度"
              style={SELECT}
              value={severity ?? ''}
              onChange={(event) => {
                setSeverity(event.target.value === '' ? undefined : Number(event.target.value));
                resetPaging();
              }}
            >
              <option value="">全部严重程度</option>
              {[0, 1, 2, 3, 4].map((value) => (
                <option key={value} value={value}>
                  {severityMeta(value).label}（{value}）
                </option>
              ))}
            </select>
            <select
              aria-label="动态进程动作"
              style={SELECT}
              value={action ?? ''}
              disabled={eventType !== 'process'}
              onChange={(event) => {
                setAction(event.target.value || undefined);
                resetPaging();
              }}
            >
              <option value="">全部动作</option>
              <option value="start">start（创建）</option>
              <option value="exit">exit（退出）</option>
            </select>
            <select
              aria-label="动态排序"
              style={SELECT}
              value={order}
              onChange={(event) => {
                setOrder(event.target.value as 'asc' | 'desc');
                resetPaging();
              }}
            >
              <option value="desc">最新优先</option>
              <option value="asc">最早优先</option>
            </select>
            <select
              aria-label="动态每页条数"
              style={SELECT}
              value={pageSize}
              onChange={(event) => {
                setPageSize(Number(event.target.value));
                resetPaging();
              }}
            >
              {[25, 50, 100].map((value) => (
                <option key={value} value={value}>
                  每页 {value} 条
                </option>
              ))}
            </select>
            <span style={{ color: '#f0b46b', fontSize: 11 }}>
              进程名搜索：{UNSUPPORTED_FILTER_NOTE}
            </span>
          </div>

          {error && (
            <div
              role="alert"
              style={{ margin: '0 12px 12px', border: '1px solid #7f3b3b', background: '#2a1519', color: '#fca5a5', padding: 10, fontSize: 12 }}
            >
              <div>{page ? '动态刷新失败，展示上一次成功结果（Partial）' : '实时动态查询失败（Error）'}</div>
              <div>{error}</div>
              <button type="button" style={BUTTON} onClick={() => load('replace')}>
                重试动态查询
              </button>
            </div>
          )}

          {viewState === 'initial' && (
            <div role="status" style={{ padding: 20, color: '#7dd3fc', fontSize: 13 }}>
              Initial Loading / 初始加载中…
            </div>
          )}

          {viewState === 'empty' && (
            <div style={{ padding: 20, color: '#8da5bd', fontSize: 13 }}>
              当前时间窗内暂无实时动态（真实空数据，非接口失败）
            </div>
          )}

          {page && page.items.length > 0 && (
            <div style={{ overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', minWidth: 980 }}>
                <thead>
                  <tr>
                    {['事件时间', '事件类型', '严重程度', '进程名称', 'PID', '目标地址/域名', '事件摘要', '事件状态'].map(
                      (title) => (
                        <th key={title} style={TH}>
                          {title}
                        </th>
                      ),
                    )}
                  </tr>
                </thead>
                <tbody>
                  {page.items.map((row) => (
                    <tr
                      key={`${row.event_id}-${row.event_time}`}
                      role="button"
                      aria-label={`打开动态详情 ${row.event_id}`}
                      onClick={() => openDetail(row)}
                      style={{ cursor: 'pointer' }}
                    >
                      <td style={CELL}>
                        <div style={{ color: '#7dd3fc' }}>{dayjs(row.event_time).format('MM-DD')}</div>
                        <div>{formatClock(row.event_time)}</div>
                      </td>
                      <td style={CELL}>类型：{activityTypeLabel(row.event_type)}</td>
                      <td style={CELL}>危险度：{severityMeta(row.severity).label}</td>
                      <td style={CELL}>{NO_FIELD}</td>
                      <td style={CELL}>{NO_FIELD}</td>
                      <td style={CELL}>{NO_FIELD}</td>
                      <td style={CELL}>摘要：{row.summary ?? '载荷无可用标识'}</td>
                      <td style={CELL}>状态：{NO_FIELD}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="pager" style={{ padding: 12, display: 'flex', justifyContent: 'space-between', gap: 8 }}>
            <span style={{ color: '#8da5bd', fontSize: 12 }}>
              动态游标页 {pageNumber} · 本页 {page?.items.length ?? 0} 条 · 窗口{' '}
              {formatTime(page?.start)} — {formatTime(page?.end)}
            </span>
            <span style={{ display: 'flex', gap: 8 }}>
              <button
                type="button"
                style={BUTTON}
                disabled={pageNumber === 1 || loading}
                onClick={() => setPageNumber((value) => Math.max(1, value - 1))}
              >
                动态上一页
              </button>
              <button
                type="button"
                style={BUTTON}
                disabled={!hasNext || loading}
                onClick={() => {
                  if (!page?.next_cursor) return;
                  setCursors((current) => {
                    const next = current.slice(0, pageNumber);
                    next[pageNumber] = page.next_cursor as string;
                    return next;
                  });
                  setPageNumber((value) => value + 1);
                }}
              >
                动态下一页
              </button>
              <button type="button" style={BUTTON} disabled={pageNumber === 1 || loading} onClick={resetPaging}>
                动态回到首页
              </button>
            </span>
          </div>
        </div>
      )}

      {detailRow && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            zIndex: 1000,
            background: 'rgba(3, 8, 16, 0.72)',
            display: 'flex',
            justifyContent: 'flex-end',
          }}
        >
          <div style={{ width: 560, maxWidth: '100%', height: '100%', overflowY: 'auto', background: '#0d1726', borderLeft: '1px solid #2b4766', padding: 20 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <strong style={{ color: '#e6edf3' }}>实时动态 · 结构化详情</strong>
              <button type="button" style={BUTTON} onClick={closeDetail}>
                关闭动态详情
              </button>
            </div>
            {detailLoading && <div style={{ color: '#7dd3fc', padding: 12 }}>详情加载中…</div>}
            {detailError && (
              <div role="alert" style={{ color: '#fca5a5', padding: 12 }}>
                结构化详情不可用：{detailError}
              </div>
            )}
            {detail && (
              <>
                <div style={{ color: '#8da5bd', fontSize: 12, padding: '12px 0' }}>
                  事件 ID：{detail.event_id} · 时间：{formatTime(detail.event_time)} · 类型：
                  {activityTypeLabel(detail.event_type)} · 严重程度：{severityMeta(detail.severity).label}
                </div>
                <table style={{ width: '100%', borderCollapse: 'collapse' }}>
                  <tbody>
                    <DetailField label="进程名称" value={fields.processName} />
                    <DetailField label="PID" value={fields.pid} />
                    <DetailField label="目标地址/域名" value={fields.target} />
                    <DetailField label="动作" value={fields.action} />
                    <DetailField label="查询类型" value={fields.queryStatus} />
                    <DetailField label="规则 ID" value={fields.ruleId} />
                    <DetailField label="事件状态" value={fields.status} />
                  </tbody>
                </table>
                <div style={{ color: '#8da5bd', fontSize: 11, margin: '12px 0 6px' }}>
                  载荷经字段策略过滤后返回；缺失字段显示"暂不可用"，不显示 0 或空串。
                </div>
                <pre
                  style={{
                    background: '#08111e',
                    border: '1px solid #1f2b3d',
                    borderRadius: 4,
                    padding: 10,
                    color: '#a5b4c8',
                    fontSize: 11,
                    whiteSpace: 'pre-wrap',
                  }}
                >
                  {detail.payload ? JSON.stringify(detail.payload, null, 2) : '载荷不可用或已按字段策略隐藏。'}
                </pre>
                <button
                  type="button"
                  style={BUTTON}
                  onClick={() => {
                    if (detailRow) onOpenRawDetail?.(detailRow);
                    closeDetail();
                  }}
                >
                  查看原始事件详情
                </button>
              </>
            )}
          </div>
        </div>
      )}
    </section>
  );
}

/** 由 EventExplorer 使用：滚动进入视口后才激活轮询，避免页面首屏同时发两次列表请求。 */
export function ActivitySection(props: ActivityPanelProps) {
  const host = useRef<HTMLDivElement>(null);
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    if (visible) return;
    if (typeof IntersectionObserver === 'undefined') {
      setVisible(true);
      return;
    }
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          setVisible(true);
          observer.disconnect();
        }
      },
      { rootMargin: '160px' },
    );
    if (host.current) observer.observe(host.current);
    return () => observer.disconnect();
  }, [visible]);

  // 未进入视口时不挂载面板：首屏不产生额外 DOM / 请求，进入后再开始轮询。
  return <div ref={host}>{visible ? <ActivityPanel {...props} enabled /> : null}</div>;
}
