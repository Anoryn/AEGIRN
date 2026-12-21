import { useEffect, useMemo, useRef, useState, type CSSProperties } from 'react';
import dayjs from 'dayjs';
import { useApiQuery, useCorrelationBundleQuery, useDetectionRulesQuery, useEventDetailQuery, useRiskEventDetailQuery, useRiskEventListQuery } from '../../services/queries';
import { useBlockProcessNetworkMutation, useQuarantineFileMutation, useTerminateProcessMutation, useUnblockProcessNetworkMutation } from '../../services/mutations';
import { decodeEventPage } from '../../services/decoders';
import { buildEventQuery } from '../events/query';
import { buildRiskEventQuery } from '../detection/query';
import { reviewId } from '../detection/review';
import type { ReviewPreferences } from '../detection/Alerts';
import type { ReviewStatus } from '../detection/review';
import { fileDropDisplay, fileDropKind, requestFileDropQuarantine } from '../detection/dropAlerts';
import { addTrust, trustCandidates } from '../../services/trust';
import type { TrustKind } from '../../services/trust';
import { defaultRuleName } from '../../services/response';
import Insights from '../insights/Insights';
import { Icon } from '../../lib/icons';
import { AegirnModal, Btn, ConfirmModal, EmptyHint, kv, useNotice } from './ui';
import type { RiskEventSummary } from '../../types/api';

const SAMPLE = 100;

/** 规则前缀 → 通道视觉编码（与原型 ch[] 颜色一致）。 */
function channelOf(ruleId: string): { icon: string; color: string; label: string } {
  if (ruleId.startsWith('detect.malicious_file_drop') || ruleId.startsWith('detect.suspicious_file_drop')) {
    return { icon: 'file', color: '#7bd7ff', label: '文件' };
  }
  if (ruleId.startsWith('detect.persistence')) return { icon: 'layers', color: '#ffa77f', label: '持久化' };
  if (ruleId.includes('dns')) return { icon: 'dns', color: '#b4a1ff', label: 'DNS' };
  if (ruleId.includes('conn') || ruleId.includes('network') || ruleId.includes('exfil')) {
    return { icon: 'net', color: '#5ee5c9', label: '网络' };
  }
  return { icon: 'pulse', color: '#c1fa71', label: '行为' };
}

function eventChannel(eventType: string): { icon: string; color: string; label: string } {
  switch (eventType) {
    case 'process': return { icon: 'cpu', color: '#c1fa71', label: '进程' };
    case 'file': return { icon: 'file', color: '#7bd7ff', label: '文件' };
    case 'network': return { icon: 'net', color: '#5ee5c9', label: '网络' };
    case 'dns': return { icon: 'dns', color: '#b4a1ff', label: 'DNS' };
    default: return { icon: 'pulse', color: '#c1fa71', label: eventType };
  }
}

const TRACK_FILTERS = ['全部', '进程', '文件', '网络', 'DNS', '持久化'];

export default function WorkPage({ view, kind, onKind, focus, reviews, onInvestigate, searchFocusTick, advanced, onAdvancedChange, advancedTarget }: {
  view: 1 | 2;
  kind: number;
  onKind: (kind: number) => void;
  focus: string | null;
  reviews: ReviewPreferences;
  onInvestigate: (target: { entity: 'alert'; entityId: string } | null) => void;
  searchFocusTick: number;
  advanced: boolean;
  onAdvancedChange: (value: boolean) => void;
  advancedTarget: { entity: 'alert'; entityId: string } | null;
}) {
  const isAlert = view === 1;
  const [search, setSearch] = useState('');
  const [focusKey, setFocusKey] = useState<string | null>(focus);
  const [respondOpen, setRespondOpen] = useState(false);
  const [trustOpen, setTrustOpen] = useState(false);
  const [trustKind, setTrustKind] = useState<TrustKind>('sha256');
  const [trustValue, setTrustValue] = useState('');
  const [trustError, setTrustError] = useState<string | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const notice = useNotice((s) => s.show);
  const detailScrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => { setFocusKey(focus); }, [focus]);
  useEffect(() => {
    if (searchFocusTick > 0) searchRef.current?.focus();
  }, [searchFocusTick]);

  // 数据：提醒（风险事件）与活动（原始事件）共用分栏结构。
  const riskQuery = useRiskEventListQuery(buildRiskEventQuery({ limit: SAMPLE }), isAlert ? 30_000 : false);
  const eventsQuery = useApiQuery(
    ['work', 'events', SAMPLE],
    buildEventQuery({ start: dayjs().subtract(24, 'hour'), end: dayjs(), order: 'desc', pageSize: SAMPLE }),
    decodeEventPage,
    { refetchInterval: !isAlert ? 30_000 : false, enabled: !isAlert },
  );

  const rulesQuery = useDetectionRulesQuery();
  const rules = rulesQuery.data ?? [];
  const ruleName = (id: string) => rules.find((r) => r.id === id)?.name ?? id;

  interface Row {
    key: string;
    icon: string;
    color: string;
    title: string;
    sub: string;
    time: string;
    pending: boolean;
    risk?: RiskEventSummary;
    eventKey?: string;
    eventTime?: string;
  }

  const rows = useMemo<Row[]>(() => {
    const query = search.trim().toLowerCase();
    if (isAlert) {
      return (riskQuery.data?.items ?? [])
        .filter((e) => {
          if (kind === 0 && reviews.value[reviewId(e)]) return false;
          if (kind === 1 && !reviews.value[reviewId(e)]) return false;
          return !query || `${e.reason} ${e.rule_id}`.toLowerCase().includes(query);
        })
        .map((e) => {
          const channel = channelOf(e.rule_id);
          const pending = !reviews.value[reviewId(e)];
          return {
            key: reviewId(e),
            icon: channel.icon,
            color: channel.color,
            title: e.reason || ruleName(e.rule_id),
            sub: `${pending ? '待确认 · ' : '已确认 · '}${e.rule_id}`,
            time: dayjs(e.detected_at).format('HH:mm:ss'),
            pending,
            risk: e,
          };
        });
    }
    if (kind === 4) {
      return riskItems(riskQuery.data?.items ?? []).map((e) => {
        const channel = channelOf(e.rule_id);
        return {
          key: reviewId(e),
          icon: channel.icon,
          color: channel.color,
          title: e.reason || e.rule_id,
          sub: e.rule_id,
          time: dayjs(e.detected_at).format('HH:mm:ss'),
          pending: !reviews.value[reviewId(e)],
          risk: e,
        };
      }).filter((row) => !query || `${row.title} ${row.sub}`.toLowerCase().includes(query));
    }
    return (eventsQuery.data?.items ?? [])
      .filter((e) => (kind < 0 || ['process', 'file', 'network', 'dns'][kind] === e.event_type))
      .filter((e) => !query || `${e.summary ?? ''} ${e.source} ${e.event_id}`.toLowerCase().includes(query))
      .map((e) => {
        const channel = eventChannel(e.event_type);
        return {
          key: `${e.event_id}:${e.event_time}`,
          icon: channel.icon,
          color: channel.color,
          title: e.summary || `${channel.label}事件 · ${e.event_id.slice(0, 8)}`,
          sub: e.source,
          time: dayjs(e.event_time).format('HH:mm:ss'),
          pending: false,
          eventKey: e.event_id,
          eventTime: e.event_time,
        };
      });
  }, [isAlert, kind, search, riskQuery.data, eventsQuery.data, reviews.value, ruleName]);

  // 托盘告警事件只携带 event_id，允许按原始事件 ID 回退匹配对应告警行。
  const focused = rows.find(
    (row) => row.key === focusKey || (focusKey !== null && row.risk?.event_id === focusKey),
  ) ?? rows[0] ?? null;

  // 选中项详情：提醒 → 风险详情+关联；活动 → 原始事件详情。
  const riskRow = focused?.risk ?? null;
  const detailQuery = useRiskEventDetailQuery(riskRow?.event_id, riskRow?.event_time, isAlert && Boolean(riskRow?.event_time));
  const eventDetailQuery = useEventDetailQuery(
    focused?.eventKey ?? null,
    focused?.eventTime ?? null,
    !isAlert && Boolean(focused?.eventKey),
  );
  const processInstanceId = riskRow?.process_instance_id ?? null;
  const correlationQuery = useCorrelationBundleQuery(
    `/api/v1/correlation/processes/${encodeURIComponent(processInstanceId ?? '')}`,
    Boolean(processInstanceId),
  );
  const correlationRaw = correlationQuery.data ?? null;
  const bundle =
    correlationRaw && correlationRaw.entity.type === 'process_instance'
      ? (correlationRaw as import('../../types/api').CorrelationProcessBundle)
      : null;

  const detail = detailQuery.data ?? null;
  const eventDetail = eventDetailQuery.data ?? null;
  const dropKind = riskRow ? fileDropKind(riskRow.rule_id) : null;

  // 响应操作（真实后端）：终止进程 / 阻断外联。进程归因来自关联接口或事件载荷。
  const terminate = useTerminateProcessMutation();
  const block = useBlockProcessNetworkMutation();
  const unblock = useUnblockProcessNetworkMutation();
  const quarantineFile = useQuarantineFileMutation();

  const evidenceObj: Record<string, unknown> = (detail?.evidence ?? eventDetail?.payload ?? {}) as Record<string, unknown>;
  const rawPid = bundle?.process.pid ?? (evidenceObj as { pid?: unknown }).pid;
  const pid = Number(rawPid ?? 0) || null;
  const rawImagePath = bundle?.process.image_path ?? (evidenceObj as { image_path?: unknown }).image_path;
  const imagePath = typeof rawImagePath === 'string' && rawImagePath ? rawImagePath : null;
  const [blocked, setBlocked] = useState(false);
  const [terminated, setTerminated] = useState(false);

  function openRespond() { setRespondOpen(true); }

  const refreshLists = () => {
    if (isAlert || kind === 4) void riskQuery.refetch();
    if (!isAlert) void eventsQuery.refetch();
    if (riskRow) void detailQuery.refetch();
  };

  useEffect(() => {
    // jsdom 未实现 Element.scrollTo。
    if (typeof detailScrollRef.current?.scrollTo === 'function') {
      detailScrollRef.current.scrollTo({ top: 0 });
    }
  }, [focusKey]);

  const filterLabels = isAlert
    ? ['全部提醒', `待确认 ${(riskQuery.data?.items ?? []).filter((e) => !reviews.value[reviewId(e)]).length}`, '已确认']
    : TRACK_FILTERS;

  return (
    <section className="work">
      <div className="toolrow">
        <h2>{isAlert ? '安全提醒' : '活动追踪'}</h2>
        <div className="filters">
          {filterLabels.map((label, index) => (
            <button
              key={label}
              type="button"
              className={kind === index - 1 ? 'chosen' : ''}
              onClick={() => onKind(index - 1)}
            >
              {label}
            </button>
          ))}
        </div>
        <label className="search">
          <Icon name="search" size={16} />
          <input
            ref={searchRef}
            placeholder="搜索进程、路径、域名"
            aria-label="查找活动"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </label>
        {!isAlert && (
          <Btn variant="flat" onClick={() => onAdvancedChange(!advanced)}>
            {advanced ? '返回活动流' : '高级视图'}
            <Icon name={advanced ? 'back' : 'tree'} size={14} />
          </Btn>
        )}
      </div>
      {advanced && !isAlert ? (
        <div style={{ minHeight: 0, overflow: 'auto', display: 'grid' }}>
          <Insights initialInvestigation={advancedTarget} initialContext={null} />
        </div>
      ) : (
        <div className="split">
          <div className="rail" aria-label={isAlert ? '安全提醒列表' : '活动列表'}>
            {rows.length === 0
              ? <EmptyHint text={riskQuery.error || eventsQuery.error ? '读取失败，请重试' : '没有匹配的记录'} />
              : rows.map((row) => (
                <button
                  key={row.key}
                  type="button"
                  className={`entry${focused?.key === row.key ? ' selected' : ''}`}
                  onClick={() => setFocusKey(row.key)}
                >
                  <span className="node mini" style={{ '--t': row.color } as CSSProperties}>
                    <Icon name={row.icon} size={22} color={row.color} />
                  </span>
                  <div className="grow">
                    <b className="truncate">{row.title}</b>
                    <small className="truncate">
                      {isAlert && (row.pending
                        ? <span className="amber">待确认 · </span>
                        : '已确认 · ')}
                      {row.sub}
                    </small>
                  </div>
                  <span className="time">{row.time}</span>
                </button>
              ))}
          </div>
          <div className="detail" ref={detailScrollRef} aria-live="polite">
            {!focused ? (
              <EmptyHint text={isAlert ? '当前列表没有提醒' : '尝试其他类型或关键词'} />
            ) : isAlert && riskRow ? (
              <AlertEvidence
                row={riskRow}
                ruleLabel={ruleName(riskRow.rule_id)}
                detail={detail}
                detailLoading={detailQuery.isFetching}
                detailError={detailQuery.error ? String(detailQuery.error) : null}
                bundle={bundle}
                bundleLoading={correlationQuery.isFetching}
                dropKind={dropKind}
                review={reviews.value[reviewId(riskRow)]}
                onReview={(status) => {
                  const id = reviewId(riskRow);
                  const next = { ...reviews.value };
                  if (status) next[id] = status; else delete next[id];
                  reviews.save(next);
                  notice(status === 'read' ? '已确认本条提醒，后续检测不受影响' : status === 'ignored' ? '已忽略该提醒' : '已恢复待确认');
                }}
                onTrust={() => {
                  setTrustKind((trustCandidates(detail?.evidence ?? {})[0]?.kind ?? 'sha256'));
                  setTrustValue(trustCandidates(detail?.evidence ?? {})[0]?.value ?? '');
                  setTrustError(null);
                  setTrustOpen(true);
                }}
                onRespond={openRespond}
                onQuarantine={() => {
                  void requestFileDropQuarantine(
                    riskRow,
                    (input) => quarantineFile.mutateAsync(input),
                    refreshLists,
                  );
                }}
                onInvestigate={() => {
                  onInvestigate({ entity: 'alert', entityId: riskRow.event_id });
                }}
                terminated={terminated}
                blocked={blocked}
              />
            ) : focused && !isAlert ? (
              <EventEvidence
                eventId={focused.eventKey ?? ''}
                eventTime={focused.eventTime ?? ''}
                detail={eventDetail}
                loading={eventDetailQuery.isFetching}
                error={eventDetailQuery.error ? String(eventDetailQuery.error) : null}
                onRespond={openRespond}
              />
            ) : null}
          </div>
        </div>
      )}

      {respondOpen && focused && (
        <RespondModal
          pid={pid}
          imagePath={imagePath}
          label={riskRow ? riskRow.reason || riskRow.rule_id : focused.title}
          terminated={terminated}
          blocked={blocked}
          onTerminate={() => {
            if (!pid) return;
            terminate.mutate(pid, {
              onSuccess: () => { setTerminated(true); setRespondOpen(false); notice('进程已终止'); refreshLists(); },
              onError: () => notice('终止失败：请查看服务端错误'),
            });
          }}
          onBlock={() => {
            if (!imagePath) return;
            const ruleName2 = defaultRuleName(imagePath);
            const op = blocked
              ? () => unblock.mutate(ruleName2, {
                onSuccess: () => { setBlocked(false); setRespondOpen(false); notice('已解除外联阻断'); },
                onError: () => notice('解除失败：请查看服务端错误'),
              })
              : () => block.mutate({ path: imagePath, ruleName: ruleName2 }, {
                onSuccess: () => { setBlocked(true); setRespondOpen(false); notice('已阻断该程序外联'); },
                onError: () => notice('阻断失败：请查看服务端错误'),
              });
            op();
          }}
          onClose={() => setRespondOpen(false)}
        />
      )}

      {trustOpen && (
        <TrustModal
          kind={trustKind}
          value={trustValue}
          error={trustError}
          onKind={setTrustKind}
          onValue={(v) => { setTrustValue(v); setTrustError(null); }}
          onSave={async () => {
            const value = trustValue.trim();
            const validators: Record<TrustKind, (v: string) => boolean> = {
              sha256: (v) => /^[0-9a-f]{64}$/i.test(v),
              process_name: (v) => /^[^\\/:*?"<>|]+\.\w+$/i.test(v),
              process_path: (v) => /^[a-z]:\\/i.test(v) || v.startsWith('\\\\'),
              file_path_prefix: (v) => /^[a-z]:\\/i.test(v) || v.startsWith('\\\\'),
            };
            if (!validators[trustKind](value)) {
              setTrustError('请输入有效的匹配值');
              return;
            }
            try {
              await addTrust({ kind: trustKind, value });
              setTrustOpen(false);
              notice('已加入信任 · 仅抑制后续匹配告警');
              refreshLists();
            } catch {
              setTrustError('保存失败：请稍后重试');
            }
          }}
          onClose={() => setTrustOpen(false)}
        />
      )}
    </section>
  );
}

function riskItems(items: RiskEventSummary[]): RiskEventSummary[] {
  return items.filter((e) => e.rule_id.startsWith('detect.persistence'));
}

/** 提醒详情：原型 evidence() 布局 + 真实风险详情/关联数据。 */
function AlertEvidence({ row, ruleLabel, detail, detailLoading, detailError, bundle, bundleLoading, dropKind, review, onReview, onTrust, onRespond, onQuarantine, onInvestigate, terminated, blocked }: {
  row: RiskEventSummary;
  ruleLabel: string;
  detail: import('../../types/api').RiskEventDetail | null;
  detailLoading: boolean;
  detailError: string | null;
  bundle: import('../../types/api').CorrelationProcessBundle | null;
  bundleLoading: boolean;
  dropKind: 'suspicious' | 'malicious' | null;
  review: ReviewStatus | undefined;
  onReview: (status?: ReviewStatus) => void;
  onTrust: () => void;
  onRespond: () => void;
  onQuarantine: () => void;
  onInvestigate: () => void;
  terminated: boolean;
  blocked: boolean;
}) {
  const [showRaw, setShowRaw] = useState(false);
  const channel = channelOf(row.rule_id);
  const process = bundle?.process ?? null;
  const parent = bundle?.parent.state === 'resolved' ? bundle.parent.candidates[0] : null;
  const evidence: Record<string, unknown> = (detail?.evidence ?? {}) as Record<string, unknown>;
  const sha = (evidence as { sha256?: unknown }).sha256 ?? (evidence as { hash?: unknown }).hash ?? null;
  const timeline = (bundle?.timeline.items ?? []).slice(0, 8);

  return (
    <>
      <div className="detailHead">
        <div className="row">
          <span className="tag" style={{ color: channel.color }}><Icon name={channel.icon} size={14} />{ruleLabel}</span>
          <span className={`tag ${review ? 'safe' : 'warn'}`}>{review === 'ignored' ? '已忽略' : review ? '已确认' : '待确认'}</span>
          {terminated && <span className="tag">已终止</span>}
          {blocked && <span className="tag warn">已阻断外联</span>}
        </div>
        <span className="time mut">{dayjs(row.detected_at).format('HH:mm:ss')} · ETW</span>
      </div>
      <h2>{fileDropKind(row.rule_id) ? (fileDropDisplay(row.reason, fileDropKind(row.rule_id)!).text) : (row.reason || ruleLabel)}</h2>
      {detailError && <p className="amber">详情读取失败：{detailError}</p>}
      {detailLoading && !detail && <p>正在读取详情…</p>}
      <p>{row.reason}</p>
      <div className="actions">
        <Btn icon={review === 'read' ? 'undo' : 'check'} variant="lime" onClick={() => onReview(review === 'read' ? undefined : 'read')}>
          {review === 'read' ? '撤回确认' : '标记已确认'}
        </Btn>
        <Btn onClick={onRespond}>响应操作<Icon name="down" size={14} /></Btn>
        <Btn variant="flat" icon="trust" onClick={onTrust}>添加信任</Btn>
        {dropKind && <Btn icon="vault" onClick={onQuarantine}>移至隔离区</Btn>}
        <Btn variant="flat" icon="tree" onClick={onInvestigate}>深入关联调查</Btn>
      </div>

      <h3 className="block">进程关系</h3>
      {bundleLoading && !bundle ? (
        <p>正在归因进程实例…</p>
      ) : process ? (
        <div className="graph">
          <button type="button" className="">
            <Icon name="tree" size={20} color={channel.color} />
            {parent?.process_name ?? '未观测到父进程'}
            <small>{parent?.pid ? `PID ${parent.pid}` : bundle?.parent.state === 'unresolved' ? '未归因' : '父进程'}</small>
          </button>
          <span className="edge" />
          <button type="button" className="chosen">
            <Icon name="cpu" size={20} color="#c1fa71" />
            {process.process_name ?? '未知进程'}
            <small>{process.pid ? `PID ${process.pid}` : 'PID 未知'} · {process.status === 'exited' ? '已退出' : '已记录'}</small>
          </button>
          <span className="edge" />
          <button type="button">
            <Icon name={channel.icon} size={20} color={channel.color} />
            {channel.label}对象
            <small>{String((evidence as { file_path?: unknown }).file_path ?? (evidence as { path?: unknown }).path ?? (evidence as { remote_addr?: unknown }).remote_addr ?? (evidence as { query_name?: unknown }).query_name ?? '—')}</small>
          </button>
        </div>
      ) : (
        <div className="graph">
          <button type="button">
            <Icon name="cpu" size={20} />
            未关联到进程实例
            <small>该提醒未携带进程实例标识</small>
          </button>
        </div>
      )}

      <h3 className="block">证据时间线</h3>
      {timeline.length === 0 ? (
        <p>{bundle?.timeline.items.length === 0 ? '关联窗口内没有其他引用事件。' : '关联时间线不可用。'}</p>
      ) : timeline.map((item) => (
        <div className="evidence" key={`${item.event_id}:${item.event_time}`}>
          <span className="time">{dayjs(item.event_time).format('HH:mm:ss')}</span>
          <i style={{ background: eventChannel(item.event_type).color }} />
          <div>
            <strong>{eventChannel(item.event_type).label}事件 · {item.event_id.slice(0, 8)}</strong>
            <p>{item.related_entity ?? item.source}</p>
          </div>
        </div>
      ))}

      {kv('进程实例', process ? `${process.process_name ?? '未知'} · PID ${process.pid ?? '—'}` : (row.process_instance_id ?? '未归因'))}
      {kv('采集来源', detail?.source ?? row.rule_id)}
      {sha ? <div className="kv"><span>SHA-256</span><span className="mono">{String(sha)}</span></div> : null}
      {kv('关联依据', bundle ? (bundle.process.completeness === 'complete' ? '父子关系完整' : `完整性：${bundle.process.completeness}`) : '不可用')}

      <div className="wide" style={{ borderBottom: 0 }}>
        <Btn variant="flat" onClick={() => setShowRaw((v) => !v)}>
          {showRaw ? '收起原始证据' : '展开原始证据'}
        </Btn>
      </div>
      {showRaw && (
        <div className="payload-view">{JSON.stringify(detail?.evidence ?? {}, null, 2)}</div>
      )}
      <p style={{ marginTop: 17, fontSize: 12 }}>
        确认仅表示已阅，不影响后续检测；信任规则仅抑制匹配的新告警。
        {dropKind === 'malicious' && ' 该文件已命中本机黑名单。'}
      </p>
    </>
  );
}

/** 活动详情：原始事件载荷 + 真实字段。 */
function EventEvidence({ eventId, eventTime, detail, loading, error, onRespond }: {
  eventId: string;
  eventTime: string;
  detail: import('../../types/api').EventDetail | null;
  loading: boolean;
  error: string | null;
  onRespond: () => void;
}) {
  const [showRaw, setShowRaw] = useState(false);
  const payload = (detail?.payload ?? {}) as Record<string, unknown>;
  const channel = detail ? eventChannel(detail.event_type) : { icon: 'pulse', color: '#c1fa71', label: '事件' };
  const pid = Number(payload.pid ?? 0) || null;
  const target = String(
    payload.file_path ?? payload.path ?? payload.remote_addr ?? payload.query_name ?? payload.image_path ?? detail?.summary ?? '—',
  );
  return (
    <>
      <div className="detailHead">
        <div className="row">
          <span className="tag" style={{ color: channel.color }}><Icon name={channel.icon} size={14} />{channel.label}</span>
          {detail?.processing_status && <span className="tag">{detail.processing_status}</span>}
        </div>
        <span className="time mut">{eventTime ? dayjs(eventTime).format('HH:mm:ss') : '—'} · {detail?.source ?? 'ETW'}</span>
      </div>
      <h2>{detail?.summary || `${channel.label}事件 · ${eventId.slice(0, 8)}`}</h2>
      {error && <p className="amber">详情读取失败：{error}</p>}
      {loading && !detail && <p>正在读取详情…</p>}
      <p>{detail?.summary ?? '本条事件未提供摘要文本。'}</p>
      <div className="actions">
        <Btn onClick={onRespond}>响应操作<Icon name="down" size={14} /></Btn>
      </div>
      {kv('进程实例', pid ? `PID ${pid}` : (String(payload.image_path ?? '未记录')))}
      {kv('关联对象', target)}
      <div className="kv"><span>事件编号</span><span className="mono">{eventId}</span></div>
      <div className="wide" style={{ borderBottom: 0 }}>
        <Btn variant="flat" onClick={() => setShowRaw((v) => !v)}>
          {showRaw ? '收起原始载荷' : '展开原始载荷'}
        </Btn>
      </div>
      {showRaw && <div className="payload-view">{JSON.stringify(payload, null, 2)}</div>}
    </>
  );
}

/** 响应操作弹层：仅展示后端真实支持的操作；缺少归因时如实说明。 */
function RespondModal({ pid, imagePath, label, terminated, blocked, onTerminate, onBlock, onClose }: {
  pid: number | null;
  imagePath: string | null;
  label: string;
  terminated: boolean;
  blocked: boolean;
  onTerminate: () => void;
  onBlock: () => void;
  onClose: () => void;
}) {
  const [confirming, setConfirming] = useState<null | 'kill' | 'block'>(null);
  return confirming ? (
    <ConfirmModal
      title={confirming === 'kill' ? '终止进程' : blocked ? '解除外联阻断' : '阻断程序外联'}
      description={`${label}${pid ? ` · PID ${pid}` : ''}。${confirming === 'kill' ? '未保存的更改可能丢失。' : '该程序的网络访问策略将随之更改。'}`}
      onConfirm={() => { const op = confirming; setConfirming(null); if (op === 'kill') onTerminate(); else onBlock(); }}
      onClose={() => setConfirming(null)}
    />
  ) : (
    <AegirnModal title="响应操作" onClose={onClose}>
      <p>{label}{pid ? ` · PID ${pid}` : ''}</p>
      <button type="button" className="menuBtn" disabled={!imagePath} onClick={() => setConfirming('block')}>
        <Icon name="net" size={20} color="#c1fa71" />
        <span className="grow">
          {blocked ? '解除外联阻断' : '阻断程序外联'}
          <small>Windows 防火墙 · 按程序设置出站规则{imagePath ? '' : ' · 缺少映像路径，无法执行'}</small>
        </span>
        <Icon name="right" size={16} color="#939aa4" />
      </button>
      <button type="button" className="menuBtn" disabled={!pid || terminated} onClick={() => setConfirming('kill')}>
        <Icon name="stop" size={20} color="#c1fa71" />
        <span className="grow">
          终止进程
          <small>仅针对当前进程实例{pid ? '' : ' · 缺少 PID 归因，无法执行'}{terminated ? ' · 该实例已终止' : ''}</small>
        </span>
        <Icon name="right" size={16} color="#939aa4" />
      </button>
    </AegirnModal>
  );
}

/** 添加信任弹层：真实 POST /settings/trust，含校验。 */
function TrustModal({ kind, value, error, onKind, onValue, onSave, onClose }: {
  kind: TrustKind;
  value: string;
  error: string | null;
  onKind: (kind: TrustKind) => void;
  onValue: (value: string) => void;
  onSave: () => void;
  onClose: () => void;
}) {
  return (
    <AegirnModal title="添加信任" onClose={onClose}>
      <p>仅抑制匹配的新告警。进程名和路径前缀可能匹配多个程序。</p>
      <form
        onSubmit={(e) => { e.preventDefault(); void onSave(); }}
      >
        <label className="field">
          匹配方式
          <select value={kind} onChange={(e) => { onKind(e.target.value as TrustKind); onValue(''); }}>
            <option value="sha256">SHA-256</option>
            <option value="process_name">进程名称</option>
            <option value="process_path">完整路径</option>
            <option value="file_path_prefix">路径前缀</option>
          </select>
        </label>
        <label className="field">
          匹配值
          <input value={value} maxLength={512} required onChange={(e) => onValue(e.target.value)} />
        </label>
        {error && <div className="formError">{error}</div>}
        <div className="actions">
          <button type="submit" className="btn lime">保存规则</button>
        </div>
      </form>
    </AegirnModal>
  );
}
