import { useEffect, useMemo, useRef, useState, type CSSProperties } from 'react';
import dayjs from 'dayjs';
import { useApiQuery, useHealthQuery, useNetworkStatsQuery, useDnsStatsQuery, useRiskEventListQuery } from '../../services/queries';
import { decodeEventPage } from '../../services/decoders';
import { buildEventQuery } from '../events/query';
import { buildNetworkStatsQuery } from '../network/query';
import { buildDnsStatsQuery } from '../dns/query';
import { buildRiskEventQuery } from '../detection/query';
import { reviewId } from '../detection/review';
import type { Reviews } from '../detection/review';
import type { EventPage, RiskEventSummary, SystemStatusResponse } from '../../types/api';
import { CHIP_SVG, useFiberScene } from '../dashboard/DeviceScene';
import { Icon } from '../../lib/icons';
import { Btn } from './ui';

const EVENT_SAMPLE = 100;
const PERIOD_HOURS = [1, 6, 24];
const PERIOD_LABEL = ['最近 1 小时', '最近 6 小时', '最近 24 小时'];
/** 通道与原型 ch[] 一致：颜色即视觉编码。 */
const CHANNELS = [
  { key: 'process', icon: 'cpu', label: '进程', color: '#c1fa71' },
  { key: 'file', icon: 'file', label: '文件', color: '#7bd7ff' },
  { key: 'network', icon: 'net', label: '网络', color: '#5ee5c9' },
  { key: 'dns', icon: 'dns', label: 'DNS', color: '#b4a1ff' },
  { key: 'persistence', icon: 'layers', label: '持久化', color: '#ffa77f' },
];

function decodeSystemStatus(value: unknown): SystemStatusResponse {
  return value as SystemStatusResponse;
}

/** Windows 版本取自浏览器真实信息；主机名前端不可得，由父级决定展示口径。 */
function useWindowsLabel(): string | null {
  const [label, setLabel] = useState<string | null>(null);
  useEffect(() => {
    const uad = (navigator as unknown as {
      userAgentData?: { getHighEntropyValues: (keys: string[]) => Promise<{ platformVersion?: string }> };
    }).userAgentData;
    if (uad?.getHighEntropyValues) {
      uad.getHighEntropyValues(['platformVersion'])
        .then((v) => {
          const major = Number((v.platformVersion ?? '0').split('.')[0]);
          setLabel(`Windows ${major >= 13 ? 11 : 10}`);
        })
        .catch(() => setLabel(null));
      return;
    }
    if (/Windows NT 10\.0/.test(navigator.userAgent)) setLabel('Windows');
  }, []);
  return label;
}

function formatUptime(seconds: number | null | undefined): string | null {
  if (seconds == null || !Number.isFinite(seconds) || seconds < 0) return null;
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  if (days > 0) return `${days} 天 ${hours} 小时`;
  if (hours > 0) return `${hours} 小时 ${Math.floor((seconds % 3600) / 60)} 分钟`;
  return `${Math.max(1, Math.floor(seconds / 60))} 分钟`;
}

export default function HomePage({ reviews, pendingCount, onGo, onOpenAlert, onOpenMachine }: {
  reviews: Reviews;
  pendingCount: number;
  onGo: (view: number) => void;
  onOpenAlert: (event: RiskEventSummary) => void;
  onOpenMachine: () => void;
}) {
  const [period, setPeriod] = useState(0);
  const [paused, setPaused] = useState(false);
  const [hot, setHot] = useState(-1);
  const [anchor, setAnchor] = useState(() => dayjs());
  const start = useMemo(() => anchor.subtract(PERIOD_HOURS[period], 'hour'), [anchor, period]);
  const silkRef = useRef<HTMLCanvasElement>(null);
  const barsRef = useRef<HTMLCanvasElement>(null);
  const nodeRefs = useRef<Array<HTMLElement | null>>([]);
  const waveRef = useRef<HTMLDivElement>(null);
  const [tip, setTip] = useState<{ left: number; text: string } | null>(null);
  useFiberScene(silkRef, nodeRefs, CHANNELS.map((c) => c.color), hot, paused);

  const healthQuery = useHealthQuery(paused ? false : 60_000);
  const statusQuery = useApiQuery(['system', 'status'], '/api/v1/system/status', decodeSystemStatus, { refetchInterval: paused ? false : 60_000 });
  const riskQuery = useRiskEventListQuery(buildRiskEventQuery({ limit: EVENT_SAMPLE }), paused ? false : 60_000);
  const procQuery = useApiQuery(
    ['home', 'events', 'process', start.toISOString(), anchor.toISOString()],
    buildEventQuery({ start, end: anchor, eventType: 'process', order: 'desc', pageSize: EVENT_SAMPLE }),
    decodeEventPage,
    { refetchInterval: paused ? false : 60_000 },
  );
  const fileQuery = useApiQuery(
    ['home', 'events', 'file', start.toISOString(), anchor.toISOString()],
    buildEventQuery({ start, end: anchor, eventType: 'file', order: 'desc', pageSize: EVENT_SAMPLE }),
    decodeEventPage,
    { refetchInterval: paused ? false : 60_000 },
  );
  const netQuery = useNetworkStatsQuery(buildNetworkStatsQuery({ from: start.toISOString(), to: anchor.toISOString() }), paused ? false : 60_000);
  const dnsQuery = useDnsStatsQuery(buildDnsStatsQuery({ from: start.toISOString(), to: anchor.toISOString() }), paused ? false : 60_000);
  const eventsQuery = useApiQuery(
    ['home', 'events', 'all', start.toISOString(), anchor.toISOString()],
    buildEventQuery({ start, end: anchor, order: 'desc', pageSize: EVENT_SAMPLE }),
    decodeEventPage,
    { refetchInterval: paused ? false : 60_000 },
  );

  const osLabel = useWindowsLabel();
  const health = healthQuery.data ?? null;
  const ok = health?.status === 'healthy' && health.database_ok;
  const uptime = formatUptime(statusQuery.data?.uptime_seconds);

  const riskItems = riskQuery.data?.items ?? [];
  const riskInWindow = riskItems.filter((e) => dayjs(e.detected_at).valueOf() >= start.valueOf());
  const pendingFlags = riskInWindow
    .filter((e) => !reviews[reviewId(e)])
    .map((e) => {
      const span = anchor.diff(start, 'millisecond') || 1;
      const fraction = Math.min(1, Math.max(0, dayjs(e.detected_at).diff(start, 'millisecond') / span));
      return { event: e, fraction, label: `${dayjs(e.detected_at).format('HH:mm:ss')} ${e.reason || ''}` };
    })
    .sort((a, b) => a.fraction - b.fraction);

  // 持久化通道：真实风险事件（detect.persistence*）计数。
  const persistenceCount = riskInWindow.filter((e) => e.rule_id.startsWith('detect.persistence')).length;
  const sampled = (page: EventPage | null | undefined, failure: unknown): string => {
    if (failure) return '不可用';
    if (!page) return '—';
    return page.items.length === 0 ? '0' : page.next_cursor ? `${page.items.length}+` : String(page.items.length);
  };
  const counts: string[] = [
    sampled(procQuery.data, procQuery.error),
    sampled(fileQuery.data, fileQuery.error),
    netQuery.error ? '不可用' : netQuery.data ? String(netQuery.data.total) : '—',
    dnsQuery.error ? '不可用' : dnsQuery.data ? String(dnsQuery.data.total) : '—',
    riskQuery.error ? '不可用' : String(persistenceCount),
  ];

  // 回放密度：真实事件按 48 桶聚合；绘制沿用原型 5px 柱 + 琥珀旗标相邻柱。
  const buckets = useMemo(() => {
    const list = eventsQuery.data?.items ?? [];
    const span = anchor.diff(start, 'millisecond') || 1;
    const result = Array.from({ length: 48 }, (_, i) => {
      const bucketStart = start.add((span * i) / 48, 'millisecond');
      return { label: bucketStart.format('HH:mm'), count: 0 };
    });
    for (const item of list) {
      const t = dayjs(item.event_time);
      if (!t.isValid()) continue;
      const offset = t.diff(start, 'millisecond');
      if (offset < 0 || offset > span) continue;
      result[Math.min(47, Math.floor((offset / span) * 48))].count += 1;
    }
    return result;
  }, [eventsQuery.data, start, anchor]);

  // 时间刻度：以当前时刻为终点的 7 个真实刻度（10 分钟 / 1 小时 / 4 小时步长）。
  const times = useMemo(() => {
    const steps = [10, 60, 240][period];
    const end = anchor;
    return Array.from({ length: 7 }, (_, i) => end.subtract((6 - i) * steps, 'minute').format('HH:mm'));
  }, [anchor, period]);

  useEffect(() => {
    const el = barsRef.current;
    if (!el) return;
    const w = el.clientWidth;
    const h = el.clientHeight;
    if (!w || !h) return;
    const c = el.getContext('2d');
    if (!c) return;
    el.width = w * 2;
    el.height = h * 2;
    c.setTransform(2, 0, 0, 2, 0, 0);
    c.clearRect(0, 0, w, h);
    const n = Math.floor(w / 5);
    const max = Math.max(...buckets.map((b) => b.count), 1);
    for (let j = 0; j < n; j++) {
      const p = j / n;
      const index = Math.min(47, Math.floor(p * 48));
      const val = Math.min(1, buckets[index].count / max);
      const barH = Math.max(2, h * val * 0.92);
      const nearFlag = pendingFlags.some((f) => Math.abs(f.fraction - p) < 2.5 / w);
      c.fillStyle = nearFlag ? '#ffc170' : val > 0.58 ? '#bdea83' : val > 0.34 ? '#8eb370' : '#55664f';
      c.fillRect(j * 5, h - barH, 2.7, barH);
    }
  }, [buckets, pendingFlags, anchor, start, period]);

  function onWaveMove(e: React.MouseEvent) {
    const box = waveRef.current?.getBoundingClientRect();
    if (!box) return;
    const p = Math.min(1, Math.max(0, (e.clientX - box.left) / box.width));
    const index = Math.min(buckets.length - 1, Math.floor(p * buckets.length));
    const bucket = buckets[index];
    const minutes = PERIOD_HOURS[period] * 60 * (1 - p);
    const at = anchor.subtract(minutes, 'minute').format('HH:mm');
    setTip({ left: Math.min(box.width - 69, Math.max(70, p * box.width)), text: `${at} · ${bucket.count} 事件` });
  }

  function onWaveClick(e: React.MouseEvent) {
    e.stopPropagation();
    onGo(2);
  }

  const changePeriod = () => {
    setPeriod((value) => (value + 1) % 3);
    setAnchor(dayjs());
  };

  const totalCount = buckets.reduce((sum, b) => sum + b.count, 0);
  const sampledNote = eventsQuery.data?.next_cursor ? `（接口无总数，显示最近 ${EVENT_SAMPLE} 条采样）` : '（接口无总数，显示窗口采样）';

  return (
    <div className="home">
      <div className="intro between">
        <section>
          <div className="heroTitle">
            <Icon name={ok ? 'shield' : 'alert'} size={42} color={ok ? '#c1fa71' : '#ffc170'} />
            <h1>{healthQuery.isPending ? '正在检查防护状态' : ok ? '正在保护这台电脑' : '防护需要关注'}</h1>
          </div>
          <div className="subline row">
            <span>
              {healthQuery.error
                ? '安全服务离线，无法确认防护状态'
                : uptime ? <>已连续守护 <b>{uptime}</b></> : '服务运行时长未知'}
            </span>
            <span className="sep" />
            <button
              type="button"
              onClick={() => onGo(2)}
              title={`接口未提供事件总数；${sampledNote}`}
            >
              本窗口已记录 <b>{totalCount}</b> 个事件 <Icon name="right" size={14} />
            </button>
          </div>
        </section>
        <div className="row">
          <Btn icon="tune" onClick={onOpenMachine}>防护设置</Btn>
          <Btn icon="bell" variant="lime" onClick={() => onGo(1)}>
            {pendingCount ? <>待确认提醒 <span className="smCount">{pendingCount}</span></> : '查看安全提醒'}
          </Btn>
        </div>
      </div>
      <div className="scene">
        <canvas ref={silkRef} aria-hidden="true" />
        <button type="button" className="machine" title="查看本机服务与采集状态" onClick={onOpenMachine}>
          <span aria-hidden="true" dangerouslySetInnerHTML={{ __html: CHIP_SVG }} />
          <span className="machName">
            <span className="name"><span className="dot" />本机设备</span>
            <span className="mut">{osLabel ?? 'Windows'}　·　主机名接口未提供</span>
          </span>
        </button>
        <div className="channels">
          {CHANNELS.map((channel, i) => (
            <button
              key={channel.key}
              type="button"
              className={`stream${hot === i ? ' lit' : ''}`}
              style={{ '--t': channel.color } as CSSProperties}
              onMouseEnter={() => setHot(i)}
              onMouseLeave={() => setHot(-1)}
              onFocus={() => setHot(i)}
              onBlur={() => setHot(-1)}
              onClick={() => onGo(2)}
              title={`查看近 ${PERIOD_HOURS[period]} 小时${channel.label}活动`}
            >
              <span className="node" ref={(el) => { nodeRefs.current[i] = el; }}>
                <Icon name={channel.icon} size={26} />
              </span>
              <span className="name">{channel.label}</span>
              <span className="num">{counts[i]}</span>
              <Icon name="right" size={17} />
            </button>
          ))}
        </div>
      </div>
      <section className="timelineBox">
        <div className="timelineTop">
          <div className="row">
            <h3>活动回放</h3>
            <span className="realtime flex">{paused ? '已暂停' : <span className="dot" />}{paused ? '' : '实时'}</span>
            <span className="sep" />
            <button type="button" className="mut flex" onClick={() => onGo(1)}>
              <span className="amber">◆</span> {pendingCount} 条待确认
            </button>
          </div>
          <div className="row">
            <Btn
              variant=""
              onClick={() => setPaused((v) => !v)}
              icon={paused ? 'play' : 'pause'}
              title={paused ? '恢复实时刷新' : '暂停实时刷新'}
            >
              <span className="hidden">{paused ? '恢复' : '暂停'}</span>
            </Btn>
            <Btn onClick={changePeriod}>{PERIOD_LABEL[period]}<Icon name="down" size={13} /></Btn>
            <Btn variant="flat" onClick={() => onGo(2)}>全部活动<Icon name="arrow" size={15} /></Btn>
          </div>
        </div>
        <div className="ruler">
          <div
            className="wave"
            ref={waveRef}
            onMouseMove={onWaveMove}
            onMouseLeave={() => setTip(null)}
            onClick={onWaveClick}
            role="img"
            aria-label={`活动回放：${PERIOD_LABEL[period]}，共 ${totalCount} 条事件采样，${pendingFlags.length} 条待确认告警标记。`}
            tabIndex={0}
            onKeyDown={(e) => { if (e.key === 'Enter' && pendingFlags[0]) onOpenAlert(pendingFlags[0].event); }}
          >
            <canvas ref={barsRef} />
            {tip && <div className="waveTip" style={{ left: tip.left }}>{tip.text}</div>}
            {pendingFlags.map((flag) => (
              <button
                key={reviewId(flag.event)}
                type="button"
                className="flag"
                style={{ left: `${flag.fraction * 100}%` }}
                title={flag.label}
                onClick={(e) => { e.stopPropagation(); onOpenAlert(flag.event); }}
              />
            ))}
          </div>
          <div className="times">
            {times.map((t) => <span key={t}>{t}</span>)}
          </div>
        </div>
      </section>
    </div>
  );
}
