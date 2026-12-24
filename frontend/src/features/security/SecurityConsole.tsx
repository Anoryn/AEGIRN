import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { apiGet, apiPost, apiPut } from '../../services/http';
import './security.css';

type Json = any;

const TABS = [
  '安全总览', '实时防护', '病毒查杀', '文件防护', '网络防护', '勒索防护', '行为检测', '威胁告警',
  '自动响应', '隔离区', '威胁情报', '防护策略', '系统工具', '安全日志', '调查溯源', '安全报告', '系统设置',
];

function useAsync<T = Json>(loader: () => Promise<T>, deps: Json[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  useEffect(() => {
    let alive = true;
    setLoading(true);
    loader()
      .then((value) => { if (alive) { setData(value); setError(''); } })
      .catch((e: Json) => { if (alive) setError(String(e?.message ?? e)); })
      .finally(() => { if (alive) setLoading(false); });
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);
  return { data, error, loading, reload };
}

function fmtBytes(value: Json): string {
  const n = Number(value ?? 0);
  if (!Number.isFinite(n)) return '-';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let v = n; let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

function JSONView({ value, maxHeight }: { value: Json; maxHeight?: number }) {
  let text = '';
  try { text = JSON.stringify(value, null, 2); } catch { text = String(value); }
  return <pre className="sec-pre" style={maxHeight ? { maxHeight } : undefined}>{text}</pre>;
}

function ErrorLine({ text }: { text?: string }) {
  if (!text) return null;
  return <div className="sec-error">{text}</div>;
}

function Btn({ children, onClick, kind, disabled, title }: {
  children: ReactNode; onClick?: () => void; kind?: 'primary' | 'danger'; disabled?: boolean; title?: string;
}) {
  return (
    <button type="button" title={title} className={`sec-btn ${kind ?? ''}`} disabled={disabled} onClick={onClick}>
      {children}
    </button>
  );
}

function Card({ title, children }: { title: string; children: ReactNode }) {
  return <div className="sec-card"><h3>{title}</h3>{children}</div>;
}

function KV({ k, v }: { k: string; v: ReactNode }) {
  return <div className="kv"><span>{k}</span><span>{v}</span></div>;
}

function Toast({ text }: { text: string }) {
  if (!text) return null;
  return <div className="sec-note" style={{ color: 'var(--hi)' }}>{text}</div>;
}

function DataTable({ rows, maxRows = 200 }: { rows: Json[]; maxRows?: number }) {
  if (!Array.isArray(rows) || rows.length === 0) return <div className="sec-note">暂无数据</div>;
  const keys = Object.keys(rows[0] ?? {}).slice(0, 9);
  return (
    <div className="sec-table-wrap">
      <table className="sec-table">
        <thead><tr>{keys.map((k) => <th key={k}>{k}</th>)}</tr></thead>
        <tbody>
          {rows.slice(0, maxRows).map((row, idx) => (
            <tr key={row.id ?? row.name ?? idx}>
              {keys.map((k) => {
                const v = row[k];
                const cell = v == null ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v);
                return <td key={k} className={typeof v === 'string' && v.length > 40 ? 'mono' : ''}>{cell}</td>;
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Pager({ page, total, limit, onPage }: { page: number; total: number; limit: number; onPage: (p: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / Math.max(1, limit)));
  return (
    <div className="sec-pager">
      <span>共 {total} 条 · 第 {page}/{pages} 页</span>
      <Btn disabled={page <= 1} onClick={() => onPage(page - 1)}>上一页</Btn>
      <Btn disabled={page >= pages} onClick={() => onPage(page + 1)}>下一页</Btn>
    </div>
  );
}

async function downloadJson(name: string, value: Json) {
  const blob = new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = name; a.click();
  URL.revokeObjectURL(url);
}

// ---------------------------------------------------------------------------
// 1. 安全总览
// ---------------------------------------------------------------------------

function OverviewPanel({ go }: { go: (tab: number) => void }) {
  const st = useAsync(() => apiGet<Json>('/api/v1/protection/status'), []);
  const th = useAsync(() => apiGet<Json>('/api/v1/threats?limit=6&sort=desc'), []);
  const m = st.data?.modules ?? {};
  return (
    <div>
      <ErrorLine text={st.error || th.error} />
      <div className="sec-grid">
        <Card title="文件安全引擎">
          <KV k="YARA 规则集" v={m.file_security?.yara?.rule_sets ?? '-'} />
          <KV k="启用规则数" v={<span className="sec-ok">{m.file_security?.yara?.enabled_rules ?? '-'}</span>} />
          <KV k="编译错误" v={m.file_security?.yara?.has_compile_errors ? <span className="sec-bad">存在</span> : '无'} />
          <KV k="情报版本" v={m.file_security?.intel?.version ?? '-'} />
          <KV k="IOC 数量" v={m.file_security?.intel?.ioc_count ?? '-'} />
        </Card>
        <Card title="实时与网络防护">
          <KV k="WFP 引擎" v={m.wfp?.engine_open ? <span className="sec-ok">已打开</span> : <span className="sec-warn">未打开</span>} />
          <KV k="WFP 阻断规则" v={m.wfp?.filter_count ?? 0} />
          <KV k="驱动状态" v={m.self_protection?.driver_status === 'loaded' ? <span className="sec-ok">已加载</span> : <span className="sec-warn">未加载</span>} />
          <KV k="完整性校验" v={m.self_protection?.integrity ? (m.self_protection.integrity.ok ? <span className="sec-ok">通过</span> : <span className="sec-bad">异常</span>) : '未初始化'} />
        </Card>
        <Card title="行为与反勒索">
          <KV k="行为规则" v={`${m.behavior?.enabled ?? 0} / ${m.behavior?.rules ?? 0} 启用`} />
          <KV k="诱捕文件" v={m.ransomware?.canaries ?? 0} />
          <KV k="诱捕告警" v={m.ransomware?.canary_alerts ?? 0} />
          <KV k="可用备份" v={m.ransomware?.available_backups ?? 0} />
          <KV k="运行中扫描" v={m.scan?.running_tasks ?? 0} />
        </Card>
        <Card title="威胁与响应">
          <KV k="未处理威胁" v={<span className={(m.threats?.open ?? 0) > 0 ? 'sec-bad' : 'sec-ok'}>{m.threats?.open ?? 0}</span>} />
          <KV k="威胁总数" v={m.threats?.total ?? 0} />
          <KV k="自动响应" v={m.response?.policy?.enabled ? '已启用' : '已关闭'} />
          <KV k="自动响应阈值" v={m.response?.policy?.min_score_for_auto ?? '-'} />
          <KV k="高风险需确认" v={m.response?.policy?.require_confirmation_for_high_risk ? '是' : '否'} />
        </Card>
      </div>
      <div className="sec-bar">
        <Btn kind="primary" onClick={() => go(1)}>实时防护</Btn>
        <Btn onClick={() => go(2)}>病毒查杀</Btn>
        <Btn onClick={() => go(7)}>威胁告警</Btn>
        <Btn onClick={() => go(16)}>导出安全报告</Btn>
        <Btn onClick={() => { st.reload(); th.reload(); }}>刷新</Btn>
      </div>
      <Card title="最近威胁事件">
        {th.loading ? <div className="sec-note">加载中…</div> : (
          <DataTable rows={(th.data?.items ?? []).map((t: Json) => ({
            event_time: t.event_time, source_module: t.source_module, threat_type: t.threat_type,
            severity: t.severity, risk_score: t.risk_score, status: t.status, message: t.message,
          }))} />
        )}
      </Card>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 2. 实时防护
// ---------------------------------------------------------------------------

const FLAG_META: Array<[string, string]> = [
  ['paused', '全局暂停防护'],
  ['behavior_correlation', '行为关联检测'],
  ['malicious_file_drop', '恶意文件落地检测'],
  ['persistence_monitoring', '持久化入口监测'],
  ['large_file_monitoring', '大文件外发监测'],
];

function ProtectionFlagsForm({ title }: { title: string }) {
  const policy = useAsync(() => apiGet<Json>('/api/v1/protection/policy'), []);
  const [flags, setFlags] = useState<Json | null>(null);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  useEffect(() => { if (policy.data) setFlags(policy.data); }, [policy.data]);
  const save = async () => {
    if (!flags) return;
    if (window.confirm('确认更新运行时防护策略？降低防护强度的变更将立即生效。')) {
      try {
        const next = await apiPut<Json>('/api/v1/protection/policy', flags);
        setFlags(next); setMsg('防护策略已保存并立即生效'); setErr('');
      } catch (e: Json) { setErr(String(e?.message ?? e)); }
    }
  };
  return (
    <Card title={title}>
      <ErrorLine text={policy.error || err} />
      {flags ? (
        <>
          {FLAG_META.map(([key, label]) => (
            <label key={key} className="kv" style={{ cursor: 'pointer' }}>
              <span>{label}</span>
              <input type="checkbox" checked={Boolean(flags[key])}
                onChange={(e) => setFlags({ ...flags, [key]: e.target.checked })} />
            </label>
          ))}
          <div style={{ marginTop: 10 }}><Btn kind="primary" onClick={save}>保存防护策略</Btn></div>
          <Toast text={msg} />
        </>
      ) : <div className="sec-note">{policy.loading ? '加载中…' : '策略不可用'}</div>}
    </Card>
  );
}

function RealtimePanel() {
  const sp = useAsync(() => apiGet<Json>('/api/v1/self-protection/status'), []);
  const wfp = useAsync(() => apiGet<Json>('/api/v1/network/wfp/status'), []);
  return (
    <div>
      <ErrorLine text={sp.error || wfp.error} />
      <div className="sec-split">
        <ProtectionFlagsForm title="运行时防护开关" />
        <div>
          <Card title="Minifilter 文件过滤驱动">
            <KV k="驱动状态" v={sp.data?.driver?.loaded ? <span className="sec-ok">已加载</span> : <span className="sec-warn">未加载</span>} />
            <KV k="端口心跳" v={sp.data?.driver?.heartbeat_ok ? '正常' : '-'} />
            <KV k="详情" v={sp.data?.driver?.detail ?? '尚未部署驱动时显示未加载'} />
          </Card>
          <div style={{ height: 10 }} />
          <Card title="WFP 网络过滤引擎">
            <KV k="引擎会话" v={wfp.data?.engine_open ? <span className="sec-ok">已打开</span> : <span className="sec-warn">未打开</span>} />
            <KV k="内核网络事件采集" v={wfp.data?.net_events_enabled ? '已开启' : '未开启'} />
            <KV k="活动阻断规则" v={(wfp.data?.filters ?? []).length} />
            {wfp.data?.last_error && <div className="sec-error">{wfp.data.last_error}</div>}
          </Card>
        </div>
      </div>
      <div className="sec-note">
        实时文件事件由 ETW 采集器进入检测流水线；执行前阻断依赖 Minifilter 驱动部署并加载，网络阻断依赖 WFP 动态过滤器。
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 3. 病毒查杀
// ---------------------------------------------------------------------------

function ScanPanel() {
  const [kind, setKind] = useState('quick');
  const [target, setTarget] = useState('');
  const [page, setPage] = useState(1);
  const [status, setStatus] = useState('');
  const [tick, setTick] = useState(0);
  const [detail, setDetail] = useState<Json | null>(null);
  const [err, setErr] = useState('');
  const [msg, setMsg] = useState('');
  const tasks = useAsync(() => apiGet<Json>(`/api/v1/scan/tasks?page=${page}&limit=10${status ? `&status=${status}` : ''}`), [page, status, tick]);

  useEffect(() => {
    const timer = window.setInterval(() => setTick((t) => t + 1), 2500);
    return () => window.clearInterval(timer);
  }, []);

  const start = async () => {
    try {
      const res = await apiPost<Json>('/api/v1/scan/start', { kind, target });
      setMsg(`扫描任务已启动：${res.task_id}`); setErr(''); setTick((t) => t + 1);
    } catch (e: Json) { setErr(String(e?.message ?? e)); }
  };
  const openDetail = async (id: string) => {
    try { setDetail(await apiGet<Json>(`/api/v1/scan/tasks/${id}`)); } catch (e: Json) { setErr(String(e?.message ?? e)); }
  };
  const cancel = async (id: string) => {
    try { await apiPost(`/api/v1/scan/tasks/${id}/cancel`, {}); setMsg('已请求取消扫描'); setTick((t) => t + 1); }
    catch (e: Json) { setErr(String(e?.message ?? e)); }
  };
  const exportReport = async (id: string) => {
    try { await downloadJson(`aegirn-scan-${id}.json`, await apiGet<Json>(`/api/v1/scan/tasks/${id}/report`)); }
    catch (e: Json) { setErr(String(e?.message ?? e)); }
  };

  return (
    <div>
      <ErrorLine text={err} />
      <div className="sec-bar">
        <select value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="quick">快速扫描</option>
          <option value="full">全盘扫描</option>
          <option value="directory">文件夹扫描</option>
          <option value="file">单文件扫描</option>
          <option value="custom">自定义扫描（分号分隔路径）</option>
        </select>
        <input className="wide" placeholder="目标路径（快速/全盘扫描可留空；自定义扫描多个路径用 ; 分隔）"
          value={target} onChange={(e) => setTarget(e.target.value)} />
        <Btn kind="primary" onClick={start}>开始扫描</Btn>
        <select value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
          <option value="">全部状态</option><option value="running">运行中</option><option value="completed">已完成</option>
          <option value="cancelled">已取消</option><option value="failed">失败</option>
        </select>
      </div>
      <Toast text={msg} />
      <div className="sec-table-wrap">
        <table className="sec-table">
          <thead><tr><th>任务 ID</th><th>类型</th><th>目标</th><th>状态</th><th>进度</th><th>威胁</th><th>创建时间</th><th>操作</th></tr></thead>
          <tbody>
            {(tasks.data?.items ?? []).map((t: Json) => (
              <tr key={t.id}>
                <td className="mono">{t.id}</td><td>{t.kind}</td><td className="mono">{t.target || '-'}</td>
                <td><span className={`sec-badge ${t.status === 'completed' ? 'ok' : t.status === 'failed' ? 'bad' : 'warn'}`}>{t.status}</span></td>
                <td>{t.scanned_files}/{t.total_files || '?'} · {fmtBytes(t.bytes_scanned)}</td>
                <td>{t.threat_count}</td><td className="mono">{t.created_at}</td>
                <td>
                  <Btn onClick={() => openDetail(t.id)}>详情</Btn>{' '}
                  {t.status === 'running' && <Btn onClick={() => cancel(t.id)}>取消</Btn>}{' '}
                  <Btn onClick={() => exportReport(t.id)}>导出报告</Btn>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Pager page={page} limit={10} total={tasks.data?.total ?? 0} onPage={setPage} />
      {detail && (
        <div style={{ marginTop: 12 }}>
          <Card title={`任务详情 ${detail.id}`}>
            <KV k="状态" v={detail.status} />
            <KV k="扫描文件" v={`${detail.scanned_files} / ${detail.total_files}`} />
            <KV k="发现威胁" v={detail.threat_count} />
            {detail.error && <div className="sec-error">{detail.error}</div>}
            <div style={{ marginTop: 8 }}>
              <DataTable rows={(detail.results ?? []).map((r: Json) => ({
                file_path: r.file_path, verdict: r.verdict, rule_id: r.rule_id, severity: r.severity, sha256: r.sha256,
              }))} />
            </div>
          </Card>
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// 4. 文件防护
// ---------------------------------------------------------------------------

function FilePanel() {
  const [path, setPath] = useState('');
  const [identity, setIdentity] = useState<Json | null>(null);
  const [repKind, setRepKind] = useState('hash_white');
  const [repValue, setRepValue] = useState('');
  const [ruleId, setRuleId] = useState('');
  const [ruleName, setRuleName] = useState('');
  const [ruleSource, setRuleSource] = useState('');
  const [scanPath, setScanPath] = useState('');
  const [scanResult, setScanResult] = useState<Json | null>(null);
  const [err, setErr] = useState('');
  const [msg, setMsg] = useState('');
  const rep = useAsync(() => apiGet<Json>('/api/v1/reputation/list'), []);
  const yara = useAsync(() => apiGet<Json>('/api/v1/yara/rules'), []);

  const run = async (fn: () => Promise<void>) => { try { await fn(); setErr(''); } catch (e: Json) { setErr(String(e?.message ?? e)); } };
  const identify = () => run(async () => { setIdentity(await apiPost<Json>('/api/v1/files/identify', { path })); });
  const addRep = () => run(async () => { await apiPost('/api/v1/reputation/list', { kind: repKind, value: repValue, note: null }); setMsg('名单条目已添加'); rep.reload(); });
  const delRep = (kind: string, value: string) => run(async () => { await apiPost('/api/v1/reputation/list/remove', { kind, value }); rep.reload(); });
  const addRule = () => run(async () => {
    await apiPost('/api/v1/yara/rules', { id: ruleId, name: ruleName, enabled: true, source: ruleSource });
    setMsg('YARA 规则集已编译保存'); yara.reload();
  });
  const toggleRule = (id: string, enabled: boolean) => run(async () => { await apiPost('/api/v1/yara/rules/toggle', { id, enabled }); yara.reload(); });
  const delRule = (id: string) => run(async () => { if (window.confirm(`删除规则集 ${id}？`)) { await apiPost('/api/v1/yara/rules/delete', { id }); yara.reload(); } });
  const scan = () => run(async () => { setScanResult(await apiPost<Json>('/api/v1/yara/scan', { path: scanPath })); });

  return (
    <div>
      <ErrorLine text={err} />
      <div className="sec-split">
        <Card title="文件身份识别（SHA-256 / PE / Authenticode / 信誉）">
          <div className="sec-bar">
            <input className="wide" placeholder="文件绝对路径" value={path} onChange={(e) => setPath(e.target.value)} />
            <Btn kind="primary" onClick={identify}>识别</Btn>
          </div>
          {identity && (
            <>
              <KV k="SHA-256" v={identity.sha256} />
              <KV k="大小" v={`${identity.size} 字节`} />
              <KV k="签名状态" v={`${identity.signature?.status} (${identity.signature?.signer ?? '无签名者'})`} />
              <KV k="签名颁发者" v={identity.signature?.issuer ?? '-'} />
              <KV k="PE" v={identity.pe ? `${identity.pe.machine} / ${identity.pe.subsystem}` : identity.pe_error ?? '非 PE 文件'} />
              <KV k="信誉等级" v={<span className={identity.verdict === 'malicious' ? 'sec-bad' : identity.verdict === 'trusted' ? 'sec-ok' : ''}>{identity.verdict} (风险 {identity.reputation?.risk_score})</span>} />
              <KV k="信誉依据" v={(identity.reputation?.reasons ?? []).join('; ')} />
            </>
          )}
        </Card>
        <Card title="YARA 内存扫描">
          <div className="sec-bar">
            <input className="wide" placeholder="文件绝对路径" value={scanPath} onChange={(e) => setScanPath(e.target.value)} />
            <Btn kind="primary" onClick={scan}>扫描</Btn>
          </div>
          {scanResult && <JSONView value={scanResult} maxHeight={220} />}
        </Card>
      </div>
      <div className="sec-split" style={{ marginTop: 10 }}>
        <Card title="文件名单（白 / 黑 / 灰）">
          <div className="sec-bar">
            <select value={repKind} onChange={(e) => setRepKind(e.target.value)}>
              <option value="hash_white">可信哈希</option><option value="hash_black">恶意哈希</option>
              <option value="hash_gray">灰名单哈希</option><option value="path_white_prefix">可信路径前缀</option>
              <option value="path_black_prefix">恶意路径前缀</option><option value="signer_trusted">信任签名者</option>
              <option value="yara_exclusion">YARA 误报排除</option>
            </select>
            <input className="wide" placeholder="哈希 / 路径 / 签名者" value={repValue} onChange={(e) => setRepValue(e.target.value)} />
            <Btn onClick={addRep}>添加</Btn>
          </div>
          <DataTable rows={(rep.data?.items ?? []).map((r: Json) => ({ kind: r.kind, value: r.value, note: r.note }))} />
          <div className="sec-bar" style={{ marginTop: 8 }}>
            <input className="wide" placeholder="输入要移除的 value" value={repValue} onChange={(e) => setRepValue(e.target.value)} />
            <Btn kind="danger" onClick={() => delRep(repKind, repValue)}>移除该条目</Btn>
          </div>
        </Card>
        <Card title="YARA 规则集">
          <div className="sec-list">启用规则数：{yara.data?.enabled_rule_count ?? '-'}</div>
          {(yara.data?.rule_sets ?? []).map((r: Json) => (
            <div key={r.id} className="kv">
              <span>{r.name} <span className="mono">v{r.version} · {r.rule_count} 规则</span> {r.error && <span className="sec-bad">编译失败</span>}</span>
              <span>
                <Btn onClick={() => toggleRule(r.id, !r.enabled)}>{r.enabled ? '禁用' : '启用'}</Btn>{' '}
                <Btn kind="danger" onClick={() => delRule(r.id)}>删除</Btn>
              </span>
            </div>
          ))}
          <div className="sec-bar" style={{ marginTop: 8 }}>
            <input placeholder="规则集 ID" value={ruleId} onChange={(e) => setRuleId(e.target.value)} />
            <input placeholder="名称" value={ruleName} onChange={(e) => setRuleName(e.target.value)} />
          </div>
          <textarea placeholder="YARA 规则源码" value={ruleSource} onChange={(e) => setRuleSource(e.target.value)} />
          <div style={{ marginTop: 6 }}><Btn kind="primary" onClick={addRule}>编译并保存规则集</Btn></div>
        </Card>
      </div>
      <Toast text={msg} />
    </div>
  );
}

// ---------------------------------------------------------------------------
// 5. 网络防护（WFP）
// ---------------------------------------------------------------------------

function NetworkPanel() {
  const status = useAsync(() => apiGet<Json>('/api/v1/network/wfp/status'), []);
  const [ip, setIp] = useState('');
  const [port, setPort] = useState('');
  const [protocol, setProtocol] = useState('');
  const [processPath, setProcessPath] = useState('');
  const [err, setErr] = useState('');
  const [msg, setMsg] = useState('');
  const block = async () => {
    try {
      const body: Json = {};
      if (ip.trim()) body.remote_ip = ip.trim();
      if (port.trim()) body.remote_port = Number(port);
      if (protocol) body.protocol = protocol;
      if (processPath.trim()) body.process_path = processPath.trim();
      const res = await apiPost<Json>('/api/v1/network/wfp/block', body);
      setMsg(`WFP 阻断规则已生效，过滤器 ID: ${res.filter?.id}`); setErr(''); status.reload();
    } catch (e: Json) { setErr(String(e?.message ?? e)); }
  };
  const unblock = async (id: number) => {
    if (!window.confirm(`解除 WFP 阻断规则 ${id}？`)) return;
    try { await apiPost('/api/v1/network/wfp/unblock', { filter_id: id }); status.reload(); }
    catch (e: Json) { setErr(String(e?.message ?? e)); }
  };
  return (
    <div>
      <ErrorLine text={err || status.error} />
      <div className="sec-grid">
        <Card title="WFP 引擎状态">
          <KV k="会话" v={status.data?.engine_open ? <span className="sec-ok">已打开</span> : <span className="sec-warn">未打开</span>} />
          <KV k="内核事件采集" v={status.data?.net_events_enabled ? '开启' : '关闭'} />
          <KV k="活动规则数" v={(status.data?.filters ?? []).length} />
          {status.data?.last_error && <div className="sec-error">{status.data.last_error}</div>}
        </Card>
        <Card title="新增网络阻断（WFP ALE_AUTH_CONNECT）">
          <div className="sec-bar">
            <input placeholder="远程 IP（可选）" value={ip} onChange={(e) => setIp(e.target.value)} />
            <input placeholder="远程端口" value={port} onChange={(e) => setPort(e.target.value)} style={{ width: 90 }} />
          </div>
          <div className="sec-bar">
            <select value={protocol} onChange={(e) => setProtocol(e.target.value)}>
              <option value="">全部协议</option><option value="tcp">TCP</option><option value="udp">UDP</option>
            </select>
            <input className="wide" placeholder="进程路径（可选）" value={processPath} onChange={(e) => setProcessPath(e.target.value)} />
            <Btn kind="primary" onClick={block}>阻断</Btn>
          </div>
        </Card>
      </div>
      <Toast text={msg} />
      <Card title="活动 WFP 过滤器">
        <div className="sec-table-wrap">
          <table className="sec-table">
            <thead><tr><th>过滤器 ID</th><th>名称</th><th>层</th><th>IP</th><th>端口</th><th>协议</th><th>进程</th><th>操作</th></tr></thead>
            <tbody>
              {(status.data?.filters ?? []).map((f: Json) => (
                <tr key={f.id}>
                  <td className="mono">{f.id}</td><td>{f.name}</td><td className="mono">{f.layer}</td>
                  <td>{f.request?.remote_ip ?? '*'}</td><td>{f.request?.remote_port ?? '*'}</td>
                  <td>{f.request?.protocol ?? '*'}</td><td className="mono">{f.request?.process_path ?? '*'}</td>
                  <td><Btn kind="danger" onClick={() => unblock(f.id)}>解除</Btn></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 6. 勒索防护
// ---------------------------------------------------------------------------

function RansomPanel() {
  const st = useAsync(() => apiGet<Json>('/api/v1/ransomware/status'), []);
  const bk = useAsync(() => apiGet<Json>('/api/v1/ransomware/backups?limit=50'), []);
  const [path, setPath] = useState('');
  const [err, setErr] = useState('');
  const [msg, setMsg] = useState('');
  const backup = async () => {
    try { const res = await apiPost<Json>('/api/v1/ransomware/backups', { path }); setMsg(`备份成功：${res.backup?.id}`); setErr(''); bk.reload(); st.reload(); }
    catch (e: Json) { setErr(String(e?.message ?? e)); }
  };
  const restore = async (id: string) => {
    if (!window.confirm('确认从该备份恢复文件？将覆盖原路径内容（覆盖前会自动保留当前版本）。')) return;
    try { await apiPost('/api/v1/ransomware/restore', { backup_id: id }); setMsg('文件已校验并恢复'); setErr(''); bk.reload(); }
    catch (e: Json) { setErr(String(e?.message ?? e)); }
  };
  const checkCanary = async () => {
    try { const res = await apiPost<Json>('/api/v1/ransomware/canary/check', {}); setMsg(`诱捕检查完成：${res.alerts?.length ?? 0} 个告警`); setErr(''); st.reload(); }
    catch (e: Json) { setErr(String(e?.message ?? e)); }
  };
  return (
    <div>
      <ErrorLine text={err || st.error || bk.error} />
      <div className="sec-grid">
        <Card title="防护状态">
          <KV k="诱捕文件数" v={(st.data?.canaries ?? []).length} />
          <KV k="诱捕告警" v={(st.data?.canary_alerts ?? []).length} />
          <KV k="可用备份" v={st.data?.backup_count ?? 0} />
          <KV k="备份占用" v={fmtBytes(st.data?.backup_bytes)} />
          <Btn onClick={checkCanary}>立即校验诱捕文件</Btn>
        </Card>
        <Card title="检测参数">
          <KV k="时间窗口" v={`${st.data?.config?.window_secs ?? '-'} 秒`} />
          <KV k="写入阈值" v={st.data?.config?.write_threshold ?? '-'} />
          <KV k="重命名阈值" v={st.data?.config?.rename_threshold ?? '-'} />
          <KV k="高熵阈值" v={st.data?.config?.high_entropy ?? '-'} />
          <KV k="判定分数" v={st.data?.config?.score_threshold ?? '-'} />
        </Card>
        <Card title="创建版本化备份">
          <div className="sec-bar">
            <input className="wide" placeholder="文件绝对路径（建议受保护文档）" value={path} onChange={(e) => setPath(e.target.value)} />
            <Btn kind="primary" onClick={backup}>立即备份</Btn>
          </div>
          <div className="sec-note">仅对已备份且 SHA-256 校验通过的文件提供恢复，不承诺回滚未备份的加密损失。</div>
        </Card>
      </div>
      <Toast text={msg} />
      <Card title="备份版本">
        <div className="sec-table-wrap">
          <table className="sec-table">
            <thead><tr><th>备份 ID</th><th>原路径</th><th>SHA-256</th><th>大小</th><th>状态</th><th>时间</th><th>操作</th></tr></thead>
            <tbody>
              {(bk.data?.items ?? []).map((b: Json) => (
                <tr key={b.id}>
                  <td className="mono">{b.id}</td><td className="mono">{b.original_path}</td>
                  <td className="mono">{String(b.sha256).slice(0, 16)}…</td><td>{fmtBytes(b.file_size)}</td>
                  <td><span className="sec-badge">{b.status}</span></td><td className="mono">{b.created_at}</td>
                  <td><Btn onClick={() => restore(b.id)}>恢复</Btn></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 7. 行为检测
// ---------------------------------------------------------------------------

const SAMPLE_EVENTS = JSON.stringify([
  {
    event_id: 'demo-1', timestamp: new Date().toISOString(), kind: 'process_start',
    process: {
      pid: 4321, name: 'powershell.exe', path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      command_line: 'powershell.exe -enc SQBFAFgA -w hidden', parent_pid: 0, parent_path: 'C:\\Windows\\System32\\cmd.exe', user: 'demo',
    },
    target: null, action: null, command_line: 'powershell.exe -enc SQBFAFgA -w hidden', extra: {},
  },
], null, 2);

function BehaviorPanel() {
  const rules = useAsync(() => apiGet<Json>('/api/v1/behavior/rules'), []);
  const [eventsText, setEventsText] = useState(SAMPLE_EVENTS);
  const [ruleText, setRuleText] = useState('');
  const [replay, setReplay] = useState<Json | null>(null);
  const [err, setErr] = useState('');
  const [msg, setMsg] = useState('');
  const act = async (fn: () => Promise<void>) => { try { await fn(); setErr(''); } catch (e: Json) { setErr(String(e?.message ?? e)); } };
  const replayEvents = () => act(async () => {
    const events = JSON.parse(eventsText);
    setReplay(await apiPost<Json>('/api/v1/behavior/replay', { events }));
  });
  const addRule = () => act(async () => {
    const rule = JSON.parse(ruleText);
    await apiPost('/api/v1/behavior/rules', rule);
    setMsg(`规则 ${rule.id} 已保存并立即生效`); rules.reload();
  });
  const toggle = (id: string, enabled: boolean) => act(async () => { await apiPost('/api/v1/behavior/rules/toggle', { id, enabled }); rules.reload(); });
  const del = (id: string) => act(async () => { if (window.confirm(`删除规则 ${id}？`)) { await apiPost('/api/v1/behavior/rules/delete', { id }); rules.reload(); } });
  return (
    <div>
      <ErrorLine text={err || rules.error} />
      <div className="sec-split">
        <Card title="规则回放测试">
          <textarea style={{ minHeight: 180 }} value={eventsText} onChange={(e) => setEventsText(e.target.value)} />
          <div style={{ marginTop: 6 }}><Btn kind="primary" onClick={replayEvents}>回放事件</Btn></div>
          {replay && (
            <div style={{ marginTop: 8 }}>
              <div className="sec-note">命中 {replay.total_hits} 条</div>
              <DataTable rows={(replay.items ?? []).map((h: Json) => ({
                rule_id: h.rule_id, rule_version: h.rule_version, severity: h.severity, risk_score: h.risk_score,
                matched_count: h.matched_count, mitre: (h.mitre_attack ?? []).join(','), reason: h.reason,
              }))} />
            </div>
          )}
        </Card>
        <Card title="新增 / 更新规则（JSON）">
          <textarea style={{ minHeight: 180 }} placeholder='{"id":"beh.demo","name":"...","version":"1.0.0","enabled":true,"severity":"high","score":70,"mitre_attack":["T1059"],"conditions":[{"field":"event_kind","op":"equals","values":["process_start"],"required":true},{"field":"process_name","op":"equals","values":["evil.exe"],"required":true}],"min_optional_matches":1,"aggregation":null,"cooldown_secs":0,"exclude_processes":[]}'
            value={ruleText} onChange={(e) => setRuleText(e.target.value)} />
          <div style={{ marginTop: 6 }}><Btn kind="primary" onClick={addRule}>校验并保存</Btn></div>
          <Toast text={msg} />
        </Card>
      </div>
      <Card title={`行为规则（${rules.data?.enabled ?? 0}/${rules.data?.total ?? 0} 启用）`}>
        <div className="sec-table-wrap">
          <table className="sec-table">
            <thead><tr><th>规则 ID</th><th>名称</th><th>版本</th><th>级别</th><th>评分</th><th>ATT&amp;CK</th><th>聚合</th><th>状态</th><th>操作</th></tr></thead>
            <tbody>
              {(rules.data?.items ?? []).map((r: Json) => (
                <tr key={r.id}>
                  <td className="mono">{r.id}</td><td>{r.name}</td><td className="mono">{r.version}</td>
                  <td>{r.severity}</td><td>{r.score}</td>
                  <td className="mono">{(r.mitre_attack ?? []).join(', ')}</td>
                  <td className="mono">{r.aggregation ? `${r.aggregation.count}/${r.aggregation.window_secs}s` : '单事件'}</td>
                  <td><span className={`sec-badge ${r.enabled ? 'ok' : ''}`}>{r.enabled ? '启用' : '停用'}</span></td>
                  <td>
                    <Btn onClick={() => toggle(r.id, !r.enabled)}>{r.enabled ? '停用' : '启用'}</Btn>{' '}
                    <Btn kind="danger" onClick={() => del(r.id)}>删除</Btn>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 8. 威胁告警
// ---------------------------------------------------------------------------

function ThreatsPanel() {
  const [page, setPage] = useState(1);
  const [status, setStatus] = useState('');
  const [severity, setSeverity] = useState('');
  const [sort, setSort] = useState('desc');
  const [detail, setDetail] = useState<Json | null>(null);
  const [err, setErr] = useState('');
  const [msg, setMsg] = useState('');
  const list = useAsync(() => apiGet<Json>(`/api/v1/threats?page=${page}&limit=12&sort=${sort}${status ? `&status=${status}` : ''}${severity ? `&severity=${severity}` : ''}`), [page, status, severity, sort]);
  const act = async (fn: () => Promise<void>) => { try { await fn(); setErr(''); } catch (e: Json) { setErr(String(e?.message ?? e)); } };
  const open = (id: string) => act(async () => { setDetail(await apiGet<Json>(`/api/v1/threats/${id}`)); });
  const ack = (id: string) => act(async () => {
    const updated = await apiPost<Json>(`/api/v1/threats/${id}/acknowledge`, {});
    setMsg(`告警 ${id} 已确认`); list.reload(); if (detail?.id === id) setDetail(updated);
  });
  const respond = (id: string) => act(async () => {
    const authorized = window.confirm('自动响应可能终止进程/隔离文件/阻断网络。是否显式授权高风险动作？\n\n确定 = 授权执行高风险动作；取消 = 仅执行低风险动作（记录与告警）。');
    const res = await apiPost<Json>(`/api/v1/threats/${id}/respond`, { authorized });
    setMsg(`响应完成：${(res.outcomes ?? []).map((o: Json) => `${o.action_type}=${o.status}`).join(', ')}`);
    list.reload(); setDetail(await apiGet<Json>(`/api/v1/threats/${id}`));
  });
  return (
    <div>
      <ErrorLine text={err || list.error} />
      <div className="sec-bar">
        <select value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
          <option value="">全部状态</option><option value="open">未处理</option><option value="acknowledged">已确认</option>
          <option value="resolved">已解决</option><option value="false_positive">误报</option>
        </select>
        <select value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1); }}>
          <option value="">全部级别</option><option value="critical">严重</option><option value="high">高</option>
          <option value="medium">中</option><option value="low">低</option>
        </select>
        <select value={sort} onChange={(e) => setSort(e.target.value)}>
          <option value="desc">时间倒序</option><option value="asc">时间正序</option>
        </select>
        <Btn onClick={list.reload}>刷新</Btn>
      </div>
      <Toast text={msg} />
      <div className="sec-table-wrap">
        <table className="sec-table">
          <thead><tr><th>时间</th><th>来源</th><th>类型</th><th>级别</th><th>评分</th><th>规则</th><th>消息</th><th>状态</th><th>响应</th><th>操作</th></tr></thead>
          <tbody>
            {(list.data?.items ?? []).map((t: Json) => (
              <tr key={t.id}>
                <td className="mono">{t.event_time}</td><td>{t.source_module}</td><td>{t.threat_type}</td>
                <td><span className={`sec-badge ${t.severity === 'critical' || t.severity === 'high' ? 'bad' : 'warn'}`}>{t.severity}</span></td>
                <td>{t.risk_score}</td><td className="mono">{t.rule_id ?? '-'}</td>
                <td>{t.message}</td>
                <td><span className={`sec-badge ${t.status === 'acknowledged' ? 'ok' : ''}`}>{t.status}</span></td>
                <td>{t.response_state}</td>
                <td>
                  <Btn onClick={() => open(t.id)}>详情</Btn>{' '}
                  {t.status === 'open' && <Btn onClick={() => ack(t.id)}>确认</Btn>}{' '}
                  <Btn kind="primary" onClick={() => respond(t.id)}>响应</Btn>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Pager page={page} limit={12} total={list.data?.total ?? 0} onPage={setPage} />
      {detail && (
        <div style={{ marginTop: 12 }}>
          <Card title={`威胁详情 ${detail.id}`}>
            <div className="sec-split">
              <div>
                <KV k="来源模块" v={detail.source_module} />
                <KV k="类型" v={detail.threat_type} />
                <KV k="严重级别 / 评分" v={`${detail.severity} / ${detail.risk_score}`} />
                <KV k="规则" v={detail.rule_id ?? '-'} />
                <KV k="MITRE ATT&CK" v={(detail.mitre_attack ?? []).join(', ') || '-'} />
                <KV k="响应状态" v={detail.response_state} />
                <KV k="消息" v={detail.message} />
              </div>
              <JSONView value={{ file_identity: detail.file_identity, process_identity: detail.process_identity, network_info: detail.network_info, evidence_refs: detail.evidence_refs }} maxHeight={220} />
            </div>
          </Card>
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// 9. 自动响应
// ---------------------------------------------------------------------------

function ResponsePolicyForm() {
  const policy = useAsync(() => apiGet<Json>('/api/v1/response/policy'), []);
  const [form, setForm] = useState<Json | null>(null);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  useEffect(() => { if (policy.data) setForm(policy.data); }, [policy.data]);
  const save = async () => {
    if (!form) return;
    try { setForm(await apiPut<Json>('/api/v1/response/policy', form)); setMsg('响应策略已保存'); setErr(''); }
    catch (e: Json) { setErr(String(e?.message ?? e)); }
  };
  if (!form) return <Card title="响应策略"><ErrorLine text={policy.error} /><div className="sec-note">加载中…</div></Card>;
  const bools: Array<[string, string]> = [
    ['enabled', '启用自动响应'], ['auto_terminate', '自动终止进程'], ['auto_quarantine', '自动隔离文件'],
    ['auto_block_network', '自动阻断网络'], ['auto_disable_persistence', '自动禁用持久化'],
    ['require_confirmation_for_high_risk', '高风险动作必须显式确认'],
  ];
  return (
    <Card title="响应策略">
      <ErrorLine text={err || policy.error} />
      {bools.map(([key, label]) => (
        <label key={key} className="kv" style={{ cursor: 'pointer' }}>
          <span>{label}</span>
          <input type="checkbox" checked={Boolean(form[key])} onChange={(e) => setForm({ ...form, [key]: e.target.checked })} />
        </label>
      ))}
      <KV k="自动响应最低评分" v={<input type="number" value={form.min_score_for_auto} onChange={(e) => setForm({ ...form, min_score_for_auto: Number(e.target.value) })} style={{ width: 70 }} />} />
      <KV k="失败重试次数" v={<input type="number" value={form.max_retries} onChange={(e) => setForm({ ...form, max_retries: Number(e.target.value) })} style={{ width: 70 }} />} />
      <KV k="单动作超时（秒）" v={<input type="number" value={form.action_timeout_secs} onChange={(e) => setForm({ ...form, action_timeout_secs: Number(e.target.value) })} style={{ width: 70 }} />} />
      <div style={{ marginTop: 8 }}><Btn kind="primary" onClick={save}>保存响应策略</Btn></div>
      <Toast text={msg} />
    </Card>
  );
}

function ResponsePanel() {
  const [page, setPage] = useState(1);
  const [status, setStatus] = useState('');
  const actions = useAsync(() => apiGet<Json>(`/api/v1/response/actions?page=${page}&limit=12${status ? `&status=${status}` : ''}`), [page, status]);
  const [actionType, setActionType] = useState('quarantine_file');
  const [target, setTarget] = useState('');
  const [threatId, setThreatId] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [err, setErr] = useState('');
  const [msg, setMsg] = useState('');
  const submit = async () => {
    try {
      const body: Json = { action_type: actionType, target, confirmed };
      if (threatId.trim()) body.threat_event_id = threatId.trim();
      const res = await apiPost<Json>('/api/v1/response/actions', body);
      setMsg(`动作结果：${(res.outcomes ?? []).map((o: Json) => `${o.action_type}=${o.status}`).join(', ')}`);
      setErr(''); actions.reload();
    } catch (e: Json) { setErr(String(e?.message ?? e)); }
  };
  const rollback = async (id: string) => {
    if (!window.confirm('确认回滚该响应动作？')) return;
    try { await apiPost(`/api/v1/response/actions/${id}/rollback`, {}); setMsg('动作已回滚'); actions.reload(); }
    catch (e: Json) { setErr(String(e?.message ?? e)); }
  };
  return (
    <div>
      <ErrorLine text={err || actions.error} />
      <div className="sec-split">
        <ResponsePolicyForm />
        <Card title="人工响应动作">
          <div className="sec-bar">
            <select value={actionType} onChange={(e) => setActionType(e.target.value)}>
              <option value="quarantine_file">隔离文件</option><option value="terminate_process">终止进程（PID）</option>
              <option value="block_network">阻断网络（IP[:端口] 或域名）</option><option value="restore_file">从备份恢复文件</option>
              <option value="disable_persistence">禁用持久化</option>
            </select>
            <input className="wide" placeholder="目标（路径 / PID / IP:端口）" value={target} onChange={(e) => setTarget(e.target.value)} />
          </div>
          <div className="sec-bar">
            <input placeholder="关联威胁事件 ID（可选）" value={threatId} onChange={(e) => setThreatId(e.target.value)} />
            <label style={{ fontSize: 12 }}><input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} /> 我已确认执行高风险操作</label>
            <Btn kind="primary" onClick={submit}>执行动作</Btn>
          </div>
          <div className="sec-note">所有动作经过统一响应编排器：未确认的高风险操作会被拒绝；执行结果与回滚机会记录在动作列表。</div>
          <Toast text={msg} />
        </Card>
      </div>
      <div className="sec-bar">
        <select value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
          <option value="">全部状态</option><option value="succeeded">成功</option><option value="failed">失败</option>
          <option value="rolled_back">已回滚</option><option value="pending_confirmation">待确认</option><option value="skipped">已跳过</option>
        </select>
        <Btn onClick={actions.reload}>刷新</Btn>
      </div>
      <div className="sec-table-wrap">
        <table className="sec-table">
          <thead><tr><th>时间</th><th>动作</th><th>目标</th><th>级别</th><th>状态</th><th>尝试</th><th>结果/错误</th><th>操作</th></tr></thead>
          <tbody>
            {(actions.data?.items ?? []).map((a: Json) => (
              <tr key={a.id}>
                <td className="mono">{a.created_at}</td><td>{a.action_type}</td><td className="mono">{a.target}</td>
                <td>{a.policy_level}</td>
                <td><span className={`sec-badge ${a.status === 'succeeded' ? 'ok' : a.status === 'failed' ? 'bad' : 'warn'}`}>{a.status}</span></td>
                <td>{a.attempts}/{a.max_attempts}</td>
                <td>{a.error ?? a.result ?? '-'}</td>
                <td>{a.status === 'succeeded' && <Btn kind="danger" onClick={() => rollback(a.id)}>回滚</Btn>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Pager page={page} limit={12} total={actions.data?.total ?? 0} onPage={setPage} />
    </div>
  );
}

// ---------------------------------------------------------------------------
// 10. 隔离区
// ---------------------------------------------------------------------------

function QuarantinePanel() {
  const list = useAsync(() => apiGet<Json>('/api/v1/response/quarantine'), []);
  const [err, setErr] = useState('');
  const [msg, setMsg] = useState('');
  const run = async (fn: () => Promise<void>) => { try { await fn(); setErr(''); list.reload(); } catch (e: Json) { setErr(String(e?.message ?? e)); } };
  const restore = (id: string) => { if (window.confirm('确认恢复该隔离文件到原路径？')) run(async () => { await apiPost('/api/v1/response/quarantine/restore', { id }); setMsg('文件已恢复'); }); };
  const remove = (id: string) => { if (window.confirm('确认永久删除该隔离文件？此操作不可恢复。')) run(async () => { await apiPost('/api/v1/response/quarantine/delete', { id }); setMsg('隔离文件已删除'); }); };
  return (
    <div>
      <ErrorLine text={err || list.error} />
      <Toast text={msg} />
      <div className="sec-table-wrap">
        <table className="sec-table">
          <thead><tr><th>ID</th><th>原始路径</th><th>SHA-256</th><th>大小</th><th>状态</th><th>时间</th><th>操作</th></tr></thead>
          <tbody>
            {(list.data?.items ?? []).map((q: Json) => (
              <tr key={q.id}>
                <td className="mono">{q.id}</td><td className="mono">{q.original_path}</td>
                <td className="mono">{String(q.sha256).slice(0, 16)}…</td><td>{fmtBytes(q.file_size)}</td>
                <td><span className="sec-badge">{q.status}</span></td><td className="mono">{q.created_at}</td>
                <td><Btn onClick={() => restore(q.id)}>恢复</Btn>{' '}<Btn kind="danger" onClick={() => remove(q.id)}>删除</Btn></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 11. 威胁情报
// ---------------------------------------------------------------------------

function IntelPanel() {
  const st = useAsync(() => apiGet<Json>('/api/v1/intel/status'), []);
  const [page, setPage] = useState(1);
  const [kind, setKind] = useState('');
  const iocs = useAsync(() => apiGet<Json>(`/api/v1/intel/iocs?page=${page}&limit=12${kind ? `&kind=${kind}` : ''}`), [page, kind]);
  const [csv, setCsv] = useState('# kind,value,severity,description\ndomain,evil.example,high,示例\nip,203.0.113.9,medium,示例\n');
  const [version, setVersion] = useState('');
  const [pkgDir, setPkgDir] = useState('');
  const [verify, setVerify] = useState<Json | null>(null);
  const [err, setErr] = useState('');
  const [msg, setMsg] = useState('');
  const act = async (fn: () => Promise<void>) => { try { await fn(); setErr(''); } catch (e: Json) { setErr(String(e?.message ?? e)); } };
  const importCsv = () => act(async () => {
    const body: Json = { csv };
    if (version.trim()) body.version = version.trim();
    const res = await apiPost<Json>('/api/v1/intel/ioc/import', body);
    setMsg(`情报导入成功：新增 ${res.report?.added} 条`); st.reload(); iocs.reload();
  });
  const rollback = () => act(async () => { if (window.confirm('回滚到上一个情报版本？')) { await apiPost('/api/v1/intel/rollback', {}); setMsg('情报库已回滚'); st.reload(); iocs.reload(); } });
  const del = (k: string, value: string) => act(async () => { await apiPost('/api/v1/intel/iocs/delete', { kind: k, value }); iocs.reload(); st.reload(); });
  const verifyPkg = () => act(async () => { setVerify(await apiPost<Json>('/api/v1/self-protection/verify-package', { package_dir: pkgDir })); });
  return (
    <div>
      <ErrorLine text={err || st.error || iocs.error} />
      <div className="sec-grid">
        <Card title="情报库状态">
          <KV k="当前版本" v={st.data?.version ?? '-'} />
          <KV k="IOC 总数" v={st.data?.ioc_count ?? 0} />
          <KV k="YARA 规则" v={st.data?.yara_rule_count ?? 0} />
          <KV k="最近更新" v={st.data?.last_release?.installed_at ?? '-'} />
          <KV k="签名公钥" v={<span className="mono">{String(st.data?.public_key_hex ?? '-').slice(0, 20)}…</span>} />
        </Card>
        <Card title="导入 IOC（签名更新包）">
          <textarea style={{ minHeight: 110 }} value={csv} onChange={(e) => setCsv(e.target.value)} />
          <div className="sec-bar" style={{ marginTop: 6 }}>
            <input placeholder="版本号（可选）" value={version} onChange={(e) => setVersion(e.target.value)} />
            <Btn kind="primary" onClick={importCsv}>导入并签名生效</Btn>
            <Btn onClick={rollback}>回滚上一版本</Btn>
          </div>
          <Toast text={msg} />
        </Card>
        <Card title="更新包离线验签">
          <div className="sec-bar">
            <input className="wide" placeholder="更新包目录（含 manifest.json / manifest.sig）" value={pkgDir} onChange={(e) => setPkgDir(e.target.value)} />
            <Btn onClick={verifyPkg}>验证</Btn>
          </div>
          {verify && <JSONView value={verify} maxHeight={140} />}
        </Card>
      </div>
      <div className="sec-bar">
        <select value={kind} onChange={(e) => { setKind(e.target.value); setPage(1); }}>
          <option value="">全部类型</option><option value="sha256">SHA-256</option><option value="ip">IP</option><option value="domain">域名</option>
        </select>
        <Btn onClick={() => { st.reload(); iocs.reload(); }}>刷新</Btn>
      </div>
      <div className="sec-table-wrap">
        <table className="sec-table">
          <thead><tr><th>类型</th><th>值</th><th>级别</th><th>来源</th><th>描述</th><th>过期时间</th><th>操作</th></tr></thead>
          <tbody>
            {(iocs.data?.items ?? []).map((i: Json) => (
              <tr key={`${i.kind}:${i.value}`}>
                <td>{i.kind}</td><td className="mono">{i.value}</td><td>{i.severity}</td><td>{i.source}</td>
                <td>{i.description ?? '-'}</td><td className="mono">{i.expires_at ?? '-'}</td>
                <td><Btn kind="danger" onClick={() => del(i.kind, i.value)}>删除</Btn></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Pager page={page} limit={12} total={iocs.data?.total ?? 0} onPage={setPage} />
    </div>
  );
}

// ---------------------------------------------------------------------------
// 12. 防护策略
// ---------------------------------------------------------------------------

function PolicyPanel() {
  return (
    <div>
      <div className="sec-split">
        <ProtectionFlagsForm title="运行时防护策略" />
        <ResponsePolicyForm />
      </div>
      <div className="sec-note">策略变更全部经持久化与审计；运行时策略立即对检测阶段与采集器生效，响应策略立即对自动响应编排生效。</div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 13. 系统工具
// ---------------------------------------------------------------------------

const TOOL_SECTIONS: Array<[string, string]> = [
  ['startup', '启动项'], ['services', '服务'], ['scheduled', '计划任务'], ['software', '已安装软件'],
  ['update', 'Windows 更新'], ['firewall', '防火墙规则'], ['privacy', '摄像头/麦克风权限'],
  ['extensions', '浏览器扩展'], ['disk', '磁盘空间'], ['junk', '临时文件清理'],
];
const TOOL_PATHS: Record<string, string> = {
  startup: '/api/v1/tools/startup', services: '/api/v1/tools/services', scheduled: '/api/v1/tools/scheduled-tasks',
  software: '/api/v1/tools/software', update: '/api/v1/tools/windows-update', firewall: '/api/v1/tools/firewall-rules',
  privacy: '/api/v1/tools/privacy-permissions', extensions: '/api/v1/tools/browser-extensions',
  disk: '/api/v1/tools/disk', junk: '/api/v1/tools/junk-scan',
};

function ToolsPanel() {
  const [section, setSection] = useState('startup');
  const data = useAsync(() => apiGet<Json>(TOOL_PATHS[section]), [section]);
  const [err, setErr] = useState('');
  const [msg, setMsg] = useState('');
  const clean = async () => {
    if (!window.confirm('确认清理 %TEMP% 中超过 7 天的普通文件？删除后不可恢复。')) return;
    try { const res = await apiPost<Json>('/api/v1/tools/junk-clean', { confirm: true }); setMsg(`已删除 ${res.deleted_files} 个文件，释放 ${fmtBytes(res.freed_bytes)}`); setErr(''); data.reload(); }
    catch (e: Json) { setErr(String(e?.message ?? e)); }
  };
  const render = () => {
    const d = data.data;
    if (!d) return <div className="sec-note">{data.loading ? '加载中…' : '暂无数据'}</div>;
    if (section === 'update') {
      return (
        <div className="sec-grid">
          <Card title="操作系统"><KV k="名称" v={d.os_name ?? '-'} /><KV k="版本" v={d.display_version ?? '-'} /><KV k="构建号" v={d.full_build ?? d.current_build ?? '-'} /></Card>
          <Card title="补丁状态"><KV k="上次成功安装" v={d.last_success_install ?? '未知'} /><KV k="距今天数" v={d.last_update_age_days ?? '未知'} /></Card>
          <Card title="基础检查结论">
            {(d.findings ?? []).length === 0 ? <div className="sec-note">未发现基础风险项</div> :
              (d.findings ?? []).map((f: Json, i: number) => <div key={i} className="sec-error">{f.severity}: {f.title} — {f.detail}</div>)}
            <div className="sec-note">{d.note}</div>
          </Card>
        </div>
      );
    }
    if (section === 'privacy') {
      return (
        <div className="sec-split">
          <Card title={`摄像头授权（${d.camera?.total ?? 0}）`}><DataTable rows={d.camera?.items ?? []} /></Card>
          <Card title={`麦克风授权（${d.microphone?.total ?? 0}）`}><DataTable rows={d.microphone?.items ?? []} /></Card>
        </div>
      );
    }
    if (section === 'disk') {
      return (
        <div className="sec-table-wrap"><table className="sec-table">
          <thead><tr><th>盘符</th><th>总容量</th><th>可用</th><th>已用</th><th>使用率</th></tr></thead>
          <tbody>{(d.items ?? []).map((x: Json) => (
            <tr key={x.drive}><td>{x.drive}</td><td>{fmtBytes(x.total_bytes)}</td><td>{fmtBytes(x.free_bytes)}</td><td>{fmtBytes(x.used_bytes)}</td><td>{x.used_percent}%</td></tr>
          ))}</tbody>
        </table></div>
      );
    }
    if (section === 'junk') {
      return (
        <Card title="临时文件清理">
          <KV k="临时目录" v={d.temp_dir ?? '-'} />
          <KV k="可清理文件" v={d.candidate_files ?? 0} />
          <KV k="可释放空间" v={fmtBytes(d.candidate_bytes)} />
          <KV k="最小文件年龄" v={`${d.min_age_days} 天`} />
          <div className="sec-note">{d.warning}</div>
          <Btn kind="danger" onClick={clean}>确认清理临时文件</Btn>
        </Card>
      );
    }
    return (
      <div>
        <div className="sec-note">{d.note ?? `共 ${d.total ?? (d.items ?? []).length} 条真实枚举结果`}</div>
        <DataTable rows={d.items ?? []} maxRows={300} />
      </div>
    );
  };
  return (
    <div>
      <ErrorLine text={err || data.error} />
      <div className="sec-tabs">
        {TOOL_SECTIONS.map(([key, label]) => (
          <button key={key} type="button" className={section === key ? 'on' : ''} onClick={() => { setSection(key); setMsg(''); }}>{label}</button>
        ))}
      </div>
      <Toast text={msg} />
      {render()}
    </div>
  );
}

// ---------------------------------------------------------------------------
// 14. 安全日志
// ---------------------------------------------------------------------------

function AuditPanel() {
  const [page, setPage] = useState(1);
  const [action, setAction] = useState('');
  const [outcome, setOutcome] = useState('');
  const logs = useAsync(() => apiGet<Json>(`/api/v1/audit/logs?page=${page}&limit=15${action ? `&action=${encodeURIComponent(action)}` : ''}${outcome ? `&outcome=${outcome}` : ''}`), [page, action, outcome]);
  return (
    <div>
      <ErrorLine text={logs.error} />
      <div className="sec-bar">
        <input placeholder="按 action 精确过滤（如 response.manual）" value={action} onChange={(e) => { setAction(e.target.value); setPage(1); }} />
        <select value={outcome} onChange={(e) => { setOutcome(e.target.value); setPage(1); }}>
          <option value="">全部结果</option><option value="success">成功</option><option value="failed">失败</option>
          <option value="invalid">非法</option><option value="rejected">拒绝</option>
        </select>
        <Btn onClick={logs.reload}>刷新</Btn>
      </div>
      <div className="sec-table-wrap">
        <table className="sec-table">
          <thead><tr><th>ID</th><th>时间</th><th>动作</th><th>目标</th><th>阶段</th><th>结果</th><th>结果码</th><th>请求 ID</th><th>详情</th></tr></thead>
          <tbody>
            {(logs.data?.items ?? []).map((r: Json) => (
              <tr key={r.audit_id}>
                <td>{r.audit_id}</td><td className="mono">{r.created_at}</td><td className="mono">{r.action}</td>
                <td className="mono">{r.target_type ?? ''} {r.target_id ?? ''}</td><td>{r.phase ?? '-'}</td>
                <td><span className={`sec-badge ${r.outcome === 'success' ? 'ok' : r.outcome ? 'warn' : ''}`}>{r.outcome ?? '-'}</span></td>
                <td>{r.result}</td><td className="mono">{r.request_id ?? '-'}</td><td className="mono">{r.detail_json ?? ''}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Pager page={page} limit={15} total={logs.data?.total ?? 0} onPage={setPage} />
    </div>
  );
}

// ---------------------------------------------------------------------------
// 15. 调查溯源
// ---------------------------------------------------------------------------

function InvestigatePanel() {
  const procs = useAsync(() => apiGet<Json>('/api/v1/processes?limit=20'), []);
  const [bundle, setBundle] = useState<Json | null>(null);
  const [threatId, setThreatId] = useState('');
  const [threat, setThreat] = useState<Json | null>(null);
  const [err, setErr] = useState('');
  const loadProcess = async (instanceId: string) => {
    try { setBundle(await apiGet<Json>(`/api/v1/correlation/processes/${instanceId}`)); setErr(''); }
    catch (e: Json) { setErr(String(e?.message ?? e)); }
  };
  const loadThreat = async () => {
    try { setThreat(await apiGet<Json>(`/api/v1/threats/${threatId.trim()}`)); setErr(''); }
    catch (e: Json) { setErr(String(e?.message ?? e)); }
  };
  return (
    <div>
      <ErrorLine text={err || procs.error} />
      <div className="sec-split">
        <Card title="进程调查（点击查看关联证据）">
          <div className="sec-table-wrap" style={{ maxHeight: 320 }}>
            <table className="sec-table">
              <thead><tr><th>实例 ID</th><th>PID</th><th>名称</th><th>开始时间</th></tr></thead>
              <tbody>
                {(procs.data?.items ?? []).map((p: Json) => (
                  <tr key={p.instance_id ?? p.id} style={{ cursor: 'pointer' }} onClick={() => loadProcess(p.instance_id ?? p.id)}>
                    <td className="mono">{p.instance_id ?? p.id}</td><td>{p.pid ?? p.process_id}</td>
                    <td>{p.image_name ?? p.name}</td><td className="mono">{p.start_time ?? p.created_at ?? ''}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
        <Card title="威胁事件溯源">
          <div className="sec-bar">
            <input className="wide" placeholder="威胁事件 ID" value={threatId} onChange={(e) => setThreatId(e.target.value)} />
            <Btn kind="primary" onClick={loadThreat}>查询</Btn>
          </div>
          {threat && <JSONView value={threat} maxHeight={240} />}
        </Card>
      </div>
      {bundle && <div style={{ marginTop: 10 }}><Card title="进程关联调查结果"><JSONView value={bundle} maxHeight={320} /></Card></div>}
    </div>
  );
}

// ---------------------------------------------------------------------------
// 16. 安全报告
// ---------------------------------------------------------------------------

function ReportPanel() {
  const status = useAsync(() => apiGet<Json>('/api/v1/protection/status'), []);
  const threats = useAsync(() => apiGet<Json>('/api/v1/threats?limit=100&sort=desc'), []);
  const scans = useAsync(() => apiGet<Json>('/api/v1/scan/tasks?limit=20'), []);
  const actions = useAsync(() => apiGet<Json>('/api/v1/response/actions?limit=20'), []);
  const [msg, setMsg] = useState('');
  const build = () => ({
    product: 'AEGIRN V2', generated_at: new Date().toISOString(),
    protection: status.data, threat_summary: { total: threats.data?.total ?? 0, items: threats.data?.items ?? [] },
    scans: scans.data?.items ?? [], response_actions: actions.data?.items ?? [],
  });
  const err = status.error || threats.error || scans.error || actions.error;
  return (
    <div>
      <ErrorLine text={err} />
      <div className="sec-bar">
        <Btn kind="primary" onClick={() => { const report = build(); downloadJson(`aegirn-security-report-${Date.now()}.json`, report); setMsg('安全报告已导出（基于当前真实模块与事件数据）'); }}>生成并导出 JSON 报告</Btn>
        <Btn onClick={() => { status.reload(); threats.reload(); scans.reload(); actions.reload(); }}>刷新数据</Btn>
      </div>
      <Toast text={msg} />
      <div className="sec-grid">
        <Card title="威胁统计">
          <KV k="威胁总数" v={threats.data?.total ?? '-'} />
          <KV k="未处理" v={status.data?.modules?.threats?.open ?? '-'} />
          <KV k="最近扫描任务" v={status.data?.modules?.scan?.last_task?.status ?? '-'} />
        </Card>
        <Card title="防护状态摘要">
          <KV k="YARA 启用规则" v={status.data?.modules?.file_security?.yara?.enabled_rules ?? '-'} />
          <KV k="情报版本" v={status.data?.modules?.file_security?.intel?.version ?? '-'} />
          <KV k="完整性" v={status.data?.modules?.self_protection?.integrity?.ok ? '通过' : '异常/未初始化'} />
        </Card>
        <Card title="响应统计">
          <KV k="响应动作记录" v={actions.data?.total ?? '-'} />
          <KV k="扫描任务" v={scans.data?.total ?? '-'} />
        </Card>
      </div>
      <Card title="最近威胁明细">
        <DataTable rows={(threats.data?.items ?? []).map((t: Json) => ({
          event_time: t.event_time, source_module: t.source_module, threat_type: t.threat_type,
          severity: t.severity, risk_score: t.risk_score, status: t.status, message: t.message,
        }))} />
      </Card>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 17. 系统设置
// ---------------------------------------------------------------------------

function SettingsPanel() {
  const health = useAsync(() => apiGet<Json>('/api/v1/health'), []);
  const version = useAsync(() => apiGet<Json>('/api/v1/version'), []);
  const sp = useAsync(() => apiGet<Json>('/api/v1/self-protection/status'), []);
  const [pkgDir, setPkgDir] = useState('');
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  const rebuild = async () => {
    try { await apiPost('/api/v1/self-protection/manifest/rebuild', {}); setMsg('完整性清单已重建并校验'); setErr(''); sp.reload(); }
    catch (e: Json) { setErr(String(e?.message ?? e)); }
  };
  const verify = async () => {
    try { const res = await apiPost<Json>('/api/v1/self-protection/verify-package', { package_dir: pkgDir }); setMsg(`更新包验证：${res.valid ? '通过' : `失败（${res.reason}）`}`); setErr(''); }
    catch (e: Json) { setErr(String(e?.message ?? e)); }
  };
  return (
    <div>
      <ErrorLine text={err || health.error || sp.error} />
      <div className="sec-grid">
        <Card title="服务与版本">
          <KV k="产品" v={version.data?.product ?? '-'} />
          <KV k="版本" v={version.data?.version ?? '-'} />
          <KV k="Schema" v={version.data?.schema_version ?? '-'} />
          <KV k="健康状态" v={health.data?.status ?? '-'} />
          <KV k="数据库" v={health.data?.database_ok ? '正常' : '异常'} />
        </Card>
        <Card title="自保护完整性">
          <KV k="清单版本" v={sp.data?.integrity?.manifest?.version ?? '-'} />
          <KV k="受保护文件" v={sp.data?.integrity?.manifest?.file_count ?? '-'} />
          <KV k="校验结果" v={sp.data?.integrity?.report?.ok ? '通过' : '异常'} />
          <KV k="异常项" v={(sp.data?.integrity?.report?.issues ?? []).length} />
          <Btn kind="primary" onClick={rebuild}>重建完整性清单</Btn>
        </Card>
        <Card title="更新包验签">
          <div className="sec-bar">
            <input className="wide" placeholder="更新包目录路径" value={pkgDir} onChange={(e) => setPkgDir(e.target.value)} />
            <Btn onClick={verify}>验证签名</Btn>
          </div>
          <KV k="公钥已配置" v={sp.data?.update_verification?.public_key_configured ? '是' : '否'} />
          <Toast text={msg} />
        </Card>
      </div>
      <Card title="模块健康详情">
        <DataTable rows={health.data?.modules ?? []} />
      </Card>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 控制台主组件
// ---------------------------------------------------------------------------

export default function SecurityConsole() {
  const [tab, setTab] = useState(0);
  const panels: ReactNode[] = [
    <OverviewPanel key="overview" go={setTab} />,
    <RealtimePanel key="realtime" />,
    <ScanPanel key="scan" />,
    <FilePanel key="file" />,
    <NetworkPanel key="network" />,
    <RansomPanel key="ransom" />,
    <BehaviorPanel key="behavior" />,
    <ThreatsPanel key="threats" />,
    <ResponsePanel key="response" />,
    <QuarantinePanel key="quarantine" />,
    <IntelPanel key="intel" />,
    <PolicyPanel key="policy" />,
    <ToolsPanel key="tools" />,
    <AuditPanel key="audit" />,
    <InvestigatePanel key="investigate" />,
    <ReportPanel key="report" />,
    <SettingsPanel key="settings" />,
  ];
  return (
    <div className="sec-console">
      <div className="sec-head">
        <div>
          <h2>安全控制台</h2>
          <p>所有状态与列表均来自本机服务真实 API；长错误信息可在页面内完整查看。</p>
        </div>
        <span className="sec-badge ok">AEGIRN V2</span>
      </div>
      <div className="sec-tabs" role="tablist">
        {TABS.map((label, index) => (
          <button key={label} type="button" role="tab" aria-selected={tab === index}
            className={tab === index ? 'on' : ''} onClick={() => setTab(index)}>
            {index + 1}. {label}
          </button>
        ))}
      </div>
      {panels[tab]}
    </div>
  );
}
