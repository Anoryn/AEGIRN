import { useCallback, useEffect, useRef, useState } from 'react';
import { Alert, Button, Descriptions, Form, Input, Space, Tabs, Tag, Typography } from 'antd';
import { HistoryOutlined, UserOutlined } from '@ant-design/icons';
import {
  PageHeading,
  PanelState,
  requestFailure,
  useLocalPreference,
  type RequestFailure,
} from '../../app/presentation';
import { ApiError, apiGetSignal } from '../../services/http';
import { decodeRiskEventPage } from '../../services/decoders';
import { buildRiskEventQuery } from '../detection/query';
import {
  analyzeLlm,
  fetchLlmHistory,
  fetchLlmStatus,
  LLM_REVIEW_FLAG_META,
  LLM_RISK_LEVEL_META,
} from '../../services/llm';
import type { AnalysisHistoryItem, LlmAnalyzeResponse, LlmStatus } from '../../types/api';

const blank = { environment: '', focus: '', notes: '' };
type Profile = typeof blank;

function decodeProfile(value: unknown): Profile {
  const profile = value as Partial<Profile> | null;
  return {
    environment: typeof profile?.environment === 'string' ? profile.environment.slice(0, 80) : '',
    focus: typeof profile?.focus === 'string' ? profile.focus.slice(0, 160) : '',
    notes: typeof profile?.notes === 'string' ? profile.notes.slice(0, 500) : '',
  };
}

function describeAnalysisError(cause: unknown): string {
  if (cause instanceof ApiError) {
    if (cause.code === 'E_LLM_UNAVAILABLE') return '研判服务暂不可用，请稍后重试。';
    if (cause.code === 'E_LLM_INVALID_OUTPUT') return '模型输出未通过校验，本次结果已丢弃。';
  }
  return requestFailure(cause).detail;
}

function TextList({ title, items, empty }: { title: string; items: string[]; empty: string }) {
  return (
    <div>
      <strong>{title}</strong>
      {items.length > 0
        ? <ul>{items.map((item, index) => <li key={`${index}-${item}`}>{item}</li>)}</ul>
        : <p className="muted">{empty}</p>}
    </div>
  );
}

/** 历史条目均为纯文本展示；风险等级/复核标记沿用研判结果同一套中文口径。 */
function HistoryCard({ item }: { item: AnalysisHistoryItem }) {
  const risk = LLM_RISK_LEVEL_META[item.risk_level] ?? { label: item.risk_level, color: 'default' };
  return (
    <div className="llm-history-item">
      <Descriptions size="small" column={1} bordered>
        <Descriptions.Item label="分析时间">
          <Typography.Text code>{item.created_at}</Typography.Text>
        </Descriptions.Item>
        <Descriptions.Item label="告警 ID">
          <Typography.Text code>{item.alert_id}</Typography.Text>
        </Descriptions.Item>
        <Descriptions.Item label="风险等级"><Tag color={risk.color}>{risk.label}</Tag></Descriptions.Item>
        <Descriptions.Item label="置信度">{(item.confidence * 100).toFixed(1)}%</Descriptions.Item>
        <Descriptions.Item label="模型">{item.model || '—'}</Descriptions.Item>
        <Descriptions.Item label="耗时">{item.duration_ms} ms</Descriptions.Item>
        <Descriptions.Item label="理由摘要">{item.reasons_summary || '未提供理由摘要。'}</Descriptions.Item>
      </Descriptions>
      <TextList title="证据引用（event_id）" items={item.evidence_refs} empty="本次研判未引用证据。" />
      {item.needs_review && (
        <Alert
          type="warning"
          showIcon
          message="需人工复核"
          description={
            <div>
              <p>该历史记录存在复核标记，请勿直接采信：</p>
              {item.review_flags.length > 0
                ? <ul>{item.review_flags.map((flag) => (
                  <li key={flag}>{LLM_REVIEW_FLAG_META[flag] ?? flag}</li>
                ))}</ul>
                : <p className="muted">未提供具体复核标记，请人工核对结论。</p>}
            </div>
          }
        />
      )}
    </div>
  );
}

export default function SmartSecurity({ openAlerts }: { openAlerts: () => void }) {
  const [view, setView] = useState('profile');
  const [saved, setSaved] = useState(false);
  const profile = useLocalPreference('aegirn.security-profile', blank, decodeProfile);

  const [status, setStatus] = useState<LlmStatus | null>(null);
  const [statusLoading, setStatusLoading] = useState(true);
  const [result, setResult] = useState<LlmAnalyzeResponse | null>(null);
  const [analyzedAlert, setAnalyzedAlert] = useState<string | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const analyzeAbort = useRef<AbortController | null>(null);

  const [history, setHistory] = useState<AnalysisHistoryItem[]>([]);
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyFailure, setHistoryFailure] = useState<RequestFailure | null>(null);
  const historyAbort = useRef<AbortController | null>(null);

  /** 读取持久化历史；失败按空列表降级，不阻断研判入口。 */
  const loadHistory = useCallback(async () => {
    historyAbort.current?.abort();
    const controller = new AbortController();
    historyAbort.current = controller;
    setHistoryLoading(true);
    setHistoryFailure(null);
    try {
      const items = await fetchLlmHistory(20, controller.signal);
      if (!controller.signal.aborted) setHistory(items);
    } catch (cause) {
      if (controller.signal.aborted || (cause instanceof Error && cause.name === 'AbortError')) return;
      setHistory([]);
      setHistoryFailure(requestFailure(cause));
    } finally {
      if (!controller.signal.aborted) setHistoryLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadHistory();
    return () => historyAbort.current?.abort();
  }, [loadHistory]);

  useEffect(() => {
    const controller = new AbortController();
    let mounted = true;
    fetchLlmStatus(controller.signal)
      .then((next) => { if (mounted) setStatus(next); })
      .catch(() => { if (mounted) setStatus(null); })
      .finally(() => { if (mounted) setStatusLoading(false); });
    return () => { mounted = false; controller.abort(); };
  }, []);

  useEffect(() => () => analyzeAbort.current?.abort(), []);

  async function runAnalysis() {
    if (analyzing) return;
    const controller = new AbortController();
    analyzeAbort.current = controller;
    setAnalyzing(true);
    setResult(null);
    setAnalyzedAlert(null);
    setError(null);
    try {
      const page = decodeRiskEventPage(
        await apiGetSignal<unknown>(buildRiskEventQuery({ limit: 1 }), controller.signal),
      );
      const alert = page.items[0];
      if (!alert || typeof alert.event_id !== 'string' || !alert.event_id) {
        throw new Error('最近告警响应不完整，无法发起研判。');
      }
      const noteParts: string[] = [];
      if (profile.value.environment) noteParts.push(`常用环境：${profile.value.environment}`);
      if (profile.value.focus) noteParts.push(`重点关注：${profile.value.focus}`);
      if (profile.value.notes) noteParts.push(`备注：${profile.value.notes}`);
      const response = await analyzeLlm({
        alert_id: alert.event_id,
        evidence: [{
          event_id: alert.event_id,
          event_type: 'risk_event',
          summary: `风险等级：${alert.risk_level ?? '未知'}；规则：${alert.rule_id ?? '未知'}；命中原因：${alert.reason || '未提供'}。`,
          identity: alert.process_instance_id ?? null,
        }],
        profile_note: noteParts.length ? noteParts.join('；') : null,
      }, controller.signal);
      setAnalyzedAlert(alert.event_id);
      setResult(response);
    } catch (cause) {
      if (cause instanceof Error && cause.name === 'AbortError') return;
      setError(describeAnalysisError(cause));
    } finally {
      if (analyzeAbort.current === controller) {
        analyzeAbort.current = null;
        setAnalyzing(false);
      }
    }
  }

  return (
    <section className="page-shell">
      <PageHeading title="智能安全" description="管理个人安全画像，查看分析能力与历史记录。" />
      <Tabs className="subview-tabs" activeKey={view} onChange={setView} items={[
        { key: 'profile', label: '个人画像' }, { key: 'analysis', label: '分析历史' },
      ]} />
      {view === 'profile' ? (
        <section className="surface preference-panel">
          <h2 className="section-title"><UserOutlined /> 个人安全画像</h2>
          <p className="muted">记录常用环境与重点关注事项。资料保存在当前设备的应用存储中。</p>
          <Form<Profile> layout="vertical" initialValues={profile.value} onValuesChange={() => setSaved(false)}
            onFinish={(values) => setSaved(profile.save(decodeProfile(values)))}>
            <Form.Item label="常用环境" name="environment"><Input placeholder="例如家庭电脑、远程办公" maxLength={80} /></Form.Item>
            <Form.Item label="重点关注" name="focus"><Input placeholder="例如陌生软件启动、异常网络连接" maxLength={160} /></Form.Item>
            <Form.Item label="安全备注" name="notes"><Input.TextArea rows={4} maxLength={500} showCount /></Form.Item>
            <Button type="primary" htmlType="submit">保存画像</Button>
          </Form>
          {profile.storageError && <Alert type="error" showIcon message="无法写入应用存储，请重试。" />}
          {saved && <Alert type="success" showIcon message="画像已保存到此设备。" />}
        </section>
      ) : (
        <section className="surface preference-panel">
          <Alert type="info" showIcon message="AI 研判仅供参考，不会自动执行任何处置动作。" />
          {status?.available ? (
            <>
              <header className="section-header" style={{ marginTop: 16 }}>
                <h2 className="section-title"><HistoryOutlined /> AI 分析历史</h2>
                <Space>
                  <Tag color="green">推理服务在线</Tag>
                  <Tag>{status.enabled ? '配置已启用' : '配置未启用'}</Tag>
                </Space>
              </header>
              <p className="muted">已接入本地推理服务。点击按钮将取最近一条安全告警生成研判结论。</p>
              <Descriptions size="small" column={1} bordered>
                <Descriptions.Item label="模型 ID">
                  <Typography.Text code>{status.model || '—'}</Typography.Text>
                </Descriptions.Item>
                <Descriptions.Item label="端点主机">{status.endpoint_host || '—'}</Descriptions.Item>
                <Descriptions.Item label="可用状态">{status.detail || '推理服务在线'}</Descriptions.Item>
              </Descriptions>
              <Button type="primary" loading={analyzing} onClick={runAnalysis}>分析最近告警</Button>
              {analyzedAlert && (
                <p className="muted">已分析告警：<Typography.Text code>{analyzedAlert}</Typography.Text></p>
              )}
              {error && <Alert type="error" showIcon message="研判失败" description={error} />}
              {result ? (
                <div className="llm-result" style={{ marginTop: 16 }}>
                  <header className="section-header">
                    <h3 className="section-title">研判结果</h3>
                    <Space>
                      <Tag color={LLM_RISK_LEVEL_META[result.verdict.risk_level].color}>
                        {LLM_RISK_LEVEL_META[result.verdict.risk_level].label}
                      </Tag>
                      <Tag color="blue">置信度 {(result.verdict.confidence * 100).toFixed(1)}%</Tag>
                    </Space>
                  </header>
                  <Descriptions size="small" column={1} bordered>
                    <Descriptions.Item label="分析告警">{result.alert_id}</Descriptions.Item>
                    <Descriptions.Item label="模型">{result.model}</Descriptions.Item>
                    <Descriptions.Item label="耗时">{result.duration_ms} ms</Descriptions.Item>
                    <Descriptions.Item label="关联编号">{result.request_id}</Descriptions.Item>
                  </Descriptions>
                  {result.needs_review && (
                    <Alert
                      type="warning"
                      showIcon
                      message="需人工复核"
                      description={
                        <div>
                          <p>本次研判存在复核标记，请勿直接采信：</p>
                          {result.review_flags.length > 0
                            ? <ul>{result.review_flags.map((flag) => (
                              <li key={flag}>{LLM_REVIEW_FLAG_META[flag]}</li>
                            ))}</ul>
                            : <p className="muted">未提供具体复核标记，请人工核对结论。</p>}
                        </div>
                      }
                    />
                  )}
                  <TextList title="判定理由" items={result.verdict.reasons} empty="模型未提供判定理由。" />
                  <TextList title="建议动作（仅供参考）" items={result.verdict.suggested_actions} empty="模型未提供建议动作。" />
                  <TextList title="证据引用（event_id）" items={result.verdict.evidence_refs} empty="本次研判未引用证据。" />
                </div>
              ) : <p className="muted">尚未发起本次研判，可点击上方按钮生成结论。</p>}
            </>
          ) : (
            <>
              <header className="section-header" style={{ marginTop: 16 }}>
                <h2 className="section-title"><HistoryOutlined /> AI 分析历史</h2>
                <Tag>{statusLoading ? '检测中' : '服务未接入'}</Tag>
              </header>
              <p className="muted">{statusLoading
                ? '正在检测本地推理服务…'
                : '当前没有可用的 AI 模型、分析结论或分析历史。已检测到的异常可在安全提醒中查看。'}</p>
              <Button onClick={openAlerts}>查看安全提醒</Button>
            </>
          )}
          <section className="llm-history" style={{ marginTop: 24 }}>
            <header className="section-header">
              <h2 className="section-title"><HistoryOutlined /> 已保存的研判历史</h2>
              <Space>
                {historyLoading && <Tag>加载中</Tag>}
                <Tag>{history.length} 条记录</Tag>
              </Space>
            </header>
            {historyFailure && (
              <Alert
                type="warning"
                showIcon
                message="分析历史加载失败，已按空列表展示。"
                description={historyFailure.detail}
              />
            )}
            {history.length > 0 ? (
              <Space direction="vertical" style={{ width: '100%' }}>
                {history.map((item) => <HistoryCard key={item.request_id} item={item} />)}
              </Space>
            ) : (
              <PanelState loading={historyLoading} empty="暂无分析记录" />
            )}
          </section>
        </section>
      )}
    </section>
  );
}
