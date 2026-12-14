import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import dayjs from 'dayjs';
import RiskEventDetail from './RiskEventDetail';
import { riskEventDetailFixture } from './testFixtures';
import { detectionRules, riskEventSummary } from '../../test/fixtures';

const expectedTime = (value: string) => dayjs(value).format('YYYY-MM-DD HH:mm:ss');

describe('RiskEventDetail', () => {
  afterEach(() => {
    cleanup();
  });

  it('展示详情全集：ID、等级、规则名称+版本、命中时间、原因、置信度、进程实例、设备与来源', () => {
    const row = riskEventSummary();
    const detail = riskEventDetailFixture();
    render(
      <RiskEventDetail
        row={row}
        detail={detail}
        loading={false}
        error={null}
        rules={detectionRules()}
        rulesError={null}
        onOpenSourceEvent={vi.fn()}
      />,
    );

    expect(screen.getByText(row.event_id)).toBeInTheDocument();
    // 风险等级与严重程度都用 Tag 展示“高”，此处确认两处均渲染
    expect(screen.getAllByText('高').length).toBeGreaterThanOrEqual(2);
    // 规则名称来自规则接口，版本来自事件摘要
    expect(screen.getByText('高频连接检测')).toBeInTheDocument();
    expect(screen.getAllByText('net.high_conn_rate.v1 v1.0.0').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(row.reason)).toBeInTheDocument();
    expect(screen.getByText('0.82')).toBeInTheDocument();
    expect(screen.getAllByText(expectedTime(row.detected_at)).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(expectedTime(row.source_event_time)).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(expectedTime(detail.event_time as string)).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('22222222-2222-2222-2222-222222222222')).toBeInTheDocument();
    expect(screen.getByText('collector-windows')).toBeInTheDocument();
  });

  it('从 evidence 展示源/目标 IP 与域名，并结构化展示证据 JSON', () => {
    render(
      <RiskEventDetail
        row={riskEventSummary()}
        detail={riskEventDetailFixture({
          evidence: {
            window_secs: 60,
            connection_count: 321,
            sample_remote_addrs: ['203.0.113.7', '2001:DB8::7'],
            sample_domains: ['Example.COM.'],
            local_addr: '10.0.0.5',
          },
        })}
        loading={false}
        error={null}
        rules={[]}
        rulesError={null}
        onOpenSourceEvent={vi.fn()}
      />,
    );

    // IP / 域名同时出现在证据分组与“网络连接 / DNS”关联行，按多处渲染断言
    expect(screen.getAllByText('10.0.0.5').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('203.0.113.7').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('2001:db8::7').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('example.com').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/connection_count/)).toBeInTheDocument();
    expect(screen.getAllByText(/321/).length).toBeGreaterThanOrEqual(1);
    // 规则名称未加载时明确标注，不用本地内置规则冒充
    expect(screen.getByText('规则名称未加载')).toBeInTheDocument();
  });

  it('四类关联均可跳转：进程进关联调查，IP/域名进网络与 DNS，原始事件可打开', () => {
    const onOpen = vi.fn();
    const onOpenContext = vi.fn();
    render(
      <RiskEventDetail
        row={riskEventSummary()}
        detail={riskEventDetailFixture()}
        loading={false}
        error={null}
        rules={detectionRules()}
        rulesError={null}
        onOpenSourceEvent={onOpen}
        onOpenContext={onOpenContext}
      />,
    );

    const processLink = screen.getByTestId('context-link-process');
    const networkLink = screen.getByTestId('context-link-network');
    const dnsLink = screen.getByTestId('context-link-dns');
    for (const panel of [processLink, networkLink, dnsLink]) {
      expect(panel).toHaveTextContent('可跳转');
      expect(panel).not.toHaveTextContent('未实现');
    }
    expect(processLink).toHaveTextContent('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb');
    expect(networkLink).toHaveTextContent('203.0.113.7');
    expect(dnsLink).toHaveTextContent('example.com');

    const processButton = screen.getByRole('button', { name: /打开关联调查/ });
    const networkButton = screen.getByRole('button', { name: /打开网络连接/ });
    const dnsButton = screen.getByRole('button', { name: /打开 DNS 查询/ });
    expect(processButton).toBeEnabled();
    expect(networkButton).toBeEnabled();
    expect(dnsButton).toBeEnabled();

    fireEvent.click(processButton);
    expect(onOpenContext).toHaveBeenCalledWith({
      view: 'investigation',
      processInstanceId: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
    });
    fireEvent.click(networkButton);
    expect(onOpenContext).toHaveBeenCalledWith({
      view: 'network',
      ip: '203.0.113.7',
      ipDirection: 'target',
    });
    fireEvent.click(dnsButton);
    expect(onOpenContext).toHaveBeenCalledWith({ view: 'dns', domain: 'example.com' });
    expect(onOpenContext).toHaveBeenCalledTimes(3);

    const sourceButtons = screen.getAllByRole('button', { name: '打开原始事件详情' });
    expect(sourceButtons).toHaveLength(2);
    fireEvent.click(sourceButtons[0]);
    expect(onOpen).toHaveBeenCalledWith('cccccccc-cccc-cccc-cccc-cccccccccccc');
    expect(onOpen).toHaveBeenCalledTimes(1);
  });

  it('提供证据查询状态时展示证据核对面板与引用列表', () => {
    render(
      <RiskEventDetail
        row={riskEventSummary()}
        detail={riskEventDetailFixture()}
        loading={false}
        error={null}
        rules={[]}
        rulesError={null}
        onOpenSourceEvent={vi.fn()}
        evidenceView={{
          data: { event_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', rule_id: 'r', evidence: { a: 1 } },
          loading: false,
          error: null,
          onRetry: vi.fn(),
        }}
      />,
    );
    expect(screen.getByTestId('evidence-panel')).toBeInTheDocument();
    expect(screen.getByTestId('evidence-integrity-status')).toHaveTextContent('引用完整');
    expect(screen.getByTestId('evidence-payload')).toHaveTextContent('1 个字段');
    expect(screen.getByText('证据引用列表（2）')).toBeInTheDocument();
  });

  it('无 source_event_ids 时标记无关联目标且仍不产生跳转', () => {
    const onOpen = vi.fn();
    render(
      <RiskEventDetail
        row={riskEventSummary()}
        detail={riskEventDetailFixture({ source_event_ids: [] })}
        loading={false}
        error={null}
        rules={[]}
        rulesError={null}
        onOpenSourceEvent={onOpen}
      />,
    );

    const panel = screen.getByTestId('context-link-source-event');
    expect(panel).toHaveTextContent('无关联目标');
    expect(panel).toHaveTextContent('不构造推测关联');
    expect(screen.queryByRole('button', { name: '打开原始事件详情' })).not.toBeInTheDocument();
    expect(onOpen).not.toHaveBeenCalled();
  });

  it('证据为空时明确标注载荷为空且不推导 IP/域名', () => {
    render(
      <RiskEventDetail
        row={riskEventSummary()}
        detail={riskEventDetailFixture({ evidence: {}, source_event_ids: [] })}
        loading={false}
        error={null}
        rules={[]}
        rulesError={null}
        onOpenSourceEvent={vi.fn()}
      />,
    );

    expect(screen.getByText('证据载荷为空')).toBeInTheDocument();
    expect(screen.getByText('证据中未发现 IP 或域名')).toBeInTheDocument();
    expect(screen.getAllByText('证据未提供').length).toBeGreaterThan(0);
  });

  it('错误与加载状态分别提示，不渲染猜测数据', () => {
    const { rerender } = render(
      <RiskEventDetail
        row={riskEventSummary()}
        detail={null}
        loading={false}
        error="E_EVENT_NOT_FOUND（事件不存在或已被清理） · HTTP 404 · event not found"
        rules={[]}
        rulesError={null}
        onOpenSourceEvent={vi.fn()}
      />,
    );
    expect(screen.getByText('详情不可用')).toBeInTheDocument();
    expect(screen.getByText(/E_EVENT_NOT_FOUND/)).toBeInTheDocument();

    rerender(
      <RiskEventDetail
        row={riskEventSummary()}
        detail={null}
        loading
        error={null}
        rules={[]}
        rulesError={null}
        onOpenSourceEvent={vi.fn()}
      />,
    );
    expect(screen.getByTestId('risk-event-detail-loading')).toBeInTheDocument();
  });
});
