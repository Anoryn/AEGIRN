import { useMemo, useState } from 'react';
import { ConfigProvider, Layout, Menu, Tag, theme } from 'antd';
import type { MenuProps } from 'antd';
import {
  AlertOutlined,
  AppstoreOutlined,
  AuditOutlined,
  DashboardOutlined,
  DatabaseOutlined,
  FileSearchOutlined,
  GlobalOutlined,
  HddOutlined,
  NodeIndexOutlined,
  SettingOutlined,
  SafetyCertificateOutlined,
  ToolOutlined,
} from '@ant-design/icons';
import Overview from '../features/dashboard/Overview';
import EventExplorer from '../features/events/EventExplorer';
import NotImplemented from '../components/NotImplemented';
import PipelineDashboard from '../features/pipeline/PipelineDashboard';
import RiskEventsPage from '../features/detection/RiskEventsPage';
import SystemHealth from '../features/health/SystemHealth';
import ProcessesPage from '../features/processes/ProcessesPage';
import NetworkMonitor from '../features/network/NetworkMonitor';
import DnsMonitor from '../features/dns/DnsMonitor';
import InvestigationPage from '../features/investigation/InvestigationPage';
import type { InvestigationTarget } from '../features/investigation/InvestigationPage';
import type { RiskLevel } from '../types/api';

const { Header, Sider, Content } = Layout;

// 侧边栏中文标签，同时供未实现页面标题使用
const LABELS: Record<string, string> = {
  'grp-dashboard': '安全总览',
  overview: '总览',
  'system-health': '系统健康',
  'grp-monitoring': '监控',
  processes: '进程监控',
  files: '文件监控',
  network: '网络监控',
  dns: 'DNS 查询',
  'system-events': '系统事件',
  'grp-soc': '安全运营',
  alerts: '告警中心',
  'risk-events': '风险事件',
  incidents: '安全事件',
  investigation: '调查分析',
  audit: '审计日志',
  'grp-tools': '工具',
  'security-tools': '安全工具',
  integrations: '集成管理',
  'grp-policies': '策略',
  'collection-policy': '采集策略',
  'detection-rules': '检测规则',
  retention: '数据保留',
  'grp-settings': '系统设置',
  'settings-database': '数据库',
  'settings-services': '服务管理',
  'settings-storage': '存储管理',
  'settings-backup': '备份恢复',
  'settings-system': '系统信息',
};

const navItems: MenuProps['items'] = [
  {
    key: 'grp-dashboard',
    icon: <DashboardOutlined />,
    label: LABELS['grp-dashboard'],
    children: [
      { key: 'overview', label: LABELS.overview },
      { key: 'system-health', label: LABELS['system-health'] },
    ],
  },
  {
    key: 'grp-monitoring',
    icon: <AppstoreOutlined />,
    label: LABELS['grp-monitoring'],
    children: [
      { key: 'processes', label: LABELS.processes },
      { key: 'files', label: LABELS.files },
      { key: 'network', label: LABELS.network },
      { key: 'dns', label: LABELS.dns },
      { key: 'system-events', label: LABELS['system-events'] },
    ],
  },
  {
    key: 'grp-soc',
    icon: <AlertOutlined />,
    label: LABELS['grp-soc'],
    children: [
      { key: 'alerts', label: LABELS.alerts },
      { key: 'risk-events', label: LABELS['risk-events'] },
      { key: 'incidents', label: LABELS.incidents },
      { key: 'investigation', label: LABELS.investigation },
      { key: 'audit', label: LABELS.audit },
    ],
  },
  {
    key: 'grp-tools',
    icon: <ToolOutlined />,
    label: LABELS['grp-tools'],
    children: [
      { key: 'security-tools', label: LABELS['security-tools'] },
      { key: 'integrations', label: LABELS.integrations },
    ],
  },
  {
    key: 'grp-policies',
    icon: <SafetyCertificateOutlined />,
    label: LABELS['grp-policies'],
    children: [
      { key: 'collection-policy', label: LABELS['collection-policy'] },
      { key: 'detection-rules', label: LABELS['detection-rules'] },
      { key: 'retention', label: LABELS.retention },
    ],
  },
  {
    key: 'grp-settings',
    icon: <SettingOutlined />,
    label: LABELS['grp-settings'],
    children: [
      { key: 'settings-database', label: LABELS['settings-database'] },
      { key: 'settings-services', label: LABELS['settings-services'] },
      { key: 'settings-storage', label: LABELS['settings-storage'] },
      { key: 'settings-backup', label: LABELS['settings-backup'] },
      { key: 'settings-system', label: LABELS['settings-system'] },
    ],
  },
];

const iconFor = (key: string) => {
  if (key.includes('process')) return <NodeIndexOutlined />;
  if (key.includes('file')) return <FileSearchOutlined />;
  if (key.includes('network') || key.includes('dns')) return <GlobalOutlined />;
  if (key.includes('database')) return <DatabaseOutlined />;
  if (key.includes('storage') || key.includes('backup')) return <HddOutlined />;
  if (key.includes('audit')) return <AuditOutlined />;
  return <AppstoreOutlined />;
};

export default function App() {
  const [selected, setSelected] = useState('overview');
  const [riskLevel, setRiskLevel] = useState<RiskLevel | undefined>();
  // 从进程/网络/DNS 页面跳转到调查分析时携带真实实体标识，交由调查页重建请求。
  const [investigationTarget, setInvestigationTarget] = useState<InvestigationTarget | null>(null);

  const navigateToInvestigation = (target: InvestigationTarget) => {
    setInvestigationTarget(target);
    setSelected('investigation');
  };

  // 从 Overview 告警统计卡片跳转：切到风险事件页并带入等级筛选。
  const navigateToAlerts = (level: RiskLevel) => {
    setRiskLevel(level);
    setSelected('risk-events');
  };

  const page = useMemo(() => {
    if (selected === 'overview') {
      return <Overview onNavigateToAlerts={navigateToAlerts} />;
    }
    if (selected === 'system-health') return <SystemHealth />;
    if (selected === 'system-events') return <EventExplorer />;
    if (selected === 'risk-events') return <RiskEventsPage initialLevel={riskLevel} />;
    if (selected === 'processes') return <ProcessesPage onInvestigate={navigateToInvestigation} />;
    if (selected === 'network') return <NetworkMonitor onInvestigate={navigateToInvestigation} />;
    if (selected === 'dns') return <DnsMonitor onInvestigate={navigateToInvestigation} />;
    if (selected === 'investigation') {
      return <InvestigationPage target={investigationTarget} />;
    }
    if (selected === 'pipeline') return <PipelineDashboard />;
    return <NotImplemented title={LABELS[selected] ?? selected} />;
  }, [selected, riskLevel, investigationTarget]);

  return (
    <ConfigProvider
      theme={{ algorithm: theme.darkAlgorithm, token: { colorPrimary: '#4c8bf5' } }}
    >
      <Layout style={{ minHeight: '100vh' }}>
        <Sider width={230} theme="dark" collapsible>
          <div style={{ height: 56, display: 'flex', alignItems: 'center', padding: '0 20px' }}>
            <SafetyCertificateOutlined style={{ fontSize: 20, marginRight: 10 }} />
            <span style={{ fontWeight: 500, whiteSpace: 'nowrap' }}>USP 安全控制台</span>
          </div>
          <Menu
            theme="dark"
            mode="inline"
            selectedKeys={[selected]}
            items={navItems}
            onClick={({ key }) => setSelected(key)}
          />
        </Sider>
        <Layout>
          <Header style={{ background: '#141414', display: 'flex', alignItems: 'center', gap: 12 }}>
            {iconFor(selected)}
            <span>统一安全平台 · Unified Security Platform</span>
            <Tag color="blue" style={{ marginLeft: 'auto' }}>Windows · 本机单机</Tag>
          </Header>
          <Content style={{ margin: 0, overflow: 'auto' }}>{page}</Content>
        </Layout>
      </Layout>
    </ConfigProvider>
  );
}
