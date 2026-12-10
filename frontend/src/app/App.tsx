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
import NotImplemented from '../components/NotImplemented';

const { Header, Sider, Content } = Layout;

const navItems: MenuProps['items'] = [
  {
    key: 'grp-dashboard',
    icon: <DashboardOutlined />,
    label: 'Dashboard',
    children: [
      { key: 'overview', label: 'Overview' },
      { key: 'system-health', label: 'System Health' },
    ],
  },
  {
    key: 'grp-monitoring',
    icon: <AppstoreOutlined />,
    label: 'Monitoring',
    children: [
      { key: 'processes', label: 'Processes' },
      { key: 'files', label: 'Files' },
      { key: 'network', label: 'Network' },
      { key: 'dns', label: 'DNS' },
      { key: 'system-events', label: 'System Events' },
    ],
  },
  {
    key: 'grp-soc',
    icon: <AlertOutlined />,
    label: 'SOC',
    children: [
      { key: 'alerts', label: 'Alerts' },
      { key: 'incidents', label: 'Incidents' },
      { key: 'investigation', label: 'Investigation' },
      { key: 'audit', label: 'Audit' },
    ],
  },
  {
    key: 'grp-tools',
    icon: <ToolOutlined />,
    label: 'Tools',
    children: [
      { key: 'security-tools', label: 'Security Tools' },
      { key: 'integrations', label: 'Integrations' },
    ],
  },
  {
    key: 'grp-policies',
    icon: <SafetyCertificateOutlined />,
    label: 'Policies',
    children: [
      { key: 'collection-policy', label: 'Collection' },
      { key: 'detection-rules', label: 'Detection Rules' },
      { key: 'retention', label: 'Retention' },
    ],
  },
  {
    key: 'grp-settings',
    icon: <SettingOutlined />,
    label: 'Settings',
    children: [
      { key: 'settings-database', label: 'Database' },
      { key: 'settings-services', label: 'Services' },
      { key: 'settings-storage', label: 'Storage' },
      { key: 'settings-backup', label: 'Backup' },
      { key: 'settings-system', label: 'System' },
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

  const page = useMemo(() => {
    if (selected === 'overview') {
      return <Overview />;
    }
    const label = selected.replace(/-/g, ' ');
    return <NotImplemented title={label.charAt(0).toUpperCase() + label.slice(1)} />;
  }, [selected]);

  return (
    <ConfigProvider
      theme={{ algorithm: theme.darkAlgorithm, token: { colorPrimary: '#4c8bf5' } }}
    >
      <Layout style={{ minHeight: '100vh' }}>
        <Sider width={230} theme="dark" collapsible>
          <div style={{ height: 56, display: 'flex', alignItems: 'center', padding: '0 20px' }}>
            <SafetyCertificateOutlined style={{ fontSize: 20, marginRight: 10 }} />
            <span style={{ fontWeight: 500, whiteSpace: 'nowrap' }}>USP Console</span>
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
            <span>Unified Security Platform</span>
            <Tag color="blue" style={{ marginLeft: 'auto' }}>Windows · 本机单机</Tag>
          </Header>
          <Content style={{ margin: 0, overflow: 'auto' }}>{page}</Content>
        </Layout>
      </Layout>
    </ConfigProvider>
  );
}
