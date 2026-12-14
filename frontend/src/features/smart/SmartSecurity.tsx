import { useState } from 'react';
import { Alert, Button, Form, Input, Tabs, Tag } from 'antd';
import { HistoryOutlined, UserOutlined } from '@ant-design/icons';
import { PageHeading, PanelState, useLocalPreference } from '../../app/presentation';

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

export default function SmartSecurity({ openAlerts }: { openAlerts: () => void }) {
  const [view, setView] = useState('profile');
  const [saved, setSaved] = useState(false);
  const profile = useLocalPreference('aegirn.security-profile', blank, decodeProfile);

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
          <header className="section-header"><h2 className="section-title"><HistoryOutlined /> AI 分析历史</h2><Tag>服务未接入</Tag></header>
          <p className="muted">当前没有可用的 AI 模型、分析结论或分析历史。已检测到的异常可在安全提醒中查看。</p>
          <PanelState empty="暂无分析记录" />
          <Button onClick={openAlerts}>查看安全提醒</Button>
        </section>
      )}
    </section>
  );
}
