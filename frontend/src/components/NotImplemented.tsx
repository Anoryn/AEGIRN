import { Alert, Typography } from 'antd';

interface Props {
  title: string;
  reason?: string;
}

export default function NotImplemented({ title, reason }: Props) {
  return (
    <div style={{ padding: 24 }}>
      <Typography.Title level={3}>{title}</Typography.Title>
      <Alert
        type="warning"
        showIcon
        message="该能力尚未启用"
        description={
          reason ??
          '此页面对应的后端接口尚未在第一版阶段 1 中实现。界面不会展示虚构数据；请等待后续阶段交付。'
        }
      />
    </div>
  );
}
