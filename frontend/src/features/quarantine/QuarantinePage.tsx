import { useState } from 'react';
import { Button, Modal, Space, Table, Tag, Tooltip, Typography, message } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';
import { ApiError } from '../../services/http';
import type { QuarantineRecord, QuarantineStatus } from '../../services/quarantine';
import { useQuarantineQuery } from '../../services/queries';
import { useDeleteQuarantineMutation, useRestoreQuarantineMutation } from '../../services/mutations';
import { PageHeading } from '../../app/presentation';
import { formatTime } from '../../lib/format';
import './quarantine.css';

const STATUS_META: Record<QuarantineStatus, { label: string; color: string }> = {
  quarantined: { label: '已隔离', color: 'volcano' },
  restored: { label: '已恢复', color: 'green' },
  deleted: { label: '已彻底删除', color: 'default' },
};

function failureMessage(cause: unknown, fallback: string): string {
  return cause instanceof ApiError ? cause.message : fallback;
}

export default function QuarantinePage() {
  const [busyId, setBusyId] = useState<string | null>(null);
  const listQuery = useQuarantineQuery();
  const items = listQuery.data ?? [];
  const loading = listQuery.isPending;
  const error = listQuery.error ? failureMessage(listQuery.error, '无法读取隔离区记录') : null;
  const refresh = () => { void listQuery.refetch(); };
  const restoreMutation = useRestoreQuarantineMutation();
  const deleteMutation = useDeleteQuarantineMutation();

  const restore = (record: QuarantineRecord) => {
    Modal.confirm({
      title: '恢复到原路径',
      content: `将 ${record.original_path} 恢复到原位置。若原路径已存在文件，操作会被拒绝。`,
      okText: '确认恢复',
      cancelText: '取消',
      onOk: async () => {
        setBusyId(record.id);
        try {
          await restoreMutation.mutateAsync(record.id);
          void message.success('已恢复到原路径');
        } catch (cause) {
          void message.error(`恢复失败：${failureMessage(cause, '本地服务不可用')}`);
        } finally {
          setBusyId(null);
        }
      },
    });
  };

  const purge = (record: QuarantineRecord) => {
    Modal.confirm({
      title: '彻底删除隔离文件',
      content: `此操作不可撤销，将永久删除 ${record.original_path} 的隔离副本。`,
      okText: '彻底删除',
      okButtonProps: { danger: true },
      cancelText: '取消',
      onOk: async () => {
        setBusyId(record.id);
        try {
          await deleteMutation.mutateAsync(record.id);
          void message.success('隔离文件已彻底删除');
        } catch (cause) {
          void message.error(`删除失败：${failureMessage(cause, '本地服务不可用')}`);
        } finally {
          setBusyId(null);
        }
      },
    });
  };

  return (
    <section className="page-shell">
      <PageHeading title="隔离区" description="查看被隔离的可疑文件，恢复或彻底删除。" />
      <div className="embedded-page">
        <section className="surface quarantine-panel">
          <div className="quarantine-toolbar">
            <Typography.Text type="secondary">隔离文件保存在本机数据目录，不上传云端。</Typography.Text>
            <Button icon={<ReloadOutlined />} onClick={refresh}>刷新</Button>
          </div>
          {error && <Typography.Text type="danger" className="quarantine-error">{error}</Typography.Text>}
          <Table<QuarantineRecord>
            rowKey="id"
            loading={loading}
            dataSource={items}
            pagination={false}
            locale={{ emptyText: '暂无隔离记录' }}
            columns={[
              {
                title: '原路径',
                dataIndex: 'original_path',
                ellipsis: true,
                render: (value: string) => <Tooltip title={value}>{value}</Tooltip>,
              },
              {
                title: '隔离时间',
                dataIndex: 'created_at',
                width: 180,
                render: (value: string) => formatTime(value),
              },
              {
                title: 'SHA-256',
                dataIndex: 'sha256',
                width: 180,
                render: (value: string) => <Tooltip title={value}>{value.slice(0, 12)}…</Tooltip>,
              },
              {
                title: '状态',
                dataIndex: 'status',
                width: 120,
                render: (value: QuarantineStatus) => {
                  const meta = STATUS_META[value] ?? STATUS_META.quarantined;
                  return <Tag color={meta.color}>{meta.label}</Tag>;
                },
              },
              {
                title: '操作',
                key: 'actions',
                width: 180,
                render: (_: unknown, record: QuarantineRecord) => (
                  <Space size="small">
                    <Button
                      size="small"
                      disabled={record.status !== 'quarantined' || busyId === record.id}
                      onClick={() => restore(record)}
                    >恢复</Button>
                    <Button
                      size="small"
                      danger
                      disabled={record.status !== 'quarantined' || busyId === record.id}
                      onClick={() => purge(record)}
                    >彻底删除</Button>
                  </Space>
                ),
              },
            ]}
          />
        </section>
      </div>
    </section>
  );
}
