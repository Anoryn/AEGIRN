import { useMemo, useState } from 'react';
import { Alert, Button, Input, Popconfirm, Select, Space, Table, Tag, Typography, message } from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { ApiError } from '../../services/http';
import { useTrustListQuery } from '../../services/queries';
import { useAddTrustMutation, useDeleteTrustMutation } from '../../services/mutations';
import {
  TRUST_KINDS,
  TRUST_KIND_META,
  type TrustItem,
  type TrustKind,
} from '../../services/trust';

/**
 * 信任管理：列出 / 新增 / 删除信任项。
 * 信任后该对象不再触发同类告警；删除后新产生的告警恢复。
 */
export default function TrustManager() {
  const listQuery = useTrustListQuery();
  const addMutation = useAddTrustMutation();
  const deleteMutation = useDeleteTrustMutation();
  const [kindFilter, setKindFilter] = useState<TrustKind | undefined>();
  const [kind, setKind] = useState<TrustKind>('process_path');
  const [value, setValue] = useState('');
  const [note, setNote] = useState('');

  const items = useMemo(() => {
    const all = listQuery.data ?? [];
    return kindFilter ? all.filter((item) => item.kind === kindFilter) : all;
  }, [kindFilter, listQuery.data]);

  const error = listQuery.error
    ? listQuery.error instanceof ApiError
      ? listQuery.error.message
      : '无法读取信任名单'
    : addMutation.error
      ? addMutation.error instanceof ApiError
        ? addMutation.error.message
        : '添加失败，请重试'
      : deleteMutation.error
        ? deleteMutation.error instanceof ApiError
          ? deleteMutation.error.message
          : '删除失败，请重试'
        : null;

  const submit = () => {
    const trimmed = value.trim();
    if (!trimmed) {
      void message.warning('请填写要信任的值');
      return;
    }
    addMutation.mutate(
      { kind, value: trimmed, note: note.trim() || null },
      {
        onSuccess: () => {
          void message.success('已添加信任项：之后不再对该对象触发同类告警');
          setValue('');
          setNote('');
        },
      },
    );
  };

  const columns: ColumnsType<TrustItem> = [
    {
      title: '类型',
      dataIndex: 'kind',
      width: 120,
      render: (value: TrustKind) => <Tag>{TRUST_KIND_META[value]?.label ?? value}</Tag>,
    },
    {
      title: '值',
      dataIndex: 'value',
      ellipsis: true,
      render: (value: string) => <Typography.Text code copyable>{value}</Typography.Text>,
    },
    {
      title: '范围',
      dataIndex: 'source_rule_id',
      width: 200,
      render: (value: string | null) =>
        value ? <Typography.Text code>{value}</Typography.Text> : <Tag color="blue">全部规则</Tag>,
    },
    {
      title: '说明',
      dataIndex: 'note',
      width: 160,
      render: (value: string | null) => value || <Typography.Text type="secondary">—</Typography.Text>,
    },
    {
      title: '添加时间',
      dataIndex: 'created_at',
      width: 170,
      render: (value: string) => new Date(value).toLocaleString(),
    },
    {
      title: '操作',
      key: 'action',
      width: 90,
      render: (_value: unknown, record) => (
        <Popconfirm
          title="删除该信任项？"
          description="删除后，新产生的同类告警会重新出现；历史告警不受影响。"
          okText="删除"
          okButtonProps={{ danger: true }}
          cancelText="取消"
          onConfirm={() =>
            deleteMutation.mutate(record.id, {
              onSuccess: () => void message.success('已删除信任项'),
            })
          }
        >
          <Button size="small" type="link" danger loading={deleteMutation.isPending}>
            删除
          </Button>
        </Popconfirm>
      ),
    },
  ];

  return (
    <section className="surface preference-panel" data-testid="trust-manager">
      <h2 className="section-title">信任管理</h2>
      <Typography.Paragraph type="secondary">
        信任后，命中该对象的同类告警不再产生；删除信任项后新告警会恢复。历史告警不会被改写。
        路径会统一大小写与分隔符，SHA-256 需为 64 位十六进制。
      </Typography.Paragraph>
      {error && <Alert type="error" showIcon message={error} style={{ marginBottom: 12 }} />}

      <Space wrap style={{ marginBottom: 12 }}>
        <Select<TrustKind>
          aria-label="信任类型筛选"
          allowClear
          placeholder="按类型筛选"
          style={{ width: 150 }}
          value={kindFilter}
          onChange={setKindFilter}
          options={TRUST_KINDS.map((value) => ({ value, label: TRUST_KIND_META[value].label }))}
        />
        <Button onClick={() => void listQuery.refetch()} loading={listQuery.isFetching}>
          刷新
        </Button>
      </Space>

      <Space wrap style={{ marginBottom: 12 }}>
        <Select<TrustKind>
          aria-label="新增信任类型"
          style={{ width: 150 }}
          value={kind}
          onChange={setKind}
          options={TRUST_KINDS.map((value) => ({ value, label: TRUST_KIND_META[value].label }))}
        />
        <Input
          aria-label="新增信任值"
          placeholder={kind === 'sha256' ? '64 位 SHA-256' : '例如 C:\\Tools\\agent.exe'}
          style={{ width: 320 }}
          value={value}
          onChange={(event) => setValue(event.target.value)}
        />
        <Input
          aria-label="信任说明"
          placeholder="说明（可选）"
          style={{ width: 180 }}
          value={note}
          onChange={(event) => setNote(event.target.value)}
        />
        <Popconfirm
          title="添加信任项？"
          description="信任后将不再对该对象触发同类告警，请确认对象无误。"
          okText="确认信任"
          cancelText="取消"
          onConfirm={submit}
        >
          <Button type="primary" loading={addMutation.isPending}>
            添加
          </Button>
        </Popconfirm>
      </Space>
      <Typography.Text type="secondary" style={{ display: 'block', marginBottom: 8, fontSize: 12 }}>
        {TRUST_KIND_META[kind].hint}
      </Typography.Text>

      <Table<TrustItem>
        rowKey="id"
        size="small"
        loading={listQuery.isPending}
        dataSource={items}
        columns={columns}
        pagination={{ pageSize: 8, hideOnSinglePage: true }}
        locale={{ emptyText: '暂无信任项' }}
        scroll={{ x: 900 }}
      />
    </section>
  );
}
