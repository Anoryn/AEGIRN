import { useEffect, useState } from 'react';
import type { ReactNode } from 'react';
import { Alert, Button, ConfigProvider, Empty, Skeleton, theme } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import { DisconnectOutlined, InboxOutlined, ReloadOutlined } from '@ant-design/icons';
import { ApiError } from '../services/http';
import { describeError } from '../lib/format';

export type ThemePreference = 'system' | 'dark' | 'light';

/**
 * One-time migration from the legacy `usp.*` preference keys to `aegirn.*`.
 * Runs lazily on first read of each key so existing users keep their theme,
 * review state, reminders and security profile after the rebrand.
 */
function migrateLegacyKey(key: string) {
  if (!key.startsWith('aegirn.')) return;
  const legacy = `usp.${key.slice('aegirn.'.length)}`;
  try {
    const current = window.localStorage.getItem(key);
    if (current !== null) {
      window.localStorage.removeItem(legacy);
      return;
    }
    const old = window.localStorage.getItem(legacy);
    if (old !== null) {
      window.localStorage.setItem(key, old);
      window.localStorage.removeItem(legacy);
    }
  } catch {
    // Storage may be disabled; fall back to defaults silently.
  }
}

export function useLocalPreference<T>(key: string, fallback: T, decode: (value: unknown) => T) {
  const [value, setValue] = useState(() => {
    migrateLegacyKey(key);
    try {
      return decode(JSON.parse(window.localStorage.getItem(key) ?? 'null'));
    } catch {
      return fallback;
    }
  });
  const [storageError, setStorageError] = useState(false);
  function save(next: T) {
    try {
      window.localStorage.setItem(key, JSON.stringify(next));
      setValue(next);
      setStorageError(false);
      return true;
    } catch {
      setStorageError(true);
      return false;
    }
  }
  return { value, save, storageError };
}

export function decodeTheme(value: unknown): ThemePreference {
  return value === 'light' || value === 'dark' ? value : 'system';
}

export function ProductTheme({ preference, children }: { preference: ThemePreference; children: ReactNode }) {
  const [systemDark, setSystemDark] = useState(() => window.matchMedia('(prefers-color-scheme: dark)').matches);
  useEffect(() => {
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const sync = () => setSystemDark(media.matches);
    media.addEventListener?.('change', sync);
    return () => media.removeEventListener?.('change', sync);
  }, []);
  const dark = preference === 'system' ? systemDark : preference === 'dark';
  useEffect(() => {
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  }, [dark]);
  return (
    <ConfigProvider locale={zhCN} theme={{
      algorithm: dark ? theme.darkAlgorithm : theme.defaultAlgorithm,
      token: {
        fontFamily: '"Segoe UI Variable", "Segoe UI", "Microsoft YaHei UI", sans-serif',
        colorPrimary: dark ? '#66c8bc' : '#216c65',
        colorInfo: dark ? '#8db9e9' : '#3b6391',
        colorSuccess: dark ? '#86cda3' : '#2d7352',
        colorWarning: dark ? '#efbc71' : '#925915',
        colorError: dark ? '#f2a4a5' : '#a73840',
        colorBgContainer: dark ? '#1a232c' : '#ffffff',
        colorBgElevated: dark ? '#222c36' : '#ffffff',
        colorBorderSecondary: dark ? '#303c47' : '#dce4e7',
        borderRadius: 8,
        borderRadiusLG: 12,
        controlHeight: 36,
      },
      components: {
        Table: { headerBg: dark ? '#202b35' : '#f1f5f5' },
        Drawer: { paddingLG: 24 },
      },
    }}>
      {children}
    </ConfigProvider>
  );
}

export function PageHeading({ title, description, actions }: {
  title: string;
  description: string;
  actions?: ReactNode;
}) {
  return (
    <header className="page-heading">
      <div><h1>{title}</h1><p>{description}</p></div>
      {actions}
    </header>
  );
}

export type RequestFailure = { offline: boolean; detail: string };

export function requestFailure(cause: unknown): RequestFailure {
  if (cause instanceof ApiError) {
    return { offline: false, detail: describeError(cause.status, cause.code, cause.message, cause.requestId) };
  }
  // fetch 阶段失败（连接被拒绝/DNS 不适用）= 本机后台服务未运行，属于进程模型问题。
  if (cause instanceof TypeError) return { offline: true, detail: '后台服务未启动，请检查服务状态。' };
  if (cause instanceof Error && cause.name === 'TimeoutError') {
    return { offline: false, detail: '本机安全服务响应超时，请重试。' };
  }
  return { offline: false, detail: cause instanceof Error ? cause.message : '读取失败，请重试。' };
}

export function PanelState({ loading, failure, retry, empty }: {
  loading?: boolean;
  failure?: RequestFailure;
  retry?: () => void;
  empty: string;
}) {
  if (failure) return (
    <Alert
      type={failure.offline ? 'warning' : 'error'} showIcon
      icon={failure.offline ? <DisconnectOutlined /> : undefined}
      message={failure.offline ? '后台服务未启动' : '暂时无法读取'}
      description={failure.detail}
      action={retry && <Button size="small" icon={<ReloadOutlined />} onClick={retry}>重试</Button>}
    />
  );
  if (loading) return <div role="status" aria-label="正在加载"><Skeleton active paragraph={{ rows: 2 }} /></div>;
  return <Empty image={<InboxOutlined className="empty-icon" />} description={empty} />;
}
