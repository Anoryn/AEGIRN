import { useEffect, useRef, useState } from 'react';
import type { Update } from '@tauri-apps/plugin-updater';
import { Btn, kv } from '../shell/ui';

interface UpdateInfo {
  currentVersion: string;
  version: string;
  notes?: string;
}

interface Feedback {
  tone: 'ok' | 'warn' | 'error';
  text: string;
}

const TONE_COLOR: Record<Feedback['tone'], string> = {
  ok: '#c1fa71',
  warn: '#ffb86b',
  error: '#ff8a80',
};

function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

function errorText(error: unknown): string {
  const raw = error instanceof Error && error.message ? error.message : '未知错误';
  return raw.length > 200 ? `${raw.slice(0, 200)}…` : raw;
}

/**
 * 桌面端软件更新：动态加载 @tauri-apps/plugin-updater 检查版本并下载安装更新，
 * 安装后通过 @tauri-apps/plugin-process 的 relaunch() 重启应用。
 * 浏览器预览或 IPC 异常时仅展示提示，不阻断主流程。
 */
export default function UpdateChecker({ currentVersion }: { currentVersion?: string | null }) {
  const [info, setInfo] = useState<UpdateInfo | null>(null);
  const [checking, setChecking] = useState(false);
  const [installing, setInstalling] = useState(false);
  const [feedback, setFeedback] = useState<Feedback | null>(null);
  const pendingRef = useRef<Update | null>(null);
  const installingRef = useRef(false);

  useEffect(() => () => {
    if (pendingRef.current && !installingRef.current) {
      void pendingRef.current.close().catch(() => undefined);
    }
  }, []);

  async function handleCheck() {
    if (checking || installing) return;
    if (!isTauriRuntime()) {
      setInfo(null);
      setFeedback({ tone: 'warn', text: '当前为浏览器预览模式，检查更新仅在桌面端可用。' });
      return;
    }
    setChecking(true);
    setFeedback(null);
    setInfo(null);
    if (pendingRef.current) {
      void pendingRef.current.close().catch(() => undefined);
      pendingRef.current = null;
    }
    try {
      const { check } = await import('@tauri-apps/plugin-updater');
      const update = await check();
      if (update) {
        pendingRef.current = update;
        const notes = update.body?.trim() || undefined;
        setInfo({
          currentVersion: update.currentVersion || currentVersion || '未知',
          version: update.version,
          notes,
        });
        setFeedback({ tone: 'ok', text: `发现新版本 ${update.version}，可点击「立即更新」。` });
      } else {
        setFeedback({ tone: 'ok', text: '当前已是最新版本' });
      }
    } catch (error) {
      setFeedback({ tone: 'warn', text: `检查更新失败：${errorText(error)}。可稍后重试，不影响当前使用。` });
    } finally {
      setChecking(false);
    }
  }

  async function handleInstall() {
    const target = pendingRef.current;
    if (!target || installing || checking) return;
    installingRef.current = true;
    setInstalling(true);
    setFeedback(null);
    try {
      await target.download();
      await target.install();
      pendingRef.current = null;
      setFeedback({ tone: 'ok', text: '更新安装完成，正在重启应用…' });
      try {
        const { relaunch } = await import('@tauri-apps/plugin-process');
        await relaunch();
      } catch {
        setInstalling(false);
        installingRef.current = false;
        window.location.reload();
        setFeedback({ tone: 'warn', text: '更新已安装，请手动重启应用以完成更新。' });
      }
    } catch (error) {
      installingRef.current = false;
      setInstalling(false);
      setFeedback({ tone: 'error', text: `安装更新失败：${errorText(error)}。可稍后重试，不影响当前使用。` });
    }
  }

  return (
    <section className="update-checker" data-testid="update-checker" aria-label="软件更新">
      <h3 style={{ margin: '0 0 6px' }}>软件更新</h3>
      {info ? (
        <>
          {kv('当前版本', info.currentVersion)}
          {kv('最新版本', info.version)}
          {info.notes && (
            <p style={{ margin: '8px 0 0', fontSize: 12, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>
              发布说明：{info.notes}
            </p>
          )}
        </>
      ) : (
        currentVersion && kv('当前版本', currentVersion)
      )}
      <div className="actions" style={{ marginTop: 12, alignItems: 'center' }}>
        {info ? (
          <Btn variant="lime" icon="down" disabled={installing || checking} onClick={() => void handleInstall()}>
            {installing ? '正在下载并安装更新' : '立即更新'}
          </Btn>
        ) : (
          <Btn variant="lime" icon="arrow" disabled={checking || installing} onClick={() => void handleCheck()}>
            {checking ? '正在检查更新…' : '检查更新'}
          </Btn>
        )}
      </div>
      {feedback && (
        <p
          role={feedback.tone === 'ok' ? 'status' : 'alert'}
          data-testid="update-feedback"
          data-tone={feedback.tone}
          style={{ margin: '8px 0 0', fontSize: 12, color: TONE_COLOR[feedback.tone], overflowWrap: 'anywhere' }}
        >
          {feedback.text}
        </p>
      )}
    </section>
  );
}
