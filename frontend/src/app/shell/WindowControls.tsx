import { useEffect, useState } from 'react';
import { Icon } from '../../lib/icons';

/**
 * 原型 .sys 窗口控制按钮：最小化 / 关闭。
 * 仅在 Tauri WebView 中渲染；浏览器/测试环境自动降级为不可见。
 * 按钮位于 .controls 内、drag 区之外，点击不会触发窗口拖动。
 */
export function WindowControls({ sysClassName = false }: { sysClassName?: boolean }) {
  const [available, setAvailable] = useState(false);
  const [win, setWin] = useState<import('@tauri-apps/api/window').Window | null>(null);

  useEffect(() => {
    let disposed = false;
    void (async () => {
      try {
        if (typeof window === 'undefined' || !('__TAURI_INTERNALS__' in window)) return;
        const { getCurrentWindow } = await import('@tauri-apps/api/window');
        if (disposed) return;
        const current = getCurrentWindow();
        setAvailable(true);
        setWin(current);
      } catch {
        setAvailable(false);
      }
    })();
    return () => {
      disposed = true;
    };
  }, []);

  if (!available) return null;

  const act = (fn: () => Promise<unknown>) => () => { void fn().catch(() => undefined); };

  return (
    <>
      <button type="button" className={sysClassName ? 'sys' : 'tb-window'} aria-label="最小化" title="最小化"
        onClick={act(() => win!.minimize())}><Icon name="min" size={13} /></button>
      <button type="button" className={sysClassName ? 'sys close' : 'tb-window'} data-variant="close" aria-label="关闭" title="关闭"
        onClick={() => { void win!.close().catch(() => undefined); }}>
        <Icon name="x" size={19} />
      </button>
    </>
  );
}
