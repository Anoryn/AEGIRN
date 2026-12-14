import { useEffect, useRef, useState } from 'react';
import { requestFailure } from '../app/presentation';
import type { RequestFailure } from '../app/presentation';
import { apiGetSignal } from './http';

type ServiceData<T> = { data: T | null; failure: RequestFailure | null; loading: boolean };

export function useServiceData<T>(
  path: string,
  revision: number,
  decode: (value: unknown) => T,
  interval?: number,
): ServiceData<T> {
  const [result, setResult] = useState<ServiceData<T>>({ data: null, failure: null, loading: true });
  const failedRef = useRef(false);

  useEffect(() => {
    // effect 重跑（revision 变化 = 用户手动重试）时清除失败标记。
    failedRef.current = false;
    let active = true;
    let inFlight = false;
    let request: AbortController | undefined;
    async function load() {
      if (inFlight) return;
      inFlight = true;
      request = new AbortController();
      const deadline = window.setTimeout(() => request?.abort(new DOMException('Timeout', 'TimeoutError')), 9000);
      try {
        const data = decode(await apiGetSignal<unknown>(path, request.signal));
        failedRef.current = false;
        if (active) setResult({ data, failure: null, loading: false });
      } catch (cause) {
        failedRef.current = true;
        if (active) setResult({ data: null, failure: requestFailure(cause), loading: false });
      } finally {
        window.clearTimeout(deadline);
        inFlight = false;
      }
    }

    setResult({ data: null, failure: null, loading: true });
    void load();
    // 失败后暂停自动轮询，等待 revision 变化（用户点重试），避免重试风暴。
    // 定时器加随机抖动（±15%）错开各面板刷新时刻，降低同时打到后端的概率。
    const jitter = interval ? Math.floor(interval * (0.85 + Math.random() * 0.3)) : 0;
    const timer = interval
      ? window.setInterval(() => { if (!failedRef.current) void load(); }, jitter)
      : undefined;
    return () => {
      active = false;
      window.clearInterval(timer);
      request?.abort();
    };
  }, [path, revision, decode, interval]);

  return result;
}
