import { useEffect, useState } from 'react';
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

  useEffect(() => {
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
        if (active) setResult({ data, failure: null, loading: false });
      } catch (cause) {
        if (active) setResult({ data: null, failure: requestFailure(cause), loading: false });
      } finally {
        window.clearTimeout(deadline);
        inFlight = false;
      }
    }

    setResult({ data: null, failure: null, loading: true });
    void load();
    const timer = interval ? window.setInterval(() => void load(), interval) : undefined;
    return () => {
      active = false;
      window.clearInterval(timer);
      request?.abort();
    };
  }, [path, revision, decode, interval]);

  return result;
}
