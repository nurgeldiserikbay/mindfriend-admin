import { useEffect, useRef, useState } from 'react';
import { describe } from './messages';

/**
 * Loads data on mount, whenever [key] changes and on reload(); errors become
 * user-facing text. [key] names the request (path and filters).
 */
export function useLoad<T>(key: string, fn: () => Promise<T>) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const latest = useRef(fn);
  useEffect(() => {
    latest.current = fn;
  });
  useEffect(() => {
    let live = true;
    latest.current().then(
      (d) => {
        if (!live) return;
        setError(null);
        setData(d);
      },
      (e: unknown) => {
        if (live) setError(describe(e));
      },
    );
    return () => {
      live = false;
    };
  }, [key, tick]);
  return { data, error, reload: () => setTick((t) => t + 1) };
}
