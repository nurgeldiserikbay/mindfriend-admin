import { useCallback, useRef, useState } from 'react';
import { newKey } from './api';
import { describe } from './messages';

/**
 * One user intent: the idempotency key is created on the first attempt and
 * reused by every retry of the same intent, then dropped after success.
 */
export function useAction() {
  const key = useRef<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = useCallback(
    async <T>(fn: (idempotencyKey: string) => Promise<T>) => {
      key.current ??= newKey();
      setBusy(true);
      setError(null);
      try {
        const out = await fn(key.current);
        key.current = null;
        return out;
      } catch (e) {
        setError(describe(e));
        return undefined;
      } finally {
        setBusy(false);
      }
    },
    [],
  );

  /** A new intent (different input) must not reuse the old key. */
  const reset = useCallback(() => {
    key.current = null;
  }, []);

  return { run, busy, error, reset };
}
