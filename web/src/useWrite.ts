import { useCallback } from 'react';
import type { RequestOptions } from './api';
import { withStepUp } from './auth';
import { useApp } from './context';
import { useAction } from './useAction';

/** A write that confirms with the key when the server asks for step-up. */
export function useWrite() {
  const { api, webauthn } = useApp();
  const action = useAction();
  const { run } = action;
  const write = useCallback(
    <T>(path: string, opts: Omit<RequestOptions, 'idempotencyKey'> = {}) =>
      run((key) =>
        withStepUp(api, webauthn, () =>
          api.request<T>(path, {
            method: 'POST',
            ...opts,
            idempotencyKey: key,
          }),
        ),
      ),
    [api, webauthn, run],
  );
  return { ...action, write };
}
