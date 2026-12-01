import { useState } from 'react';
import { registerKey } from '../auth';
import { useApp } from '../context';
import { describe } from '../messages';
import { useLoad } from '../useLoad';
import { useWrite } from '../useWrite';
import { ErrorText, fmt, Loading, Panel } from './common';
import { withStepUp } from '../auth';

interface Factor {
  id: string;
  createdAt: string;
  revokedAt: string | null;
}

/** Own security keys: add a backup key, remove one (never the last: AF-07). */
export function Factors() {
  const { api, webauthn, signOut } = useApp();
  const list = useLoad('/auth/factors', () =>
    api.request<{ data: Factor[] }>('/auth/factors'),
  );
  const [adding, setAdding] = useState(false);
  const [addError, setAddError] = useState<string | null>(null);
  const remove = useWrite();
  const active = list.data?.data.filter((f) => !f.revokedAt) ?? [];
  return (
    <>
      <h1>Мои ключи</h1>
      <ErrorText text={list.error} />
      <Loading what={list.data} />
      <Panel title="Активные ключи">
        {active.length === 0 && list.data && <p>Нет активных ключей.</p>}
        <ul>
          {active.map((f) => (
            <li key={f.id}>
              Добавлен {fmt(f.createdAt)}{' '}
              <button
                type="button"
                className="danger"
                disabled={remove.busy || active.length < 2}
                onClick={async () => {
                  // Removal ends every session, so sign in again afterwards (AF-08).
                  if (await remove.write(`/auth/factors/${f.id}/remove`))
                    signOut();
                }}
              >
                Удалить
              </button>
            </li>
          ))}
        </ul>
        {active.length < 2 && list.data && (
          <p className="hint">
            Последний ключ удалить нельзя. Сначала добавьте запасной.
          </p>
        )}
        <ErrorText text={remove.error} />
      </Panel>
      <Panel title="Запасной ключ">
        <button
          type="button"
          disabled={adding}
          onClick={async () => {
            setAdding(true);
            setAddError(null);
            try {
              await withStepUp(api, webauthn, () => registerKey(api, webauthn));
              list.reload();
            } catch (e) {
              setAddError(describe(e));
            } finally {
              setAdding(false);
            }
          }}
        >
          Добавить ключ
        </button>
        <ErrorText text={addError} />
      </Panel>
    </>
  );
}
