import { useState, type FormEvent } from 'react';
import { ApiError } from '../api';
import { hasRole, useApp } from '../context';
import { useLoad } from '../useLoad';
import { useWrite } from '../useWrite';
import { ErrorText, fmt, Loading, Panel } from './common';

interface Keyring {
  mode: 'env' | 'detached';
  activeKeyId: string;
  keys: { keyId: string; status: string; fingerprint: string }[];
}

interface Pending {
  sequence: number;
  body: string;
  keyId: string;
  issuedAt: string;
  expiresAt: string;
}

const statusNames: Record<string, string> = {
  active: 'Активный',
  next: 'Следующий',
  retired: 'Выведен',
  revoked: 'Отозван',
};

/** No pending release is a normal state, not an error. */
async function orNone<T>(p: Promise<{ data: T }>): Promise<{ data: T | null }> {
  try {
    return await p;
  } catch (e) {
    if (e instanceof ApiError && e.code === 'not_found') return { data: null };
    throw e;
  }
}

/**
 * INF07/ADR-30: catalog releases are signed offline. This screen shows the
 * public keyring, hands out the exact bytes of the pending release and takes
 * the signature back. It never sees a private key.
 */
export function Releases() {
  const { api, session } = useApp();
  const keys = useLoad('/catalog/keys', () =>
    api.request<{ data: Keyring }>('/catalog/keys'),
  );
  const pending = useLoad('/catalog/releases/pending', () =>
    orNone(api.request<{ data: Pending }>('/catalog/releases/pending')),
  );
  const canSign = hasRole(session, 'publisher', 'security_admin');
  return (
    <>
      <h1>Выпуски каталога</h1>
      <p className="hint">
        Выпуск каталога подписывается офлайн ключом контента. Приватный ключ
        никогда не загружается в админку.
      </p>
      <Panel title="Ключи подписи">
        <ErrorText text={keys.error} />
        <Loading what={keys.data} />
        {keys.data && (
          <>
            <p>
              Режим:{' '}
              {keys.data.data.mode === 'detached'
                ? 'офлайн-подпись'
                : 'ключ в окружении (только разработка)'}
            </p>
            <table>
              <thead>
                <tr>
                  <th>Ключ</th>
                  <th>Статус</th>
                  <th>Отпечаток</th>
                </tr>
              </thead>
              <tbody>
                {keys.data.data.keys.map((k) => (
                  <tr key={k.keyId}>
                    <td>{k.keyId}</td>
                    <td>{statusNames[k.status] ?? k.status}</td>
                    <td>
                      <code>{k.fingerprint.slice(0, 16)}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </Panel>
      <Panel title="Ожидает подписи">
        <ErrorText text={pending.error} />
        <Loading what={pending.data} />
        {pending.data && (
          <PendingView
            pending={pending.data.data}
            canSign={canSign}
            onSigned={pending.reload}
          />
        )}
      </Panel>
      {hasRole(session, 'security_admin') && (
        <Reissue onDone={pending.reload} />
      )}
    </>
  );
}

function PendingView({
  pending,
  canSign,
  onSigned,
}: {
  pending: Pending | null;
  canSign: boolean;
  onSigned: () => void;
}) {
  const [signature, setSignature] = useState('');
  const [done, setDone] = useState<number | null>(null);
  const { write, busy, error, reset } = useWrite();
  if (!pending) {
    return done ? (
      <p className="ok">Выпуск №{done} подписан.</p>
    ) : (
      <p>Нет выпусков, ожидающих подписи.</p>
    );
  }
  const p = pending;
  async function submit(e: FormEvent) {
    e.preventDefault();
    let sig = signature.trim();
    try {
      const o = JSON.parse(sig) as { signature?: unknown };
      if (typeof o.signature === 'string') sig = o.signature;
    } catch {
      // a bare signature
    }
    if (
      await write(`/catalog/releases/${p.sequence}/signature`, {
        body: { signature: sig },
      })
    ) {
      setDone(p.sequence);
      setSignature('');
      onSigned();
    }
  }
  return (
    <>
      <p>
        Выпуск №{p.sequence}, ключ {p.keyId}. Создан {fmt(p.issuedAt)},
        действует до {fmt(p.expiresAt)}.
      </p>
      <label>
        Файл для подписи (сохраните как pending.json)
        <textarea readOnly rows={6} value={JSON.stringify({ data: p })} />
      </label>
      <p className="hint">
        На компьютере с ключом: npm run content-key -- sign pending.json --key
        &lt;файл ключа&gt; --id {p.keyId} --yes
      </p>
      {canSign && (
        <form onSubmit={submit}>
          <label>
            Подпись
            <textarea
              rows={2}
              required
              value={signature}
              onChange={(e) => {
                reset();
                setSignature(e.target.value);
              }}
            />
          </label>
          <button type="submit" disabled={busy}>
            Загрузить подпись
          </button>
          <ErrorText text={error} />
        </form>
      )}
    </>
  );
}

function Reissue({ onDone }: { onDone: () => void }) {
  const [reason, setReason] = useState('');
  const [result, setResult] = useState<string | null>(null);
  const { write, busy, error, reset } = useWrite();
  async function submit(e: FormEvent) {
    e.preventDefault();
    const r = await write<{ data: { sequence: number; signed: boolean } }>(
      '/catalog/releases',
      { body: { reason: reason.trim() } },
    );
    if (r) {
      setResult(
        r.data.signed
          ? `Выпуск №${r.data.sequence} создан и подписан.`
          : `Выпуск №${r.data.sequence} создан и ждёт подписи.`,
      );
      setReason('');
      onDone();
    }
  }
  return (
    <Panel title="Перевыпуск">
      <p className="hint">
        Новый выпуск без изменения контента: после смены или отзыва ключа и для
        продления срока действия.
      </p>
      <form onSubmit={submit}>
        <label>
          Причина
          <input
            required
            maxLength={2000}
            value={reason}
            onChange={(e) => {
              reset();
              setResult(null);
              setReason(e.target.value);
            }}
          />
        </label>
        <button type="submit" disabled={busy}>
          Перевыпустить
        </button>
        <ErrorText text={error} />
        {result && <p className="ok">{result}</p>}
      </form>
    </Panel>
  );
}
