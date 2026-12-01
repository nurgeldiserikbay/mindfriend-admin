import { useState, type FormEvent } from 'react';
import type { AdminApi } from '../api';
import { registerKey, type WebAuthnPort } from '../auth';
import { describe } from '../messages';
import { ErrorText } from './common';

/** First key with a one-time enrollment credential (invitation or recovery). */
export function Enroll({
  api,
  webauthn,
}: {
  api: AdminApi;
  webauthn: WebAuthnPort;
}) {
  const [credential, setCredential] = useState('');
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await registerKey(api, webauthn, credential.trim());
      setCredential('');
      setDone(true);
    } catch (err) {
      setError(describe(err));
    } finally {
      setBusy(false);
    }
  }

  if (done) {
    return (
      <main className="narrow">
        <h1>Ключ зарегистрирован</h1>
        <p>Теперь войдите с этим ключом.</p>
        <a className="button" href="#/">
          Ко входу
        </a>
      </main>
    );
  }
  return (
    <main className="narrow">
      <h1>Регистрация ключа безопасности</h1>
      <form onSubmit={submit}>
        <label>
          Одноразовый код регистрации
          <input
            type="password"
            autoComplete="off"
            required
            minLength={32}
            value={credential}
            onChange={(e) => setCredential(e.target.value)}
          />
        </label>
        <button type="submit" disabled={busy}>
          {busy ? 'Ожидание ключа…' : 'Зарегистрировать ключ'}
        </button>
      </form>
      <ErrorText text={error} />
      <p className="hint">
        <a href="#/">Ко входу</a>
      </p>
    </main>
  );
}
