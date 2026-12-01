import { useState, type FormEvent } from 'react';
import type { AdminApi } from '../api';
import { signIn, type WebAuthnPort } from '../auth';
import { describe } from '../messages';
import { ErrorText } from './common';

/** A01: e-mail, then the security key; no password, no SMS (doc 37). */
export function Login({
  api,
  webauthn,
  onSignedIn,
}: {
  api: AdminApi;
  webauthn: WebAuthnPort;
  onSignedIn: () => void;
}) {
  const [email, setEmail] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await signIn(api, webauthn, email.trim());
      onSignedIn();
    } catch (err) {
      setError(describe(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="narrow">
      <h1>Вход в администрирование</h1>
      <form onSubmit={submit}>
        <label>
          Рабочий e-mail
          <input
            type="email"
            autoComplete="username webauthn"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
          />
        </label>
        <button type="submit" disabled={busy}>
          {busy ? 'Ожидание ключа…' : 'Войти с ключом безопасности'}
        </button>
      </form>
      <ErrorText text={error} />
      <p className="hint">
        Есть одноразовый код регистрации?{' '}
        <a href="#/enroll">Зарегистрировать ключ</a>
      </p>
    </main>
  );
}
