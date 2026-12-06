import { useCallback, useEffect, useMemo, useState } from 'react';
import { AdminApi } from './api';
import { browserWebAuthn, type WebAuthnPort } from './auth';
import { AppContext, hasRole, type Session } from './context';
import { Admins } from './screens/Admins';
import { Audit } from './screens/Audit';
import { Dashboard } from './screens/Dashboard';
import { DraftDetail } from './screens/DraftDetail';
import { DraftEditor } from './screens/DraftEditor';
import { Drafts } from './screens/Drafts';
import { Enroll } from './screens/Enroll';
import { Factors } from './screens/Factors';
import { Login } from './screens/Login';
import { Releases } from './screens/Releases';
import { Safety } from './screens/Safety';
import { Tickets } from './screens/Tickets';

function useHash() {
  const [hash, setHash] = useState(() => window.location.hash.slice(1) || '/');
  useEffect(() => {
    const on = () => setHash(window.location.hash.slice(1) || '/');
    window.addEventListener('hashchange', on);
    return () => window.removeEventListener('hashchange', on);
  }, []);
  return hash;
}

const go = (path: string) => {
  window.location.hash = path;
};

const sections: { path: string; title: string; roles?: string[] }[] = [
  { path: '/', title: 'Обзор' },
  {
    path: '/drafts',
    title: 'Контент',
    roles: ['editor', 'reviewer', 'publisher', 'auditor'],
  },
  {
    path: '/safety',
    title: 'Ресурсы безопасности',
    roles: ['editor', 'reviewer', 'publisher', 'auditor'],
  },
  {
    path: '/releases',
    title: 'Выпуски',
    roles: ['publisher', 'security_admin', 'auditor'],
  },
  { path: '/admins', title: 'Администраторы', roles: ['security_admin'] },
  { path: '/audit', title: 'Аудит', roles: ['auditor', 'security_admin'] },
  { path: '/tickets', title: 'Обращения', roles: ['support'] },
  { path: '/factors', title: 'Мои ключи' },
];

export function App({
  api: given,
  webauthn = browserWebAuthn,
}: {
  api?: AdminApi;
  webauthn?: WebAuthnPort;
}) {
  const api = useMemo(() => given ?? new AdminApi(), [given]);
  const [session, setSession] = useState<Session | null>(null);
  const hash = useHash();

  const signOut = useCallback(() => {
    api.forget();
    setSession(null);
    go('/');
  }, [api]);

  const loadSession = useCallback(async () => {
    const s = await api.request<{ data: Session }>('/auth/session');
    setSession(s.data);
  }, [api]);

  if (!session) {
    if (hash === '/enroll') return <Enroll api={api} webauthn={webauthn} />;
    return (
      <Login
        api={api}
        webauthn={webauthn}
        onSignedIn={() => void loadSession()}
      />
    );
  }

  const visible = sections.filter(
    (s) => !s.roles || hasRole(session, ...s.roles),
  );
  const allowed = (path: string) =>
    visible.some(
      (s) =>
        path === s.path || (s.path !== '/' && path.startsWith(s.path + '/')),
    );

  let screen;
  if (!allowed(hash)) screen = <p>Раздел недоступен для ваших ролей.</p>;
  else if (hash === '/drafts') screen = <Drafts />;
  else if (hash === '/drafts/new')
    screen = (
      <>
        <h1>Новый черновик</h1>
        <DraftEditor onSaved={(id) => go(`/drafts/${id}`)} />
      </>
    );
  else if (hash.startsWith('/drafts/'))
    screen = <DraftDetail id={hash.slice(8)} />;
  else if (hash === '/releases') screen = <Releases />;
  else if (hash === '/safety') screen = <Safety />;
  else if (hash === '/admins') screen = <Admins />;
  else if (hash === '/audit') screen = <Audit />;
  else if (hash === '/tickets') screen = <Tickets />;
  else if (hash === '/factors') screen = <Factors />;
  else screen = <Dashboard />;

  return (
    <AppContext.Provider value={{ api, webauthn, session, signOut }}>
      <header>
        <strong>MindFriend · админка</strong>
        <nav aria-label="Разделы">
          {visible.map((s) => (
            <a
              key={s.path}
              href={`#${s.path}`}
              aria-current={hash === s.path ? 'page' : undefined}
            >
              {s.title}
            </a>
          ))}
        </nav>
        <button
          type="button"
          className="link"
          onClick={async () => {
            await api
              .request('/auth/logout', { method: 'POST' })
              .catch(() => undefined);
            signOut();
          }}
        >
          Выйти
        </button>
      </header>
      <main>{screen}</main>
    </AppContext.Provider>
  );
}
