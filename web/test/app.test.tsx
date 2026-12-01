import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ApiError } from '../src/api';
import { authHandlers, fakeServer, fakeWebAuthn, renderApp } from './support';

async function signIn(user: ReturnType<typeof userEvent.setup>) {
  await user.type(
    screen.getByLabelText('Рабочий e-mail'),
    'admin@example.test',
  );
  await user.click(
    screen.getByRole('button', { name: 'Войти с ключом безопасности' }),
  );
  await screen.findByRole('navigation', { name: 'Разделы' });
}

beforeEach(() => {
  window.location.hash = '';
  localStorage.clear();
  sessionStorage.clear();
});

describe('sign-in (A01)', () => {
  it('signs in with e-mail and key, keeps no token in browser storage', async () => {
    const user = userEvent.setup();
    const { api, calls } = fakeServer(authHandlers(['editor']));
    const wa = fakeWebAuthn();
    renderApp(api, wa);
    await signIn(user);
    expect(wa.uses).toEqual(['auth:ch-login']);
    const verify = calls.find((c) => c.path === '/auth/verify')!;
    expect(verify.body).toMatchObject({
      challengeId: 'login',
      id: 'cred1',
      userHandle: 'dWg',
    });
    expect(await screen.findByText('admin@example.test')).toBeInTheDocument();
    expect(localStorage.length + sessionStorage.length).toBe(0);
    expect(document.cookie).toBe('');
  });

  it('shows a generic error for a rejected key, no server text', async () => {
    const user = userEvent.setup();
    const { api } = fakeServer({
      ...authHandlers([]),
      'POST /auth/verify': () => ({
        status: 401,
        json: {
          code: 'invalid_or_expired',
          message: 'Invalid or expired credentials',
        },
      }),
    });
    renderApp(api, fakeWebAuthn());
    await user.type(screen.getByLabelText('Рабочий e-mail'), 'x@example.test');
    await user.click(
      screen.getByRole('button', { name: 'Войти с ключом безопасности' }),
    );
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Вход не выполнен. Проверьте e-mail и ключ.',
    );
    expect(screen.queryByText(/Invalid or expired/)).not.toBeInTheDocument();
  });
});

describe('navigation by role', () => {
  it('support sees only its sections and cannot open admin screens by URL', async () => {
    const user = userEvent.setup();
    const { api, calls } = fakeServer(authHandlers(['support']));
    renderApp(api, fakeWebAuthn());
    await signIn(user);
    const nav = screen.getByRole('navigation', { name: 'Разделы' });
    expect(
      within(nav)
        .getAllByRole('link')
        .map((a) => a.textContent),
    ).toEqual(['Обзор', 'Обращения', 'Мои ключи']);
    window.location.hash = '/admins';
    expect(
      await screen.findByText('Раздел недоступен для ваших ролей.'),
    ).toBeInTheDocument();
    expect(calls.some((c) => c.path === '/admins')).toBe(false);
  });

  it('sign-out forgets the CSRF token and returns to the login screen', async () => {
    const user = userEvent.setup();
    const { api, calls } = fakeServer(authHandlers(['auditor']));
    renderApp(api, fakeWebAuthn());
    await signIn(user);
    expect(api.csrf).toBe('csrf-0');
    await user.click(screen.getByRole('button', { name: 'Выйти' }));
    expect(
      await screen.findByText('Вход в администрирование'),
    ).toBeInTheDocument();
    expect(api.csrf).toBeNull();
    expect(
      calls.find((c) => c.path === '/auth/logout')!.headers['X-CSRF-Token'],
    ).toBe('csrf-0');
  });
});

describe('API client', () => {
  it('sends CSRF only on writes, plus idempotency and If-Match', async () => {
    const { api, calls } = fakeServer({
      'GET /drafts': () => ({ json: { data: [] } }),
      'PATCH /drafts/:id': () => ({ json: { data: { id: 'd' } } }),
    });
    api.csrf = 'tok';
    await api.request('/drafts');
    await api.request('/drafts/d', {
      method: 'PATCH',
      body: {},
      idempotencyKey: 'k1',
      ifMatch: 'abc',
    });
    expect(calls[0]!.headers['X-CSRF-Token']).toBeUndefined();
    expect(calls[1]!.headers).toMatchObject({
      'X-CSRF-Token': 'tok',
      'Idempotency-Key': 'k1',
      'If-Match': '"abc"',
    });
  });

  it('turns the error envelope into ApiError', async () => {
    const { api } = fakeServer({
      'GET /x': () => ({
        status: 409,
        json: { code: 'last_admin', message: 'm' },
      }),
    });
    await expect(api.request('/x')).rejects.toEqual(
      new ApiError(409, 'last_admin', 'm'),
    );
  });
});
