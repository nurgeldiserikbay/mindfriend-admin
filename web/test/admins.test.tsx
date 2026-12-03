import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  ADMIN_ID,
  authHandlers,
  fakeServer,
  fakeWebAuthn,
  renderApp,
} from './support';

const NEW = '00000000-0000-4000-8000-000000000009';

beforeEach(() => {
  window.location.hash = '';
});

async function openAdmins(extra: Parameters<typeof fakeServer>[0]) {
  const user = userEvent.setup();
  const server = fakeServer({
    ...authHandlers(['security_admin']),
    'GET /admins': () => ({
      json: {
        data: [
          {
            id: ADMIN_ID,
            email: 'admin@example.test',
            roles: ['security_admin'],
            activeFactors: 1,
            suspended: false,
          },
          {
            id: NEW,
            email: 'new@example.test',
            roles: [],
            activeFactors: 0,
            suspended: false,
          },
        ],
      },
    }),
    'GET /approvals': () => ({ json: { data: [] } }),
    ...extra,
  });
  renderApp(server.api, fakeWebAuthn());
  await user.type(
    screen.getByLabelText('Рабочий e-mail'),
    'admin@example.test',
  );
  await user.click(
    screen.getByRole('button', { name: 'Войти с ключом безопасности' }),
  );
  await screen.findByRole('navigation');
  window.location.hash = '/admins';
  await screen.findAllByText('new@example.test');
  return { user, ...server };
}

describe('admins (A11)', () => {
  it('does not offer changes to the own account', async () => {
    const { user } = await openAdmins({});
    const row = screen.getByText('admin@example.test').closest('tr')!;
    await user.click(within(row).getByRole('button', { name: 'Выбрать' }));
    expect(
      screen.getByText('Изменять собственную учётную запись нельзя.'),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('region', { name: 'Предложить изменение роли' }),
    ).not.toBeInTheDocument();
  });

  it('proposing an invitation points to the approvals list', async () => {
    const { user, calls } = await openAdmins({
      'POST /auth/invitations': () => ({
        json: {
          data: {
            proposalId: 'p-1',
            status: 'pending',
            expiresAt: '2026-12-02T00:00:00Z',
          },
        },
      }),
    });
    const row = screen.getByText('new@example.test').closest('tr')!;
    await user.click(within(row).getByRole('button', { name: 'Выбрать' }));
    const panel = screen.getByRole('region', {
      name: 'Приглашение (первый ключ)',
    });
    await user.click(within(panel).getByRole('button', { name: 'Предложить' }));
    expect(
      await within(panel).findByText(/в списке «Ожидают одобрения»/),
    ).toBeInTheDocument();
    expect(calls.find((c) => c.path === '/auth/invitations')!.body).toEqual({
      targetId: NEW,
    });
  });

  it('C62 lists pending approvals; approving an invitation shows the code once', async () => {
    let pending = [
      {
        id: 'p-1',
        kind: 'invitation',
        target: { id: NEW, email: 'new@example.test' },
        proposerEmail: 'other@example.test',
        createdAt: '2026-12-01T00:00:00Z',
        expiresAt: '2026-12-02T00:00:00Z',
      },
      {
        id: 'r-1',
        kind: 'role',
        target: { id: NEW, email: 'new@example.test' },
        proposerEmail: 'other@example.test',
        role: 'editor',
        action: 'grant',
        reason: 'Новый редактор',
        createdAt: '2026-12-01T00:00:00Z',
        expiresAt: '2026-12-02T00:00:00Z',
      },
    ];
    const { user, calls } = await openAdmins({
      'GET /approvals': () => ({ json: { data: pending } }),
      'POST /auth/invitations/:id/approve': () => {
        pending = pending.filter((p) => p.id !== 'p-1');
        return {
          json: {
            data: {
              credential: 'ONE-TIME-SECRET-VALUE-0123456789abcdef',
              expiresAt: '2026-12-02T00:00:00Z',
            },
          },
        };
      },
      'POST /role-proposals/:id/approve': () => ({
        json: { data: { status: 'approved' } },
      }),
    });
    const panel = screen.getByRole('region', { name: 'Ожидают одобрения' });
    expect(
      await within(panel).findByText('Выдать роль «Редактор»'),
    ).toBeInTheDocument();
    expect(within(panel).getByText('Новый редактор')).toBeInTheDocument();
    const inv = within(panel)
      .getByText('Приглашение: первый ключ')
      .closest('tr')!;
    await user.click(within(inv).getByRole('button', { name: 'Одобрить' }));
    expect(
      await screen.findByText('ONE-TIME-SECRET-VALUE-0123456789abcdef'),
    ).toBeInTheDocument();
    expect(calls.some((c) => c.path === '/auth/invitations/p-1/approve')).toBe(
      true,
    );
    await waitFor(() =>
      expect(
        within(panel).queryByText('Приглашение: первый ключ'),
      ).not.toBeInTheDocument(),
    );
    await user.click(screen.getByRole('button', { name: 'Скрыть' }));
    expect(
      screen.queryByText('ONE-TIME-SECRET-VALUE-0123456789abcdef'),
    ).not.toBeInTheDocument();
    const role = within(panel)
      .getByText('Выдать роль «Редактор»')
      .closest('tr')!;
    await user.click(within(role).getByRole('button', { name: 'Одобрить' }));
    expect(
      await within(panel).findByText('Роль изменена.'),
    ).toBeInTheDocument();
    expect(calls.some((c) => c.path === '/role-proposals/r-1/approve')).toBe(
      true,
    );
  });

  it('explains the last-admin refusal for a role revocation', async () => {
    const { user } = await openAdmins({
      'POST /admins/:id/role-proposals': () => ({
        status: 409,
        json: { code: 'last_admin', message: 'x' },
      }),
    });
    const row = screen.getByText('new@example.test').closest('tr')!;
    await user.click(within(row).getByRole('button', { name: 'Выбрать' }));
    const panel = screen.getByRole('region', {
      name: 'Предложить изменение роли',
    });
    await user.selectOptions(
      within(panel).getByLabelText('Действие'),
      'revoke',
    );
    await user.type(within(panel).getByLabelText('Причина'), 'Ротация');
    await user.click(within(panel).getByRole('button', { name: 'Предложить' }));
    await waitFor(() =>
      expect(within(panel).getByRole('alert')).toHaveTextContent(
        'Должно оставаться не менее двух администраторов безопасности.',
      ),
    );
  });
});

describe('enrollment with a one-time code', () => {
  it('registers a key without a session', async () => {
    const user = userEvent.setup();
    const { api, calls } = fakeServer({
      'POST /auth/factors/register/challenge': () => ({
        json: {
          data: {
            challengeId: 'r1',
            publicKey: {
              challenge: 'ch-reg',
              rp: { name: 'x' },
              user: { id: 'u', name: 'n', displayName: 'n' },
              pubKeyCredParams: [],
            },
          },
        },
      }),
      'POST /auth/factors/register/verify': () => ({
        json: { data: { ok: true } },
      }),
    });
    const wa = fakeWebAuthn();
    window.location.hash = '/enroll';
    renderApp(api, wa);
    const code = 'c'.repeat(40);
    await user.type(
      await screen.findByLabelText('Одноразовый код регистрации'),
      code,
    );
    await user.click(
      screen.getByRole('button', { name: 'Зарегистрировать ключ' }),
    );
    expect(await screen.findByText('Ключ зарегистрирован')).toBeInTheDocument();
    expect(wa.uses).toEqual(['register:ch-reg']);
    expect(calls[0]!.body).toEqual({ credential: code });
    expect(calls[1]!.body).toMatchObject({
      challengeId: 'r1',
      enrollmentCredential: code,
      credential: { id: 'new1' },
    });
  });
});
