import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  authHandlers,
  fakeServer,
  fakeWebAuthn,
  renderApp,
  type Call,
} from './support';

const pending = {
  sequence: 7,
  body: '{"format":"mindfriend.catalog/1"}',
  keyId: 'content-a',
  issuedAt: '2026-12-06T10:00:00Z',
  expiresAt: '2027-01-05T10:00:00Z',
};
const keys = {
  mode: 'detached',
  activeKeyId: 'content-a',
  keys: [
    { keyId: 'content-a', status: 'active', fingerprint: 'ab'.repeat(32) },
    { keyId: 'content-old', status: 'revoked', fingerprint: 'cd'.repeat(32) },
  ],
};

async function open(
  roles: string[],
  extra: Record<string, (c: Call) => { status?: number; json: unknown }> = {},
) {
  const user = userEvent.setup();
  let signed = false;
  const server = fakeServer({
    ...authHandlers(roles),
    'GET /catalog/keys': () => ({ json: { data: keys } }),
    'GET /catalog/releases/pending': () =>
      signed
        ? { status: 404, json: { code: 'not_found', message: 'x' } }
        : { json: { data: pending } },
    'POST /catalog/releases/:seq/signature': (c) => {
      const sig = (c.body as { signature: string }).signature;
      if (sig !== 'S'.repeat(86)) {
        return { status: 422, json: { code: 'bad_signature', message: 'x' } };
      }
      signed = true;
      return { json: { data: { sequence: 7, keyId: 'content-a' } } };
    },
    ...extra,
  });
  renderApp(server.api, fakeWebAuthn());
  await user.type(screen.getByLabelText('Рабочий e-mail'), 'a@example.test');
  await user.click(
    screen.getByRole('button', { name: 'Войти с ключом безопасности' }),
  );
  await screen.findByRole('navigation');
  window.location.hash = '/releases';
  await screen.findByText(/Выпуск №7, ключ content-a/);
  return { user, ...server };
}

beforeEach(() => {
  window.location.hash = '';
});

describe('INF07 offline-signed releases', () => {
  it('shows the public keyring and the exact pending bytes, never a private key', async () => {
    await open(['auditor']);
    expect(screen.getByText('Отозван')).toBeTruthy();
    const file = screen.getByLabelText(
      /Файл для подписи/,
    ) as HTMLTextAreaElement;
    expect(JSON.parse(file.value)).toEqual({ data: pending });
    // Auditors read only.
    expect(
      screen.queryByRole('button', { name: 'Загрузить подпись' }),
    ).toBeNull();
    expect(screen.queryByRole('button', { name: 'Перевыпустить' })).toBeNull();
  });

  it('uploads the signature from the tool output and explains a wrong one', async () => {
    const { user, calls } = await open(['publisher']);
    const box = screen.getByLabelText('Подпись');
    await user.type(box, 'W'.repeat(86));
    await user.click(screen.getByRole('button', { name: 'Загрузить подпись' }));
    expect(await screen.findByRole('alert')).toHaveProperty(
      'textContent',
      'Подпись не подходит к активному ключу.',
    );
    await user.clear(box);
    // The tool prints {"signature": "..."}; pasting it whole works.
    await user.click(box);
    await user.paste(JSON.stringify({ signature: 'S'.repeat(86) }));
    await user.click(screen.getByRole('button', { name: 'Загрузить подпись' }));
    expect(await screen.findByText('Выпуск №7 подписан.')).toBeTruthy();
    const posts = calls.filter(
      (c) => c.method === 'POST' && c.path.includes('/signature'),
    );
    expect(posts.at(-1)?.body).toEqual({ signature: 'S'.repeat(86) });
    expect(posts.at(-1)?.path).toBe('/catalog/releases/7/signature');
  });

  it('lets a security admin reissue the catalog', async () => {
    const { user, calls } = await open(['security_admin'], {
      'POST /catalog/releases': () => ({
        json: { data: { sequence: 8, keyId: 'content-a', signed: false } },
      }),
    });
    await user.type(screen.getByLabelText('Причина'), 'ротация ключа');
    await user.click(screen.getByRole('button', { name: 'Перевыпустить' }));
    expect(
      await screen.findByText('Выпуск №8 создан и ждёт подписи.'),
    ).toBeTruthy();
    const post = calls.find(
      (c) => c.method === 'POST' && c.path === '/catalog/releases',
    );
    expect(post?.body).toEqual({ reason: 'ротация ключа' });
    expect(post?.headers['Idempotency-Key']).toBeTruthy();
  });
});
