import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  authHandlers,
  fakeServer,
  fakeWebAuthn,
  renderApp,
  type Call,
} from './support';

const entry = {
  country: 'KZ',
  id: 'test-1',
  kind: 'emergency',
  locale: 'ru',
  label: 'Тестовая запись',
  contact: '000',
  hours: null,
  sourceUrl: 'https://example.test',
  verifiedAt: null,
  expiresAt: null,
  reviewStatus: 'pending',
};
const hash = 'a'.repeat(64);

function dir(open: Record<string, unknown> | null) {
  return {
    data: {
      latestRevision: open ? 2 : 1,
      live: {
        revision: 1,
        contentHash: hash,
        publishedAt: '2026-12-01T10:00:00Z',
        entries: [entry],
      },
      open,
    },
  };
}

async function open(
  roles: string[],
  state: Record<string, unknown> | null,
  extra: Record<string, (c: Call) => { status?: number; json: unknown }> = {},
) {
  const user = userEvent.setup();
  const server = fakeServer({
    ...authHandlers(roles),
    'GET /safety/directory': () => ({ json: dir(state) }),
    ...extra,
  });
  renderApp(server.api, fakeWebAuthn());
  await user.type(screen.getByLabelText('Рабочий e-mail'), 'a@example.test');
  await user.click(
    screen.getByRole('button', { name: 'Войти с ключом безопасности' }),
  );
  await screen.findByRole('navigation');
  window.location.hash = '/safety';
  await screen.findByText(/Ревизия 1, опубликована/);
  return { user, ...server };
}

beforeEach(() => {
  window.location.hash = '';
});

describe('A10 safety directory screen', () => {
  it('auditors see the published entries and cannot edit', async () => {
    await open(['auditor'], null);
    expect(screen.getByText('Тестовая запись')).toBeTruthy();
    expect(screen.getByText('Не проверено')).toBeTruthy();
    expect(screen.queryByLabelText('Записи (JSON)')).toBeNull();
  });

  it('editors save a new revision based on the latest one', async () => {
    const { user, calls } = await open(['editor'], null, {
      'PUT /safety/directory': () => ({
        json: { data: { revision: 2, hash, status: 'draft' } },
      }),
    });
    const box = screen.getByLabelText('Записи (JSON)') as HTMLTextAreaElement;
    expect(JSON.parse(box.value)).toEqual([entry]);
    await user.clear(box);
    await user.click(box);
    await user.paste('not json');
    await user.click(
      screen.getByRole('button', { name: 'Сохранить новую ревизию' }),
    );
    expect((await screen.findByRole('alert')).textContent).toMatch(/не JSON/);
    await user.clear(box);
    await user.paste(JSON.stringify([entry]));
    await user.click(
      screen.getByRole('button', { name: 'Сохранить новую ревизию' }),
    );
    const put = calls.find((c) => c.method === 'PUT');
    expect(put?.body).toEqual({ baseRevision: 1, entries: [entry] });
  });

  it('reviewers send a review for the exact hash and chosen kind', async () => {
    const { user, calls } = await open(
      ['reviewer'],
      {
        revision: 2,
        hash,
        status: 'submitted',
        entries: [entry],
        authorId: 'x',
        requiredReviews: [
          { kind: 'clinical' },
          { kind: 'locale', locale: 'ru' },
        ],
        reviews: [],
      },
      {
        'POST /safety/directory/:rev/reviews': () => ({
          json: { data: { revision: 2, hash, status: 'in_review' } },
        }),
      },
    );
    await user.selectOptions(
      screen.getByLabelText('Вид проверки'),
      'locale:ru',
    );
    await user.type(screen.getByLabelText('Комментарий'), 'сверено');
    await user.click(
      screen.getByRole('button', { name: 'Отправить рецензию' }),
    );
    const post = calls.find((c) => c.path === '/safety/directory/2/reviews');
    expect(post?.body).toEqual({
      hash,
      kind: 'locale',
      locale: 'ru',
      decision: 'approve',
      reason: 'сверено',
    });
  });
});
