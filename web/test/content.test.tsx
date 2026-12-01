import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  ADMIN_ID,
  authHandlers,
  fakeServer,
  fakeWebAuthn,
  renderApp,
  type Call,
} from './support';

const OTHER = '00000000-0000-4000-8000-000000000002';
const DRAFT = '00000000-0000-4000-8000-0000000000d1';
const hash = 'a'.repeat(64);

const draft = (over: Record<string, unknown> = {}) => ({
  data: {
    id: DRAFT,
    revision: 3,
    hash,
    status: 'approved',
    programId: 'P02',
    locale: 'ru',
    title: 'Сон',
    cardIds: ['C1', 'C2'],
    authorId: OTHER,
    reviews: [
      {
        kind: 'clinical',
        decision: 'approve',
        reviewerId: OTHER,
        expiresAt: '2026-12-31T00:00:00Z',
      },
    ],
    ...over,
  },
});

async function open(
  roles: string[],
  extra: Record<string, (c: Call) => { status?: number; json: unknown }>,
  d = draft(),
) {
  const user = userEvent.setup();
  const server = fakeServer({
    ...authHandlers(roles),
    'GET /drafts/:id': () => ({ json: d }),
    ...extra,
  });
  const wa = fakeWebAuthn();
  renderApp(server.api, wa);
  await user.type(screen.getByLabelText('Рабочий e-mail'), 'a@example.test');
  await user.click(
    screen.getByRole('button', { name: 'Войти с ключом безопасности' }),
  );
  await screen.findByRole('navigation');
  window.location.hash = `/drafts/${DRAFT}`;
  await screen.findByText('Сон');
  return { user, wa, ...server };
}

beforeEach(() => {
  window.location.hash = '';
});

describe('publish with step-up (A09)', () => {
  it('confirms with the key and retries the same intent with the same key', async () => {
    let attempts = 0;
    const { user, wa, calls } = await open(['publisher'], {
      'POST /drafts/:id/publish': () =>
        ++attempts === 1
          ? { status: 403, json: { code: 'step_up_required', message: 'x' } }
          : {
              json: {
                data: { id: DRAFT, revision: 3, hash, status: 'published' },
              },
            },
    });
    await user.type(
      within(screen.getByRole('region', { name: 'Публикация' })).getByLabelText(
        'Причина',
      ),
      'Готово к выпуску',
    );
    await user.click(screen.getByRole('button', { name: 'Опубликовать' }));
    await waitFor(() => expect(attempts).toBe(2));
    const pub = calls.filter((c) => c.path.endsWith('/publish'));
    expect(pub[0]!.headers['Idempotency-Key']).toBe(
      pub[1]!.headers['Idempotency-Key'],
    );
    // The retry carries the CSRF token issued by step-up.
    expect(pub[0]!.headers['X-CSRF-Token']).toBe('csrf-0');
    expect(pub[1]!.headers['X-CSRF-Token']).toBe('csrf-1');
    expect(pub[1]!.body).toEqual({
      revision: 3,
      hash,
      reason: 'Готово к выпуску',
    });
    expect(wa.uses).toEqual(['auth:ch-login', 'auth:ch-step']);
  });

  it('explains a separation-of-duties refusal', async () => {
    const { user } = await open(['publisher'], {
      'POST /drafts/:id/publish': () => ({
        status: 409,
        json: { code: 'not_independent', message: 'x' },
      }),
    });
    await user.type(
      within(screen.getByRole('region', { name: 'Публикация' })).getByLabelText(
        'Причина',
      ),
      'r',
    );
    await user.click(screen.getByRole('button', { name: 'Опубликовать' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Публикатор не может быть автором или рецензентом.',
    );
  });
});

describe('review and revoke', () => {
  it('hides the review form from the author', async () => {
    await open(
      ['reviewer'],
      {},
      draft({ status: 'submitted', authorId: ADMIN_ID }),
    );
    expect(
      screen.queryByRole('region', { name: 'Рецензия' }),
    ).not.toBeInTheDocument();
  });

  it('sends a review bound to revision and hash', async () => {
    let body: unknown;
    const { user } = await open(
      ['reviewer'],
      {
        'POST /drafts/:id/reviews': (c) => {
          body = c.body;
          return { json: { data: { id: DRAFT } } };
        },
      },
      draft({ status: 'submitted' }),
    );
    await user.selectOptions(screen.getByLabelText('Решение'), 'reject');
    await user.type(screen.getByLabelText('Комментарий'), 'Нужна правка');
    await user.click(
      screen.getByRole('button', { name: 'Отправить рецензию' }),
    );
    await waitFor(() =>
      expect(body).toEqual({
        revision: 3,
        hash,
        kind: 'clinical',
        decision: 'reject',
        reason: 'Нужна правка',
      }),
    );
  });

  it('revocation needs an explicit confirmation', async () => {
    const { user, calls } = await open(
      ['publisher'],
      {
        'POST /drafts/:id/revoke': () => ({ json: { data: { id: DRAFT } } }),
      },
      draft({ status: 'published' }),
    );
    const button = screen.getByRole('button', { name: 'Отозвать' });
    expect(button).toBeDisabled();
    const region = screen.getByRole('region', { name: 'Экстренный отзыв' });
    await user.type(
      region.querySelector('input:not([type])') as HTMLInputElement,
      'Ошибка в тексте',
    );
    await user.click(
      screen.getByLabelText('Я понимаю, что это действие нельзя отменить'),
    );
    await user.click(button);
    await waitFor(() =>
      expect(calls.some((c) => c.path.endsWith('/revoke'))).toBe(true),
    );
  });
});

describe('editor (A04)', () => {
  it('edits with If-Match on the content hash and reports a stale revision', async () => {
    const { user, calls } = await open(
      ['editor'],
      {
        'PATCH /drafts/:id': () => ({
          status: 409,
          json: { code: 'stale_revision', message: 'x' },
        }),
      },
      draft({ status: 'draft', authorId: ADMIN_ID }),
    );
    await user.click(screen.getByRole('button', { name: 'Изменить' }));
    const title = screen.getByLabelText('Название');
    await user.clear(title);
    await user.type(title, 'Сон и отдых');
    await user.click(
      screen.getByRole('button', { name: 'Сохранить изменения' }),
    );
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Черновик изменился',
    );
    const patch = calls.find((c) => c.method === 'PATCH')!;
    expect(patch.headers['If-Match']).toBe(`"${hash}"`);
    expect(patch.body).toEqual({
      programId: 'P02',
      locale: 'ru',
      title: 'Сон и отдых',
      cardIds: ['C1', 'C2'],
    });
  });
});
