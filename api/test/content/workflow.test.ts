import { randomUUID } from 'node:crypto';
import {
  card,
  createTestApp,
  idem,
  P,
  read,
  Session,
  staff,
  stepUp,
  TestApp,
  twoSecurityAdmins,
  write,
} from '../support/harness';

let t: TestApp;
let a: Session;
let b: Session;
let editor: Session;
let clinical: Session;
let license: Session;
let localeRu: Session;
let publisher: Session;
let editorReviewer: Session;

beforeAll(async () => {
  t = await createTestApp();
  ({ a, b } = await twoSecurityAdmins(t));
  editor = await staff(t, a, b, ['editor']);
  clinical = await staff(t, a, b, ['reviewer'], [{ kind: 'clinical' }]);
  license = await staff(t, a, b, ['reviewer'], [{ kind: 'license' }]);
  localeRu = await staff(
    t,
    a,
    b,
    ['reviewer'],
    [{ kind: 'locale', locale: 'ru' }],
  );
  publisher = await staff(t, a, b, ['publisher']);
  editorReviewer = await staff(
    t,
    a,
    b,
    ['editor', 'reviewer'],
    [
      { kind: 'clinical' },
      { kind: 'license' },
      { kind: 'locale', locale: 'ru' },
    ],
  );
});
afterAll(() => t.close());

const body = (over: Record<string, unknown> = {}) => ({
  programId: 'P02',
  locale: 'ru',
  title: 'Синтетическая программа (тест)',
  cards: [card('C01', 1), card('C02', 2)],
  ...over,
});

type D = { id: string; revision: number; hash: string; status: string };

async function create(
  s = editor,
  over: Record<string, unknown> = {},
): Promise<D> {
  const r = await write(t, s, 'post', '/drafts')
    .set('Idempotency-Key', idem())
    .send(body(over));
  expect(r.status).toBe(200);
  return r.body.data;
}
const act = (
  s: Session,
  d: D,
  verb: string,
  extra: Record<string, unknown> = {},
) =>
  write(t, s, 'post', `/drafts/${d.id}/${verb}`)
    .set('Idempotency-Key', idem())
    .send({ revision: d.revision, hash: d.hash, reason: 'test', ...extra });
const review = (s: Session, d: D, kind: string, decision = 'approve') =>
  act(s, d, 'reviews', { kind, decision });

async function approved(s = editor): Promise<D> {
  const d = await create(s);
  await act(s, d, 'submit');
  await review(clinical, d, 'clinical');
  await review(license, d, 'license');
  const r = await review(localeRu, d, 'locale');
  expect(r.body.data.status).toBe('approved');
  return r.body.data;
}

describe('draft lifecycle (doc 29)', () => {
  test('create, submit, three reviews, publish', async () => {
    const d = await create();
    expect(d).toMatchObject({ revision: 1, status: 'draft' });
    expect(d.hash).toMatch(/^[0-9a-f]{64}$/);
    expect((await act(editor, d, 'submit')).body.data.status).toBe('submitted');
    expect((await review(clinical, d, 'clinical')).body.data.status).toBe(
      'in_review',
    );
    expect((await review(license, d, 'license')).body.data.status).toBe(
      'in_review',
    );
    expect((await review(localeRu, d, 'locale')).body.data.status).toBe(
      'approved',
    );
    await stepUp(t, publisher);
    const p = await act(publisher, d, 'publish');
    expect(p.status).toBe(200);
    expect(p.body.data.status).toBe('published');
    const pub = await t.root.query(
      'SELECT manifest_hash, revision, content_hash FROM publication WHERE draft_id = $1',
      [d.id],
    );
    expect(pub.rows[0]).toMatchObject({ revision: 1, content_hash: d.hash });
    const detail = await read(t, editor, `/drafts/${d.id}`);
    expect(detail.body.data.reviews).toHaveLength(3);
  });

  test('ADM01/PERM02 an author with reviewer role cannot review own draft', async () => {
    const d = await create(editorReviewer);
    await act(editorReviewer, d, 'submit');
    const r = await review(editorReviewer, d, 'clinical');
    expect(r.status).toBe(409);
    expect(r.body.code).toBe('self_review');
    const denied = await t.root.query(
      "SELECT reason FROM admin_audit WHERE actor_id = $1 AND outcome = 'denied'",
      [editorReviewer.admin.id],
    );
    expect(denied.rows.map((x) => x.reason)).toContain('self_review');
    // The same person may review someone else's draft.
    const other = await create();
    await act(editor, other, 'submit');
    expect((await review(editorReviewer, other, 'clinical')).status).toBe(200);
  });

  test('ADM02 an edit after submission invalidates approvals; stale review refused', async () => {
    const d = await create();
    await act(editor, d, 'submit');
    await review(clinical, d, 'clinical');
    const edited = await t
      .http()
      .patch(`${P}/drafts/${d.id}`)
      .set('Cookie', editor.cookie)
      .set('Origin', t.config.ADMIN_ORIGIN)
      .set('X-CSRF-Token', editor.csrf)
      .set('Idempotency-Key', idem())
      .set('If-Match', `"${d.hash}"`)
      .send(body({ title: 'Изменённое название' }));
    expect(edited.status).toBe(200);
    expect(edited.body.data).toMatchObject({ revision: 2, status: 'draft' });
    const stale = await review(license, d, 'license');
    expect(stale.body.code).toBe('stale_revision');
    const detail = await read(t, clinical, `/drafts/${d.id}`);
    expect(detail.body.data.reviews).toEqual([]);
    // Stale If-Match is refused.
    const again = await t
      .http()
      .patch(`${P}/drafts/${d.id}`)
      .set('Cookie', editor.cookie)
      .set('Origin', t.config.ADMIN_ORIGIN)
      .set('X-CSRF-Token', editor.csrf)
      .set('Idempotency-Key', idem())
      .set('If-Match', d.hash)
      .send(body({ title: 'Ещё раз' }));
    expect(again.body.code).toBe('stale_revision');
  });

  test('C56 card bodies: detail returns them; a text edit is a new revision', async () => {
    const d = await create();
    const detail = await read(t, clinical, `/drafts/${d.id}`);
    expect(detail.body.data.cards).toEqual([card('C01', 1), card('C02', 2)]);
    expect(detail.body.data.cardIds).toBeUndefined();
    const edited = await t
      .http()
      .patch(`${P}/drafts/${d.id}`)
      .set('Cookie', editor.cookie)
      .set('Origin', t.config.ADMIN_ORIGIN)
      .set('X-CSRF-Token', editor.csrf)
      .set('Idempotency-Key', idem())
      .set('If-Match', `"${d.hash}"`)
      .send(
        body({
          cards: [
            card('C01', 1, { instruction: 'Другая тестовая инструкция.' }),
            card('C02', 2),
          ],
        }),
      );
    expect(edited.body.data.revision).toBe(2);
    expect(edited.body.data.hash).not.toBe(d.hash);
    const row = await t.root.query(
      'SELECT card_ids FROM content_draft WHERE id = $1',
      [d.id],
    );
    expect(row.rows[0].card_ids).toEqual(['C01', 'C02']);
  });

  test('C56 card bodies are validated: plain text, unique ids and numbers, ranges', async () => {
    const bad = async (cards: unknown[]) =>
      (
        await write(t, editor, 'post', '/drafts')
          .set('Idempotency-Key', idem())
          .send(body({ cards }))
      ).status;
    expect(await bad([card('C01', 1), card('C01', 2)])).toBe(422);
    expect(await bad([card('C01', 1), card('C02', 1)])).toBe(422);
    expect(
      await bad([card('C01', 1, { durationMin: 5, durationMax: 3 })]),
    ).toBe(422);
    expect(await bad([card('C01', 1, { instruction: '<b>x</b>' })])).toBe(422);
    expect(await bad([card('C01', 1, { stage: 'other' })])).toBe(422);
    expect(await bad([card('C01', 1, { methodId: 'X1' })])).toBe(422);
    expect(await bad([card('C01', 1, { extra: 1 })])).toBe(422);
    expect(await bad([card('C01', 1, { sourceIds: ['E01', 'E01'] })])).toBe(
      422,
    );
    // An empty draft is allowed but cannot be submitted.
    const empty = await create(editor, { cards: [] });
    expect((await act(editor, empty, 'submit')).body.code).toBe('incomplete');
  });

  test('ADM03 a missing locale approval blocks publication', async () => {
    const d = await create();
    await act(editor, d, 'submit');
    await review(clinical, d, 'clinical');
    const r = await review(license, d, 'license');
    await stepUp(t, publisher);
    const p = await act(publisher, r.body.data, 'publish');
    expect(p.body.code).toBe('not_approved');
  });

  test('locale reviewers are qualified per locale; reviewers need the kind', async () => {
    const d = await create(editor, { locale: 'kk' });
    await act(editor, d, 'submit');
    const r = await review(localeRu, d, 'locale');
    expect(r.status).toBe(403);
    expect(r.body.code).toBe('not_qualified');
    expect((await review(clinical, d, 'license')).body.code).toBe(
      'not_qualified',
    );
  });

  test('a rejection sends the draft back; resubmission needs a new revision', async () => {
    const d = await create();
    await act(editor, d, 'submit');
    const r = await review(clinical, d, 'clinical', 'reject');
    expect(r.body.data.status).toBe('rejected');
    expect((await act(editor, d, 'submit')).body.code).toBe(
      'invalid_transition',
    );
  });

  test('approvals expire before publication', async () => {
    const d = await approved();
    await t.root.query(
      "ALTER TABLE draft_review DISABLE TRIGGER draft_review_no_change; UPDATE draft_review SET expires_at = now() - interval '1 second' WHERE draft_id = $1 AND kind = 'license'; ALTER TABLE draft_review ENABLE TRIGGER draft_review_no_change".replace(
        '$1',
        `'${d.id}'`,
      ),
    );
    await stepUp(t, publisher);
    const p = await act(publisher, d, 'publish');
    expect(p.body.code).toBe('approval_expired');
  });

  test('publisher must be independent and have fresh step-up', async () => {
    const d = await approved();
    await t.root.query(
      "UPDATE admin_session SET mfa_at = now() - interval '6 minutes' WHERE id = $1",
      [publisher.id],
    );
    expect((await act(publisher, d, 'publish')).body.code).toBe(
      'step_up_required',
    );
    const both = await staff(
      t,
      a,
      b,
      ['publisher', 'reviewer'],
      [{ kind: 'clinical' }],
    );
    const d2 = await create();
    await act(editor, d2, 'submit');
    await review(both, d2, 'clinical');
    await review(license, d2, 'license');
    const ok = (await review(localeRu, d2, 'locale')).body.data;
    await stepUp(t, both);
    const r = await act(both, ok, 'publish');
    expect(r.body.code).toBe('not_independent');
  });

  test('ADM10 concurrent publish is idempotent: one publication', async () => {
    const d = await approved();
    const p2 = await staff(t, a, b, ['publisher']);
    await stepUp(t, publisher);
    await stepUp(t, p2);
    const rs = await Promise.all([
      act(publisher, d, 'publish'),
      act(p2, d, 'publish'),
    ]);
    expect(rs.map((r) => r.status)).toEqual([200, 200]);
    expect(rs.map((r) => r.body.data.status)).toEqual([
      'published',
      'published',
    ]);
    const n = await t.root.query(
      'SELECT count(*)::int AS n FROM publication WHERE draft_id = $1',
      [d.id],
    );
    expect(n.rows[0].n).toBe(1);
  });

  test('a newer publication supersedes the previous one for the same program and locale', async () => {
    const d1 = await approved();
    const d2 = await approved();
    await stepUp(t, publisher);
    await act(publisher, d1, 'publish');
    await act(publisher, d2, 'publish');
    const s1 = (await read(t, editor, `/drafts/${d1.id}`)).body.data.status;
    expect(s1).toBe('retired');
    const live = await t.root.query(
      "SELECT count(*)::int AS n FROM publication WHERE program_id = 'P02' AND locale = 'ru' AND retired_at IS NULL AND revoked_at IS NULL",
    );
    expect(live.rows[0].n).toBe(1);
  });

  test('ADM04/ADM12 revocation is final: revoked content never publishes or edits again', async () => {
    const d = await approved();
    await stepUp(t, publisher);
    const pub = (await act(publisher, d, 'publish')).body.data;
    await stepUp(t, a);
    const rv = await act(a, pub, 'revoke');
    expect(rv.body.data.status).toBe('revoked');
    const row = await t.root.query(
      'SELECT revoked_at FROM publication WHERE draft_id = $1',
      [d.id],
    );
    expect(row.rows[0].revoked_at).not.toBeNull();
    expect((await act(publisher, rv.body.data, 'publish')).body.code).toBe(
      'revoked',
    );
    const edit = await t
      .http()
      .patch(`${P}/drafts/${d.id}`)
      .set('Cookie', editor.cookie)
      .set('Origin', t.config.ADMIN_ORIGIN)
      .set('X-CSRF-Token', editor.csrf)
      .set('Idempotency-Key', idem())
      .set('If-Match', d.hash)
      .send(body({ title: 'Попытка вернуть' }));
    expect(edit.body.code).toBe('immutable');
    expect((await act(publisher, rv.body.data, 'retire')).body.code).toBe(
      'invalid_transition',
    );
  });

  test('exact retry returns the stored result; key reuse with another body is refused', async () => {
    const key = randomUUID();
    const r1 = await write(t, editor, 'post', '/drafts')
      .set('Idempotency-Key', key)
      .send(body());
    const r2 = await write(t, editor, 'post', '/drafts')
      .set('Idempotency-Key', key)
      .send(body());
    expect(r2.body).toEqual(r1.body);
    const r3 = await write(t, editor, 'post', '/drafts')
      .set('Idempotency-Key', key)
      .send(body({ title: 'другое' }));
    expect(r3.status).toBe(422);
    expect(
      (await write(t, editor, 'post', '/drafts').send(body())).status,
    ).toBe(400);
  });

  test('draft events and reviews are append-only', async () => {
    await expect(t.root.query('DELETE FROM draft_event')).rejects.toThrow(
      /append-only/,
    );
    await expect(
      t.root.query("UPDATE draft_review SET decision = 'approve'"),
    ).rejects.toThrow(/append-only/);
  });

  test('list filters by status and program', async () => {
    const r = await read(t, publisher, '/drafts?status=published');
    expect(r.status).toBe(200);
    expect(r.body.data.every((x: D) => x.status === 'published')).toBe(true);
    expect((await read(t, publisher, '/drafts?status=bogus')).status).toBe(422);
  });
});
