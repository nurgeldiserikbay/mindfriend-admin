import {
  createTestApp,
  idem,
  read,
  Session,
  staff,
  stepUp,
  TestApp,
  twoSecurityAdmins,
  write,
} from '../support/harness';
import type { CatalogDocument } from '../../src/catalog/catalog';
import { P } from '../support/harness';

let t: TestApp;
let editor: Session;
let clinical: Session;
let ru: Session;
let kk: Session;
let publisher: Session;
let auditor: Session;
let sec: Session;

beforeAll(async () => {
  t = await createTestApp();
  const s = await twoSecurityAdmins(t);
  sec = s.a;
  editor = await staff(t, s.a, s.b, ['editor']);
  clinical = await staff(t, s.a, s.b, ['reviewer'], [{ kind: 'clinical' }]);
  ru = await staff(
    t,
    s.a,
    s.b,
    ['reviewer'],
    [{ kind: 'locale', locale: 'ru' }],
  );
  kk = await staff(
    t,
    s.a,
    s.b,
    ['reviewer'],
    [{ kind: 'locale', locale: 'kk' }],
  );
  publisher = await staff(t, s.a, s.b, ['publisher']);
  auditor = await staff(t, s.a, s.b, ['auditor']);
});
afterAll(() => t.close());

/** Synthetic rows only: real contacts are entered and verified by people (doc 55). */
const row = (over: Record<string, unknown> = {}) => ({
  country: 'KZ',
  id: 'test-emergency',
  kind: 'emergency',
  locale: 'ru',
  label: 'Тестовая запись',
  contact: '000',
  hours: null,
  sourceUrl: 'https://example.test/source',
  verifiedAt: null,
  expiresAt: null,
  reviewStatus: 'pending',
  ...over,
});

const get = async () => (await read(t, auditor, '/safety/directory')).body.data;
const save = (entries: unknown[], baseRevision: number | null) =>
  t
    .http()
    .put(`${P}/safety/directory`)
    .set('Cookie', editor.cookie)
    .set('Origin', t.config.ADMIN_ORIGIN)
    .set('X-CSRF-Token', editor.csrf)
    .set('Idempotency-Key', idem())
    .send({ baseRevision, entries });
const post = (s: Session, path: string, body: object) =>
  write(t, s, 'post', `/safety/directory${path}`)
    .set('Idempotency-Key', idem())
    .send(body);
const review = (
  s: Session,
  rev: number,
  hash: string,
  kind: string,
  locale?: string,
  decision = 'approve',
) =>
  post(s, `/${rev}/reviews`, {
    hash,
    kind,
    ...(locale ? { locale } : {}),
    decision,
    reason: 'test',
  });
async function latestRelease(): Promise<CatalogDocument> {
  const r = await read(t, auditor, '/catalog/releases/latest');
  return JSON.parse(r.body.data.body);
}

describe('A10 safety resource directory', () => {
  test('empty at first; entries are validated against the doc 55 schema', async () => {
    expect(await get()).toEqual({
      latestRevision: null,
      live: null,
      open: null,
    });
    for (const bad of [
      row({ contact: null }),
      row({ kind: 'guidance' }),
      row({ kind: 'web', contact: 'http://example.test' }),
      row({ contact: '<b>112</b>' }),
      row({ sourceUrl: 'http://example.test' }),
      row({ reviewStatus: 'approved' }),
      row({ verifiedAt: '2026-01-01', expiresAt: '2026-12-31' }),
      row({ country: 'kz' }),
      row({ label: 'a<script>' }),
    ]) {
      const r = await save([bad], null);
      expect(r.status).toBe(422);
    }
    const dup = await save([row(), row()], null);
    expect(dup.status).toBe(422);
  });

  test('edit, submit, independent reviews per locale, publish into the signed catalog', async () => {
    const entries = [
      row(),
      row({ locale: 'kk', label: 'Сынақ жазбасы' }),
      row({ id: 'test-guidance', kind: 'guidance', contact: null }),
    ];
    const s = await save(entries, null);
    expect(s.status).toBe(200);
    const { revision, hash } = s.body.data;
    expect(revision).toBe(1);
    expect((await save(entries, null)).body.code).toBe('stale_revision');

    expect((await post(editor, `/${revision}/submit`, { hash })).status).toBe(
      200,
    );
    // The author never reviews; a reviewer needs the qualification.
    expect((await review(ru, revision, hash, 'clinical')).body.code).toBe(
      'not_qualified',
    );
    expect(
      (await review(clinical, revision, hash, 'clinical')).body.data.status,
    ).toBe('in_review');
    expect(
      (await review(ru, revision, hash, 'locale', 'ru')).body.data.status,
    ).toBe('in_review');
    await stepUp(t, publisher);
    expect(
      (await post(publisher, `/${revision}/publish`, { hash, reason: 'x' }))
        .body.code,
    ).toBe('not_approved');
    expect(
      (await review(kk, revision, hash, 'locale', 'kk')).body.data.status,
    ).toBe('approved');
    const open = (await get()).open;
    expect(open.requiredReviews).toEqual([
      { kind: 'clinical' },
      { kind: 'locale', locale: 'kk' },
      { kind: 'locale', locale: 'ru' },
    ]);
    const p = await post(publisher, `/${revision}/publish`, {
      hash,
      reason: 'x',
    });
    expect(p.status).toBe(200);
    const doc = await latestRelease();
    expect(doc.sequence).toBe(p.body.data.releaseSequence);
    expect(doc.safetyDirectory).toMatchObject({
      revision: 1,
      contentHash: hash,
    });
    expect(doc.safetyDirectory!.entries).toEqual(entries);
    const g = await get();
    expect(g.live.revision).toBe(1);
    expect(g.open).toBeNull();
  });

  test('a new revision needs new reviews; a stale hash is refused', async () => {
    const live = (await get()).live;
    const s = await save(
      [...live.entries, row({ id: 'test-2', contact: '+7 000 000' })],
      1,
    );
    const { revision, hash } = s.body.data;
    expect(revision).toBe(2);
    expect(
      (await post(editor, `/${revision}/submit`, { hash: 'f'.repeat(64) })).body
        .code,
    ).toBe('stale_revision');
    await post(editor, `/${revision}/submit`, { hash });
    // A reject closes this revision; the live one stays.
    expect(
      (await review(clinical, revision, hash, 'clinical', undefined, 'reject'))
        .body.data.status,
    ).toBe('rejected');
    expect((await latestRelease()).safetyDirectory!.revision).toBe(1);
  });

  test('the publisher must be independent; reviewers cannot publish', async () => {
    const s = await save([row()], 2);
    const { revision, hash } = s.body.data;
    await post(editor, `/${revision}/submit`, { hash });
    await review(clinical, revision, hash, 'clinical');
    await review(ru, revision, hash, 'locale', 'ru');
    await stepUp(t, clinical);
    expect(
      (await post(clinical, `/${revision}/publish`, { hash, reason: 'x' }))
        .status,
    ).toBe(403);
    expect(
      (await post(publisher, `/${revision}/publish`, { hash, reason: 'x' }))
        .status,
    ).toBe(200);
  });

  test('ADM11 expired approved entries block directory publication and catalog reissue', async () => {
    // An approved entry (dates entered by a person) that has since expired,
    // published by inserting the revision directly as a past state.
    const old = [
      row({
        reviewStatus: 'approved',
        verifiedAt: '2025-01-01',
        expiresAt: '2025-06-01',
      }),
    ];
    const s = await save(old, 3);
    const { revision, hash } = s.body.data;
    await post(editor, `/${revision}/submit`, { hash });
    await review(clinical, revision, hash, 'clinical');
    await review(ru, revision, hash, 'locale', 'ru');
    const p = await post(publisher, `/${revision}/publish`, {
      hash,
      reason: 'x',
    });
    expect(p.body.code).toBe('resource_expired');

    await t.root.query(
      `UPDATE safety_directory SET status = 'superseded' WHERE status = 'published'`,
    );
    await t.root.query(
      `UPDATE safety_directory SET status = 'published', published_at = now() WHERE revision = $1`,
      [revision],
    );
    await stepUp(t, sec);
    const reissue = await write(t, sec, 'post', '/catalog/releases')
      .set('Idempotency-Key', idem())
      .send({ reason: 'renew' });
    expect(reissue.body.code).toBe('resource_expired');
  });

  test('saved entries never change', async () => {
    await expect(
      t.root.query(`UPDATE safety_directory SET entries = '[]'::jsonb`),
    ).rejects.toThrow(/immutable/);
    await expect(t.root.query('DELETE FROM safety_directory')).rejects.toThrow(
      /immutable/,
    );
  });
});
