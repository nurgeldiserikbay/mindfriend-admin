import {
  card,
  CONTENT_PUBLIC_KEYS,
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
import { verifySignature } from '../../src/catalog/signer';
import type { CatalogDocument } from '../../src/catalog/catalog';

let t: TestApp;
let a: Session;
let editor: Session;
let reviewers: Session[];
let publisher: Session;
let auditor: Session;

beforeAll(async () => {
  t = await createTestApp();
  const s = await twoSecurityAdmins(t);
  a = s.a;
  editor = await staff(t, s.a, s.b, ['editor']);
  reviewers = [
    await staff(t, s.a, s.b, ['reviewer'], [{ kind: 'clinical' }]),
    await staff(t, s.a, s.b, ['reviewer'], [{ kind: 'license' }]),
    await staff(
      t,
      s.a,
      s.b,
      ['reviewer'],
      [
        { kind: 'locale', locale: 'ru' },
        { kind: 'locale', locale: 'kk' },
      ],
    ),
  ];
  publisher = await staff(t, s.a, s.b, ['publisher']);
  auditor = await staff(t, s.a, s.b, ['auditor']);
});
afterAll(() => t.close());

type D = { id: string; revision: number; hash: string; status: string };
const act = (
  s: Session,
  d: D,
  verb: string,
  extra: Record<string, unknown> = {},
) =>
  write(t, s, 'post', `/drafts/${d.id}/${verb}`)
    .set('Idempotency-Key', idem())
    .send({ revision: d.revision, hash: d.hash, reason: 'test', ...extra });

async function published(programId: string, locale = 'ru'): Promise<D> {
  const r = await write(t, editor, 'post', '/drafts')
    .set('Idempotency-Key', idem())
    .send({
      programId,
      locale,
      title: `Тест ${programId}`,
      cards: [card('C01', 1)],
    });
  const d: D = r.body.data;
  await act(editor, d, 'submit');
  const kinds = ['clinical', 'license', 'locale'];
  let last = d;
  for (let i = 0; i < 3; i++)
    last = (
      await act(reviewers[i]!, d, 'reviews', {
        kind: kinds[i],
        decision: 'approve',
      })
    ).body.data;
  await stepUp(t, publisher);
  return (await act(publisher, last, 'publish')).body.data;
}

async function latest(): Promise<{
  doc: CatalogDocument;
  body: string;
  signature: string;
  keyId: string;
}> {
  const r = await read(t, auditor, '/catalog/releases/latest');
  expect(r.status).toBe(200);
  return { ...r.body.data, doc: JSON.parse(r.body.data.body) };
}

describe('signed catalog (ADR-14, SEC07)', () => {
  test('no release before the first publication', async () => {
    expect((await read(t, auditor, '/catalog/releases/latest')).status).toBe(
      404,
    );
  });

  test('publication writes a signed release that verifies with the pinned key', async () => {
    const d = await published('P01');
    const r = await latest();
    expect(
      verifySignature(CONTENT_PUBLIC_KEYS, r.keyId, r.body, r.signature),
    ).toBe(true);
    expect(r.doc).toMatchObject({
      format: 'mindfriend.catalog/1',
      sequence: 1,
      keyId: 'test-1',
      revocations: [],
    });
    expect(r.doc.packages).toEqual([
      expect.objectContaining({
        programId: 'P01',
        locale: 'ru',
        version: 1,
        draftId: d.id,
        contentHash: d.hash,
        cardIds: ['C01'],
        cards: [card('C01', 1)],
      }),
    ]);
    expect(Date.parse(r.doc.packages[0]!.approvalExpiresAt)).toBeGreaterThan(
      Date.now(),
    );
  });

  test('SEC07 any change to the body or signature fails verification', async () => {
    const r = await latest();
    const tampered = r.body.replace('"P01"', '"P09"');
    expect(
      verifySignature(CONTENT_PUBLIC_KEYS, r.keyId, tampered, r.signature),
    ).toBe(false);
    const sig =
      r.signature.slice(0, -2) + (r.signature.endsWith('AA') ? 'AB' : 'AA');
    expect(verifySignature(CONTENT_PUBLIC_KEYS, r.keyId, r.body, sig)).toBe(
      false,
    );
    expect(
      verifySignature(CONTENT_PUBLIC_KEYS, 'unknown', r.body, r.signature),
    ).toBe(false);
  });

  test('ADM12 revocation is signed in the next release and kept forever; sequences increase', async () => {
    const d = await published('P03', 'kk');
    const before = (await latest()).doc.sequence;
    await stepUp(t, a);
    await act(a, d, 'revoke');
    const r = await latest();
    expect(r.doc.sequence).toBe(before + 1);
    expect(r.doc.packages.find((p) => p.programId === 'P03')).toBeUndefined();
    expect(r.doc.revocations).toEqual([
      expect.objectContaining({
        programId: 'P03',
        locale: 'kk',
        version: 1,
        contentHash: d.hash,
      }),
    ]);
    await published('P04');
    const later = await latest();
    expect(later.doc.revocations.map((x) => x.programId)).toEqual(['P03']);
    const seqs = await t.root.query(
      'SELECT sequence FROM catalog_release ORDER BY sequence',
    );
    expect(seqs.rows.map((x) => Number(x.sequence))).toEqual(
      seqs.rows.map((_, i) => i + 1),
    );
  });

  test('retirement removes the package without revoking it', async () => {
    const d = await published('P05');
    await stepUp(t, publisher);
    await act(publisher, d, 'retire');
    const r = await latest();
    expect(r.doc.packages.find((p) => p.programId === 'P05')).toBeUndefined();
    expect(
      r.doc.revocations.find((p) => p.programId === 'P05'),
    ).toBeUndefined();
  });

  test('releases are immutable and readable only by publisher, security admin, auditor', async () => {
    await expect(t.root.query('DELETE FROM catalog_release')).rejects.toThrow(
      /append-only/,
    );
    expect((await read(t, editor, '/catalog/releases/latest')).status).toBe(
      403,
    );
    expect((await read(t, publisher, '/catalog/releases/latest')).status).toBe(
      200,
    );
  });
});
