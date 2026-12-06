import { generateKeyPairSync } from 'node:crypto';
import {
  card,
  CONTENT_KEY_ID,
  CONTENT_PRIVATE_KEY,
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
import {
  acceptSignature,
  SignatureRefused,
  writeRelease,
} from '../../src/catalog/catalog';
import {
  ContentKeyring,
  keyringFromConfig,
  verifySignature,
} from '../../src/catalog/signer';
import {
  generateContentKey,
  signPending,
  summarize,
} from '../../src/catalog/offline';

const PASS = 'correct horse battery staple';
const offline = generateContentKey(PASS, 'content-a');
const next = generateContentKey(PASS, 'content-b');
const oldSpki = generateKeyPairSync('ed25519')
  .publicKey.export({ format: 'der', type: 'spki' })
  .toString('base64');
const KEYS = {
  'content-a': { spki: offline.spki, status: 'active' },
  'content-b': { spki: next.spki, status: 'next' },
  'content-old': { spki: oldSpki, status: 'revoked' },
};

type D = { id: string; revision: number; hash: string; status: string };

describe('INF07 detached signing (ADR-30)', () => {
  let t: TestApp;
  let sec: Session;
  let editor: Session;
  let reviewers: Session[];
  let publisher: Session;
  let auditor: Session;

  beforeAll(async () => {
    t = await createTestApp({
      CONTENT_SIGNING_MODE: 'detached',
      CONTENT_KEYS: JSON.stringify(KEYS),
    });
    const s = await twoSecurityAdmins(t);
    sec = s.a;
    editor = await staff(t, s.a, s.b, ['editor']);
    reviewers = [
      await staff(t, s.a, s.b, ['reviewer'], [{ kind: 'clinical' }]),
      await staff(t, s.a, s.b, ['reviewer'], [{ kind: 'license' }]),
      await staff(
        t,
        s.a,
        s.b,
        ['reviewer'],
        [{ kind: 'locale', locale: 'ru' }],
      ),
    ];
    publisher = await staff(t, s.a, s.b, ['publisher']);
    auditor = await staff(t, s.a, s.b, ['auditor']);
  });
  afterAll(() => t.close());

  const act = (s: Session, d: D, verb: string, extra: object = {}) =>
    write(t, s, 'post', `/drafts/${d.id}/${verb}`)
      .set('Idempotency-Key', idem())
      .send({ revision: d.revision, hash: d.hash, reason: 'test', ...extra });

  async function publish(programId: string): Promise<D> {
    const r = await write(t, editor, 'post', '/drafts')
      .set('Idempotency-Key', idem())
      .send({ programId, locale: 'ru', title: 'Т', cards: [card('C01', 1)] });
    const d: D = r.body.data;
    await act(editor, d, 'submit');
    let last = d;
    for (const [i, kind] of ['clinical', 'license', 'locale'].entries()) {
      last = (
        await act(reviewers[i]!, d, 'reviews', { kind, decision: 'approve' })
      ).body.data;
    }
    await stepUp(t, publisher);
    const p = await act(publisher, last, 'publish');
    expect(p.status).toBe(200);
    return p.body.data;
  }

  const pending = async () => read(t, auditor, '/catalog/releases/pending');
  const upload = (s: Session, seq: number, signature: string) =>
    write(t, s, 'post', `/catalog/releases/${seq}/signature`).send({
      signature,
    });

  test('the keyring is public: mode, active key and fingerprints only', async () => {
    const r = await read(t, auditor, '/catalog/keys');
    expect(r.status).toBe(200);
    expect(r.body.data.mode).toBe('detached');
    expect(r.body.data.activeKeyId).toBe('content-a');
    expect(r.body.data.keys.map((k: { status: string }) => k.status)).toEqual([
      'active',
      'next',
      'revoked',
    ]);
    expect(JSON.stringify(r.body)).not.toMatch(/PRIVATE|ENCRYPTED/);
  });

  test('publication waits for the offline signature; nothing is distributed before it', async () => {
    await publish('P01');
    expect((await read(t, auditor, '/catalog/releases/latest')).status).toBe(
      404,
    );
    const p = await pending();
    expect(p.status).toBe(200);
    expect(p.body.data).toMatchObject({ sequence: 1, keyId: 'content-a' });
    const { doc } = summarize(p.body.data);
    expect(doc.revokedKeyIds).toEqual(['content-old']);
    expect(doc.packages.map((k) => k.programId)).toEqual(['P01']);
  });

  test('a signature by any other key is refused and audited', async () => {
    const p = (await pending()).body.data;
    const wrong = signPending(
      { ...p },
      next.encryptedPem,
      PASS,
      'content-a', // lies about the key id
    );
    const r = await upload(publisher, p.sequence, wrong.signature);
    expect(r.status).toBe(422);
    expect(r.body.code).toBe('bad_signature');
    const denied = await t.root.query(
      `SELECT 1 FROM admin_audit WHERE action = 'catalog.sign' AND outcome = 'denied' AND reason = 'bad_signature'`,
    );
    expect(denied.rowCount).toBe(1);
  });

  test('the offline signature makes the exact pending bytes the latest release', async () => {
    const p = (await pending()).body.data;
    const s = signPending(p, offline.encryptedPem, PASS, 'content-a');
    const r = await upload(publisher, p.sequence, s.signature);
    expect(r.status).toBe(200);
    expect(r.body.data).toEqual({ sequence: 1, keyId: 'content-a' });
    const latest = (await read(t, auditor, '/catalog/releases/latest')).body
      .data;
    expect(latest.body).toBe(p.body);
    expect(
      verifySignature(
        { 'content-a': offline.spki },
        latest.keyId,
        latest.body,
        latest.signature,
      ),
    ).toBe(true);
    expect((await pending()).status).toBe(404);
    // An exact repeat is a no-op; a different signature is refused.
    expect((await upload(publisher, 1, s.signature)).status).toBe(200);
    const other = await upload(publisher, 1, 'A'.repeat(86));
    expect(other.body.code).toBe('already_signed');
  });

  test('only the newest pending release can be signed', async () => {
    await publish('P02');
    const older = (await pending()).body.data;
    await publish('P03');
    const newer = (await pending()).body.data;
    expect(newer.sequence).toBe(older.sequence + 1);
    const s = signPending(older, offline.encryptedPem, PASS, 'content-a');
    const r = await upload(publisher, older.sequence, s.signature);
    expect(r.status).toBe(409);
    expect(r.body.code).toBe('superseded');
    const ok = signPending(newer, offline.encryptedPem, PASS, 'content-a');
    expect((await upload(publisher, newer.sequence, ok.signature)).status).toBe(
      200,
    );
    expect((await upload(publisher, 99, ok.signature)).status).toBe(404);
  });

  test('reissue writes a new release without a content change (security admin, step-up)', async () => {
    const before = (await read(t, auditor, '/catalog/releases/latest')).body
      .data;
    const req = () =>
      write(t, sec, 'post', '/catalog/releases')
        .set('Idempotency-Key', idem())
        .send({ reason: 'key rotation' });
    await stepUp(t, sec);
    const r = await req();
    expect(r.status).toBe(200);
    expect(r.body.data).toEqual({
      sequence: JSON.parse(before.body).sequence + 1,
      keyId: 'content-a',
      signed: false,
    });
    const p = (await pending()).body.data;
    const a = summarize(p).doc;
    const b = JSON.parse(before.body);
    expect(a.packages).toEqual(b.packages);
    expect(a.revokedKeyIds).toEqual(['content-old']);
  });

  test('a release signed after the active key changed or after expiry is refused', async () => {
    const rotated = new ContentKeyring(
      {
        'content-a': { spki: offline.spki, status: 'retired' },
        'content-b': { spki: next.spki, status: 'active' },
      },
      null,
    );
    const p = (await pending()).body.data;
    const s = signPending(p, offline.encryptedPem, PASS, 'content-a');
    await expect(
      t.database.tx((c) =>
        acceptSignature(c, rotated, p.sequence, s.signature),
      ),
    ).rejects.toEqual(new SignatureRefused('key_changed'));

    const keyring = keyringFromConfig({
      CONTENT_SIGNING_MODE: 'detached',
      CONTENT_KEYS: JSON.stringify(KEYS),
    });
    const doc = await t.database.tx((c) => writeRelease(c, keyring, 1));
    await new Promise((r) => setTimeout(r, 5));
    const fresh = (await pending()).body.data;
    expect(fresh.sequence).toBe(doc.sequence);
    const late = signPending(fresh, offline.encryptedPem, PASS, 'content-a');
    const r = await upload(publisher, fresh.sequence, late.signature);
    expect(r.body.code).toBe('expired');
  });

  test('pending and signed releases are immutable', async () => {
    await expect(
      t.root.query('UPDATE catalog_release_pending SET key_id = $1', ['x']),
    ).rejects.toThrow();
    await expect(
      t.root.query('DELETE FROM catalog_release_pending'),
    ).rejects.toThrow();
  });
});

describe('INF07 keyring configuration', () => {
  const base = {
    CONTENT_SIGNING_MODE: 'env' as const,
    CONTENT_SIGNING_KEY: CONTENT_PRIVATE_KEY,
    CONTENT_SIGNING_KEY_ID: CONTENT_KEY_ID,
  };

  test('env mode without a keyring uses the env key as the only active key', () => {
    const k = keyringFromConfig(base);
    expect(k.activeKeyId).toBe(CONTENT_KEY_ID);
    expect(k.keys[CONTENT_KEY_ID]!.spki).toBe(
      CONTENT_PUBLIC_KEYS[CONTENT_KEY_ID],
    );
    expect(k.revokedKeyIds).toEqual([]);
  });

  test.each([
    [
      'two active keys',
      {
        'content-a': { spki: offline.spki, status: 'active' },
        'content-b': { spki: next.spki, status: 'active' },
      },
    ],
    ['no active key', { 'content-a': { spki: offline.spki, status: 'next' } }],
    [
      'the same key twice',
      {
        'content-a': { spki: offline.spki, status: 'active' },
        'content-b': { spki: offline.spki, status: 'next' },
      },
    ],
    ['a non-Ed25519 key', { 'content-a': { spki: 'AAAA', status: 'active' } }],
    [
      'an unknown status',
      { 'content-a': { spki: offline.spki, status: 'primary' } },
    ],
  ])('detached mode refuses %s', (_name, keys) => {
    expect(() =>
      keyringFromConfig({
        CONTENT_SIGNING_MODE: 'detached',
        CONTENT_KEYS: JSON.stringify(keys),
      }),
    ).toThrow();
  });

  test('detached mode refuses a private key and a missing keyring', () => {
    expect(() =>
      keyringFromConfig({
        ...base,
        CONTENT_SIGNING_MODE: 'detached',
        CONTENT_KEYS: JSON.stringify(KEYS),
      }),
    ).toThrow(/private key/);
    expect(() =>
      keyringFromConfig({ CONTENT_SIGNING_MODE: 'detached' }),
    ).toThrow(/CONTENT_KEYS/);
  });

  test('env mode refuses a keyring that does not list its key as active', () => {
    expect(() =>
      keyringFromConfig({ ...base, CONTENT_KEYS: JSON.stringify(KEYS) }),
    ).toThrow();
  });
});

describe('INF07 offline key tool', () => {
  test('the private key is stored encrypted and needs its passphrase', () => {
    expect(offline.encryptedPem).toMatch(/BEGIN ENCRYPTED PRIVATE KEY/);
    expect(offline.keyId).toBe('content-a');
    const p = { sequence: 1, keyId: 'content-a', body: '{}' };
    expect(() =>
      signPending(p, offline.encryptedPem, 'wrong passphrase!!', 'content-a'),
    ).toThrow();
  });

  test('short passphrases and bad key ids are refused; default ids carry the fingerprint', () => {
    expect(() => generateContentKey('short')).toThrow(/passphrase/);
    expect(() => generateContentKey(PASS, 'Bad Id')).toThrow(/key id/);
    const k = generateContentKey(PASS);
    expect(k.keyId).toMatch(/^content-\d{4}-\d{2}-[0-9a-f]{8}$/);
    expect(k.keyId.endsWith(k.fingerprint.slice(0, 8))).toBe(true);
  });

  test('only canonical catalog bodies for the named key are signed', () => {
    const body = JSON.stringify({
      format: 'mindfriend.catalog/1',
      sequence: 3,
      keyId: 'content-a',
      packages: [],
      revocations: [],
      issuedAt: '2026-01-01T00:00:00.000Z',
      expiresAt: '2026-02-01T00:00:00.000Z',
    });
    const p = { sequence: 3, keyId: 'content-a', body };
    expect(() =>
      signPending(p, offline.encryptedPem, PASS, 'content-a'),
    ).toThrow(/canonical/);
  });
});
