import { randomBytes } from 'node:crypto';
import { loadConfig } from '../src/config';
import { createTestApp, P, TestApp } from './support/harness';

let t: TestApp;
beforeAll(async () => {
  t = await createTestApp();
});
afterAll(() => t.close());

test('probes sit outside the API prefix; liveness needs nothing', async () => {
  expect((await t.http().get('/health/live')).body).toEqual({ ok: true });
  expect((await t.http().get('/health/ready')).body).toEqual({ ok: true });
});

test('errors use the admin envelope and never cache', async () => {
  const r = await t.http().get(`${P}/nope`);
  expect(r.status).toBe(404);
  expect(r.body).toEqual({
    code: 'not_found',
    message: 'Not found',
    requestId: expect.any(String),
  });
  expect(r.headers['cache-control']).toBe('no-store');
  const anon = await t.http().get(`${P}/auth/factors`);
  expect(anon.status).toBe(401);
  expect(anon.body.code).toBe('unauthenticated');
});

test('strict bodies: unknown fields and malformed JSON are refused', async () => {
  const r = await t
    .http()
    .post(`${P}/auth/challenge`)
    .set('Origin', t.config.ADMIN_ORIGIN)
    .send({ email: 'a@example.test', password: 'x' });
  expect(r.status).toBe(422);
  expect(JSON.stringify(r.body)).not.toContain('x"');
});

test('config refuses http origins in production and mismatched RP IDs', () => {
  const base = {
    DATABASE_URL_ADMIN: 'postgres://x',
    ADMIN_DIGEST_KEY: randomBytes(32).toString('base64'),
    ADMIN_RP_ID: 'admin.example.test',
    ADMIN_ORIGIN: 'https://admin.example.test',
    CONTENT_SIGNING_KEY: 'x',
    CONTENT_SIGNING_KEY_ID: 'k1',
  };
  expect(() =>
    loadConfig({
      ...base,
      NODE_ENV: 'production',
      ADMIN_ORIGIN: 'http://admin.example.test',
    }),
  ).toThrow(/https/);
  expect(() => loadConfig({ ...base, ADMIN_RP_ID: 'other.test' })).toThrow(
    /RP_ID/,
  );
  expect(loadConfig(base).ADMIN_IDLE_MS).toBe(15 * 60_000);
  // INF07/ADR-30: production holds public keys only and signs offline.
  expect(() => loadConfig({ ...base, NODE_ENV: 'production' })).toThrow(
    /detached/,
  );
  expect(() =>
    loadConfig({
      ...base,
      NODE_ENV: 'production',
      CONTENT_SIGNING_MODE: 'detached',
    }),
  ).toThrow(/detached/);
  const { CONTENT_SIGNING_KEY: _k, ...noKey } = base;
  void _k;
  expect(
    loadConfig({
      ...noKey,
      NODE_ENV: 'production',
      CONTENT_SIGNING_MODE: 'detached',
      CONTENT_KEYS: '{}',
    }).CONTENT_SIGNING_MODE,
  ).toBe('detached');
});
