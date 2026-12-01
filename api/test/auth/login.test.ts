import { randomUUID } from 'node:crypto';
import {
  Admin,
  bootstrapAdmin,
  createTestApp,
  login,
  newAuthenticator,
  ORIGIN,
  P,
  read,
  signIn,
  stepUp,
  TestApp,
  write,
} from '../support/harness';

let t: TestApp;
let admin: Admin;
beforeAll(async () => {
  t = await createTestApp();
  admin = await bootstrapAdmin(t);
});
afterAll(() => t.close());

describe('login (doc 37)', () => {
  test('WebAuthn login sets a host-only HttpOnly cookie and returns a CSRF token', async () => {
    const r = await login(t, admin);
    expect(r.status).toBe(200);
    expect(r.body.data).toEqual({
      id: expect.any(String),
      csrfToken: expect.any(String),
      idleExpiresAt: expect.any(String),
      absoluteExpiresAt: expect.any(String),
    });
    const cookie = (r.headers['set-cookie'] as unknown as string[])[0]!;
    expect(cookie).toMatch(/^__Host-admin_session=[A-Za-z0-9_-]{43};/);
    expect(cookie).toContain('HttpOnly');
    expect(cookie).toContain('Secure');
    expect(cookie).toContain('SameSite=Strict');
    expect(cookie).toContain('Path=/');
    expect(cookie).not.toContain('Domain');
  });

  test('unknown e-mail gets an indistinguishable challenge that never verifies', async () => {
    const ch = await t
      .http()
      .post(`${P}/auth/challenge`)
      .set('Origin', ORIGIN)
      .send({ email: 'nobody@example.test' });
    expect(ch.status).toBe(200);
    expect(Object.keys(ch.body.data).sort()).toEqual(
      [
        'challenge',
        'challengeId',
        'rpId',
        'timeout',
        'userVerification',
      ].sort(),
    );
    const r = await t
      .http()
      .post(`${P}/auth/verify`)
      .set('Origin', ORIGIN)
      .send(admin.key.assert(ch.body.data.challengeId, ch.body.data.challenge));
    expect(r.status).toBe(401);
  });

  test('AA01 wrong origin in client data is rejected', async () => {
    expect(
      (await login(t, admin, { origin: 'https://evil.test' })).status,
    ).toBe(401);
  });

  test('AA01 request from another origin is refused before any work', async () => {
    const r = await t
      .http()
      .post(`${P}/auth/challenge`)
      .set('Origin', 'https://evil.test')
      .send({ email: admin.email });
    expect(r.status).toBe(403);
  });

  test('AA02 a challenge is consumed once, even by a failed attempt', async () => {
    const ch = await t
      .http()
      .post(`${P}/auth/challenge`)
      .set('Origin', ORIGIN)
      .send({ email: admin.email });
    const body = admin.key.assert(
      ch.body.data.challengeId,
      ch.body.data.challenge,
    );
    const bad = { ...body, signature: body.signature.slice(0, -4) + 'AAAA' };
    expect(
      (await t.http().post(`${P}/auth/verify`).set('Origin', ORIGIN).send(bad))
        .status,
    ).toBe(401);
    expect(
      (await t.http().post(`${P}/auth/verify`).set('Origin', ORIGIN).send(body))
        .status,
    ).toBe(401);
    // And a successful one cannot be replayed.
    const ch2 = await t
      .http()
      .post(`${P}/auth/challenge`)
      .set('Origin', ORIGIN)
      .send({ email: admin.email });
    const ok = admin.key.assert(
      ch2.body.data.challengeId,
      ch2.body.data.challenge,
    );
    expect(
      (await t.http().post(`${P}/auth/verify`).set('Origin', ORIGIN).send(ok))
        .status,
    ).toBe(200);
    expect(
      (await t.http().post(`${P}/auth/verify`).set('Origin', ORIGIN).send(ok))
        .status,
    ).toBe(401);
  });

  test('AA03 missing user verification is rejected', async () => {
    expect((await login(t, admin, { uv: false })).status).toBe(401);
  });

  test('another authenticator and a regressed counter are rejected', async () => {
    expect((await login(t, admin, { key: newAuthenticator() })).status).toBe(
      401,
    );
    const n = admin.key.counter;
    expect((await login(t, admin)).status).toBe(200);
    const ch = await t
      .http()
      .post(`${P}/auth/challenge`)
      .set('Origin', ORIGIN)
      .send({ email: admin.email });
    const replayed = admin.key.assert(
      ch.body.data.challengeId,
      ch.body.data.challenge,
      { counter: n },
    );
    expect(
      (
        await t
          .http()
          .post(`${P}/auth/verify`)
          .set('Origin', ORIGIN)
          .send(replayed)
      ).status,
    ).toBe(401);
  });

  test('expired challenge is rejected', async () => {
    const ch = await t
      .http()
      .post(`${P}/auth/challenge`)
      .set('Origin', ORIGIN)
      .send({ email: admin.email });
    await t.root.query(
      "UPDATE admin_challenge SET expires_at = now() - interval '1 second' WHERE id = $1",
      [ch.body.data.challengeId],
    );
    const r = await t
      .http()
      .post(`${P}/auth/verify`)
      .set('Origin', ORIGIN)
      .send(admin.key.assert(ch.body.data.challengeId, ch.body.data.challenge));
    expect(r.status).toBe(401);
  });

  test('failed logins are audited without identifiers or secrets', async () => {
    const rows = await t.root.query(
      "SELECT actor_id, target_id, reason FROM admin_audit WHERE action = 'auth.login' AND outcome = 'failed'",
    );
    expect(rows.rowCount).toBeGreaterThan(0);
    expect(rows.rows[0]).toEqual({
      actor_id: null,
      target_id: null,
      reason: 'assertion_rejected',
    });
  });
});

describe('session (doc 37)', () => {
  test('session read works without CSRF; writes need origin and CSRF (AA08)', async () => {
    const s = await signIn(t, admin);
    const me = await read(t, s, '/auth/session');
    expect(me.body.data).toMatchObject({
      adminId: admin.id,
      roles: ['security_admin'],
    });
    const noCsrf = await t
      .http()
      .post(`${P}/auth/step-up/challenge`)
      .set('Cookie', s.cookie)
      .set('Origin', ORIGIN);
    expect(noCsrf.status).toBe(403);
    expect(noCsrf.body.code).toBe('csrf_failed');
    const wrongOrigin = await t
      .http()
      .post(`${P}/auth/step-up/challenge`)
      .set('Cookie', s.cookie)
      .set('Origin', 'https://evil.test')
      .set('X-CSRF-Token', s.csrf);
    expect(wrongOrigin.status).toBe(403);
    const other = await signIn(t, admin);
    expect(
      (
        await write(
          t,
          { ...s, csrf: other.csrf },
          'post',
          '/auth/step-up/challenge',
        ).send()
      ).status,
    ).toBe(403);
    expect(
      (await write(t, s, 'post', '/auth/step-up/challenge').send()).status,
    ).toBe(200);
  });

  test('AA05 idle expiry and AA06 absolute expiry', async () => {
    const s = await signIn(t, admin);
    await t.root.query(
      "UPDATE admin_session SET idle_expires_at = now() - interval '1 second', mfa_at = now() - interval '1 hour' WHERE id = $1",
      [s.id],
    );
    expect((await read(t, s, '/auth/session')).status).toBe(401);
    const s2 = await signIn(t, admin);
    await t.root.query(
      `UPDATE admin_session SET mfa_at = now() - interval '9 hours',
         idle_expires_at = now() - interval '1 second', absolute_expires_at = now() - interval '1 second'
       WHERE id = $1`,
      [s2.id],
    );
    expect((await read(t, s2, '/auth/session')).status).toBe(401);
  });

  test('idle window slides but never past the absolute expiry', async () => {
    const s = await signIn(t, admin);
    await t.root.query(
      `UPDATE admin_session SET mfa_at = now() - interval '7 hours 59 minutes',
         idle_expires_at = now() + interval '1 minute', absolute_expires_at = now() + interval '2 minutes'
       WHERE id = $1`,
      [s.id],
    );
    expect((await read(t, s, '/auth/session')).status).toBe(200);
    const r = await t.root.query(
      'SELECT idle_expires_at = absolute_expires_at AS capped FROM admin_session WHERE id = $1',
      [s.id],
    );
    expect(r.rows[0].capped).toBe(true);
  });

  test('AA07 stale step-up blocks privileged writes; step-up refreshes and rotates CSRF', async () => {
    const s = await signIn(t, admin);
    await t.root.query(
      "UPDATE admin_session SET mfa_at = now() - interval '6 minutes' WHERE id = $1",
      [s.id],
    );
    const stale = await write(t, s, 'post', '/admins').send({
      email: `${randomUUID()}@example.test`,
    });
    expect(stale.status).toBe(403);
    expect(stale.body.code).toBe('step_up_required');
    const old = s.csrf;
    expect((await stepUp(t, s)).status).toBe(200);
    expect(s.csrf).not.toBe(old);
    expect(
      (
        await write(t, { ...s, csrf: old }, 'post', '/admins').send({
          email: 'x@example.test',
        })
      ).status,
    ).toBe(403);
    expect(
      (
        await write(t, s, 'post', '/admins').send({
          email: `${randomUUID()}@example.test`,
        })
      ).status,
    ).toBe(201);
    const denied = await t.root.query(
      "SELECT reason FROM admin_audit WHERE action = 'admin.create' AND outcome = 'denied'",
    );
    expect(denied.rows.map((r) => r.reason)).toContain('step_up_stale');
  });

  test('step-up challenge is bound to its session', async () => {
    const s1 = await signIn(t, admin);
    const s2 = await signIn(t, admin);
    const ch = await write(t, s1, 'post', '/auth/step-up/challenge').send();
    const r = await write(t, s2, 'post', '/auth/step-up/verify').send(
      admin.key.assert(ch.body.data.challengeId, ch.body.data.challenge),
    );
    expect(r.status).toBe(401);
  });

  test('logout revokes the session and clears the cookie', async () => {
    const s = await signIn(t, admin);
    const r = await write(t, s, 'post', '/auth/logout').send();
    expect(r.status).toBe(200);
    expect((r.headers['set-cookie'] as unknown as string[])[0]).toContain(
      'Max-Age=0',
    );
    expect((await read(t, s, '/auth/session')).status).toBe(401);
  });

  test('revoking sessions: own any time, others only as security admin', async () => {
    const s = await signIn(t, admin);
    const victim = await signIn(t, admin);
    const r = await write(t, s, 'delete', `/sessions/${victim.id}`)
      .set('Idempotency-Key', randomUUID())
      .send();
    expect(r.status).toBe(200);
    expect((await read(t, victim, '/auth/session')).status).toBe(401);
    expect(
      (
        await write(t, s, 'delete', `/sessions/${victim.id}`)
          .set('Idempotency-Key', randomUUID())
          .send()
      ).status,
    ).toBe(200);
    expect(
      (await write(t, s, 'delete', `/sessions/${victim.id}`).send()).status,
    ).toBe(400);
  });

  test('suspended identity loses its sessions immediately', async () => {
    const other = await bootstrapAdmin(t);
    const s = await signIn(t, other);
    await t.root.query(
      'UPDATE admin_identity SET suspended_at = now() WHERE id = $1',
      [other.id],
    );
    expect((await read(t, s, '/auth/session')).status).toBe(401);
    expect((await login(t, other)).status).toBe(401);
  });
});
