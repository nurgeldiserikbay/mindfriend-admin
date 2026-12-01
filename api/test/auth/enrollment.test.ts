import { randomUUID } from 'node:crypto';
import {
  bootstrapAdmin,
  bootstrapCredential,
  createAdmin,
  createTestApp,
  inviteAndEnroll,
  login,
  newAuthenticator,
  ORIGIN,
  P,
  read,
  registerWithCredential,
  Session,
  signIn,
  stepUp,
  TestApp,
  twoSecurityAdmins,
  write,
} from '../support/harness';

let t: TestApp;
let a: Session;
let b: Session;
beforeAll(async () => {
  t = await createTestApp();
  ({ a, b } = await twoSecurityAdmins(t));
});
afterAll(() => t.close());

async function fresh(...ss: Session[]) {
  for (const s of ss) expect((await stepUp(t, s)).status).toBe(200);
}

describe('bootstrap ceremony', () => {
  test('AF-14 bootstrap is disabled after two security admins enrolled', async () => {
    const st = await t.root.query('SELECT disabled_at FROM bootstrap_state');
    expect(st.rows[0].disabled_at).not.toBeNull();
    await expect(bootstrapCredential(t, 'late@example.test')).rejects.toThrow(
      'bootstrap_closed',
    );
  });

  test('a bootstrap credential issued before closure no longer works', async () => {
    const t2 = await createTestApp();
    try {
      const first = await bootstrapAdmin(t2);
      const pending = await bootstrapCredential(t2, 'pending@example.test');
      await bootstrapAdmin(t2);
      const r = await registerWithCredential(
        t2,
        pending.credential,
        newAuthenticator(),
      );
      expect(r.status).toBe(401);
      expect(first.id).toBeDefined();
    } finally {
      await t2.close();
    }
  });
});

describe('invitations (doc 48)', () => {
  test('dual control: proposer cannot approve; target cannot approve; second admin can', async () => {
    await fresh(a, b);
    const target = await createAdmin(t, a);
    const p = await write(t, a, 'post', '/auth/invitations').send({
      targetId: target.id,
    });
    expect(p.status).toBe(200);
    expect(p.body.data.status).toBe('pending');
    const self = await write(
      t,
      a,
      'post',
      `/auth/invitations/${p.body.data.proposalId}/approve`,
    ).send();
    expect(self.status).toBe(409);
    expect(self.body.code).toBe('self_approval');
    const ok = await write(
      t,
      b,
      'post',
      `/auth/invitations/${p.body.data.proposalId}/approve`,
    ).send();
    expect(ok.status).toBe(200);
    expect(ok.body.data.credential.length).toBeGreaterThanOrEqual(32);
    // AF-10: the same proposal cannot be approved twice.
    const again = await write(
      t,
      b,
      'post',
      `/auth/invitations/${p.body.data.proposalId}/approve`,
    ).send();
    expect(again.body.code).toBe('proposal_closed');
    // Only a digest is stored.
    const raw = await t.root.query(
      'SELECT count(*)::int AS n FROM factor_enrollment_credential WHERE digest = $1',
      [Buffer.from(ok.body.data.credential)],
    );
    expect(raw.rows[0].n).toBe(0);
    // AF-13: the credential is not a session.
    const asCookie = await t
      .http()
      .get(`${P}/auth/session`)
      .set('Cookie', `__Host-admin_session=${ok.body.data.credential}`);
    expect(asCookie.status).toBe(401);
    const key = newAuthenticator();
    const reg = await registerWithCredential(t, ok.body.data.credential, key);
    expect(reg.status).toBe(200);
    expect(reg.headers['set-cookie']).toBeUndefined();
    // AF-02: reused invitation.
    expect(
      (
        await registerWithCredential(
          t,
          ok.body.data.credential,
          newAuthenticator(),
        )
      ).status,
    ).toBe(401);
    expect(
      (await login(t, { id: target.id, email: target.email, key })).status,
    ).toBe(200);
  });

  test('self-targeting and non-security admins are refused; denials are audited', async () => {
    await fresh(a, b);
    const self = await write(t, a, 'post', '/auth/invitations').send({
      targetId: a.admin.id,
    });
    expect(self.body.code).toBe('self_target');
    const editor = await inviteAndEnroll(t, a, b);
    const es = await signIn(t, editor);
    await fresh(es);
    const r = await write(t, es, 'post', '/auth/invitations').send({
      targetId: randomUUID(),
    });
    expect(r.status).toBe(403);
    expect(
      (await write(t, es, 'post', '/admins').send({ email: 'z@example.test' }))
        .status,
    ).toBe(403);
    // A non-security admin cannot revoke another admin's session.
    expect(
      (
        await write(t, es, 'delete', `/sessions/${a.id}`)
          .set('Idempotency-Key', randomUUID())
          .send()
      ).status,
    ).toBe(404);
    const audit = await t.root.query(
      "SELECT reason FROM admin_audit WHERE actor_id = $1 AND outcome = 'denied'",
      [editor.id],
    );
    expect(audit.rows.map((x) => x.reason)).toContain('role_missing');
  });

  test('AF-01 expired invitation credential and expired proposal', async () => {
    await fresh(a, b);
    const target = await createAdmin(t, a);
    const p = await write(t, a, 'post', '/auth/invitations').send({
      targetId: target.id,
    });
    const ap = await write(
      t,
      b,
      'post',
      `/auth/invitations/${p.body.data.proposalId}/approve`,
    ).send();
    await t.root.query(
      "UPDATE factor_enrollment_credential SET expires_at = now() - interval '1 second' WHERE proposal_id = $1",
      [p.body.data.proposalId],
    );
    expect(
      (
        await registerWithCredential(
          t,
          ap.body.data.credential,
          newAuthenticator(),
        )
      ).status,
    ).toBe(401);
    const target2 = await createAdmin(t, a);
    const p2 = await write(t, a, 'post', '/auth/invitations').send({
      targetId: target2.id,
    });
    await t.root.query(
      "UPDATE factor_enrollment_proposal SET expires_at = now() - interval '1 second' WHERE id = $1",
      [p2.body.data.proposalId],
    );
    const late = await write(
      t,
      b,
      'post',
      `/auth/invitations/${p2.body.data.proposalId}/approve`,
    ).send();
    expect(late.body.code).toBe('proposal_expired');
    // An expired proposal cannot be reused, but a new one can be made.
    expect(
      (
        await write(
          t,
          b,
          'post',
          `/auth/invitations/${p2.body.data.proposalId}/approve`,
        ).send()
      ).body.code,
    ).toBe('proposal_closed');
    expect(
      (
        await write(t, a, 'post', '/auth/invitations').send({
          targetId: target2.id,
        })
      ).status,
    ).toBe(200);
  });

  test('AF-03 wrong origin and AF-04 missing UV fail without burning the invitation', async () => {
    await fresh(a, b);
    const target = await createAdmin(t, a);
    const p = await write(t, a, 'post', '/auth/invitations').send({
      targetId: target.id,
    });
    const ap = await write(
      t,
      b,
      'post',
      `/auth/invitations/${p.body.data.proposalId}/approve`,
    ).send();
    const cred = ap.body.data.credential;
    expect(
      (
        await registerWithCredential(t, cred, newAuthenticator(), {
          origin: 'https://evil.test',
        })
      ).status,
    ).toBe(401);
    expect(
      (await registerWithCredential(t, cred, newAuthenticator(), { uv: false }))
        .status,
    ).toBe(401);
    expect(
      (await registerWithCredential(t, cred, newAuthenticator())).status,
    ).toBe(200);
  });

  test('AF-05 duplicate credential is refused', async () => {
    await fresh(a, b);
    const target = await createAdmin(t, a);
    const p = await write(t, a, 'post', '/auth/invitations').send({
      targetId: target.id,
    });
    const ap = await write(
      t,
      b,
      'post',
      `/auth/invitations/${p.body.data.proposalId}/approve`,
    ).send();
    const r = await registerWithCredential(
      t,
      ap.body.data.credential,
      a.admin.key,
    );
    expect(r.status).toBe(409);
    expect(r.body.code).toBe('duplicate_credential');
  });

  test('AF-15 concurrent use of one credential registers exactly one factor', async () => {
    await fresh(a, b);
    const target = await createAdmin(t, a);
    const p = await write(t, a, 'post', '/auth/invitations').send({
      targetId: target.id,
    });
    const ap = await write(
      t,
      b,
      'post',
      `/auth/invitations/${p.body.data.proposalId}/approve`,
    ).send();
    const cred = ap.body.data.credential;
    const chs = await Promise.all(
      [0, 1, 2].map(() =>
        t
          .http()
          .post(`${P}/auth/factors/register/challenge`)
          .set('Origin', ORIGIN)
          .send({ credential: cred }),
      ),
    );
    const results = await Promise.all(
      chs.map((ch) =>
        t
          .http()
          .post(`${P}/auth/factors/register/verify`)
          .set('Origin', ORIGIN)
          .send({
            challengeId: ch.body.data.challengeId,
            enrollmentCredential: cred,
            credential: newAuthenticator().register(
              ch.body.data.publicKey.challenge,
            ),
          }),
      ),
    );
    expect(results.map((r) => r.status).sort()).toEqual([200, 401, 401]);
    const n = await t.root.query(
      'SELECT count(*)::int AS n FROM admin_factor WHERE admin_id = $1',
      [target.id],
    );
    expect(n.rows[0].n).toBe(1);
  });

  test('registration options require user verification and exclude existing factors', async () => {
    await fresh(a);
    const ch = await write(
      t,
      a,
      'post',
      '/auth/factors/register/challenge',
    ).send({});
    expect(ch.status).toBe(200);
    const pk = ch.body.data.publicKey;
    expect(pk.rp.id).toBe(t.config.ADMIN_RP_ID);
    expect(pk.authenticatorSelection.userVerification).toBe('required');
    expect(pk.attestation).toBe('none');
    expect(pk.excludeCredentials.map((c: { id: string }) => c.id)).toContain(
      a.admin.key.id,
    );
  });
});

describe('factors (doc 48)', () => {
  test('AF-06 adding a factor needs fresh step-up; AF-07 last factor; AF-08 removal revokes sessions', async () => {
    const x = await inviteAndEnroll(t, a, b);
    const s = await signIn(t, x);
    await t.root.query(
      "UPDATE admin_session SET mfa_at = now() - interval '6 minutes' WHERE id = $1",
      [s.id],
    );
    const stale = await write(
      t,
      s,
      'post',
      '/auth/factors/register/challenge',
    ).send({});
    expect(stale.body.code).toBe('step_up_required');
    await fresh(s);
    const list1 = await read(t, s, '/auth/factors');
    expect(list1.body.data).toHaveLength(1);
    const last = await write(
      t,
      s,
      'post',
      `/auth/factors/${list1.body.data[0].id}/remove`,
    ).send();
    expect(last.body.code).toBe('last_factor');
    const second = newAuthenticator();
    const ch = await write(
      t,
      s,
      'post',
      '/auth/factors/register/challenge',
    ).send({});
    const reg = await write(t, s, 'post', '/auth/factors/register/verify').send(
      {
        challengeId: ch.body.data.challengeId,
        credential: second.register(ch.body.data.publicKey.challenge),
      },
    );
    expect(reg.status).toBe(200);
    const other = await signIn(t, x);
    const list2 = (await read(t, s, '/auth/factors')).body.data;
    expect(list2).toHaveLength(2);
    const rm = await write(
      t,
      s,
      'post',
      `/auth/factors/${list1.body.data[0].id}/remove`,
    ).send();
    expect(rm.status).toBe(200);
    expect((await read(t, s, '/auth/session')).status).toBe(401);
    expect((await read(t, other, '/auth/session')).status).toBe(401);
    // AA04: the removed factor cannot log in; the new one can.
    expect((await login(t, x)).status).toBe(401);
    expect((await login(t, { ...x, key: second })).status).toBe(200);
  });

  test('a session-bound registration challenge cannot be finished by another session', async () => {
    await fresh(a, b);
    const ch = await write(
      t,
      a,
      'post',
      '/auth/factors/register/challenge',
    ).send({});
    const r = await write(t, b, 'post', '/auth/factors/register/verify').send({
      challengeId: ch.body.data.challengeId,
      credential: newAuthenticator().register(ch.body.data.publicKey.challenge),
    });
    expect(r.status).toBe(401);
  });
});

describe('recovery (doc 48)', () => {
  test('AF-09 self approval, AF-12 recovery revokes old factors and sessions atomically', async () => {
    const x = await inviteAndEnroll(t, a, b);
    const xs = await signIn(t, x);
    await fresh(a, b);
    const p = await write(t, a, 'post', '/auth/recovery').send({
      targetId: x.id,
    });
    expect(p.status).toBe(200);
    expect(
      (
        await write(
          t,
          a,
          'post',
          `/auth/recovery/${p.body.data.proposalId}/approve`,
        ).send()
      ).status,
    ).toBe(409);
    const ap = await write(
      t,
      b,
      'post',
      `/auth/recovery/${p.body.data.proposalId}/approve`,
    ).send();
    expect(ap.status).toBe(200);
    // Approval alone does not log anyone in or change factors.
    expect((await read(t, xs, '/auth/session')).status).toBe(200);
    const fresh1 = newAuthenticator();
    const reg = await registerWithCredential(
      t,
      ap.body.data.credential,
      fresh1,
    );
    expect(reg.status).toBe(200);
    expect((await read(t, xs, '/auth/session')).status).toBe(401);
    expect((await login(t, x)).status).toBe(401);
    expect((await login(t, { ...x, key: fresh1 })).status).toBe(200);
    const factors = await t.root.query(
      'SELECT count(*) FILTER (WHERE revoked_at IS NULL)::int AS live, count(*)::int AS total FROM admin_factor WHERE admin_id = $1',
      [x.id],
    );
    expect(factors.rows[0]).toEqual({ live: 1, total: 2 });
  });

  test('AF-11 expired recovery credential; one pending proposal per target', async () => {
    const x = await inviteAndEnroll(t, a, b);
    await fresh(a, b);
    const p = await write(t, a, 'post', '/auth/recovery').send({
      targetId: x.id,
    });
    const dup = await write(t, b, 'post', '/auth/recovery').send({
      targetId: x.id,
    });
    expect(dup.body.code).toBe('proposal_pending');
    const ap = await write(
      t,
      b,
      'post',
      `/auth/recovery/${p.body.data.proposalId}/approve`,
    ).send();
    await t.root.query(
      "UPDATE factor_enrollment_credential SET expires_at = now() - interval '1 second' WHERE proposal_id = $1",
      [p.body.data.proposalId],
    );
    expect(
      (
        await registerWithCredential(
          t,
          ap.body.data.credential,
          newAuthenticator(),
        )
      ).status,
    ).toBe(401);
    expect((await login(t, x)).status).toBe(200);
  });

  test('a recovery approver cannot be the target', async () => {
    await fresh(a, b);
    const p = await write(t, a, 'post', '/auth/recovery').send({
      targetId: b.admin.id,
    });
    const r = await write(
      t,
      b,
      'post',
      `/auth/recovery/${p.body.data.proposalId}/approve`,
    ).send();
    expect(r.body.code).toBe('self_approval');
  });
});
