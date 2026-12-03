import { randomUUID } from 'node:crypto';
import {
  createAdmin,
  createTestApp,
  idem,
  inviteAndEnroll,
  read,
  Session,
  signIn,
  staff,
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

const propose = (s: Session, target: string, role: string, action = 'grant') =>
  write(t, s, 'post', `/admins/${target}/role-proposals`)
    .set('Idempotency-Key', idem())
    .send({ role, action, reason: 'test' });
const approve = (s: Session, id: string) =>
  write(t, s, 'post', `/role-proposals/${id}/approve`)
    .set('Idempotency-Key', idem())
    .send();

async function fresh(...ss: Session[]) {
  for (const s of ss) expect((await stepUp(t, s)).status).toBe(200);
}

describe('role proposals (doc 31)', () => {
  test('grant needs a second approver and revokes the target sessions', async () => {
    await fresh(a, b);
    const x = await inviteAndEnroll(t, a, b);
    const xs = await signIn(t, x);
    const p = await propose(a, x.id, 'editor');
    expect(p.body.data.status).toBe('pending');
    expect((await approve(a, p.body.data.id)).body.code).toBe('self_approval');
    const ok = await approve(b, p.body.data.id);
    expect(ok.body.data.status).toBe('approved');
    expect((await read(t, xs, '/auth/session')).status).toBe(401);
    const again = await signIn(t, x);
    expect((await read(t, again, '/auth/session')).body.data.roles).toEqual([
      'editor',
    ]);
    expect((await approve(b, p.body.data.id)).body.code).toBe(
      'proposal_closed',
    );
  });

  test('AA10/PERM06 no self escalation, even with two roles; target cannot approve', async () => {
    await fresh(a, b);
    const self = await propose(a, a.admin.id, 'publisher');
    expect(self.status).toBe(403);
    expect(self.body.code).toBe('self_escalation');
    const c = await staff(t, a, b, ['security_admin']);
    await fresh(a, c);
    const p = await propose(a, c.admin.id, 'publisher');
    await fresh(c);
    expect((await approve(c, p.body.data.id)).body.code).toBe('self_approval');
    expect((await approve(b, p.body.data.id)).body.data.status).toBe(
      'approved',
    );
  });

  test('ADM05 non-security roles cannot propose or approve', async () => {
    const e = await staff(t, a, b, ['editor', 'publisher', 'auditor']);
    await fresh(e);
    expect((await propose(e, randomUUID(), 'editor')).status).toBe(403);
    expect((await approve(e, randomUUID())).status).toBe(403);
  });

  test('AA14 at least two usable security admins always remain', async () => {
    const t2 = await createTestApp();
    try {
      const { a: x, b: y } = await twoSecurityAdmins(t2);
      await stepUp(t2, x);
      const refused = await write(
        t2,
        x,
        'post',
        `/admins/${y.admin.id}/suspend`,
      ).send();
      expect(refused.status).toBe(409);
      expect(refused.body.code).toBe('last_admin');
      const z = await staff(t2, x, y, ['security_admin']);
      // Three: revoking one role leaves two, allowed.
      await stepUp(t2, x);
      await stepUp(t2, y);
      const p = await write(
        t2,
        x,
        'post',
        `/admins/${z.admin.id}/role-proposals`,
      )
        .set('Idempotency-Key', idem())
        .send({ role: 'security_admin', action: 'revoke', reason: 'test' });
      const ok = await write(
        t2,
        y,
        'post',
        `/role-proposals/${p.body.data.id}/approve`,
      )
        .set('Idempotency-Key', idem())
        .send();
      expect(ok.body.data.status).toBe('approved');
      // Back to two: suspension is refused again.
      expect(
        (await write(t2, x, 'post', `/admins/${y.admin.id}/suspend`).send())
          .body.code,
      ).toBe('last_admin');
      const audit = await t2.root.query(
        "SELECT count(*)::int AS n FROM admin_audit WHERE action = 'admin.suspend' AND reason = 'last_admin'",
      );
      expect(audit.rows[0].n).toBe(2);
    } finally {
      await t2.close();
    }
  });

  test('suspension revokes sessions immediately', async () => {
    const x = await staff(t, a, b, ['editor']);
    await fresh(a);
    const r = await write(t, a, 'post', `/admins/${x.admin.id}/suspend`).send();
    expect(r.status).toBe(200);
    expect((await read(t, x, '/auth/session')).status).toBe(401);
    expect(
      (await write(t, a, 'post', `/admins/${a.admin.id}/suspend`).send()).body
        .code,
    ).toBe('self_target');
  });

  test('qualifications: security admin grants, never to self', async () => {
    await fresh(a);
    const x = await createAdmin(t, a);
    const ok = await write(t, a, 'post', `/admins/${x.id}/qualifications`).send(
      { kind: 'locale', locale: 'kk', action: 'grant' },
    );
    expect(ok.status).toBe(200);
    expect(
      (
        await write(t, a, 'post', `/admins/${x.id}/qualifications`).send({
          kind: 'locale',
          action: 'grant',
        })
      ).status,
    ).toBe(422);
    expect(
      (
        await write(t, a, 'post', `/admins/${a.admin.id}/qualifications`).send({
          kind: 'clinical',
          action: 'grant',
        })
      ).body.code,
    ).toBe('self_escalation');
    const q = await t.root.query(
      'SELECT kind, locale FROM reviewer_qualification WHERE admin_id = $1',
      [x.id],
    );
    expect(q.rows).toEqual([{ kind: 'locale', locale: 'kk' }]);
  });

  test('admin list for security admins only', async () => {
    const list = await read(t, a, '/admins');
    expect(list.status).toBe(200);
    expect(list.body.data[0]).toEqual({
      id: expect.any(String),
      email: expect.any(String),
      roles: expect.any(Array),
      activeFactors: expect.any(Number),
      suspended: expect.any(Boolean),
    });
  });

  test('C62 pending approvals: only what the caller may approve, no secrets', async () => {
    await fresh(a, b);
    const c = await staff(t, a, b, ['security_admin']);
    await fresh(a, b, c);
    const x = await createAdmin(t, a);
    const inv = await write(t, a, 'post', '/auth/invitations').send({
      targetId: x.id,
    });
    const role = await propose(a, c.admin.id, 'editor');
    const ids = (s: Session) =>
      read(t, s, '/approvals').then(
        (r) => r.body.data.map((p: { id: string }) => p.id) as string[],
      );
    // a proposed both: a sees neither; c is the role target, so sees only the invitation.
    const forA = await ids(a);
    expect(forA).not.toContain(inv.body.data.proposalId);
    expect(forA).not.toContain(role.body.data.id);
    const forC = await ids(c);
    expect(forC).toContain(inv.body.data.proposalId);
    expect(forC).not.toContain(role.body.data.id);
    const list = await read(t, b, '/approvals');
    const r = list.body.data.find(
      (p: { id: string }) => p.id === role.body.data.id,
    );
    expect(r).toEqual({
      id: role.body.data.id,
      kind: 'role',
      target: { id: c.admin.id, email: expect.any(String) },
      proposerEmail: a.admin.email,
      role: 'editor',
      action: 'grant',
      reason: 'test',
      createdAt: expect.any(String),
      expiresAt: expect.any(String),
    });
    const i = list.body.data.find(
      (p: { id: string }) => p.id === inv.body.data.proposalId,
    );
    expect(Object.keys(i).sort()).toEqual([
      'createdAt',
      'expiresAt',
      'id',
      'kind',
      'proposerEmail',
      'target',
    ]);
    expect(i.kind).toBe('invitation');
    // Once approved it leaves the list.
    expect((await approve(b, role.body.data.id)).body.data.status).toBe(
      'approved',
    );
    expect(await ids(b)).not.toContain(role.body.data.id);
  });
});
