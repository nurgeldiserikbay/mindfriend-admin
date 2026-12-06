import { randomUUID } from 'node:crypto';
import {
  createTestApp,
  idem,
  P,
  RoleName,
  Session,
  staff,
  stepUp,
  TestApp,
  twoSecurityAdmins,
} from './support/harness';

let t: TestApp;
const sessions = new Map<RoleName, Session>();
const ROLES: RoleName[] = [
  'editor',
  'reviewer',
  'publisher',
  'security_admin',
  'auditor',
  'support',
];

beforeAll(async () => {
  t = await createTestApp();
  const { a, b } = await twoSecurityAdmins(t);
  for (const r of ROLES) {
    sessions.set(
      r,
      await staff(t, a, b, [r], r === 'reviewer' ? [{ kind: 'clinical' }] : []),
    );
  }
});
afterAll(() => t.close());

const id = randomUUID();
const exact = { revision: 1, hash: '0'.repeat(64), reason: 'x' };

/** PERM01: every role against every action; allowed roles from doc 31. */
const MATRIX: {
  name: string;
  method: 'get' | 'post' | 'put' | 'patch' | 'delete';
  path: string;
  body?: unknown;
  allowed: RoleName[];
}[] = [
  {
    name: 'list drafts',
    method: 'get',
    path: '/drafts',
    allowed: ['editor', 'reviewer', 'publisher', 'auditor'],
  },
  {
    name: 'read draft',
    method: 'get',
    path: `/drafts/${id}`,
    allowed: ['editor', 'reviewer', 'publisher', 'auditor'],
  },
  {
    name: 'create draft',
    method: 'post',
    path: '/drafts',
    body: { programId: 'P01', locale: 'en', title: 't', cards: [] },
    allowed: ['editor'],
  },
  {
    name: 'edit draft',
    method: 'patch',
    path: `/drafts/${id}`,
    body: { programId: 'P01', locale: 'en', title: 't', cards: [] },
    allowed: ['editor'],
  },
  {
    name: 'submit',
    method: 'post',
    path: `/drafts/${id}/submit`,
    body: exact,
    allowed: ['editor'],
  },
  {
    name: 'review',
    method: 'post',
    path: `/drafts/${id}/reviews`,
    body: { ...exact, kind: 'clinical', decision: 'approve' },
    allowed: ['reviewer'],
  },
  {
    name: 'publish',
    method: 'post',
    path: `/drafts/${id}/publish`,
    body: exact,
    allowed: ['publisher'],
  },
  {
    name: 'revoke',
    method: 'post',
    path: `/drafts/${id}/revoke`,
    body: exact,
    allowed: ['publisher', 'security_admin'],
  },
  {
    name: 'retire',
    method: 'post',
    path: `/drafts/${id}/retire`,
    body: exact,
    allowed: ['publisher', 'security_admin'],
  },
  {
    name: 'propose role',
    method: 'post',
    path: `/admins/${id}/role-proposals`,
    body: { role: 'editor', action: 'grant', reason: 'x' },
    allowed: ['security_admin'],
  },
  {
    name: 'approve role',
    method: 'post',
    path: `/role-proposals/${id}/approve`,
    allowed: ['security_admin'],
  },
  {
    name: 'list admins',
    method: 'get',
    path: '/admins',
    allowed: ['security_admin'],
  },
  {
    name: 'list pending approvals',
    method: 'get',
    path: '/approvals',
    allowed: ['security_admin'],
  },
  {
    name: 'create admin',
    method: 'post',
    path: '/admins',
    body: { email: `${id}@example.test` },
    allowed: ['security_admin'],
  },
  {
    name: 'suspend admin',
    method: 'post',
    path: `/admins/${id}/suspend`,
    allowed: ['security_admin'],
  },
  {
    name: 'qualifications',
    method: 'post',
    path: `/admins/${id}/qualifications`,
    body: { kind: 'clinical', action: 'grant' },
    allowed: ['security_admin'],
  },
  {
    name: 'invitation',
    method: 'post',
    path: '/auth/invitations',
    body: { targetId: id },
    allowed: ['security_admin'],
  },
  {
    name: 'recovery',
    method: 'post',
    path: '/auth/recovery',
    body: { targetId: id },
    allowed: ['security_admin'],
  },
  {
    name: 'audit',
    method: 'get',
    path: '/audit',
    allowed: ['auditor', 'security_admin'],
  },
  { name: 'tickets', method: 'get', path: '/tickets', allowed: ['support'] },
  {
    name: 'reply',
    method: 'post',
    path: `/tickets/${id}/replies`,
    body: { message: 'x' },
    allowed: ['support'],
  },
  { name: 'health', method: 'get', path: '/health', allowed: ROLES },
  {
    name: 'catalog release',
    method: 'get',
    path: '/catalog/releases/latest',
    allowed: ['publisher', 'security_admin', 'auditor'],
  },
  {
    name: 'content keys',
    method: 'get',
    path: '/catalog/keys',
    allowed: ['publisher', 'security_admin', 'auditor'],
  },
  {
    name: 'pending release',
    method: 'get',
    path: '/catalog/releases/pending',
    allowed: ['publisher', 'security_admin', 'auditor'],
  },
  {
    name: 'upload release signature',
    method: 'post',
    path: '/catalog/releases/9/signature',
    body: { signature: 'A'.repeat(86) },
    allowed: ['publisher', 'security_admin'],
  },
  {
    name: 'read safety directory',
    method: 'get',
    path: '/safety/directory',
    allowed: ['editor', 'reviewer', 'publisher', 'auditor'],
  },
  {
    name: 'save safety directory',
    method: 'put',
    path: '/safety/directory',
    body: { baseRevision: 99, entries: [] },
    allowed: ['editor'],
  },
  {
    name: 'submit safety directory',
    method: 'post',
    path: '/safety/directory/9/submit',
    body: { hash: '0'.repeat(64) },
    allowed: ['editor'],
  },
  {
    name: 'review safety directory',
    method: 'post',
    path: '/safety/directory/9/reviews',
    body: {
      hash: '0'.repeat(64),
      kind: 'clinical',
      decision: 'approve',
      reason: 'x',
    },
    allowed: ['reviewer'],
  },
  {
    name: 'publish safety directory',
    method: 'post',
    path: '/safety/directory/9/publish',
    body: { hash: '0'.repeat(64), reason: 'x' },
    allowed: ['publisher'],
  },
  {
    name: 'reissue release',
    method: 'post',
    path: '/catalog/releases',
    body: { reason: 'x' },
    allowed: ['security_admin'],
  },
];

describe('PERM01 role/action matrix', () => {
  beforeAll(async () => {
    for (const s of sessions.values()) await stepUp(t, s);
  });

  for (const row of MATRIX) {
    for (const role of ROLES) {
      const allowed = row.allowed.includes(role);
      test(`${row.name} as ${role} is ${allowed ? 'allowed' : 'denied'}`, async () => {
        const s = sessions.get(role)!;
        let r = t.http()[row.method](`${P}${row.path}`).set('Cookie', s.cookie);
        if (row.method !== 'get') {
          r = r
            .set('Origin', t.config.ADMIN_ORIGIN)
            .set('X-CSRF-Token', s.csrf)
            .set('Idempotency-Key', idem())
            .set('If-Match', '0'.repeat(64));
        }
        const res = await r.send(row.body as object);
        if (allowed) {
          // Past authorization: missing resources and stale input are fine.
          expect(res.status).not.toBe(403);
          expect(res.status).not.toBe(401);
        } else {
          expect(res.status).toBe(403);
          expect(res.body.code).toBe('forbidden');
        }
      });
    }
  }
});

describe('endpoints that must not exist (ADM08, ADM09, ADM14)', () => {
  test.each([
    ['get', '/users/x/journal'],
    ['get', '/users/x/progress'],
    ['post', '/users/x/restrictions'],
    ['post', '/restrictions/block'],
    ['get', '/export'],
    ['post', '/users/x/impersonate'],
  ])('%s %s is 404', async (method, path) => {
    const s = sessions.get('security_admin')!;
    const r = await (
      method === 'get'
        ? t.http().get(`${P}${path}`)
        : t.http().post(`${P}${path}`)
    )
      .set('Cookie', s.cookie)
      .set('Origin', t.config.ADMIN_ORIGIN)
      .set('X-CSRF-Token', s.csrf);
    expect(r.status).toBe(404);
  });
});

describe('ADM13 auditor is read-only; support sees only assigned tickets (PERM07)', () => {
  test('auditor reads sanitized audit', async () => {
    const r = await t
      .http()
      .get(`${P}/audit`)
      .set('Cookie', sessions.get('auditor')!.cookie);
    expect(r.status).toBe(200);
    for (const row of r.body.data) {
      expect(Object.keys(row).sort()).toEqual([
        'action',
        'actorId',
        'id',
        'outcome',
        'recordedAt',
      ]);
    }
  });

  test('support: own tickets only', async () => {
    const s = sessions.get('support')!;
    const mine = randomUUID();
    const other = randomUUID();
    await t.root.query(
      `INSERT INTO support_ticket(id, status, subject, assigned_to) VALUES
        ($1, 'open', 'Не приходит код', $3), ($2, 'open', 'Другой тикет', NULL)`,
      [mine, other, s.admin.id],
    );
    const list = await t.http().get(`${P}/tickets`).set('Cookie', s.cookie);
    expect(list.body.data).toEqual([
      { id: mine, status: 'open', subject: 'Не приходит код' },
    ]);
    const send = (tid: string) =>
      t
        .http()
        .post(`${P}/tickets/${tid}/replies`)
        .set('Cookie', s.cookie)
        .set('Origin', t.config.ADMIN_ORIGIN)
        .set('X-CSRF-Token', s.csrf)
        .set('Idempotency-Key', idem())
        .send({ message: 'Проверьте папку «Спам».' });
    expect((await send(mine)).status).toBe(200);
    expect((await send(other)).status).toBe(404);
  });
});
