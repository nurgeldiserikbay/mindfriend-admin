import 'reflect-metadata';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { Test } from '@nestjs/testing';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { Client, Pool } from 'pg';
import request from 'supertest';
import { AppModule } from '../../src/app.module';
import { issueBootstrapCredential } from '../../src/bootstrap/bootstrap';
import { Digester } from '../../src/common/digest';
import { Config, loadConfig } from '../../src/config';
import { Database } from '../../src/db/database';
import { migrate } from '../../src/db/migrate';
import { configure } from '../../src/main';
import { SoftAuthenticator } from './authenticator';

export const ADMIN_URL =
  process.env.PG_ADMIN_URL ?? 'postgres://postgres@localhost:5432/postgres';
const PW = 'test-only';
export const ORIGIN = 'https://admin.mindfriend.test';
export const RP_ID = 'admin.mindfriend.test';

function url(user: string, db: string): string {
  const u = new URL(ADMIN_URL);
  u.username = user;
  u.password = PW;
  u.pathname = `/${db}`;
  return u.toString();
}

/** Test-only Ed25519 content key, generated per process. */
const contentKey = generateKeyPairSync('ed25519');
export const CONTENT_KEY_ID = 'test-1';
export const CONTENT_PRIVATE_KEY = contentKey.privateKey
  .export({ format: 'der', type: 'pkcs8' })
  .toString('base64');
export const CONTENT_PUBLIC_KEYS: Record<string, string> = {
  [CONTENT_KEY_ID]: contentKey.publicKey
    .export({ format: 'der', type: 'spki' })
    .toString('base64'),
};

export interface TestApp {
  root: Client;
  apiUrl: string;
  database: Database;
  config: Config;
  app: NestExpressApplication;
  http: () => ReturnType<typeof request>;
  close(): Promise<void>;
}

export async function createTestApp(
  env: Record<string, string> = {},
): Promise<TestApp> {
  execFileSync(
    'psql',
    [
      ADMIN_URL,
      '-q',
      '-v',
      `migrator_pw=${PW}`,
      '-v',
      `api_pw=${PW}`,
      '-f',
      join(__dirname, '..', '..', 'db', 'roles.sql'),
    ],
    {
      stdio: ['ignore', 'ignore', 'inherit'],
      env: { ...process.env, PGOPTIONS: '-c client_min_messages=warning' },
    },
  );
  const name = `mfa_test_${randomBytes(6).toString('hex')}`;
  const c = new Client({ connectionString: ADMIN_URL });
  await c.connect();
  await c.query(`CREATE DATABASE ${name} OWNER mfa_migrator`);
  await c.end();
  await migrate(url('mfa_migrator', name));
  const rootUrl = new URL(ADMIN_URL);
  rootUrl.pathname = `/${name}`;
  const root = new Client({ connectionString: rootUrl.toString() });
  await root.connect();
  const apiUrl = url('mfa_api', name);
  const detached = env.CONTENT_SIGNING_MODE === 'detached';
  const config = loadConfig({
    NODE_ENV: 'test',
    DATABASE_URL_ADMIN: apiUrl,
    ADMIN_DIGEST_KEY: randomBytes(32).toString('base64'),
    ADMIN_RP_ID: RP_ID,
    ADMIN_ORIGIN: ORIGIN,
    ADMIN_IP_CHALLENGES_PER_10MIN: '10000',
    ADMIN_IP_VERIFIES_PER_10MIN: '10000',
    ...(detached
      ? {}
      : {
          CONTENT_SIGNING_KEY: CONTENT_PRIVATE_KEY,
          CONTENT_SIGNING_KEY_ID: CONTENT_KEY_ID,
        }),
    ...env,
  });
  const database = Database.connect(apiUrl);
  const moduleRef = await Test.createTestingModule({
    imports: [AppModule.create({ config, database })],
  }).compile();
  const app = moduleRef.createNestApplication<NestExpressApplication>({
    logger: false,
    bodyParser: false,
  });
  configure(app);
  await app.init();
  return {
    root,
    apiUrl,
    database,
    config,
    app,
    http: () => request(app.getHttpServer()),
    async close() {
      await app.close();
      await database.close();
      await root.end();
      const d = new Client({ connectionString: ADMIN_URL });
      await d.connect();
      await d.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
      await d.end();
    },
  };
}

export const P = '/admin/v1';

export interface Admin {
  id: string;
  email: string;
  key: SoftAuthenticator;
}

export interface Session {
  admin: Admin;
  cookie: string;
  csrf: string;
  id: string;
}

export const newAuthenticator = () =>
  new SoftAuthenticator({ origin: ORIGIN, rpId: RP_ID });

export async function bootstrapCredential(t: TestApp, email: string) {
  const pool = new Pool({ connectionString: t.apiUrl, max: 1 });
  try {
    return await issueBootstrapCredential(
      pool,
      new Digester(t.config.ADMIN_DIGEST_KEY),
      email,
      t.config.ADMIN_ENROLLMENT_MS,
    );
  } finally {
    await pool.end();
  }
}

export async function registerWithCredential(
  t: TestApp,
  credential: string,
  key: SoftAuthenticator,
  opt: { uv?: boolean; origin?: string } = {},
) {
  const ch = await t
    .http()
    .post(`${P}/auth/factors/register/challenge`)
    .set('Origin', ORIGIN)
    .send({ credential });
  if (ch.status !== 200) return ch;
  return t
    .http()
    .post(`${P}/auth/factors/register/verify`)
    .set('Origin', ORIGIN)
    .send({
      challengeId: ch.body.data.challengeId,
      enrollmentCredential: credential,
      credential: key.register(ch.body.data.publicKey.challenge, opt),
    });
}

export async function bootstrapAdmin(
  t: TestApp,
  email = `${randomUUID()}@example.test`,
): Promise<Admin> {
  const b = await bootstrapCredential(t, email);
  const key = newAuthenticator();
  const r = await registerWithCredential(t, b.credential, key);
  if (r.status !== 200) throw new Error(`bootstrap enroll failed ${r.status}`);
  return { id: b.adminId, email, key };
}

export async function login(
  t: TestApp,
  admin: Admin,
  opt: { uv?: boolean; origin?: string; key?: SoftAuthenticator } = {},
) {
  const ch = await t
    .http()
    .post(`${P}/auth/challenge`)
    .set('Origin', ORIGIN)
    .send({ email: admin.email });
  return t
    .http()
    .post(`${P}/auth/verify`)
    .set('Origin', ORIGIN)
    .send(
      (opt.key ?? admin.key).assert(
        ch.body.data.challengeId,
        ch.body.data.challenge,
        opt,
      ),
    );
}

export async function signIn(t: TestApp, admin: Admin): Promise<Session> {
  const r = await login(t, admin);
  if (r.status !== 200)
    throw new Error(`login failed ${r.status} ${JSON.stringify(r.body)}`);
  const setCookie = r.headers['set-cookie'] as unknown as string[];
  const cookie = setCookie[0]!.split(';')[0]!;
  return { admin, cookie, csrf: r.body.data.csrfToken, id: r.body.data.id };
}

/** Authenticated write with Origin and CSRF (AA08). */
export function write(
  t: TestApp,
  s: Session,
  method: 'post' | 'delete',
  path: string,
) {
  const http = t.http();
  const r =
    method === 'post' ? http.post(`${P}${path}`) : http.delete(`${P}${path}`);
  return r
    .set('Cookie', s.cookie)
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', s.csrf);
}

export function read(t: TestApp, s: Session, path: string) {
  return t.http().get(`${P}${path}`).set('Cookie', s.cookie);
}

export async function stepUp(t: TestApp, s: Session, key = s.admin.key) {
  const ch = await write(t, s, 'post', '/auth/step-up/challenge').send();
  const r = await write(t, s, 'post', '/auth/step-up/verify').send(
    key.assert(ch.body.data.challengeId, ch.body.data.challenge),
  );
  if (r.status === 200) s.csrf = r.body.data.csrfToken;
  return r;
}

/** Two bootstrapped security admins, both signed in with fresh step-up. */
export async function twoSecurityAdmins(t: TestApp) {
  const a = await signIn(t, await bootstrapAdmin(t));
  const b = await signIn(t, await bootstrapAdmin(t));
  return { a, b };
}

export async function createAdmin(
  t: TestApp,
  by: Session,
  email = `${randomUUID()}@example.test`,
) {
  const r = await write(t, by, 'post', '/admins').send({ email });
  if (r.status !== 201) throw new Error(`create admin ${r.status}`);
  return { id: r.body.data.id as string, email };
}

/** Invitation proposed by [a], approved by [b], enrolled with a new key. */
export async function inviteAndEnroll(
  t: TestApp,
  a: Session,
  b: Session,
): Promise<Admin> {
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
  const key = newAuthenticator();
  const r = await registerWithCredential(t, ap.body.data.credential, key);
  if (r.status !== 200) throw new Error(`enroll ${r.status}`);
  return { ...target, key };
}

export type RoleName =
  | 'editor'
  | 'reviewer'
  | 'publisher'
  | 'security_admin'
  | 'auditor'
  | 'support';

/**
 * Fixture shortcut: an enrolled, signed-in admin with the given roles and
 * qualifications inserted directly (role proposals are tested via the API).
 */
export async function staff(
  t: TestApp,
  a: Session,
  b: Session,
  roles: RoleName[],
  quals: { kind: 'clinical' | 'license' | 'locale'; locale?: string }[] = [],
): Promise<Session> {
  await stepUp(t, a);
  await stepUp(t, b);
  const admin = await inviteAndEnroll(t, a, b);
  for (const r of roles) {
    await t.root.query(
      'INSERT INTO admin_role(admin_id, role) VALUES ($1, $2)',
      [admin.id, r],
    );
  }
  for (const q of quals) {
    await t.root.query(
      'INSERT INTO reviewer_qualification(admin_id, kind, locale, granted_by) VALUES ($1, $2, $3, $4)',
      [admin.id, q.kind, q.locale ?? '*', a.admin.id],
    );
  }
  return signIn(t, admin);
}

export const idem = () => randomUUID();

/** C56: a synthetic card body (no real content or personal data). */
export const card = (id: string, number: number, over: object = {}) => ({
  id,
  number,
  stage: 'selection',
  methodId: 'M01',
  title: `Синтетическая карточка ${id}`,
  instruction: 'Тестовая инструкция без смысла.',
  completionArtifact: 'Одна запись',
  durationMin: 2,
  durationMax: 10,
  sourceIds: ['E01'],
  ...over,
});
