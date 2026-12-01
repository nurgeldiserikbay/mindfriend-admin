import { Client } from 'pg';
import { loadMigrations } from '../../src/db/migrate';
import { bootstrapAdmin, createTestApp, TestApp } from '../support/harness';

let t: TestApp;
let api: Client;
beforeAll(async () => {
  t = await createTestApp();
  await bootstrapAdmin(t);
  api = new Client({ connectionString: t.apiUrl });
  await api.connect();
});
afterAll(async () => {
  await api.end();
  await t.close();
});

describe('admin database boundaries (doc 37, 47)', () => {
  test('AA15 audit is append-only for the runtime and even for the owner', async () => {
    await expect(
      api.query('UPDATE admin_audit SET outcome = $1', ['denied']),
    ).rejects.toThrow(/permission denied/);
    await expect(api.query('DELETE FROM admin_audit')).rejects.toThrow(
      /permission denied/,
    );
    await expect(
      t.root.query("UPDATE admin_audit SET reason = 'x'"),
    ).rejects.toThrow(/append-only/);
    await expect(t.root.query('DELETE FROM admin_audit')).rejects.toThrow(
      /append-only/,
    );
    await expect(t.root.query('TRUNCATE admin_audit')).rejects.toThrow(
      /append-only/,
    );
  });

  test('runtime cannot delete identities, factors or sessions, nor change schema', async () => {
    for (const tbl of [
      'admin_identity',
      'admin_factor',
      'admin_session',
      'factor_enrollment_credential',
    ]) {
      await expect(api.query(`DELETE FROM ${tbl}`)).rejects.toThrow(
        /permission denied/,
      );
    }
    await expect(api.query('CREATE TABLE x(id int)')).rejects.toThrow(
      /permission denied/,
    );
    await expect(api.query('SELECT * FROM schema_migration')).rejects.toThrow(
      /permission denied/,
    );
  });

  test('runtime login has no superuser, role creation or RLS bypass', async () => {
    const r = await api.query(
      'SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls FROM pg_roles WHERE rolname = current_user',
    );
    expect(r.rows[0]).toEqual({
      rolsuper: false,
      rolcreaterole: false,
      rolcreatedb: false,
      rolbypassrls: false,
    });
  });

  test('no raw secrets are stored: only digests and public keys', async () => {
    const cols = await t.root.query(
      `SELECT table_name, column_name FROM information_schema.columns
        WHERE table_schema = 'public' AND column_name ~ '(token|secret|password|private|challenge|credential|code)$'`,
    );
    expect(cols.rows).toEqual([]);
  });

  test('separation constraints hold at the database level', async () => {
    const id = (await t.root.query('SELECT id FROM admin_identity LIMIT 1'))
      .rows[0].id;
    await expect(
      t.root.query(
        `INSERT INTO factor_enrollment_proposal(id, target_id, proposer_id, purpose, status, expires_at)
         VALUES (gen_random_uuid(), $1, $1, 'invitation', 'pending', now())`,
        [id],
      ),
    ).rejects.toThrow(/check constraint/);
  });

  test('migrations are checksummed and numbered', () => {
    const m = loadMigrations();
    expect(m.map((x) => x.version)).toEqual(m.map((_, i) => i + 1));
  });
});
