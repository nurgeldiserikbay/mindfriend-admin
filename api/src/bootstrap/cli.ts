import { Pool } from 'pg';
import { Digester } from '../common/digest';
import { email as emailSchema } from '../common/validation';
import { issueBootstrapCredential } from './bootstrap';

/**
 * Usage: DATABASE_URL_ADMIN=... ADMIN_DIGEST_KEY=... npm run bootstrap -- <email>
 * Run by the operators of the documented offline ceremony; the printed
 * credential goes to the named person out of band and is never logged.
 */
async function main() {
  const url = process.env.DATABASE_URL_ADMIN;
  const key = process.env.ADMIN_DIGEST_KEY;
  if (!url || !key)
    throw new Error('DATABASE_URL_ADMIN and ADMIN_DIGEST_KEY are required');
  const email = emailSchema.parse(process.argv[2] ?? '');
  const pool = new Pool({ connectionString: url, max: 1 });
  try {
    const r = await issueBootstrapCredential(
      pool,
      new Digester(key),
      email,
      Number(process.env.ADMIN_ENROLLMENT_MS ?? 24 * 3600_000),
    );
    process.stdout.write(
      `admin ${r.adminId}\nenrollment credential (single use, expires ${r.expiresAt.toISOString()}):\n${r.credential}\n`,
    );
  } finally {
    await pool.end();
  }
}

main().catch((e: Error) => {
  process.stderr.write(`${e.message}\n`);
  process.exit(1);
});
