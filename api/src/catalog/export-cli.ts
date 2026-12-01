import { writeFileSync } from 'node:fs';
import { Pool } from 'pg';
import { latestRelease } from './catalog';

/**
 * Writes the latest signed release as `{body, signature, keyId}` JSON for the
 * distribution pipeline: DATABASE_URL_ADMIN=... npm run export-catalog -- out.json
 * The file is public by design: it holds approved content metadata only.
 */
async function main() {
  const url = process.env.DATABASE_URL_ADMIN;
  const out = process.argv[2];
  if (!url || !out)
    throw new Error('usage: DATABASE_URL_ADMIN=... export-catalog <file>');
  const pool = new Pool({ connectionString: url, max: 1 });
  try {
    const r = await latestRelease(pool);
    if (!r) throw new Error('no catalog release yet');
    writeFileSync(out, `${JSON.stringify(r)}\n`, { mode: 0o644 });
    process.stdout.write(`wrote release to ${out}\n`);
  } finally {
    await pool.end();
  }
}

main().catch((e: Error) => {
  process.stderr.write(`${e.message}\n`);
  process.exit(1);
});
