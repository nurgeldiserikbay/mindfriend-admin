import { createHash } from 'node:crypto';
import type { Request } from 'express';
import { Database, Db } from '../db/database';
import { canonicalJson } from './canonical';
import { Digester } from './digest';
import { ApiError, Errors } from './errors';

/**
 * Exact retry for authenticated writes: the key is scoped to the admin, the
 * stored result is returned for the same request, and a different request
 * with the same key is refused. Errors are not stored.
 */
export async function idempotent<T>(
  db: Database,
  digester: Digester,
  adminId: string,
  req: Request,
  scope: string,
  body: unknown,
  fn: (c: Db) => Promise<T>,
): Promise<T> {
  const key = req.headers['idempotency-key'];
  if (typeof key !== 'string' || key.length < 1 || key.length > 128) {
    throw Errors.missingIdempotencyKey();
  }
  const keyDigest = digester.digest('idempotency', `${scope}\0${key}`);
  const requestDigest = createHash('sha256')
    .update(canonicalJson({ scope, body: body ?? null }))
    .digest();
  return db.tx(async (c) => {
    await c.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [
      `${adminId}:${keyDigest.toString('hex')}`,
    ]);
    const prior = (
      await c.query<{ request_digest: Buffer; response: T }>(
        `SELECT request_digest, response FROM admin_idempotency
          WHERE admin_id = $1 AND key_digest = $2`,
        [adminId, keyDigest],
      )
    ).rows[0];
    if (prior) {
      if (!prior.request_digest.equals(requestDigest)) {
        throw new ApiError(
          422,
          'idempotency_key_reused',
          'Idempotency-Key was used with a different request',
        );
      }
      return prior.response;
    }
    const result = await fn(c);
    await c.query(
      `INSERT INTO admin_idempotency(admin_id, key_digest, request_digest, status, response)
       VALUES ($1, $2, $3, 200, $4)`,
      [adminId, keyDigest, requestDigest, JSON.stringify(result)],
    );
    return result;
  });
}
