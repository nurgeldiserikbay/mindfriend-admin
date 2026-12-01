import { randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { audit } from '../audit/audit';
import { Digester, randomToken } from '../common/digest';

export class BootstrapClosedError extends Error {
  constructor() {
    super('bootstrap_closed');
  }
}

/**
 * Offline bootstrap ceremony (docs 37, 48): issues a one-time enrollment
 * credential for an initial security admin without a second approver. It is
 * refused for good once two security admins hold usable factors (AF-14).
 * Never exposed over HTTP.
 */
export async function issueBootstrapCredential(
  pool: Pool,
  digester: Digester,
  email: string,
  ttlMs: number,
): Promise<{ adminId: string; credential: string; expiresAt: Date }> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const state = await client.query<{ disabled_at: Date | null }>(
      'SELECT disabled_at FROM bootstrap_state FOR UPDATE',
    );
    if (state.rows[0]?.disabled_at) throw new BootstrapClosedError();
    const enrolled = await client.query<{ n: number }>(
      `SELECT count(DISTINCT r.admin_id)::int AS n FROM admin_role r
         JOIN admin_factor f ON f.admin_id = r.admin_id AND f.revoked_at IS NULL
        WHERE r.role = 'security_admin'`,
    );
    if ((enrolled.rows[0]?.n ?? 0) >= 2) {
      await client.query('UPDATE bootstrap_state SET disabled_at = now()');
      await client.query('COMMIT');
      throw new BootstrapClosedError();
    }
    const existing = await client.query<{ id: string }>(
      'SELECT id FROM admin_identity WHERE email = $1',
      [email],
    );
    const adminId = existing.rows[0]?.id ?? randomUUID();
    if (!existing.rows[0]) {
      await client.query(
        'INSERT INTO admin_identity(id, email) VALUES ($1, $2)',
        [adminId, email],
      );
    }
    await client.query(
      `INSERT INTO admin_role(admin_id, role) VALUES ($1, 'security_admin')
       ON CONFLICT DO NOTHING`,
      [adminId],
    );
    await client.query(
      `UPDATE factor_enrollment_proposal SET status = 'expired', decided_at = now()
        WHERE target_id = $1 AND purpose = 'bootstrap' AND status IN ('pending', 'approved')`,
      [adminId],
    );
    const proposalId = randomUUID();
    await client.query(
      `INSERT INTO factor_enrollment_proposal(id, target_id, purpose, status, expires_at, decided_at)
       VALUES ($1, $2, 'bootstrap', 'approved', now() + $3 * interval '1 millisecond', now())`,
      [proposalId, adminId, ttlMs],
    );
    const credential = randomToken(32);
    const r = await client.query<{ expires_at: Date }>(
      `INSERT INTO factor_enrollment_credential(id, proposal_id, digest, expires_at)
       VALUES ($1, $2, $3, now() + $4 * interval '1 millisecond') RETURNING expires_at`,
      [
        randomUUID(),
        proposalId,
        digester.digest('enrollment', credential),
        ttlMs,
      ],
    );
    await audit(client, {
      actor: null,
      action: 'bootstrap.issue',
      target: adminId,
      outcome: 'success',
    });
    await client.query('COMMIT');
    return { adminId, credential, expiresAt: r.rows[0]!.expires_at };
  } catch (e) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw e;
  } finally {
    client.release();
  }
}
