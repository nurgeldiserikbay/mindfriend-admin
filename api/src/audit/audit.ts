import { randomUUID } from 'node:crypto';
import type { Db } from '../db/database';

export type Outcome = 'success' | 'denied' | 'failed';

/** Sanitized audit: actor, action, target, outcome, reason code (ADM07). */
export async function audit(
  db: Db,
  e: {
    actor: string | null;
    action: string;
    target?: string | null;
    outcome: Outcome;
    reason?: string;
  },
): Promise<void> {
  await db.query(
    `INSERT INTO admin_audit(id, actor_id, action, target_id, outcome, reason)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [
      randomUUID(),
      e.actor,
      e.action,
      e.target ?? null,
      e.outcome,
      e.reason ?? null,
    ],
  );
}
