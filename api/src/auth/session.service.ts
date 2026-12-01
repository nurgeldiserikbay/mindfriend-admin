import { Inject, Injectable } from '@nestjs/common';
import type { Request, Response } from 'express';
import { randomUUID } from 'node:crypto';
import { audit } from '../audit/audit';
import { Errors } from '../common/errors';
import { Digester, randomToken } from '../common/digest';
import { Config } from '../config';
import { Database, Db } from '../db/database';
import { CONFIG, DATABASE } from '../tokens';

export const COOKIE = '__Host-admin_session';

export type Role =
  | 'editor'
  | 'reviewer'
  | 'publisher'
  | 'security_admin'
  | 'auditor'
  | 'support';

export interface AdminContext {
  sessionId: string;
  adminId: string;
  roles: Role[];
  stepUpFresh: boolean;
}

export interface Guard {
  /** Audit action name for denied attempts. */
  action: string;
  /** Unsafe method: Origin and X-CSRF-Token are required (AA08). */
  write?: boolean;
  /** Any one of these roles (doc 31); omitted means any signed-in admin. */
  roles?: Role[];
  /** Step-up within ADMIN_STEP_UP_MS (AA07, AF-06). */
  stepUp?: boolean;
}

export interface SessionView {
  id: string;
  csrfToken: string;
  idleExpiresAt: string;
  absoluteExpiresAt: string;
}

export function readCookie(req: Request, name: string): string | null {
  const raw = req.headers.cookie;
  if (!raw) return null;
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    if (part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

@Injectable()
export class SessionService {
  readonly digester: Digester;

  constructor(
    @Inject(DATABASE) private readonly db: Database,
    @Inject(CONFIG) private readonly config: Config,
  ) {
    this.digester = new Digester(config.ADMIN_DIGEST_KEY);
  }

  /** Browser writes must come from the admin origin (CSRF defence in depth). */
  checkOrigin(req: Request): void {
    const origin = req.headers.origin;
    if (origin !== this.config.ADMIN_ORIGIN) throw Errors.csrf();
  }

  async authenticate(req: Request, g: Guard): Promise<AdminContext> {
    const token = readCookie(req, COOKIE);
    if (!token || token.length > 128) throw Errors.unauthenticated();
    if (g.write) this.checkOrigin(req);
    const ctx = await this.db.tx(async (c) => {
      // Sliding idle window, capped by the absolute expiry (AA05, AA06).
      const r = await c.query<{
        id: string;
        admin_id: string;
        csrf_digest: Buffer;
        step_up_fresh: boolean;
        roles: Role[];
      }>(
        `UPDATE admin_session s
            SET idle_expires_at = LEAST(now() + $2 * interval '1 millisecond', s.absolute_expires_at)
           FROM admin_identity i
          WHERE s.token_digest = $1 AND s.revoked_at IS NULL
            AND s.idle_expires_at > now() AND s.absolute_expires_at > now()
            AND i.id = s.admin_id AND i.suspended_at IS NULL AND i.disabled_at IS NULL
        RETURNING s.id, s.admin_id, s.csrf_digest,
                  s.mfa_at > now() - $3 * interval '1 millisecond' AS step_up_fresh,
                  ARRAY(SELECT role FROM admin_role WHERE admin_id = s.admin_id ORDER BY role) AS roles`,
        [
          this.digester.digest('session', token),
          this.config.ADMIN_IDLE_MS,
          this.config.ADMIN_STEP_UP_MS,
        ],
      );
      return r.rows[0];
    });
    if (!ctx) throw Errors.unauthenticated();
    if (g.write) {
      const csrf = req.headers['x-csrf-token'];
      if (
        typeof csrf !== 'string' ||
        csrf.length > 128 ||
        !this.digester.equals('csrf', csrf, ctx.csrf_digest)
      ) {
        throw Errors.csrf();
      }
    }
    const result: AdminContext = {
      sessionId: ctx.id,
      adminId: ctx.admin_id,
      roles: ctx.roles,
      stepUpFresh: ctx.step_up_fresh,
    };
    if (g.roles && !g.roles.some((r) => result.roles.includes(r))) {
      await this.deny(result.adminId, g.action, 'role_missing');
      throw Errors.forbidden();
    }
    if (g.stepUp && !result.stepUpFresh) {
      await this.deny(result.adminId, g.action, 'step_up_stale');
      throw Errors.stepUp();
    }
    return result;
  }

  /** Failed privileged attempts are audited without secrets (doc 31). */
  async deny(actor: string | null, action: string, reason: string) {
    await audit(this.db.pool, { actor, action, outcome: 'denied', reason });
  }

  async create(c: Db, adminId: string, res: Response): Promise<SessionView> {
    const id = randomUUID();
    const token = randomToken();
    const csrf = randomToken();
    const r = await c.query<{ idle: Date; absolute: Date }>(
      `INSERT INTO admin_session(id, admin_id, token_digest, csrf_digest, mfa_at,
         idle_expires_at, absolute_expires_at)
       VALUES ($1, $2, $3, $4, now(), now() + $5 * interval '1 millisecond',
         now() + $6 * interval '1 millisecond')
       RETURNING idle_expires_at AS idle, absolute_expires_at AS absolute`,
      [
        id,
        adminId,
        this.digester.digest('session', token),
        this.digester.digest('csrf', csrf),
        this.config.ADMIN_IDLE_MS,
        this.config.ADMIN_ABSOLUTE_MS,
      ],
    );
    const row = r.rows[0]!;
    res.setHeader(
      'Set-Cookie',
      `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${Math.floor(
        this.config.ADMIN_ABSOLUTE_MS / 1000,
      )}`,
    );
    return {
      id,
      csrfToken: csrf,
      idleExpiresAt: row.idle.toISOString(),
      absoluteExpiresAt: row.absolute.toISOString(),
    };
  }

  /** Step-up refreshes `mfa_at` and rotates the CSRF token. */
  async stepUp(c: Db, sessionId: string): Promise<SessionView | null> {
    const csrf = randomToken();
    const r = await c.query<{ idle: Date; absolute: Date }>(
      `UPDATE admin_session
          SET mfa_at = now(), csrf_digest = $2,
              idle_expires_at = LEAST(now() + $3 * interval '1 millisecond', absolute_expires_at)
        WHERE id = $1 AND revoked_at IS NULL AND idle_expires_at > now()
          AND absolute_expires_at > now()
      RETURNING idle_expires_at AS idle, absolute_expires_at AS absolute`,
      [
        sessionId,
        this.digester.digest('csrf', csrf),
        this.config.ADMIN_IDLE_MS,
      ],
    );
    const row = r.rows[0];
    if (!row) return null;
    return {
      id: sessionId,
      csrfToken: csrf,
      idleExpiresAt: row.idle.toISOString(),
      absoluteExpiresAt: row.absolute.toISOString(),
    };
  }

  static clearCookie(res: Response) {
    res.setHeader(
      'Set-Cookie',
      `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`,
    );
  }
}

/** Revokes every session and open challenge of an admin (AF-08, AF-12, doc 31). */
export async function revokeAll(c: Db, adminId: string): Promise<void> {
  await c.query(
    `UPDATE admin_session SET revoked_at = now()
      WHERE admin_id = $1 AND revoked_at IS NULL`,
    [adminId],
  );
  await c.query(
    `UPDATE admin_challenge SET consumed_at = now()
      WHERE admin_id = $1 AND consumed_at IS NULL`,
    [adminId],
  );
}
