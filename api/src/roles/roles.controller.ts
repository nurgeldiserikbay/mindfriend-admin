import {
  Body,
  Controller,
  Get,
  HttpCode,
  Inject,
  Param,
  Post,
  Req,
} from '@nestjs/common';
import type { Request } from 'express';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { audit } from '../audit/audit';
import { revokeAll, SessionService } from '../auth/session.service';
import { ApiError, Errors, Refusal } from '../common/errors';
import { idempotent } from '../common/idempotency';
import { parse, parseId } from '../common/validation';
import { Config } from '../config';
import { Database, Db } from '../db/database';
import { CONFIG, DATABASE } from '../tokens';

const ROLES = [
  'editor',
  'reviewer',
  'publisher',
  'security_admin',
  'auditor',
  'support',
] as const;

const Proposal = z.strictObject({
  role: z.enum(ROLES),
  action: z.enum(['grant', 'revoke']),
  reason: z.string().trim().min(1).max(2000),
});

const Qualification = z.strictObject({
  kind: z.enum(['clinical', 'license', 'locale']),
  locale: z.enum(['ru', 'kk', 'en']).optional(),
  action: z.enum(['grant', 'revoke']),
});

/**
 * AA14: at least two usable security admins must remain, so dual control
 * stays possible. Counts identities with an active factor, not suspended.
 */
async function securityAdminsWithout(c: Db, excluded: string): Promise<number> {
  const r = await c.query<{ n: number }>(
    `SELECT count(DISTINCT r.admin_id)::int AS n FROM admin_role r
       JOIN admin_identity i ON i.id = r.admin_id
       JOIN admin_factor f ON f.admin_id = r.admin_id AND f.revoked_at IS NULL
      WHERE r.role = 'security_admin' AND r.admin_id <> $1
        AND i.suspended_at IS NULL AND i.disabled_at IS NULL`,
    [excluded],
  );
  return r.rows[0]!.n;
}

/** Doc 31: role management needs a second approver, recent MFA and audit. */
@Controller()
export class RolesController {
  constructor(
    @Inject(DATABASE) private readonly db: Database,
    @Inject(CONFIG) private readonly config: Config,
    private readonly sessions: SessionService,
  ) {}

  private async refusals<T>(actor: string, action: string, p: Promise<T>) {
    try {
      return await p;
    } catch (e) {
      if (e instanceof Refusal) await this.sessions.deny(actor, action, e.code);
      throw e;
    }
  }

  private guard(action: string) {
    return {
      action,
      write: true,
      roles: ['security_admin' as const],
      stepUp: true,
    };
  }

  @Get('admins')
  async list(@Req() req: Request) {
    await this.sessions.authenticate(req, {
      action: 'admin.list',
      roles: ['security_admin'],
    });
    const r = await this.db.pool.query<{
      id: string;
      email: string;
      roles: string[];
      suspended_at: Date | null;
      factors: number;
    }>(
      `SELECT i.id, i.email, i.suspended_at,
              ARRAY(SELECT role FROM admin_role WHERE admin_id = i.id ORDER BY role) AS roles,
              (SELECT count(*) FROM admin_factor f WHERE f.admin_id = i.id AND f.revoked_at IS NULL)::int AS factors
         FROM admin_identity i WHERE i.disabled_at IS NULL ORDER BY i.email LIMIT 500`,
    );
    return {
      data: r.rows.map((x) => ({
        id: x.id,
        email: x.email,
        roles: x.roles,
        activeFactors: x.factors,
        suspended: x.suspended_at !== null,
      })),
    };
  }

  /**
   * C62: pending role, invitation and recovery proposals this admin may
   * approve, so proposal ids are no longer passed out of band. Live ones
   * only; the caller's own proposals and proposals about the caller are
   * left out, since the server would refuse them (AA10). No credentials.
   */
  @Get('approvals')
  async approvals(@Req() req: Request) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'approval.list',
      roles: ['security_admin'],
    });
    const r = await this.db.pool.query<{
      id: string;
      kind: 'role' | 'invitation' | 'recovery';
      target_id: string;
      target_email: string;
      proposer_email: string;
      role: string | null;
      action: 'grant' | 'revoke' | null;
      reason: string | null;
      created_at: Date;
      expires_at: Date;
    }>(
      `SELECT * FROM (
         SELECT p.id, 'role' AS kind, p.target_id, t.email AS target_email,
                pr.email AS proposer_email, p.role, p.action, p.reason,
                p.created_at, p.expires_at
           FROM role_proposal p
           JOIN admin_identity t ON t.id = p.target_id
           JOIN admin_identity pr ON pr.id = p.proposer_id
          WHERE p.status = 'pending' AND p.expires_at > now()
            AND p.proposer_id <> $1 AND p.target_id <> $1
            AND t.disabled_at IS NULL
         UNION ALL
         SELECT p.id, p.purpose, p.target_id, t.email, pr.email,
                NULL, NULL, NULL, p.created_at, p.expires_at
           FROM factor_enrollment_proposal p
           JOIN admin_identity t ON t.id = p.target_id
           JOIN admin_identity pr ON pr.id = p.proposer_id
          WHERE p.status = 'pending' AND p.expires_at > now()
            AND p.purpose IN ('invitation','recovery')
            AND p.proposer_id <> $1 AND p.target_id <> $1
            AND t.disabled_at IS NULL
       ) x ORDER BY created_at, id LIMIT 200`,
      [ctx.adminId],
    );
    return {
      data: r.rows.map((x) => ({
        id: x.id,
        kind: x.kind,
        target: { id: x.target_id, email: x.target_email },
        proposerEmail: x.proposer_email,
        ...(x.kind === 'role'
          ? { role: x.role, action: x.action, reason: x.reason }
          : {}),
        createdAt: x.created_at.toISOString(),
        expiresAt: x.expires_at.toISOString(),
      })),
    };
  }

  @Post('admins/:id/role-proposals')
  @HttpCode(200)
  async propose(
    @Req() req: Request,
    @Param('id') rawId: string,
    @Body() body: unknown,
  ) {
    const ctx = await this.sessions.authenticate(
      req,
      this.guard('role.propose'),
    );
    const target = parseId(rawId);
    const b = parse(Proposal, body);
    return this.refusals(
      ctx.adminId,
      'role.propose',
      idempotent(
        this.db,
        this.sessions.digester,
        ctx.adminId,
        req,
        `role.propose:${target}`,
        b,
        async (c) => {
          // AA10, PERM06: no one proposes changes to their own roles.
          if (target === ctx.adminId) {
            throw new Refusal(
              403,
              'self_escalation',
              'Cannot change your own roles',
            );
          }
          const t = await c.query<{ has: boolean }>(
            `SELECT EXISTS (SELECT 1 FROM admin_role WHERE admin_id = i.id AND role = $2) AS has
             FROM admin_identity i WHERE i.id = $1 AND i.disabled_at IS NULL`,
            [target, b.role],
          );
          if (!t.rows[0]) throw Errors.notFound();
          if (t.rows[0].has === (b.action === 'grant')) {
            throw Errors.conflict('no_change', 'Role already in that state');
          }
          await c.query(
            `UPDATE role_proposal SET status = 'expired', decided_at = now()
            WHERE target_id = $1 AND role = $2 AND status = 'pending' AND expires_at <= now()`,
            [target, b.role],
          );
          const id = randomUUID();
          const r = await c.query(
            `INSERT INTO role_proposal(id, target_id, proposer_id, role, action, reason, status, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6, 'pending', now() + $7 * interval '1 millisecond')
           ON CONFLICT (target_id, role) WHERE status = 'pending' DO NOTHING`,
            [
              id,
              target,
              ctx.adminId,
              b.role,
              b.action,
              b.reason,
              this.config.ADMIN_ROLE_PROPOSAL_MS,
            ],
          );
          if (!r.rowCount) {
            throw Errors.conflict(
              'proposal_pending',
              'A proposal for this role is pending',
            );
          }
          await audit(c, {
            actor: ctx.adminId,
            action: 'role.propose',
            target,
            outcome: 'success',
          });
          return { data: { id, status: 'pending' as const } };
        },
      ),
    );
  }

  @Post('role-proposals/:id/approve')
  @HttpCode(200)
  async approve(@Req() req: Request, @Param('id') rawId: string) {
    const ctx = await this.sessions.authenticate(
      req,
      this.guard('role.approve'),
    );
    const id = parseId(rawId);
    return this.refusals(
      ctx.adminId,
      'role.approve',
      idempotent(
        this.db,
        this.sessions.digester,
        ctx.adminId,
        req,
        `role.approve:${id}`,
        null,
        async (c) => {
          const p = (
            await c.query<{
              target_id: string;
              proposer_id: string;
              role: string;
              action: 'grant' | 'revoke';
              status: string;
              live: boolean;
            }>(
              `SELECT target_id, proposer_id, role, action, status, expires_at > now() AS live
               FROM role_proposal WHERE id = $1 FOR UPDATE`,
              [id],
            )
          ).rows[0];
          if (!p) throw Errors.notFound();
          if (p.proposer_id === ctx.adminId || p.target_id === ctx.adminId) {
            throw new Refusal(
              409,
              'self_approval',
              'A second, independent approver is required',
            );
          }
          if (p.status !== 'pending') {
            throw Errors.conflict(
              'proposal_closed',
              'Proposal is no longer pending',
            );
          }
          if (!p.live) {
            await c.query(
              `UPDATE role_proposal SET status = 'expired', decided_at = now() WHERE id = $1`,
              [id],
            );
            return { data: { id, status: 'expired' as const } };
          }
          // Serializes concurrent role changes (last admin protection).
          await c.query(
            'SELECT pg_advisory_xact_lock(hashtextextended($1, 2))',
            ['roles'],
          );
          if (p.action === 'grant') {
            await c.query(
              'INSERT INTO admin_role(admin_id, role) VALUES ($1, $2) ON CONFLICT DO NOTHING',
              [p.target_id, p.role],
            );
          } else {
            if (
              p.role === 'security_admin' &&
              (await securityAdminsWithout(c, p.target_id)) < 2
            ) {
              throw new Refusal(
                409,
                'last_admin',
                'At least two security admins must remain',
              );
            }
            await c.query(
              'DELETE FROM admin_role WHERE admin_id = $1 AND role = $2',
              [p.target_id, p.role],
            );
          }
          await c.query(
            `UPDATE role_proposal SET status = 'approved', approver_id = $2, decided_at = now() WHERE id = $1`,
            [id, ctx.adminId],
          );
          // Role changes revoke the target's sessions (doc 31).
          await revokeAll(c, p.target_id);
          await audit(c, {
            actor: ctx.adminId,
            action: `role.${p.action}`,
            target: p.target_id,
            outcome: 'success',
          });
          return { data: { id, status: 'approved' as const } };
        },
      ),
    );
  }

  /** Suspected compromise: immediate, single security admin (doc 48; gap C54). */
  @Post('admins/:id/suspend')
  @HttpCode(200)
  async suspend(@Req() req: Request, @Param('id') rawId: string) {
    const ctx = await this.sessions.authenticate(
      req,
      this.guard('admin.suspend'),
    );
    const target = parseId(rawId);
    if (target === ctx.adminId) {
      await this.sessions.deny(ctx.adminId, 'admin.suspend', 'self_target');
      throw Errors.conflict('self_target', 'Cannot suspend yourself');
    }
    return this.refusals(
      ctx.adminId,
      'admin.suspend',
      this.db.tx(async (c) => {
        await c.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 2))', [
          'roles',
        ]);
        const t = await c.query<{ security: boolean }>(
          `SELECT EXISTS (SELECT 1 FROM admin_role WHERE admin_id = i.id AND role = 'security_admin') AS security
             FROM admin_identity i WHERE i.id = $1 FOR UPDATE`,
          [target],
        );
        if (!t.rows[0]) throw Errors.notFound();
        if (
          t.rows[0].security &&
          (await securityAdminsWithout(c, target)) < 2
        ) {
          throw new Refusal(
            409,
            'last_admin',
            'At least two security admins must remain',
          );
        }
        await c.query(
          'UPDATE admin_identity SET suspended_at = COALESCE(suspended_at, now()) WHERE id = $1',
          [target],
        );
        await revokeAll(c, target);
        await audit(c, {
          actor: ctx.adminId,
          action: 'admin.suspend',
          target,
          outcome: 'success',
        });
        return { data: { ok: true as const } };
      }),
    );
  }

  /** Reviewer qualifications per review type (doc 31; gap C53). */
  @Post('admins/:id/qualifications')
  @HttpCode(200)
  async qualify(
    @Req() req: Request,
    @Param('id') rawId: string,
    @Body() body: unknown,
  ) {
    const ctx = await this.sessions.authenticate(
      req,
      this.guard('qualification.change'),
    );
    const target = parseId(rawId);
    const b = parse(Qualification, body);
    if ((b.kind === 'locale') !== (b.locale !== undefined)) {
      throw Errors.invalid([
        { path: 'locale', code: 'locale_required_for_locale_kind_only' },
      ]);
    }
    if (target === ctx.adminId) {
      await this.sessions.deny(
        ctx.adminId,
        'qualification.change',
        'self_escalation',
      );
      throw new ApiError(
        403,
        'self_escalation',
        'Cannot change your own qualifications',
      );
    }
    return this.db.tx(async (c) => {
      const t = await c.query(
        'SELECT 1 FROM admin_identity WHERE id = $1 AND disabled_at IS NULL',
        [target],
      );
      if (!t.rowCount) throw Errors.notFound();
      const locale = b.locale ?? '*';
      if (b.action === 'grant') {
        await c.query(
          `INSERT INTO reviewer_qualification(admin_id, kind, locale, granted_by)
           VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
          [target, b.kind, locale, ctx.adminId],
        );
      } else {
        await c.query(
          'DELETE FROM reviewer_qualification WHERE admin_id = $1 AND kind = $2 AND locale = $3',
          [target, b.kind, locale],
        );
      }
      await audit(c, {
        actor: ctx.adminId,
        action: `qualification.${b.action}`,
        target,
        outcome: 'success',
      });
      return { data: { ok: true as const } };
    });
  }
}
