import {
  Body,
  Controller,
  Get,
  HttpCode,
  Inject,
  Param,
  Post,
  Req,
  Res,
} from '@nestjs/common';
import type { RegistrationResponseJSON } from '@simplewebauthn/server';
import type { Request, Response } from 'express';
import { randomUUID } from 'node:crypto';
import { audit } from '../audit/audit';
import { Errors } from '../common/errors';
import { randomToken } from '../common/digest';
import { RateLimiter } from '../common/rate-limit';
import { parse, parseId } from '../common/validation';
import { Config } from '../config';
import { Database, Db } from '../db/database';
import { CONFIG, DATABASE } from '../tokens';
import { RegisterChallenge, RegisterVerify, Target } from './schemas';
import { revokeAll, SessionService } from './session.service';
import { WebAuthn } from './webauthn';

type Purpose = 'invitation' | 'recovery';

/** AF-14: two security admins with usable factors end the bootstrap ceremony. */
export async function closeBootstrapIfComplete(c: Db): Promise<void> {
  await c.query(
    `UPDATE bootstrap_state SET disabled_at = now()
      WHERE disabled_at IS NULL AND (
        SELECT count(DISTINCT r.admin_id) FROM admin_role r
          JOIN admin_factor f ON f.admin_id = r.admin_id AND f.revoked_at IS NULL
          JOIN admin_identity i ON i.id = r.admin_id
         WHERE r.role = 'security_admin' AND i.disabled_at IS NULL
           AND i.suspended_at IS NULL) >= 2`,
  );
}

/**
 * Doc 48: invitations and recovery need two distinct security admins,
 * neither of them the target; enrollment credentials are single use and
 * stored as digests only; no session is issued until a factor is verified.
 */
@Controller()
export class EnrollmentController {
  private readonly webauthn: WebAuthn;
  private readonly limiter: RateLimiter;

  constructor(
    @Inject(DATABASE) private readonly db: Database,
    @Inject(CONFIG) private readonly config: Config,
    private readonly sessions: SessionService,
  ) {
    this.webauthn = new WebAuthn(config);
    this.limiter = new RateLimiter(
      config.ADMIN_IP_CHALLENGES_PER_10MIN,
      600_000,
    );
  }

  private async propose(req: Request, body: unknown, purpose: Purpose) {
    const action = `${purpose}.propose`;
    const ctx = await this.sessions.authenticate(req, {
      action,
      write: true,
      roles: ['security_admin'],
      stepUp: true,
    });
    const { targetId } = parse(Target, body);
    if (targetId === ctx.adminId) {
      await this.sessions.deny(ctx.adminId, action, 'self_target');
      throw Errors.conflict('self_target', 'Cannot target yourself');
    }
    return this.db.tx(async (c) => {
      const t = (
        await c.query<{ active: number }>(
          `SELECT (SELECT count(*) FROM admin_factor f
                    WHERE f.admin_id = i.id AND f.revoked_at IS NULL)::int AS active
             FROM admin_identity i WHERE i.id = $1 AND i.disabled_at IS NULL
             FOR UPDATE`,
          [targetId],
        )
      ).rows[0];
      if (!t) throw Errors.notFound();
      if (purpose === 'invitation' && t.active > 0) {
        throw Errors.conflict(
          'already_enrolled',
          'Target already has a factor',
        );
      }
      await c.query(
        `UPDATE factor_enrollment_proposal SET status = 'expired'
          WHERE target_id = $1 AND purpose = $2 AND status = 'pending' AND expires_at <= now()`,
        [targetId, purpose],
      );
      const id = randomUUID();
      const r = await c.query<{ expires_at: Date }>(
        `INSERT INTO factor_enrollment_proposal(id, target_id, proposer_id, purpose, status, expires_at)
         VALUES ($1, $2, $3, $4, 'pending', now() + $5 * interval '1 millisecond')
         ON CONFLICT (target_id, purpose) WHERE status = 'pending' DO NOTHING
         RETURNING expires_at`,
        [id, targetId, ctx.adminId, purpose, this.config.ADMIN_ENROLLMENT_MS],
      );
      if (!r.rows[0]) {
        throw Errors.conflict(
          'proposal_pending',
          'A proposal is already pending',
        );
      }
      await audit(c, {
        actor: ctx.adminId,
        action,
        target: targetId,
        outcome: 'success',
      });
      return {
        data: {
          proposalId: id,
          status: 'pending' as const,
          expiresAt: r.rows[0].expires_at.toISOString(),
        },
      };
    });
  }

  private async approve(req: Request, rawId: string, purpose: Purpose) {
    const action = `${purpose}.approve`;
    const ctx = await this.sessions.authenticate(req, {
      action,
      write: true,
      roles: ['security_admin'],
      stepUp: true,
    });
    const id = parseId(rawId);
    const out = await this.db.tx(async (c) => {
      const p = (
        await c.query<{
          target_id: string;
          proposer_id: string;
          status: string;
          live: boolean;
        }>(
          `SELECT target_id, proposer_id, status, expires_at > now() AS live
             FROM factor_enrollment_proposal WHERE id = $1 AND purpose = $2 FOR UPDATE`,
          [id, purpose],
        )
      ).rows[0];
      if (!p) throw Errors.notFound();
      if (p.proposer_id === ctx.adminId || p.target_id === ctx.adminId) {
        return { denied: 'self_approval' as const };
      }
      if (p.status !== 'pending') {
        throw Errors.conflict(
          'proposal_closed',
          'Proposal is no longer pending',
        );
      }
      if (!p.live) {
        await c.query(
          `UPDATE factor_enrollment_proposal SET status = 'expired', decided_at = now() WHERE id = $1`,
          [id],
        );
        return { expired: true as const };
      }
      await c.query(
        `UPDATE factor_enrollment_proposal
            SET status = 'approved', approver_id = $2, decided_at = now() WHERE id = $1`,
        [id, ctx.adminId],
      );
      const credential = randomToken(32);
      const r = await c.query<{ expires_at: Date }>(
        `INSERT INTO factor_enrollment_credential(id, proposal_id, digest, expires_at)
         VALUES ($1, $2, $3, now() + $4 * interval '1 millisecond') RETURNING expires_at`,
        [
          randomUUID(),
          id,
          this.sessions.digester.digest('enrollment', credential),
          this.config.ADMIN_ENROLLMENT_MS,
        ],
      );
      await audit(c, {
        actor: ctx.adminId,
        action,
        target: p.target_id,
        outcome: 'success',
      });
      return { credential, expiresAt: r.rows[0]!.expires_at.toISOString() };
    });
    if ('denied' in out) {
      await this.sessions.deny(ctx.adminId, action, 'self_approval');
      throw Errors.conflict(
        'self_approval',
        'A second, independent approver is required',
      );
    }
    if ('expired' in out) {
      throw Errors.conflict('proposal_expired', 'Proposal expired');
    }
    return { data: out };
  }

  @Post('auth/invitations')
  @HttpCode(200)
  proposeInvitation(@Req() req: Request, @Body() body: unknown) {
    return this.propose(req, body, 'invitation');
  }

  @Post('auth/invitations/:id/approve')
  @HttpCode(200)
  approveInvitation(@Req() req: Request, @Param('id') id: string) {
    return this.approve(req, id, 'invitation');
  }

  @Post('auth/recovery')
  @HttpCode(200)
  proposeRecovery(@Req() req: Request, @Body() body: unknown) {
    return this.propose(req, body, 'recovery');
  }

  @Post('auth/recovery/:id/approve')
  @HttpCode(200)
  approveRecovery(@Req() req: Request, @Param('id') id: string) {
    return this.approve(req, id, 'recovery');
  }

  /** Usable enrollment credential: unconsumed, unexpired, approved, and a
   * bootstrap credential only while the ceremony is still open (AF-14). */
  private async findCredential(c: Db, raw: string, lock: boolean) {
    return (
      await c.query<{
        id: string;
        target_id: string;
        purpose: 'invitation' | 'recovery' | 'bootstrap';
        email: string;
      }>(
        `SELECT k.id, p.target_id, p.purpose, i.email
           FROM factor_enrollment_credential k
           JOIN factor_enrollment_proposal p ON p.id = k.proposal_id
           JOIN admin_identity i ON i.id = p.target_id
          WHERE k.digest = $1 AND k.consumed_at IS NULL AND k.expires_at > now()
            AND p.status = 'approved' AND i.disabled_at IS NULL
            AND (p.purpose <> 'bootstrap'
                 OR (SELECT disabled_at FROM bootstrap_state) IS NULL)
          ${lock ? 'FOR UPDATE OF k' : ''}`,
        [this.sessions.digester.digest('enrollment', raw)],
      )
    ).rows[0];
  }

  private async activeCredentialIds(c: Db, adminId: string) {
    return (
      await c.query<{ credential_id: string }>(
        'SELECT credential_id FROM admin_factor WHERE admin_id = $1 AND revoked_at IS NULL',
        [adminId],
      )
    ).rows.map((r) => r.credential_id);
  }

  @Post('auth/factors/register/challenge')
  @HttpCode(200)
  async startRegistration(@Req() req: Request, @Body() body: unknown) {
    const b = parse(RegisterChallenge, body ?? {});
    let adminId: string;
    let email: string;
    let sessionId: string | null = null;
    let credentialId: string | null = null;
    if (b.credential) {
      // Unauthenticated path: only a scoped one-time credential (doc 48).
      const wait = this.limiter.take(
        this.sessions.digester
          .digest('rate', req.socket.remoteAddress ?? 'unknown')
          .toString('hex'),
      );
      if (wait > 0) throw Errors.throttled(wait);
      this.sessions.checkOrigin(req);
      const k = await this.findCredential(this.db.pool, b.credential, false);
      if (!k) throw Errors.invalidOrExpired();
      adminId = k.target_id;
      email = k.email;
      credentialId = k.id;
    } else {
      const ctx = await this.sessions.authenticate(req, {
        action: 'factor.register',
        write: true,
        stepUp: true,
      });
      adminId = ctx.adminId;
      sessionId = ctx.sessionId;
      email = (
        await this.db.pool.query<{ email: string }>(
          'SELECT email FROM admin_identity WHERE id = $1',
          [adminId],
        )
      ).rows[0]!.email;
    }
    const id = randomUUID();
    const challenge = this.webauthn.newChallenge();
    const exclude = await this.activeCredentialIds(this.db.pool, adminId);
    await this.db.pool.query(
      `INSERT INTO admin_challenge(id, admin_id, session_id, enrollment_credential_id,
         challenge_digest, purpose, expires_at)
       VALUES ($1, $2, $3, $4, $5, 'register', now() + $6 * interval '1 millisecond')`,
      [
        id,
        adminId,
        sessionId,
        credentialId,
        this.sessions.digester.digest('challenge', challenge),
        this.config.ADMIN_CHALLENGE_MS,
      ],
    );
    const publicKey = await this.webauthn.registrationOptions({
      adminId,
      email,
      challenge,
      exclude,
    });
    return { data: { challengeId: id, publicKey } };
  }

  @Post('auth/factors/register/verify')
  @HttpCode(200)
  async verifyRegistration(@Req() req: Request, @Body() body: unknown) {
    const b = parse(RegisterVerify, body);
    let session: { sessionId: string; adminId: string } | null = null;
    if (!b.enrollmentCredential) {
      const ctx = await this.sessions.authenticate(req, {
        action: 'factor.register',
        write: true,
        stepUp: true,
      });
      session = ctx;
    } else {
      this.sessions.checkOrigin(req);
    }
    const ch = (
      await this.db.pool.query<{
        admin_id: string;
        session_id: string | null;
        enrollment_credential_id: string | null;
        digest: Buffer;
      }>(
        `UPDATE admin_challenge SET consumed_at = now()
          WHERE id = $1 AND purpose = 'register' AND consumed_at IS NULL AND expires_at > now()
        RETURNING admin_id, session_id, enrollment_credential_id, challenge_digest AS digest`,
        [b.challengeId],
      )
    ).rows[0];
    if (!ch) throw Errors.invalidOrExpired();
    if (session) {
      if (ch.session_id !== session.sessionId) throw Errors.invalidOrExpired();
    } else if (!ch.enrollment_credential_id) {
      throw Errors.invalidOrExpired();
    }
    const outcome = await this.db.tx(async (c) => {
      let purpose: 'invitation' | 'recovery' | 'bootstrap' | 'additional' =
        'additional';
      if (!session) {
        // Exactly once, bound to the challenge's credential (AF-02, AF-15).
        const k = await this.findCredential(c, b.enrollmentCredential!, true);
        if (!k || k.id !== ch.enrollment_credential_id)
          return 'rejected' as const;
        purpose = k.purpose;
      } else {
        const live = await c.query(
          `SELECT 1 FROM admin_session WHERE id = $1 AND revoked_at IS NULL
             AND idle_expires_at > now() AND absolute_expires_at > now() FOR UPDATE`,
          [session.sessionId],
        );
        if (!live.rowCount) return 'rejected' as const;
      }
      const f = await this.webauthn.verifyRegistration(
        b.credential as unknown as RegistrationResponseJSON,
        (x) => this.sessions.digester.equals('challenge', x, ch.digest),
      );
      if (!f) return 'rejected' as const;
      const exists = await c.query(
        'SELECT 1 FROM admin_factor WHERE credential_id = $1',
        [f.credentialId],
      );
      if (exists.rowCount) return 'duplicate' as const;
      if (ch.enrollment_credential_id) {
        // Consumed only with a verified factor, in the same transaction.
        await c.query(
          'UPDATE factor_enrollment_credential SET consumed_at = now() WHERE id = $1',
          [ch.enrollment_credential_id],
        );
      }
      if (purpose === 'recovery') {
        // AF-12: old factors, sessions and challenges go in the same transaction.
        await c.query(
          'UPDATE admin_factor SET revoked_at = now() WHERE admin_id = $1 AND revoked_at IS NULL',
          [ch.admin_id],
        );
        await revokeAll(c, ch.admin_id);
      }
      await c.query(
        `INSERT INTO admin_factor(id, admin_id, credential_id, public_key, sign_count, transports)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [
          randomUUID(),
          ch.admin_id,
          f.credentialId,
          f.publicKey,
          f.signCount,
          f.transports,
        ],
      );
      await closeBootstrapIfComplete(c);
      await audit(c, {
        actor: session ? session.adminId : null,
        action: `factor.register.${purpose}`,
        target: ch.admin_id,
        outcome: 'success',
      });
      return 'ok' as const;
    });
    if (outcome === 'duplicate') {
      throw Errors.conflict(
        'duplicate_credential',
        'Authenticator already registered',
      );
    }
    if (outcome === 'rejected') {
      await audit(this.db.pool, {
        actor: session?.adminId ?? null,
        action: 'factor.register',
        target: ch.admin_id,
        outcome: 'failed',
        reason: 'attestation_rejected',
      });
      throw Errors.invalidOrExpired();
    }
    return { data: { ok: true } };
  }

  @Get('auth/factors')
  async listFactors(@Req() req: Request) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'factor.list',
    });
    const r = await this.db.pool.query<{
      id: string;
      created_at: Date;
      revoked_at: Date | null;
    }>(
      `SELECT id, created_at, revoked_at FROM admin_factor
        WHERE admin_id = $1 ORDER BY created_at, id`,
      [ctx.adminId],
    );
    return {
      data: r.rows.map((f) => ({
        id: f.id,
        createdAt: f.created_at.toISOString(),
        revokedAt: f.revoked_at?.toISOString() ?? null,
      })),
    };
  }

  /** AF-07 keeps one usable factor; AF-08 removal ends every session. */
  @Post('auth/factors/:id/remove')
  @HttpCode(200)
  async removeFactor(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
    @Param('id') rawId: string,
  ) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'factor.remove',
      write: true,
      stepUp: true,
    });
    const id = parseId(rawId);
    await this.db.tx(async (c) => {
      const rows = (
        await c.query<{ id: string }>(
          `SELECT id FROM admin_factor WHERE admin_id = $1 AND revoked_at IS NULL
            ORDER BY id FOR UPDATE`,
          [ctx.adminId],
        )
      ).rows;
      if (!rows.some((r) => r.id === id)) throw Errors.notFound();
      if (rows.length < 2) {
        throw Errors.conflict(
          'last_factor',
          'Register another authenticator first',
        );
      }
      await c.query(
        'UPDATE admin_factor SET revoked_at = now() WHERE id = $1',
        [id],
      );
      await revokeAll(c, ctx.adminId);
      await audit(c, {
        actor: ctx.adminId,
        action: 'factor.remove',
        target: id,
        outcome: 'success',
      });
    });
    SessionService.clearCookie(res);
    return { data: { ok: true } };
  }
}
