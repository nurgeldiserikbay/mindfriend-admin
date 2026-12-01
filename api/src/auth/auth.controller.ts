import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  Inject,
  Param,
  Post,
  Req,
  Res,
} from '@nestjs/common';
import type { AuthenticationResponseJSON } from '@simplewebauthn/server';
import type { Request, Response } from 'express';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { audit } from '../audit/audit';
import { Errors } from '../common/errors';
import { RateLimiter } from '../common/rate-limit';
import { parse, parseId } from '../common/validation';
import { Config } from '../config';
import { Database } from '../db/database';
import { CONFIG, DATABASE } from '../tokens';
import { Assertion, LoginChallenge } from './schemas';
import { SessionService } from './session.service';
import { WebAuthn } from './webauthn';

type AssertionBody = z.infer<typeof Assertion>;

function toResponse(b: AssertionBody): AuthenticationResponseJSON {
  return {
    id: b.id,
    rawId: b.id,
    type: 'public-key',
    response: {
      clientDataJSON: b.clientDataJSON,
      authenticatorData: b.authenticatorData,
      signature: b.signature,
      ...(b.userHandle ? { userHandle: b.userHandle } : {}),
    },
    clientExtensionResults: {},
  };
}

@Controller()
export class AuthController {
  private readonly webauthn: WebAuthn;
  private readonly challengeLimit: RateLimiter;
  private readonly verifyLimit: RateLimiter;

  constructor(
    @Inject(DATABASE) private readonly db: Database,
    @Inject(CONFIG) private readonly config: Config,
    private readonly sessions: SessionService,
  ) {
    this.webauthn = new WebAuthn(config);
    this.challengeLimit = new RateLimiter(
      config.ADMIN_IP_CHALLENGES_PER_10MIN,
      600_000,
    );
    this.verifyLimit = new RateLimiter(
      config.ADMIN_IP_VERIFIES_PER_10MIN,
      600_000,
    );
  }

  private limit(l: RateLimiter, req: Request) {
    const ip = req.socket.remoteAddress ?? 'unknown';
    const wait = l.take(
      this.sessions.digester.digest('rate', ip).toString('hex'),
    );
    if (wait > 0) throw Errors.throttled(wait);
  }

  private challengeView(id: string, challenge: string) {
    return {
      challengeId: id,
      challenge,
      rpId: this.config.ADMIN_RP_ID,
      timeout: this.config.ADMIN_CHALLENGE_MS,
      userVerification: 'required' as const,
    };
  }

  /** Same response for unknown and known e-mail: no enumeration. */
  @Post('auth/challenge')
  @HttpCode(200)
  async startLogin(@Req() req: Request, @Body() body: unknown) {
    this.limit(this.challengeLimit, req);
    this.sessions.checkOrigin(req);
    const { email } = parse(LoginChallenge, body);
    const id = randomUUID();
    const challenge = this.webauthn.newChallenge();
    await this.db.pool.query(
      `INSERT INTO admin_challenge(id, admin_id, challenge_digest, purpose, expires_at)
       VALUES ($1, (SELECT id FROM admin_identity WHERE email = $2), $3, 'login',
               now() + $4 * interval '1 millisecond')`,
      [
        id,
        email,
        this.sessions.digester.digest('challenge', challenge),
        this.config.ADMIN_CHALLENGE_MS,
      ],
    );
    return { data: this.challengeView(id, challenge) };
  }

  /**
   * Consumes the challenge first in its own transaction, so a failed or
   * replayed assertion can never be retried with it (AA02).
   */
  private async assert(
    purpose: 'login' | 'step_up',
    b: AssertionBody,
    sessionId: string | null,
  ): Promise<{ adminId: string } | null> {
    const ch = (
      await this.db.pool.query<{ admin_id: string | null; digest: Buffer }>(
        `UPDATE admin_challenge SET consumed_at = now()
          WHERE id = $1 AND purpose = $2 AND consumed_at IS NULL AND expires_at > now()
            AND session_id IS NOT DISTINCT FROM $3
        RETURNING admin_id, challenge_digest AS digest`,
        [b.challengeId, purpose, sessionId],
      )
    ).rows[0];
    if (!ch?.admin_id) return null;
    return this.db.tx(async (c) => {
      const f = (
        await c.query<{
          id: string;
          public_key: Buffer;
          sign_count: number;
          transports: string[];
        }>(
          `SELECT f.id, f.public_key, f.sign_count, f.transports
             FROM admin_factor f JOIN admin_identity i ON i.id = f.admin_id
            WHERE f.credential_id = $1 AND f.admin_id = $2 AND f.revoked_at IS NULL
              AND i.suspended_at IS NULL AND i.disabled_at IS NULL
            FOR UPDATE OF f`,
          [b.id, ch.admin_id],
        )
      ).rows[0];
      if (!f) return null;
      const ok = await this.webauthn.verifyAuthentication(
        toResponse(b),
        {
          credentialId: b.id,
          publicKey: f.public_key,
          signCount: f.sign_count,
          transports: f.transports,
        },
        (x) => this.sessions.digester.equals('challenge', x, ch.digest),
      );
      if (!ok) return null;
      await c.query('UPDATE admin_factor SET sign_count = $2 WHERE id = $1', [
        f.id,
        ok.newCounter,
      ]);
      return { adminId: ch.admin_id! };
    });
  }

  @Post('auth/verify')
  @HttpCode(200)
  async verifyLogin(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
    @Body() body: unknown,
  ) {
    this.limit(this.verifyLimit, req);
    this.sessions.checkOrigin(req);
    const b = parse(Assertion, body);
    const who = await this.assert('login', b, null);
    if (!who) {
      await audit(this.db.pool, {
        actor: null,
        action: 'auth.login',
        outcome: 'failed',
        reason: 'assertion_rejected',
      });
      throw Errors.invalidOrExpired();
    }
    const view = await this.db.tx(async (c) => {
      const v = await this.sessions.create(c, who.adminId, res);
      await audit(c, {
        actor: who.adminId,
        action: 'auth.login',
        target: v.id,
        outcome: 'success',
      });
      return v;
    });
    return { data: view };
  }

  @Post('auth/step-up/challenge')
  @HttpCode(200)
  async startStepUp(@Req() req: Request) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'auth.step_up',
      write: true,
    });
    const id = randomUUID();
    const challenge = this.webauthn.newChallenge();
    await this.db.pool.query(
      `INSERT INTO admin_challenge(id, admin_id, session_id, challenge_digest, purpose, expires_at)
       VALUES ($1, $2, $3, $4, 'step_up', now() + $5 * interval '1 millisecond')`,
      [
        id,
        ctx.adminId,
        ctx.sessionId,
        this.sessions.digester.digest('challenge', challenge),
        this.config.ADMIN_CHALLENGE_MS,
      ],
    );
    return { data: this.challengeView(id, challenge) };
  }

  @Post('auth/step-up/verify')
  @HttpCode(200)
  async verifyStepUp(@Req() req: Request, @Body() body: unknown) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'auth.step_up',
      write: true,
    });
    const b = parse(Assertion, body);
    const who = await this.assert('step_up', b, ctx.sessionId);
    if (!who || who.adminId !== ctx.adminId) {
      await this.sessions.deny(
        ctx.adminId,
        'auth.step_up',
        'assertion_rejected',
      );
      throw Errors.invalidOrExpired();
    }
    const view = await this.db.tx(async (c) => {
      const v = await this.sessions.stepUp(c, ctx.sessionId);
      if (v) {
        await audit(c, {
          actor: ctx.adminId,
          action: 'auth.step_up',
          target: ctx.sessionId,
          outcome: 'success',
        });
      }
      return v;
    });
    if (!view) throw Errors.unauthenticated();
    return { data: view };
  }

  @Post('auth/logout')
  @HttpCode(200)
  async logout(@Req() req: Request, @Res({ passthrough: true }) res: Response) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'auth.logout',
      write: true,
    });
    await this.db.tx(async (c) => {
      await c.query(
        'UPDATE admin_session SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL',
        [ctx.sessionId],
      );
      await audit(c, {
        actor: ctx.adminId,
        action: 'auth.logout',
        target: ctx.sessionId,
        outcome: 'success',
      });
    });
    SessionService.clearCookie(res);
    return { data: { ok: true } };
  }

  /** Current admin, roles and step-up freshness for the web UI (gap AC-02). */
  @Get('auth/session')
  async current(@Req() req: Request) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'auth.session',
    });
    const r = await this.db.pool.query<{ email: string; mfa_at: Date }>(
      `SELECT i.email, s.mfa_at FROM admin_session s
         JOIN admin_identity i ON i.id = s.admin_id WHERE s.id = $1`,
      [ctx.sessionId],
    );
    return {
      data: {
        id: ctx.sessionId,
        adminId: ctx.adminId,
        email: r.rows[0]!.email,
        roles: ctx.roles,
        stepUpAt: r.rows[0]!.mfa_at.toISOString(),
      },
    };
  }

  /** Own session, or any session for a security admin (doc 31). */
  @Delete('sessions/:id')
  async revokeSession(@Req() req: Request, @Param('id') rawId: string) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'session.revoke',
      write: true,
    });
    const id = parseId(rawId);
    const key = req.headers['idempotency-key'];
    if (typeof key !== 'string' || key.length < 1 || key.length > 128) {
      throw Errors.missingIdempotencyKey();
    }
    const security = ctx.roles.includes('security_admin');
    await this.db.tx(async (c) => {
      const s = (
        await c.query<{ admin_id: string }>(
          'SELECT admin_id FROM admin_session WHERE id = $1 FOR UPDATE',
          [id],
        )
      ).rows[0];
      if (!s || (s.admin_id !== ctx.adminId && !security)) {
        throw Errors.notFound();
      }
      // Revocation is idempotent: a revoked session stays revoked.
      await c.query(
        'UPDATE admin_session SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL',
        [id],
      );
      await audit(c, {
        actor: ctx.adminId,
        action: 'session.revoke',
        target: id,
        outcome: 'success',
      });
    });
    return { data: { ok: true } };
  }
}
