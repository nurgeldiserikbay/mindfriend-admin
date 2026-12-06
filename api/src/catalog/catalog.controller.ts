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
import { z } from 'zod';
import { audit } from '../audit/audit';
import { SessionService } from '../auth/session.service';
import { ApiError, Errors } from '../common/errors';
import { idempotent } from '../common/idempotency';
import { parse } from '../common/validation';
import { Config } from '../config';
import { Database } from '../db/database';
import { CONFIG, DATABASE, SIGNER } from '../tokens';
import {
  acceptSignature,
  assertDirectoryCurrent,
  latestRelease,
  pendingRelease,
  SignatureRefused,
  writeRelease,
} from './catalog';
import { ContentKeyring, fingerprint } from './signer';

const SignatureBody = z.strictObject({
  signature: z.string().regex(/^[A-Za-z0-9_-]{86}$/),
});
const ReissueBody = z.strictObject({
  reason: z.string().trim().min(1).max(2000),
});

const REFUSALS: Record<string, [number, string]> = {
  not_found: [404, 'Not found'],
  already_signed: [409, 'This release already has a different signature'],
  superseded: [409, 'A newer release is waiting; sign that one'],
  key_changed: [409, 'The active key changed; reissue the release'],
  expired: [409, 'This release expired before it was signed; reissue it'],
  bad_signature: [422, 'The signature does not verify with the active key'],
};

/**
 * Signed releases (ADR-14) and content key management (INF07, ADR-30).
 * Clients never call the admin origin; the distribution pipeline copies the
 * latest signed release to signed content storage (doc 34).
 */
@Controller('catalog')
export class CatalogController {
  constructor(
    @Inject(DATABASE) private readonly db: Database,
    @Inject(CONFIG) private readonly config: Config,
    @Inject(SIGNER) private readonly keyring: ContentKeyring,
    private readonly sessions: SessionService,
  ) {}

  /** The latest signed release, byte-exact (A08 preview, export). */
  @Get('releases/latest')
  async latest(@Req() req: Request) {
    await this.sessions.authenticate(req, {
      action: 'catalog.read',
      roles: ['publisher', 'security_admin', 'auditor'],
    });
    const r = await latestRelease(this.db.pool);
    if (!r) throw Errors.notFound();
    return { data: r };
  }

  /** Public keyring and signing mode; never any private material. */
  @Get('keys')
  async keys(@Req() req: Request) {
    await this.sessions.authenticate(req, {
      action: 'catalog.read',
      roles: ['publisher', 'security_admin', 'auditor'],
    });
    return {
      data: {
        mode: this.keyring.online ? 'env' : 'detached',
        activeKeyId: this.keyring.activeKeyId,
        keys: Object.entries(this.keyring.keys)
          .map(([keyId, k]) => ({
            keyId,
            status: k.status,
            spki: k.spki,
            fingerprint: fingerprint(k.spki),
          }))
          .sort((a, b) => a.keyId.localeCompare(b.keyId)),
      },
    };
  }

  /** The newest release body that waits for its offline signature. */
  @Get('releases/pending')
  async pending(@Req() req: Request) {
    await this.sessions.authenticate(req, {
      action: 'catalog.read',
      roles: ['publisher', 'security_admin', 'auditor'],
    });
    const p = await pendingRelease(this.db.pool);
    if (!p) throw Errors.notFound();
    return { data: p };
  }

  /**
   * Uploads the offline signature of a pending release. The signature is
   * the authority: it must verify over the stored bytes with the active key.
   */
  @Post('releases/:sequence/signature')
  @HttpCode(200)
  async sign(
    @Req() req: Request,
    @Param('sequence') raw: string,
    @Body() body: unknown,
  ) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'catalog.sign',
      write: true,
      roles: ['publisher', 'security_admin'],
    });
    if (!/^[1-9][0-9]{0,15}$/.test(raw)) throw Errors.notFound();
    const sequence = Number(raw);
    const b = parse(SignatureBody, body);
    try {
      return await this.db.tx(async (c) => {
        const r = await acceptSignature(c, this.keyring, sequence, b.signature);
        if (!r.repeated) {
          await audit(c, {
            actor: ctx.adminId,
            action: 'catalog.sign',
            outcome: 'success',
          });
        }
        return { data: { sequence: r.sequence, keyId: r.keyId } };
      });
    } catch (e) {
      if (!(e instanceof SignatureRefused)) throw e;
      await this.sessions.deny(ctx.adminId, 'catalog.sign', e.code);
      const [status, message] = REFUSALS[e.code]!;
      throw new ApiError(status, e.code, message);
    }
  }

  /**
   * Writes the next release from the current state without a content
   * change: after a key rotation or revocation, or to renew it before it
   * expires on clients.
   */
  @Post('releases')
  @HttpCode(200)
  async reissue(@Req() req: Request, @Body() body: unknown) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'catalog.reissue',
      write: true,
      roles: ['security_admin'],
      stepUp: true,
    });
    const b = parse(ReissueBody, body);
    return idempotent(
      this.db,
      this.sessions.digester,
      ctx.adminId,
      req,
      'catalog.reissue',
      b,
      async (c) => {
        await assertDirectoryCurrent(c);
        const doc = await writeRelease(
          c,
          this.keyring,
          this.config.CATALOG_TTL_MS,
        );
        await audit(c, {
          actor: ctx.adminId,
          action: 'catalog.reissue',
          outcome: 'success',
        });
        return {
          data: {
            sequence: doc.sequence,
            keyId: doc.keyId,
            signed: this.keyring.online !== null,
          },
        };
      },
    );
  }
}
