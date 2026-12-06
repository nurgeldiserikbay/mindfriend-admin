import {
  Body,
  Controller,
  Get,
  HttpCode,
  Inject,
  Param,
  Post,
  Put,
  Req,
} from '@nestjs/common';
import type { Request } from 'express';
import { createHash, randomUUID } from 'node:crypto';
import { audit } from '../audit/audit';
import { SessionService } from '../auth/session.service';
import { liveDirectory, writeRelease } from '../catalog/catalog';
import type { ContentKeyring } from '../catalog/signer';
import { canonicalJson } from '../common/canonical';
import { Errors, Refusal } from '../common/errors';
import { idempotent } from '../common/idempotency';
import { parse } from '../common/validation';
import { Config } from '../config';
import { Database, Db } from '../db/database';
import { CONFIG, DATABASE, SIGNER } from '../tokens';
import {
  DirectoryBody,
  DirectoryPublish,
  DirectoryReview,
  DirectorySubmit,
  expiredEntries,
  SafetyEntry,
} from './schemas';

type Status =
  | 'draft'
  | 'submitted'
  | 'in_review'
  | 'approved'
  | 'rejected'
  | 'published'
  | 'superseded';

interface Row {
  revision: number;
  entries: SafetyEntry[];
  content_hash: string;
  author_id: string;
  status: Status;
}

export const directoryHash = (entries: SafetyEntry[]) =>
  createHash('sha256').update(canonicalJson(entries)).digest('hex');

/** Locales present in a revision: each needs its own locale review. */
const localesOf = (entries: SafetyEntry[]) =>
  [...new Set(entries.map((e) => e.locale))].sort();

const view = (r: Row) => ({
  revision: r.revision,
  hash: r.content_hash,
  status: r.status,
});

/**
 * A10 safety resource directory (docs 29, 31, 55). Editors save whole
 * revisions; a clinical reviewer and a locale reviewer per language approve
 * the exact hash; a publisher who is neither author nor reviewer publishes
 * it with step-up, which writes the next signed catalog release. ADM11:
 * approved entries past their expiry block publication.
 */
@Controller('safety/directory')
export class SafetyController {
  constructor(
    @Inject(DATABASE) private readonly db: Database,
    @Inject(CONFIG) private readonly config: Config,
    @Inject(SIGNER) private readonly keyring: ContentKeyring,
    private readonly sessions: SessionService,
  ) {}

  private async lock(c: Db, revision: number): Promise<Row> {
    const r = (
      await c.query<Row>(
        `SELECT revision, entries, content_hash, author_id, status
           FROM safety_directory WHERE revision = $1 FOR UPDATE`,
        [revision],
      )
    ).rows[0];
    if (!r) throw Errors.notFound();
    return r;
  }

  private revision(raw: string): number {
    if (!/^[1-9][0-9]{0,8}$/.test(raw)) throw Errors.notFound();
    return Number(raw);
  }

  private exact(r: Row, hash: string) {
    if (r.content_hash !== hash) {
      throw Errors.conflict(
        'stale_revision',
        'The directory changed; reload and review again',
      );
    }
  }

  private async refused<T>(actor: string, p: Promise<T>): Promise<T> {
    try {
      return await p;
    } catch (e) {
      if (e instanceof Refusal) {
        await this.sessions.deny(actor, 'safety.refused', e.code);
      }
      throw e;
    }
  }

  private async reviews(c: Db, r: Row) {
    return (
      await c.query<{
        kind: string;
        locale: string;
        decision: string;
        reviewer_id: string;
        live: boolean;
        expires_at: Date;
      }>(
        `SELECT DISTINCT ON (kind, locale) kind, locale, decision, reviewer_id,
                expires_at > now() AS live, expires_at
           FROM safety_directory_review WHERE revision = $1 AND content_hash = $2
          ORDER BY kind, locale, created_at DESC`,
        [r.revision, r.content_hash],
      )
    ).rows;
  }

  /** Every required review approves the exact hash and is still current. */
  private async approved(c: Db, r: Row): Promise<boolean> {
    const got = await this.reviews(c, r);
    const need = [
      ['clinical', '*'],
      ...localesOf(r.entries).map((l) => ['locale', l]),
    ];
    return need.every(([k, l]) =>
      got.some(
        (x) =>
          x.kind === k && x.locale === l && x.decision === 'approve' && x.live,
      ),
    );
  }

  @Get()
  async get(@Req() req: Request) {
    await this.sessions.authenticate(req, {
      action: 'safety.read',
      roles: ['editor', 'reviewer', 'publisher', 'auditor'],
    });
    const c = this.db.pool;
    const live = await liveDirectory(c);
    const open = (
      await c.query<Row & { created_at: Date }>(
        `SELECT revision, entries, content_hash, author_id, status, created_at
           FROM safety_directory
          WHERE status IN ('draft','submitted','in_review','approved','rejected')
          ORDER BY revision DESC LIMIT 1`,
      )
    ).rows[0];
    const latest = (
      await c.query<{ revision: number | null }>(
        'SELECT max(revision) AS revision FROM safety_directory',
      )
    ).rows[0]!.revision;
    return {
      data: {
        latestRevision: latest,
        live,
        open: open
          ? {
              ...view(open),
              entries: open.entries,
              authorId: open.author_id,
              requiredReviews: [
                { kind: 'clinical' },
                ...localesOf(open.entries).map((locale) => ({
                  kind: 'locale',
                  locale,
                })),
              ],
              reviews: (await this.reviews(c, open)).map((x) => ({
                kind: x.kind,
                ...(x.locale === '*' ? {} : { locale: x.locale }),
                decision: x.decision,
                reviewerId: x.reviewer_id,
                expiresAt: x.expires_at.toISOString(),
              })),
            }
          : null,
      },
    };
  }

  /** Saves the whole directory as a new revision; older open ones are superseded. */
  @Put()
  @HttpCode(200)
  async save(@Req() req: Request, @Body() body: unknown) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'safety.edit',
      write: true,
      roles: ['editor'],
    });
    const b = parse(DirectoryBody, body);
    return idempotent(
      this.db,
      this.sessions.digester,
      ctx.adminId,
      req,
      'safety.edit',
      b,
      async (c) => {
        await c.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 4))', [
          'safety_directory',
        ]);
        const latest = (
          await c.query<{ revision: number | null }>(
            'SELECT max(revision) AS revision FROM safety_directory',
          )
        ).rows[0]!.revision;
        if (latest !== b.baseRevision) {
          throw Errors.conflict(
            'stale_revision',
            'The directory changed; reload and edit again',
          );
        }
        const revision = (latest ?? 0) + 1;
        const hash = directoryHash(b.entries);
        await c.query(
          `UPDATE safety_directory SET status = 'superseded'
            WHERE status IN ('draft','submitted','in_review','approved','rejected')`,
        );
        await c.query(
          `INSERT INTO safety_directory(revision, entries, content_hash, author_id, status)
           VALUES ($1, $2, $3, $4, 'draft')`,
          [revision, JSON.stringify(b.entries), hash, ctx.adminId],
        );
        await audit(c, {
          actor: ctx.adminId,
          action: 'safety.edit',
          outcome: 'success',
        });
        return { data: { revision, hash, status: 'draft' } };
      },
    );
  }

  @Post(':revision/submit')
  @HttpCode(200)
  async submit(
    @Req() req: Request,
    @Param('revision') raw: string,
    @Body() body: unknown,
  ) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'safety.submit',
      write: true,
      roles: ['editor'],
    });
    const revision = this.revision(raw);
    const b = parse(DirectorySubmit, body);
    return idempotent(
      this.db,
      this.sessions.digester,
      ctx.adminId,
      req,
      `safety.submit:${revision}`,
      b,
      async (c) => {
        const r = await this.lock(c, revision);
        this.exact(r, b.hash);
        if (r.status === 'submitted') return { data: view(r) };
        if (r.status !== 'draft') {
          throw Errors.conflict(
            'invalid_transition',
            'Only a draft can be submitted',
          );
        }
        await c.query(
          `UPDATE safety_directory SET status = 'submitted' WHERE revision = $1`,
          [revision],
        );
        await audit(c, {
          actor: ctx.adminId,
          action: 'safety.submit',
          outcome: 'success',
        });
        return { data: { ...view(r), status: 'submitted' } };
      },
    );
  }

  @Post(':revision/reviews')
  @HttpCode(200)
  async review(
    @Req() req: Request,
    @Param('revision') raw: string,
    @Body() body: unknown,
  ) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'safety.review',
      write: true,
      roles: ['reviewer'],
    });
    const revision = this.revision(raw);
    const b = parse(DirectoryReview, body);
    const locale = b.locale ?? '*';
    return this.refused(
      ctx.adminId,
      idempotent(
        this.db,
        this.sessions.digester,
        ctx.adminId,
        req,
        `safety.review:${revision}`,
        b,
        async (c) => {
          const r = await this.lock(c, revision);
          this.exact(r, b.hash);
          if (r.status !== 'submitted' && r.status !== 'in_review') {
            throw Errors.conflict(
              'invalid_transition',
              'The directory is not awaiting review',
            );
          }
          if (r.author_id === ctx.adminId) {
            throw new Refusal(
              409,
              'self_review',
              'Authors cannot review their own content',
            );
          }
          if (
            b.locale !== undefined &&
            !localesOf(r.entries).includes(b.locale)
          ) {
            throw Errors.conflict(
              'invalid_transition',
              'This revision has no entries in that language',
            );
          }
          const q = await c.query(
            `SELECT 1 FROM reviewer_qualification
              WHERE admin_id = $1 AND kind = $2 AND locale = $3`,
            [ctx.adminId, b.kind, locale],
          );
          if (!q.rowCount) {
            throw new Refusal(
              403,
              'not_qualified',
              'No qualification for this review type',
            );
          }
          const ins = await c.query(
            `INSERT INTO safety_directory_review(id, revision, content_hash, reviewer_id, kind, locale, decision, reason, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now() + $9 * interval '1 millisecond')
             ON CONFLICT DO NOTHING`,
            [
              randomUUID(),
              r.revision,
              r.content_hash,
              ctx.adminId,
              b.kind,
              locale,
              b.decision,
              b.reason,
              this.config.ADMIN_REVIEW_TTL_MS,
            ],
          );
          if (!ins.rowCount) {
            throw Errors.conflict(
              'already_reviewed',
              'You already reviewed this revision',
            );
          }
          const status: Status =
            b.decision === 'reject'
              ? 'rejected'
              : (await this.approved(c, r))
                ? 'approved'
                : 'in_review';
          await c.query(
            'UPDATE safety_directory SET status = $2 WHERE revision = $1',
            [revision, status],
          );
          await audit(c, {
            actor: ctx.adminId,
            action: `safety.review.${b.decision}`,
            outcome: 'success',
          });
          return { data: { ...view(r), status } };
        },
      ),
    );
  }

  @Post(':revision/publish')
  @HttpCode(200)
  async publish(
    @Req() req: Request,
    @Param('revision') raw: string,
    @Body() body: unknown,
  ) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'safety.publish',
      write: true,
      roles: ['publisher'],
      stepUp: true,
    });
    const revision = this.revision(raw);
    const b = parse(DirectoryPublish, body);
    return this.refused(
      ctx.adminId,
      idempotent(
        this.db,
        this.sessions.digester,
        ctx.adminId,
        req,
        `safety.publish:${revision}`,
        b,
        async (c) => {
          await c.query(
            'SELECT pg_advisory_xact_lock(hashtextextended($1, 4))',
            ['safety_directory'],
          );
          const r = await this.lock(c, revision);
          this.exact(r, b.hash);
          if (r.status === 'published') return { data: view(r) };
          if (r.status !== 'approved' || !(await this.approved(c, r))) {
            throw Errors.conflict(
              'not_approved',
              'All reviews must approve this revision first',
            );
          }
          const involved = await c.query(
            `SELECT 1 FROM safety_directory_review
              WHERE revision = $1 AND content_hash = $2 AND reviewer_id = $3`,
            [r.revision, r.content_hash, ctx.adminId],
          );
          if (r.author_id === ctx.adminId || involved.rowCount) {
            throw new Refusal(
              409,
              'not_independent',
              'The publisher must be neither author nor reviewer',
            );
          }
          const now = (await c.query<{ now: Date }>('SELECT now()')).rows[0]!
            .now;
          if (expiredEntries(r.entries, now).length > 0) {
            throw Errors.conflict(
              'resource_expired',
              'Approved entries are past their expiry; verify them again',
            );
          }
          await c.query(
            `UPDATE safety_directory SET status = 'superseded' WHERE status = 'published'`,
          );
          await c.query(
            `UPDATE safety_directory SET status = 'published', published_at = now(), publisher_id = $2
              WHERE revision = $1`,
            [revision, ctx.adminId],
          );
          const release = await writeRelease(
            c,
            this.keyring,
            this.config.CATALOG_TTL_MS,
          );
          await audit(c, {
            actor: ctx.adminId,
            action: 'safety.publish',
            outcome: 'success',
          });
          return {
            data: {
              ...view(r),
              status: 'published',
              releaseSequence: release.sequence,
            },
          };
        },
      ),
    );
  }
}
