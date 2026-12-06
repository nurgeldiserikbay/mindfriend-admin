import {
  Body,
  Controller,
  Get,
  HttpCode,
  Inject,
  Param,
  Patch,
  Post,
  Query,
  Req,
} from '@nestjs/common';
import type { Request } from 'express';
import { createHash, randomUUID } from 'node:crypto';
import { audit } from '../audit/audit';
import { SessionService } from '../auth/session.service';
import { canonicalJson } from '../common/canonical';
import { Errors, Refusal } from '../common/errors';
import { idempotent } from '../common/idempotency';
import { parse, parseId } from '../common/validation';
import { Config } from '../config';
import { Database, Db } from '../db/database';
import { CONFIG, DATABASE, SIGNER } from '../tokens';
import { assertDirectoryCurrent, writeRelease } from '../catalog/catalog';
import type { ContentKeyring } from '../catalog/signer';
import { CardBody, DraftBody, ListQuery, Review, Transition } from './schemas';
import { z } from 'zod';

type Status =
  | 'draft'
  | 'submitted'
  | 'in_review'
  | 'approved'
  | 'rejected'
  | 'published'
  | 'retired'
  | 'revoked';

interface Row {
  id: string;
  program_id: string;
  locale: string;
  revision: number;
  content_hash: string;
  title: string;
  card_ids: string[];
  cards: CardBody[];
  author_id: string;
  status: Status;
}

const KINDS = ['clinical', 'license', 'locale'] as const;
const FROZEN: Status[] = ['published', 'retired', 'revoked'];

export const contentHash = (b: z.infer<typeof DraftBody>) =>
  createHash('sha256')
    .update(
      canonicalJson({
        programId: b.programId,
        locale: b.locale,
        title: b.title,
        cards: b.cards,
      }),
    )
    .digest('hex');

const view = (r: Row) => ({
  id: r.id,
  revision: r.revision,
  hash: r.content_hash,
  status: r.status,
});

/**
 * Doc 29 workflow: draft -> submitted -> in_review -> approved/rejected ->
 * published -> retired/revoked. Every check runs on the server in the same
 * transaction as the change, under a row lock (doc 31 Enforcement).
 */
@Controller('drafts')
export class ContentController {
  constructor(
    @Inject(DATABASE) private readonly db: Database,
    @Inject(CONFIG) private readonly config: Config,
    @Inject(SIGNER) private readonly keyring: ContentKeyring,
    private readonly sessions: SessionService,
  ) {}

  private release(c: Db) {
    return writeRelease(c, this.keyring, this.config.CATALOG_TTL_MS);
  }

  private async lock(c: Db, id: string): Promise<Row> {
    const r = (
      await c.query<Row>(
        `SELECT id, program_id, locale, revision, content_hash, title, card_ids, cards, author_id, status
           FROM content_draft WHERE id = $1 FOR UPDATE`,
        [id],
      )
    ).rows[0];
    if (!r) throw Errors.notFound();
    return r;
  }

  private exact(r: Row, b: { revision: number; hash: string }) {
    if (r.revision !== b.revision || r.content_hash !== b.hash) {
      throw Errors.conflict(
        'stale_revision',
        'Content changed; reload and review again',
      );
    }
  }

  private async event(
    c: Db,
    r: Row,
    actor: string,
    action: string,
    reason: string | null,
  ) {
    await c.query(
      `INSERT INTO draft_event(id, draft_id, actor_id, action, revision, content_hash, reason)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [randomUUID(), r.id, actor, action, r.revision, r.content_hash, reason],
    );
    await audit(c, {
      actor,
      action: `draft.${action}`,
      target: r.id,
      outcome: 'success',
    });
  }

  /** Separation-of-duties refusals are audited without secrets (PERM02). */
  private async auditRefusal<T>(actor: string, p: Promise<T>): Promise<T> {
    try {
      return await p;
    } catch (e) {
      if (e instanceof Refusal) {
        await this.sessions.deny(actor, 'draft.refused', e.code);
      }
      throw e;
    }
  }

  @Get()
  async list(@Req() req: Request, @Query() q: unknown) {
    await this.sessions.authenticate(req, {
      action: 'draft.list',
      roles: ['editor', 'reviewer', 'publisher', 'auditor'],
    });
    const f = parse(ListQuery, q);
    const r = await this.db.pool.query<Row>(
      `SELECT id, revision, content_hash, status FROM content_draft
        WHERE ($1::text IS NULL OR status = $1) AND ($2::text IS NULL OR program_id = $2)
        ORDER BY updated_at DESC, id LIMIT 100`,
      [f.status ?? null, f.programId ?? null],
    );
    return { data: r.rows.map(view) };
  }

  /** Full draft with current-revision reviews for the review screen (gap C52). */
  @Get(':id')
  async get(@Req() req: Request, @Param('id') rawId: string) {
    await this.sessions.authenticate(req, {
      action: 'draft.read',
      roles: ['editor', 'reviewer', 'publisher', 'auditor'],
    });
    const id = parseId(rawId);
    const r = (
      await this.db.pool.query<Row>(
        `SELECT id, program_id, locale, revision, content_hash, title, card_ids, cards, author_id, status
           FROM content_draft WHERE id = $1`,
        [id],
      )
    ).rows[0];
    if (!r) throw Errors.notFound();
    const reviews = await this.db.pool.query<{
      kind: string;
      decision: string;
      reviewer_id: string;
      expires_at: Date;
    }>(
      `SELECT kind, decision, reviewer_id, expires_at FROM draft_review
        WHERE draft_id = $1 AND revision = $2 AND content_hash = $3 ORDER BY created_at`,
      [r.id, r.revision, r.content_hash],
    );
    return {
      data: {
        ...view(r),
        programId: r.program_id,
        locale: r.locale,
        title: r.title,
        cards: r.cards,
        authorId: r.author_id,
        reviews: reviews.rows.map((x) => ({
          kind: x.kind,
          decision: x.decision,
          reviewerId: x.reviewer_id,
          expiresAt: x.expires_at.toISOString(),
        })),
      },
    };
  }

  @Post()
  @HttpCode(200)
  async create(@Req() req: Request, @Body() body: unknown) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'draft.create',
      write: true,
      roles: ['editor'],
    });
    const b = parse(DraftBody, body);
    return idempotent(
      this.db,
      this.sessions.digester,
      ctx.adminId,
      req,
      'draft.create',
      b,
      async (c) => {
        const r = (
          await c.query<Row>(
            `INSERT INTO content_draft(id, program_id, locale, revision, content_hash, title, card_ids, cards, author_id, status)
           VALUES ($1, $2, $3, 1, $4, $5, $6, $7::jsonb, $8, 'draft')
           RETURNING id, program_id, locale, revision, content_hash, title, card_ids, cards, author_id, status`,
            [
              randomUUID(),
              b.programId,
              b.locale,
              contentHash(b),
              b.title,
              b.cards.map((x) => x.id),
              JSON.stringify(b.cards),
              ctx.adminId,
            ],
          )
        ).rows[0]!;
        await this.event(c, r, ctx.adminId, 'create', null);
        return { data: view(r) };
      },
    );
  }

  /** Any edit makes a new revision and so invalidates every review (ADM02). */
  @Patch(':id')
  async edit(
    @Req() req: Request,
    @Param('id') rawId: string,
    @Body() body: unknown,
  ) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'draft.edit',
      write: true,
      roles: ['editor'],
    });
    const id = parseId(rawId);
    const b = parse(DraftBody, body);
    const ifMatch = String(req.headers['if-match'] ?? '')
      .replace(/^W\//, '')
      .replace(/"/g, '');
    return idempotent(
      this.db,
      this.sessions.digester,
      ctx.adminId,
      req,
      `draft.edit:${id}`,
      { b, ifMatch },
      async (c) => {
        const r = await this.lock(c, id);
        if (!ifMatch || ifMatch !== r.content_hash) {
          throw Errors.conflict(
            'stale_revision',
            'Content changed; reload first',
          );
        }
        if (FROZEN.includes(r.status)) {
          throw Errors.conflict(
            'immutable',
            'Published content changes only through a new draft',
          );
        }
        if (b.programId !== r.program_id || b.locale !== r.locale) {
          throw Errors.conflict(
            'identity_change',
            'Program and locale are fixed for a draft',
          );
        }
        const hash = contentHash(b);
        if (hash === r.content_hash) return { data: view(r) };
        const n = (
          await c.query<Row>(
            `UPDATE content_draft SET revision = revision + 1, content_hash = $2, title = $3,
             card_ids = $4, cards = $5::jsonb, status = 'draft', updated_at = now()
           WHERE id = $1
           RETURNING id, program_id, locale, revision, content_hash, title, card_ids, cards, author_id, status`,
            [
              id,
              hash,
              b.title,
              b.cards.map((x) => x.id),
              JSON.stringify(b.cards),
            ],
          )
        ).rows[0]!;
        await this.event(c, n, ctx.adminId, 'edit', null);
        return { data: view(n) };
      },
    );
  }

  @Post(':id/submit')
  @HttpCode(200)
  async submit(
    @Req() req: Request,
    @Param('id') rawId: string,
    @Body() body: unknown,
  ) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'draft.submit',
      write: true,
      roles: ['editor'],
    });
    const id = parseId(rawId);
    const b = parse(Transition, body);
    return idempotent(
      this.db,
      this.sessions.digester,
      ctx.adminId,
      req,
      `draft.submit:${id}`,
      b,
      async (c) => {
        const r = await this.lock(c, id);
        this.exact(r, b);
        if (r.status !== 'draft') {
          throw Errors.conflict(
            'invalid_transition',
            'Only a draft can be submitted',
          );
        }
        if (r.cards.length === 0) {
          throw Errors.conflict(
            'incomplete',
            'Add at least one card before submitting',
          );
        }
        const n = (
          await c.query<Row>(
            `UPDATE content_draft SET status = 'submitted', updated_at = now() WHERE id = $1
           RETURNING id, program_id, locale, revision, content_hash, title, card_ids, cards, author_id, status`,
            [id],
          )
        ).rows[0]!;
        await this.event(c, n, ctx.adminId, 'submit', b.reason);
        return { data: view(n) };
      },
    );
  }

  /** Latest unexpired decision per kind for the current revision and hash. */
  private async decisions(c: Db, r: Row) {
    const rows = (
      await c.query<{ kind: string; decision: string; live: boolean }>(
        `SELECT DISTINCT ON (kind) kind, decision, expires_at > now() AS live
           FROM draft_review WHERE draft_id = $1 AND revision = $2 AND content_hash = $3
          ORDER BY kind, created_at DESC`,
        [r.id, r.revision, r.content_hash],
      )
    ).rows;
    return new Map(rows.map((x) => [x.kind, x]));
  }

  @Post(':id/reviews')
  @HttpCode(200)
  async review(
    @Req() req: Request,
    @Param('id') rawId: string,
    @Body() body: unknown,
  ) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'draft.review',
      write: true,
      roles: ['reviewer'],
    });
    const id = parseId(rawId);
    const b = parse(Review, body);
    const out = idempotent(
      this.db,
      this.sessions.digester,
      ctx.adminId,
      req,
      `draft.review:${id}`,
      b,
      async (c) => {
        const r = await this.lock(c, id);
        this.exact(r, b);
        if (r.status !== 'submitted' && r.status !== 'in_review') {
          throw Errors.conflict(
            'invalid_transition',
            'Draft is not awaiting review',
          );
        }
        // ADM01, PERM02: the author never reviews, whatever roles they hold.
        if (r.author_id === ctx.adminId) {
          throw new Refusal(
            409,
            'self_review',
            'Authors cannot review their own content',
          );
        }
        const q = await c.query(
          `SELECT 1 FROM reviewer_qualification
          WHERE admin_id = $1 AND kind = $2 AND locale = CASE WHEN $2 = 'locale' THEN $3 ELSE '*' END`,
          [ctx.adminId, b.kind, r.locale],
        );
        if (!q.rowCount) {
          throw new Refusal(
            403,
            'not_qualified',
            'No qualification for this review type',
          );
        }
        const dup = await c.query(
          `SELECT 1 FROM draft_review WHERE draft_id = $1 AND revision = $2 AND content_hash = $3
           AND reviewer_id = $4 AND kind = $5`,
          [r.id, r.revision, r.content_hash, ctx.adminId, b.kind],
        );
        if (dup.rowCount) {
          throw Errors.conflict(
            'already_reviewed',
            'You already reviewed this revision',
          );
        }
        await c.query(
          `INSERT INTO draft_review(id, draft_id, revision, content_hash, reviewer_id, kind, decision, reason, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now() + $9 * interval '1 millisecond')`,
          [
            randomUUID(),
            r.id,
            r.revision,
            r.content_hash,
            ctx.adminId,
            b.kind,
            b.decision,
            b.reason,
            this.config.ADMIN_REVIEW_TTL_MS,
          ],
        );
        const d = await this.decisions(c, r);
        const status: Status =
          b.decision === 'reject'
            ? 'rejected'
            : KINDS.every(
                  (k) => d.get(k)?.decision === 'approve' && d.get(k)?.live,
                )
              ? 'approved'
              : 'in_review';
        const n = (
          await c.query<Row>(
            `UPDATE content_draft SET status = $2, updated_at = now() WHERE id = $1
           RETURNING id, program_id, locale, revision, content_hash, title, card_ids, cards, author_id, status`,
            [id, status],
          )
        ).rows[0]!;
        await this.event(c, n, ctx.adminId, 'review', b.reason || null);
        return { data: view(n) };
      },
    );
    return this.auditRefusal(ctx.adminId, out);
  }

  /**
   * Publication needs all three current, unexpired approvals for the exact
   * hash, a publisher independent of author and reviewers, and fresh step-up.
   * Serialized per program and locale; a repeat is idempotent (ADM10).
   */
  @Post(':id/publish')
  @HttpCode(200)
  async publish(
    @Req() req: Request,
    @Param('id') rawId: string,
    @Body() body: unknown,
  ) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'draft.publish',
      write: true,
      roles: ['publisher'],
      stepUp: true,
    });
    const id = parseId(rawId);
    const b = parse(Transition, body);
    const out = idempotent(
      this.db,
      this.sessions.digester,
      ctx.adminId,
      req,
      `draft.publish:${id}`,
      b,
      async (c) => {
        const pre = (
          await c.query<{ program_id: string; locale: string }>(
            'SELECT program_id, locale FROM content_draft WHERE id = $1',
            [id],
          )
        ).rows[0];
        if (!pre) throw Errors.notFound();
        await c.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 1))', [
          `${pre.program_id}:${pre.locale}`,
        ]);
        const r = await this.lock(c, id);
        this.exact(r, b);
        if (r.status === 'published') return { data: view(r) };
        if (r.status === 'revoked') {
          throw Errors.conflict(
            'revoked',
            'Revoked content can never be published again',
          );
        }
        if (r.status !== 'approved') {
          throw Errors.conflict(
            'not_approved',
            'All reviews must approve this revision first',
          );
        }
        const d = await this.decisions(c, r);
        for (const k of KINDS) {
          const x = d.get(k);
          if (x?.decision !== 'approve') {
            throw Errors.conflict('not_approved', `Missing ${k} approval`);
          }
          if (!x.live)
            throw Errors.conflict(
              'approval_expired',
              `The ${k} approval expired`,
            );
        }
        const independent = await c.query(
          `SELECT 1 FROM draft_review WHERE draft_id = $1 AND revision = $2 AND reviewer_id = $3
         UNION ALL SELECT 1 WHERE $4::uuid = $3`,
          [r.id, r.revision, ctx.adminId, r.author_id],
        );
        if (independent.rowCount) {
          throw new Refusal(
            409,
            'not_independent',
            'Publisher must not be the author or a reviewer',
          );
        }
        // The previous live publication of this program and locale is superseded.
        const prev = await c.query<{ draft_id: string }>(
          `UPDATE publication SET retired_at = now()
          WHERE program_id = $1 AND locale = $2 AND retired_at IS NULL AND revoked_at IS NULL
        RETURNING draft_id`,
          [r.program_id, r.locale],
        );
        for (const p of prev.rows) {
          await c.query(
            `UPDATE content_draft SET status = 'retired', updated_at = now() WHERE id = $1`,
            [p.draft_id],
          );
        }
        const publishedAt = (await c.query<{ now: Date }>('SELECT now()'))
          .rows[0]!.now;
        const manifest = {
          draftId: r.id,
          programId: r.program_id,
          locale: r.locale,
          revision: r.revision,
          contentHash: r.content_hash,
          publishedAt: publishedAt.toISOString(),
        };
        await c.query(
          `INSERT INTO publication(id, draft_id, program_id, locale, revision, content_hash, publisher_id, manifest_hash, published_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
          [
            randomUUID(),
            r.id,
            r.program_id,
            r.locale,
            r.revision,
            r.content_hash,
            ctx.adminId,
            createHash('sha256').update(canonicalJson(manifest)).digest('hex'),
            publishedAt,
          ],
        );
        const n = (
          await c.query<Row>(
            `UPDATE content_draft SET status = 'published', updated_at = now() WHERE id = $1
           RETURNING id, program_id, locale, revision, content_hash, title, card_ids, cards, author_id, status`,
            [id],
          )
        ).rows[0]!;
        await assertDirectoryCurrent(c);
        await this.event(c, n, ctx.adminId, 'publish', b.reason);
        await this.release(c);
        return { data: view(n) };
      },
    );
    return this.auditRefusal(ctx.adminId, out);
  }

  private async end(
    req: Request,
    rawId: string,
    body: unknown,
    action: 'revoke' | 'retire',
  ) {
    const ctx = await this.sessions.authenticate(req, {
      action: `draft.${action}`,
      write: true,
      roles: ['publisher', 'security_admin'],
      stepUp: true,
    });
    const id = parseId(rawId);
    const b = parse(Transition, body);
    return idempotent(
      this.db,
      this.sessions.digester,
      ctx.adminId,
      req,
      `draft.${action}:${id}`,
      b,
      async (c) => {
        const r = await this.lock(c, id);
        this.exact(r, b);
        const target: Status = action === 'revoke' ? 'revoked' : 'retired';
        if (r.status === target) return { data: view(r) };
        const allowed: Status[] =
          action === 'revoke'
            ? ['approved', 'published', 'retired']
            : ['published'];
        if (!allowed.includes(r.status)) {
          throw Errors.conflict(
            'invalid_transition',
            `Cannot ${action} content in status ${r.status}`,
          );
        }
        await c.query(
          `UPDATE publication SET ${action === 'revoke' ? 'revoked_at' : 'retired_at'} = now()
          WHERE draft_id = $1 AND ${action === 'revoke' ? 'revoked_at' : 'retired_at'} IS NULL`,
          [id],
        );
        const n = (
          await c.query<Row>(
            `UPDATE content_draft SET status = $2, updated_at = now() WHERE id = $1
           RETURNING id, program_id, locale, revision, content_hash, title, card_ids, cards, author_id, status`,
            [id, target],
          )
        ).rows[0]!;
        await this.event(c, n, ctx.adminId, action, b.reason);
        // Only a change to the live catalog needs a new signed release.
        if (r.status !== 'approved') await this.release(c);
        return { data: view(n) };
      },
    );
  }

  /** Emergency revocation cannot be undone (doc 29). */
  @Post(':id/revoke')
  @HttpCode(200)
  revoke(@Req() req: Request, @Param('id') id: string, @Body() body: unknown) {
    return this.end(req, id, body, 'revoke');
  }

  @Post(':id/retire')
  @HttpCode(200)
  retire(@Req() req: Request, @Param('id') id: string, @Body() body: unknown) {
    return this.end(req, id, body, 'retire');
  }
}
