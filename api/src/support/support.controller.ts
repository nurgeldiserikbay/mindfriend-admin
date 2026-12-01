import {
  Body,
  Controller,
  Get,
  HttpCode,
  Inject,
  Param,
  Post,
  Query,
  Req,
} from '@nestjs/common';
import type { Request } from 'express';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { audit } from '../audit/audit';
import { SessionService } from '../auth/session.service';
import { Errors } from '../common/errors';
import { idempotent } from '../common/idempotency';
import { parse, parseId } from '../common/validation';
import { Database } from '../db/database';
import { DATABASE } from '../tokens';

const Reply = z.strictObject({ message: z.string().trim().min(1).max(2000) });
const AuditQuery = z.strictObject({
  before: z.iso.datetime().optional(),
  action: z
    .string()
    .regex(/^[a-z_.]{1,64}$/)
    .optional(),
});

/**
 * Audit reads (auditor, security admin), support tickets (assigned support
 * only), aggregate health (every role). No endpoint reads user journals or
 * progress, changes restrictions or exports user data (ADM08, ADM09, ADM14).
 */
@Controller()
export class OperationsController {
  constructor(
    @Inject(DATABASE) private readonly db: Database,
    private readonly sessions: SessionService,
  ) {}

  @Get('audit')
  async audit(@Req() req: Request, @Query() q: unknown) {
    await this.sessions.authenticate(req, {
      action: 'audit.read',
      roles: ['auditor', 'security_admin'],
    });
    const f = parse(AuditQuery, q);
    const r = await this.db.pool.query<{
      id: string;
      actor_id: string | null;
      action: string;
      outcome: string;
      recorded_at: Date;
    }>(
      `SELECT id, actor_id, action, outcome, recorded_at FROM admin_audit
        WHERE ($1::timestamptz IS NULL OR recorded_at < $1) AND ($2::text IS NULL OR action = $2)
        ORDER BY recorded_at DESC, id LIMIT 100`,
      [f.before ?? null, f.action ?? null],
    );
    // Sanitized: no target, reason or payload leaves the server (PERM08).
    return {
      data: r.rows.map((x) => ({
        id: x.id,
        actorId: x.actor_id,
        action: x.action,
        outcome: x.outcome,
        recordedAt: x.recorded_at.toISOString(),
      })),
    };
  }

  @Get('tickets')
  async tickets(@Req() req: Request) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'ticket.list',
      roles: ['support'],
    });
    const r = await this.db.pool.query<{
      id: string;
      status: string;
      subject: string;
    }>(
      `SELECT id, status, subject FROM support_ticket WHERE assigned_to = $1
        ORDER BY created_at DESC LIMIT 100`,
      [ctx.adminId],
    );
    return { data: r.rows };
  }

  @Post('tickets/:id/replies')
  @HttpCode(200)
  async reply(
    @Req() req: Request,
    @Param('id') rawId: string,
    @Body() body: unknown,
  ) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'ticket.reply',
      write: true,
      roles: ['support'],
    });
    const id = parseId(rawId);
    const b = parse(Reply, body);
    return idempotent(
      this.db,
      this.sessions.digester,
      ctx.adminId,
      req,
      `ticket.reply:${id}`,
      b,
      async (c) => {
        const t = await c.query(
          `SELECT 1 FROM support_ticket WHERE id = $1 AND assigned_to = $2 AND status = 'open' FOR UPDATE`,
          [id, ctx.adminId],
        );
        // PERM07: another agent's ticket looks the same as a missing one.
        if (!t.rowCount) throw Errors.notFound();
        await c.query(
          'INSERT INTO ticket_reply(id, ticket_id, author_id, message) VALUES ($1, $2, $3, $4)',
          [randomUUID(), id, ctx.adminId, b.message],
        );
        await audit(c, {
          actor: ctx.adminId,
          action: 'ticket.reply',
          target: id,
          outcome: 'success',
        });
        return { data: { ok: true as const } };
      },
    );
  }

  @Get('health')
  async health(@Req() req: Request) {
    await this.sessions.authenticate(req, { action: 'health.read' });
    try {
      await this.db.pool.query('SELECT 1');
      return { data: { status: 'ok' as const } };
    } catch {
      return { data: { status: 'unavailable' as const } };
    }
  }
}
