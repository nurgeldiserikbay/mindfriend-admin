import { Body, Controller, HttpCode, Inject, Post, Req } from '@nestjs/common';
import type { Request } from 'express';
import { randomUUID } from 'node:crypto';
import { audit } from '../audit/audit';
import { Errors } from '../common/errors';
import { parse } from '../common/validation';
import { Database } from '../db/database';
import { NewAdmin } from '../auth/schemas';
import { SessionService } from '../auth/session.service';
import { DATABASE } from '../tokens';

/**
 * Creates an identity record without roles or factors; enrollment then needs
 * an invitation approved by a second security admin. Not in admin OpenAPI
 * 0.3 (gap AC-01).
 */
@Controller('admins')
export class AdminsController {
  constructor(
    @Inject(DATABASE) private readonly db: Database,
    private readonly sessions: SessionService,
  ) {}

  @Post()
  @HttpCode(201)
  async create(@Req() req: Request, @Body() body: unknown) {
    const ctx = await this.sessions.authenticate(req, {
      action: 'admin.create',
      write: true,
      roles: ['security_admin'],
      stepUp: true,
    });
    const { email } = parse(NewAdmin, body);
    const id = randomUUID();
    return this.db.tx(async (c) => {
      const r = await c.query(
        `INSERT INTO admin_identity(id, email, created_by) VALUES ($1, $2, $3)
         ON CONFLICT (email) DO NOTHING`,
        [id, email, ctx.adminId],
      );
      if (!r.rowCount) throw Errors.conflict('exists', 'Admin already exists');
      await audit(c, {
        actor: ctx.adminId,
        action: 'admin.create',
        target: id,
        outcome: 'success',
      });
      return { data: { id } };
    });
  }
}
