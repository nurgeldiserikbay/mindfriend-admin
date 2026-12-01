import { Controller, Get, Inject, Req } from '@nestjs/common';
import type { Request } from 'express';
import { SessionService } from '../auth/session.service';
import { Errors } from '../common/errors';
import { Database } from '../db/database';
import { DATABASE } from '../tokens';
import { latestRelease } from './catalog';

/**
 * The latest signed release, byte-exact, for the release preview (A08) and
 * for the distribution pipeline to copy to signed content storage (doc 34).
 * Clients never call the admin origin.
 */
@Controller('catalog')
export class CatalogController {
  constructor(
    @Inject(DATABASE) private readonly db: Database,
    private readonly sessions: SessionService,
  ) {}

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
}
