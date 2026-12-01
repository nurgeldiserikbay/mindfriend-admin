import { Controller, Get, Inject, Res } from '@nestjs/common';
import type { Response } from 'express';
import { Config } from '../config';
import { Database } from '../db/database';
import { CONFIG, DATABASE } from '../tokens';

/** Probes outside the API prefix; liveness touches nothing (INF09). */
@Controller('health')
export class ProbeController {
  constructor(
    @Inject(DATABASE) private readonly db: Database,
    @Inject(CONFIG) private readonly config: Config,
  ) {}

  @Get('live')
  live() {
    return { ok: true };
  }

  @Get('ready')
  async ready(@Res({ passthrough: true }) res: Response) {
    const timeout = new Promise<never>((_, reject) =>
      setTimeout(
        () => reject(new Error('timeout')),
        this.config.DB_PROBE_TIMEOUT_MS,
      ).unref(),
    );
    try {
      await Promise.race([this.db.pool.query('SELECT 1'), timeout]);
      return { ok: true };
    } catch {
      res.status(503);
      return { ok: false };
    }
  }
}
