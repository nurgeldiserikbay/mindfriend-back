import { Controller, Get, Inject, Res } from '@nestjs/common';
import type { Response } from 'express';
import { Config } from '../config';
import { Database } from '../db/database';
import { CONFIG, DATABASE } from '../tokens';

/** Liveness never touches dependencies; readiness is bounded (INF09). */
@Controller('health')
export class HealthController {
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
    const probe = Promise.all([
      this.db.auth.query('SELECT 1'),
      this.db.user.query('SELECT 1'),
    ]);
    const timeout = new Promise<never>((_, reject) =>
      setTimeout(
        () => reject(new Error('timeout')),
        this.config.DB_PROBE_TIMEOUT_MS,
      ).unref(),
    );
    try {
      await Promise.race([probe, timeout]);
      return { ok: true };
    } catch {
      res.status(503);
      return { ok: false };
    }
  }
}
