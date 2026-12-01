import type { Pool } from 'pg';
import { LifecyclePolicy } from '../config';

/** Retention purge (doc 50): bounded, idempotent, safe to re-run (RET-07). */
export class RetentionWorker {
  constructor(
    private readonly pool: Pool,
    private readonly batch: number = LifecyclePolicy.purgeBatch,
  ) {}

  async runOnce(): Promise<'idle' | 'purged'> {
    const r = await this.pool.query<{ item: string; removed: number }>(
      'SELECT item, removed FROM public.retention_purge($1, $2::interval, $3::interval, $4::interval)',
      [
        this.batch,
        LifecyclePolicy.purgeGrace,
        LifecyclePolicy.feedRetention,
        LifecyclePolicy.receiptRetention,
      ],
    );
    return r.rows.some((x) => x.removed > 0) ? 'purged' : 'idle';
  }
}
