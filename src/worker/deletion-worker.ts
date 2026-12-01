import { randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { LifecyclePolicy } from '../config';
import type { ArtifactStore } from '../storage/artifact-store';

export type DeletionOutcome = 'idle' | 'completed' | 'retry' | 'lease_lost';

/**
 * Account purge worker (doc 50 manifest, doc 51 claim_deletion /
 * purge_owner_batch / finish_deletion). Bounded batches, lease-fenced; the
 * owner comes from the durable job, never from input.
 */
export class DeletionWorker {
  readonly workerId = randomUUID();

  constructor(
    private readonly pool: Pool,
    private readonly policy: { leaseFor: string; batch: number } = {
      leaseFor: LifecyclePolicy.leaseFor,
      batch: LifecyclePolicy.purgeBatch,
    },
  ) {}

  /** Claims one job and purges it as far as it can. */
  async runOnce(opts: { maxBatches?: number } = {}): Promise<DeletionOutcome> {
    const lease = randomUUID();
    const claim = await this.pool.query<{ job_id: string }>(
      'SELECT job_id FROM public.deletion_claim($1, $2, $3::interval)',
      [this.workerId, lease, this.policy.leaseFor],
    );
    const jobId = claim.rows[0]?.job_id;
    if (!jobId) return 'idle';
    try {
      let batches = 0;
      for (;;) {
        if (opts.maxBatches !== undefined && batches >= opts.maxBatches) {
          await this.release(jobId, lease);
          return 'retry';
        }
        const r = await this.pool.query<{
          step: string | null;
          removed: number;
        }>(
          'SELECT step, removed FROM public.deletion_purge_batch($1, $2, $3)',
          [jobId, lease, this.policy.batch],
        );
        batches++;
        if (r.rows[0]!.removed === 0) break;
        const hb = await this.pool.query<{ ok: boolean }>(
          'SELECT public.deletion_heartbeat($1, $2, $3::interval) AS ok',
          [jobId, lease, this.policy.leaseFor],
        );
        if (!hb.rows[0]?.ok) return 'lease_lost';
      }
      const done = await this.pool.query<{ r: string }>(
        'SELECT public.deletion_finish($1, $2) AS r',
        [jobId, lease],
      );
      const outcome = done.rows[0]!.r as DeletionOutcome;
      // Waiting on artifact cleanup: let the next claim retry.
      if (outcome === 'retry') await this.release(jobId, lease);
      return outcome;
    } catch (e) {
      if ((e as Error).message === 'lease_lost') return 'lease_lost';
      await this.release(jobId, lease).catch(() => undefined);
      throw e;
    }
  }

  private async release(jobId: string, lease: string): Promise<void> {
    await this.pool.query('SELECT public.deletion_release($1, $2)', [
      jobId,
      lease,
    ]);
  }
}

export type CleanupOutcome = 'idle' | 'verified' | 'requeued' | 'lease_lost';

/**
 * Durable artifact cleanup (doc 50): delete, then confirm absence; the
 * database refuses verification while an upload may still land.
 */
export class CleanupWorker {
  readonly workerId = randomUUID();

  constructor(
    private readonly pool: Pool,
    private readonly store: ArtifactStore,
    private readonly leaseFor: string = LifecyclePolicy.leaseFor,
  ) {}

  async runOnce(): Promise<CleanupOutcome> {
    const lease = randomUUID();
    const claim = await this.pool.query<{ id: string; object_key: string }>(
      'SELECT id, object_key FROM public.cleanup_claim($1, $2, $3::interval)',
      [this.workerId, lease, this.leaseFor],
    );
    const job = claim.rows[0];
    if (!job) return 'idle';
    let absent = false;
    try {
      await this.store.delete(job.object_key);
      absent = !(await this.store.exists(job.object_key));
    } catch {
      absent = false;
    }
    const r = await this.pool.query<{ r: string }>(
      'SELECT public.cleanup_done($1, $2, $3) AS r',
      [job.id, lease, absent],
    );
    return r.rows[0]!.r as CleanupOutcome;
  }
}
