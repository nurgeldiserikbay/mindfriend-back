import { createHash, randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { LifecyclePolicy } from '../config';
import { Keys } from '../crypto/keys';
import { zip } from '../export/zip';
import type { ArtifactStore } from '../storage/artifact-store';

/** Categories in archive order; each becomes `<kind>.json`. */
export const EXPORT_KINDS = [
  'account',
  'devices',
  'consents',
  'termsAcceptances',
  'goals',
  'enrollments',
  'enrollmentTransitions',
  'tasks',
  'taskEvents',
  'observations',
  'checkIns',
  'journalEntries',
  'adaptationProposals',
] as const;

const BLOCKERS = new Set(['account_inactive', 'consent_changed']);

export const artifactAad = (key: string) => `export-artifact:${key}`;

export type ExportOutcome =
  'idle' | 'completed' | 'rejected' | 'lease_lost' | 'failed';

/**
 * Export worker (doc 51 claim_export / read_export_page / finish_export).
 * Builds a ZIP of the owner's cloud records, seals it with the data key
 * and publishes it only through a registered upload intent.
 */
export class ExportWorker {
  readonly workerId = randomUUID();

  constructor(
    private readonly pool: Pool,
    private readonly keys: Keys,
    private readonly store: ArtifactStore,
    private readonly policy: {
      leaseFor: string;
      pageSize: number;
      maxBytes: number;
    } = {
      leaseFor: LifecyclePolicy.leaseFor,
      pageSize: LifecyclePolicy.exportPageSize,
      maxBytes: LifecyclePolicy.exportMaxBytes,
    },
  ) {}

  async runOnce(): Promise<ExportOutcome> {
    const lease = randomUUID();
    const claim = await this.pool.query<{ job_id: string }>(
      'SELECT job_id FROM public.export_claim($1, $2, $3::interval)',
      [this.workerId, lease, this.policy.leaseFor],
    );
    const jobId = claim.rows[0]?.job_id;
    if (!jobId) return 'idle';
    try {
      return await this.process(jobId, lease);
    } catch (e) {
      const code = (e as Error).message;
      if (code === 'lease_lost') return 'lease_lost';
      const failure = BLOCKERS.has(code)
        ? code
        : code === 'too_large'
          ? 'too_large'
          : 'error';
      await this.pool.query('SELECT public.export_fail($1, $2, $3)', [
        jobId,
        lease,
        failure,
      ]);
      return 'failed';
    }
  }

  private async process(jobId: string, lease: string): Promise<ExportOutcome> {
    const files: { name: string; data: Buffer }[] = [];
    const counts: Record<string, number> = {};
    let total = 0;
    for (const kind of EXPORT_KINDS) {
      const rows: unknown[] = [];
      let after: string | null = null;
      for (;;) {
        const page: { rows: { id: string; body: Record<string, unknown> }[] } =
          await this.pool.query(
            'SELECT id, body FROM public.export_read_page($1, $2, $3, $4, $5)',
            [jobId, lease, kind, after, this.policy.pageSize],
          );
        for (const r of page.rows) rows.push(this.present(kind, r.body));
        if (page.rows.length < this.policy.pageSize) break;
        after = page.rows[page.rows.length - 1]!.id;
        await this.heartbeat(jobId, lease);
      }
      const data = Buffer.from(JSON.stringify(rows, null, 1));
      total += data.length;
      if (total > this.policy.maxBytes) throw new Error('too_large');
      counts[kind] = rows.length;
      files.push({ name: `${kind}.json`, data });
    }
    const manifest = {
      format: 'mindfriend-cloud-export',
      version: 1,
      exportedAt: new Date().toISOString(),
      counts,
      notes: [
        'Journal entries stay encrypted with the key on your device.',
        'Only records synced to the cloud are included; local-only data stays on the device.',
      ],
    };
    files.unshift({
      name: 'manifest.json',
      data: Buffer.from(JSON.stringify(manifest, null, 1)),
    });

    const intent = await this.pool.query<{ object_key: string }>(
      'SELECT object_key FROM public.export_begin_upload($1, $2)',
      [jobId, lease],
    );
    const key = intent.rows[0]?.object_key;
    if (!key) return 'lease_lost';
    const sealed = this.keys.seal(zip(files), artifactAad(key));
    await this.store.put(key, sealed);
    const digest = createHash('sha256').update(sealed).digest();
    const done = await this.pool.query<{ r: string }>(
      'SELECT public.export_finish($1, $2, $3, $4, $5) AS r',
      [jobId, lease, key, digest, sealed.length],
    );
    return done.rows[0]!.r as ExportOutcome;
  }

  private present(kind: string, body: Record<string, unknown>): unknown {
    if (kind !== 'account') return body;
    const { emailCiphertext, ...rest } = body as {
      emailCiphertext: string;
    } & Record<string, unknown>;
    return {
      ...rest,
      email: this.keys
        .open(Buffer.from(emailCiphertext, 'base64'), 'email')
        .toString('utf8'),
    };
  }

  private async heartbeat(jobId: string, lease: string): Promise<void> {
    const r = await this.pool.query<{ ok: boolean }>(
      'SELECT public.export_heartbeat($1, $2, $3::interval) AS ok',
      [jobId, lease, this.policy.leaseFor],
    );
    if (!r.rows[0]?.ok) throw new Error('lease_lost');
  }
}
