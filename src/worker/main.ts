import { Logger } from '@nestjs/common';
import { Pool } from 'pg';
import { z } from 'zod';
import { Keys } from '../crypto/keys';
import { FilesystemArtifactStore } from '../storage/artifact-store';
import { CleanupWorker, DeletionWorker } from './deletion-worker';
import { ExportWorker } from './export-worker';
import { RetentionWorker } from './retention-worker';

const schema = z.object({
  NODE_ENV: z
    .enum(['development', 'test', 'production'])
    .default('development'),
  DATABASE_URL_EXPORT_WORKER: z.string().min(1),
  DATABASE_URL_DELETION_WORKER: z.string().min(1),
  MF_DIGEST_KEY: z.string().min(43),
  MF_DATA_KEY: z.string().min(43),
  MF_ACCESS_KEY: z.string().min(43),
  ARTIFACT_STORE: z.enum(['filesystem']).default('filesystem'),
  ARTIFACT_DIR: z.string().default('artifacts'),
  WORKER_POLL_MS: z.coerce.number().int().positive().default(2000),
});

/**
 * Background workers: export, account purge, artifact cleanup. Each loop
 * drains its queue, then sleeps. Errors are counted, never logged with
 * payloads (INF05).
 */
async function main() {
  const env = schema.parse(process.env);
  if (env.NODE_ENV === 'production' && env.ARTIFACT_STORE === 'filesystem') {
    throw new Error('object storage provider is an owner decision');
  }
  const keys = new Keys(env.MF_DIGEST_KEY, env.MF_DATA_KEY, env.MF_ACCESS_KEY);
  const store = new FilesystemArtifactStore(env.ARTIFACT_DIR);
  const exportPool = new Pool({
    connectionString: env.DATABASE_URL_EXPORT_WORKER,
    max: 2,
  });
  const deletionPool = new Pool({
    connectionString: env.DATABASE_URL_DELETION_WORKER,
    max: 2,
  });
  const loops: { name: string; run: () => Promise<string> }[] = [
    {
      name: 'export',
      run: () => new ExportWorker(exportPool, keys, store).runOnce(),
    },
    { name: 'deletion', run: () => new DeletionWorker(deletionPool).runOnce() },
    {
      name: 'retention',
      run: () => new RetentionWorker(deletionPool).runOnce(),
    },
    {
      name: 'cleanup',
      run: () => new CleanupWorker(deletionPool, store).runOnce(),
    },
  ];
  const log = new Logger('worker');
  let stopping = false;
  process.once('SIGTERM', () => (stopping = true));
  process.once('SIGINT', () => (stopping = true));
  while (!stopping) {
    let busy = false;
    for (const loop of loops) {
      try {
        const r = await loop.run();
        if (r !== 'idle') busy = true;
      } catch (e) {
        log.error(`worker ${loop.name} failed: ${(e as Error).name}`);
      }
    }
    if (!busy) await new Promise((r) => setTimeout(r, env.WORKER_POLL_MS));
  }
  await Promise.all([exportPool.end(), deletionPool.end()]);
}

if (require.main === module) {
  void main();
}
