import { randomUUID } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Pool } from 'pg';
import { Signed, signUp } from '../auth/helpers';
import { createTestApp, TestApp } from '../support/harness';
import {
  ArtifactStore,
  FilesystemArtifactStore,
} from '../../src/storage/artifact-store';
import { Keys } from '../../src/crypto/keys';
import { FileDeletionLedger } from '../../src/recovery/ledger';
import { ExportWorker } from '../../src/worker/export-worker';
import {
  CleanupWorker,
  DeletionWorker,
} from '../../src/worker/deletion-worker';

/** Store whose delete can be made to fail, to exercise retries. */
export class FlakyStore extends FilesystemArtifactStore {
  failDeletes = 0;
  override async delete(key: string): Promise<void> {
    if (this.failDeletes > 0) {
      this.failDeletes--;
      throw new Error('storage unavailable');
    }
    return super.delete(key);
  }
}

export interface Env {
  t: TestApp;
  store: FlakyStore;
  exportPool: Pool;
  deletionPool: Pool;
  keys: Keys;
  ledger: FileDeletionLedger;
  ledgerPath: string;
  exportWorker(): ExportWorker;
  deletionWorker(): DeletionWorker;
  cleanupWorker(store?: ArtifactStore): CleanupWorker;
  close(): Promise<void>;
}

export async function createEnv(): Promise<Env> {
  const dir = mkdtempSync(join(tmpdir(), 'mf-artifacts-'));
  const ledgerPath = join(dir, 'ledger', 'deletions.jsonl');
  const t = await createTestApp({ ARTIFACT_DIR: dir, LEDGER_PATH: ledgerPath });
  const store = new FlakyStore(dir);
  // The app reads ARTIFACT_DIR; the workers write through [store] to it.
  const exportPool = new Pool({ connectionString: t.db.exportWorkerUrl });
  const deletionPool = new Pool({ connectionString: t.db.deletionWorkerUrl });
  const keys = new Keys(
    t.config.MF_DIGEST_KEY,
    t.config.MF_DATA_KEY,
    t.config.MF_ACCESS_KEY,
  );
  const ledger = new FileDeletionLedger(ledgerPath, keys);
  await ledger.init();
  return {
    ledger,
    ledgerPath,
    t,
    store,
    exportPool,
    deletionPool,
    keys,
    exportWorker: () => new ExportWorker(exportPool, keys, store),
    deletionWorker: () => new DeletionWorker(deletionPool),
    cleanupWorker: (s = store) => new CleanupWorker(deletionPool, s),
    async close() {
      await exportPool.end();
      await deletionPool.end();
      await t.close();
    },
  };
}

export const bearer = (s: Signed, key: string = randomUUID()) => ({
  Authorization: `Bearer ${s.accessToken}`,
  'Idempotency-Key': key,
});

export const consent = (
  t: TestApp,
  s: Signed,
  purpose: string,
  decision: 'grant' | 'revoke',
) =>
  t
    .http()
    .post('/v1/consents')
    .set(bearer(s))
    .send({ purpose, version: 'privacy-test-1', decision });

export const observation = () => ({
  operationId: randomUUID(),
  entityId: randomUUID(),
  baseRevision: 0,
  kind: 'observation',
  payload: {
    metric: 'screen_minutes',
    date: '2026-12-01',
    source: 'manual',
    coverageState: 'full',
    value: 95,
    scopeHash: 'scope-1',
    timezone: 'Asia/Almaty',
  },
});

export const journal = () => ({
  operationId: randomUUID(),
  entityId: randomUUID(),
  baseRevision: 0,
  kind: 'journalEntry',
  payload: {
    ciphertext: Buffer.from('device-encrypted-bytes').toString('base64'),
    keyVersion: 1,
  },
});

/** Account with sync + diary consent and one observation and journal entry. */
export async function populated(t: TestApp): Promise<Signed> {
  const s = await signUp(t);
  expect((await consent(t, s, 'sync', 'grant')).status).toBe(200);
  expect((await consent(t, s, 'diary_sync', 'grant')).status).toBe(200);
  const r = await t
    .http()
    .post('/v1/sync')
    .set(bearer(s))
    .send({
      cursor: null,
      deviceId: s.deviceId,
      changes: [observation(), journal()],
    });
  expect(r.status).toBe(200);
  return s;
}

/** Ages the session's recent-authentication timestamp past 10 minutes. */
export const staleAuth = (t: TestApp, s: Signed) =>
  t.db.admin.query(
    "UPDATE auth_session SET issued_at = issued_at - interval '1 hour', recent_auth_at = recent_auth_at - interval '1 hour' WHERE id = $1",
    [s.sessionId],
  );

/** Every public table with an owner_id column except deletion evidence. */
export async function ownerRows(
  t: TestApp,
  ownerId: string,
): Promise<Record<string, number>> {
  const tables = await t.db.admin.query<{ table_name: string }>(
    `SELECT table_name FROM information_schema.columns
     WHERE table_schema = 'public' AND column_name = 'owner_id'
       AND table_name NOT IN ('deletion_job', 'deletion_ledger', 'artifact_cleanup')`,
  );
  const out: Record<string, number> = {};
  for (const { table_name } of tables.rows) {
    const r = await t.db.admin.query<{ n: number }>(
      `SELECT count(*)::int AS n FROM public.${table_name} WHERE owner_id = $1`,
      [ownerId],
    );
    if (r.rows[0]!.n > 0) out[table_name] = r.rows[0]!.n;
  }
  const a = await t.db.admin.query<{ n: number }>(
    'SELECT count(*)::int AS n FROM account WHERE id = $1',
    [ownerId],
  );
  if (a.rows[0]!.n > 0) out.account = a.rows[0]!.n;
  return out;
}
