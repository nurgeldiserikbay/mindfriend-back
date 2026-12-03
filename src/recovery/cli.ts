import { Pool } from 'pg';
import { z } from 'zod';
import { Keys } from '../crypto/keys';
import { DeletionLedger, ledgerFromConfig } from './ledger';
import { restoreGate } from './restore';

/**
 * `npm run restore-gate`: exits non-zero, leaving traffic switched off,
 * unless the restored database is reconciled with the deletion ledger.
 */
async function main() {
  const env = z
    .object({
      DATABASE_URL_DELETION_WORKER: z.string().min(1),
      MF_DIGEST_KEY: z.string().min(43),
      MF_DATA_KEY: z.string().min(43),
      MF_ACCESS_KEY: z.string().min(43),
      LEDGER_STORE: z.enum(['filesystem', 'postgres']).default('filesystem'),
      LEDGER_PATH: z.string().default('ledger/deletions.jsonl'),
      LEDGER_DATABASE_URL: z.string().optional(),
    })
    .parse(process.env);
  const keys = new Keys(env.MF_DIGEST_KEY, env.MF_DATA_KEY, env.MF_ACCESS_KEY);
  const pool = new Pool({ connectionString: env.DATABASE_URL_DELETION_WORKER });
  const ledger: DeletionLedger = ledgerFromConfig(env, keys);
  try {
    const report = await restoreGate(pool, ledger);
    process.stdout.write(`${JSON.stringify(report)}\n`);
  } catch (e) {
    process.stderr.write(`restore gate failed: ${(e as Error).message}\n`);
    process.exitCode = 1;
  } finally {
    await pool.end();
    await ledger.close?.();
  }
}

if (require.main === module) {
  void main();
}
