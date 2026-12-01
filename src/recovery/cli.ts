import { Pool } from 'pg';
import { z } from 'zod';
import { Keys } from '../crypto/keys';
import { FileDeletionLedger } from './ledger';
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
      LEDGER_PATH: z.string().min(1),
    })
    .parse(process.env);
  const keys = new Keys(env.MF_DIGEST_KEY, env.MF_DATA_KEY, env.MF_ACCESS_KEY);
  const pool = new Pool({ connectionString: env.DATABASE_URL_DELETION_WORKER });
  try {
    const report = await restoreGate(
      pool,
      new FileDeletionLedger(env.LEDGER_PATH, keys),
    );
    process.stdout.write(`${JSON.stringify(report)}\n`);
  } catch (e) {
    process.stderr.write(`restore gate failed: ${(e as Error).message}\n`);
    process.exitCode = 1;
  } finally {
    await pool.end();
  }
}

if (require.main === module) {
  void main();
}
