import { Pool } from 'pg';
import { z } from 'zod';
import { Keys } from '../crypto/keys';
import { pruneLedger } from './ledger';

/**
 * `npm run ledger:prune` (C68, doc 50): removes deletion ledger entries past
 * retain_until behind a new chain checkpoint, with the pruner login only.
 * Schedule it daily; it is idempotent and bounded.
 */
async function main() {
  const env = z
    .object({
      LEDGER_DATABASE_URL_PRUNER: z.string().min(1),
      MF_DIGEST_KEY: z.string().min(43),
      MF_DATA_KEY: z.string().min(43),
      MF_ACCESS_KEY: z.string().min(43),
      LEDGER_PRUNE_LIMIT: z.coerce.number().int().positive().default(10_000),
    })
    .parse(process.env);
  const keys = new Keys(env.MF_DIGEST_KEY, env.MF_DATA_KEY, env.MF_ACCESS_KEY);
  const pool = new Pool({
    connectionString: env.LEDGER_DATABASE_URL_PRUNER,
    max: 1,
  });
  try {
    const r = await pruneLedger(pool, keys, new Date(), env.LEDGER_PRUNE_LIMIT);
    process.stdout.write(`${JSON.stringify(r)}\n`);
  } finally {
    await pool.end();
  }
}

if (require.main === module) {
  main().catch((e: Error) => {
    process.stderr.write(`ledger prune failed: ${e.message}\n`);
    process.exit(1);
  });
}
