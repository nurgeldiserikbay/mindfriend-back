import { join } from 'node:path';
import { loadMigrations, migrate } from '../db/migrate';

export const LEDGER_MIGRATIONS_DIR = join(
  __dirname,
  '..',
  '..',
  'ledger-migrations',
);

/** `npm run ledger:migrate`: the separate deletion ledger database (C68),
 * with its migration credential only. */
async function main() {
  const url = process.env.LEDGER_DATABASE_URL_MIGRATOR;
  if (!url) throw new Error('LEDGER_DATABASE_URL_MIGRATOR is required');
  const applied = await migrate(url, loadMigrations(LEDGER_MIGRATIONS_DIR));
  process.stdout.write(`applied: ${applied.join(', ') || 'none'}\n`);
}

if (require.main === module) {
  main().catch((e: Error) => {
    process.stderr.write(`${e.message}\n`);
    process.exit(1);
  });
}
