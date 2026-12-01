import { migrate } from './migrate';

/** Run with the migration credential only (PRIV-13); never the runtime one. */
async function main() {
  const url = process.env.DATABASE_URL_MIGRATOR;
  if (!url) throw new Error('DATABASE_URL_MIGRATOR is required');
  const applied = await migrate(url);
  process.stdout.write(`applied: ${applied.join(', ') || 'none'}\n`);
}

main().catch((e: Error) => {
  process.stderr.write(`${e.message}\n`);
  process.exit(1);
});
