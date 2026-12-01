import { readFileSync } from 'node:fs';
import { Pool } from 'pg';
import { importRelease, parseKeys } from './import';

/**
 * DATABASE_URL_CATALOG=... CONTENT_PUBLIC_KEYS='{"key-id":"<spki base64>"}' \
 *   npm run import-catalog -- release.json
 */
async function main() {
  const url = process.env.DATABASE_URL_CATALOG;
  const file = process.argv[2];
  if (!url || !file)
    throw new Error('usage: DATABASE_URL_CATALOG=... import-catalog <file>');
  const keys = parseKeys(process.env.CONTENT_PUBLIC_KEYS);
  const release = JSON.parse(readFileSync(file, 'utf8')) as never;
  const pool = new Pool({ connectionString: url, max: 1 });
  try {
    const r = await importRelease(pool, keys, release);
    process.stdout.write(
      `imported release ${r.sequence}: ${r.approved} live, ${r.revoked} revoked\n`,
    );
  } finally {
    await pool.end();
  }
}

main().catch((e: Error) => {
  process.stderr.write(`${e.message}\n`);
  process.exit(1);
});
