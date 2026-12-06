import type { Pool } from 'pg';
import { ReleaseError, SignedRelease, verifyRelease } from './release';

/**
 * Applies a verified release with the content publisher login (doc 37):
 * strictly newer sequence only (rollback protection), revoked versions never
 * return, live packages become `approved`, others `retired`.
 */
export async function importRelease(
  pool: Pool,
  keys: Record<string, string>,
  release: SignedRelease,
  now: Date = new Date(),
): Promise<{ sequence: number; approved: number; revoked: number }> {
  const doc = verifyRelease(keys, release);
  if (Date.parse(doc.expiresAt) <= now.getTime())
    throw new ReleaseError('expired_release');
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    await c.query(
      "SELECT pg_advisory_xact_lock(hashtextextended('catalog_import', 0))",
    );
    const last = (
      await c.query<{ seq: number | null }>(
        'SELECT max(sequence) AS seq FROM public.catalog_release',
      )
    ).rows[0]!.seq;
    if (last !== null && doc.sequence <= last)
      throw new ReleaseError('stale_sequence');
    // INF07: a key once revoked by any accepted release never signs again.
    const revokedKey = await c.query(
      `SELECT 1 FROM public.catalog_release
        WHERE (body::jsonb -> 'revokedKeyIds') ? $1 LIMIT 1`,
      [release.keyId],
    );
    if (revokedKey.rowCount) throw new ReleaseError('revoked_key');
    await c.query(
      `INSERT INTO public.catalog_release(sequence, body, signature, key_id, issued_at, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [
        doc.sequence,
        release.body,
        release.signature,
        release.keyId,
        doc.issuedAt,
        doc.expiresAt,
      ],
    );
    const revoked = new Set(
      doc.revocations.map((r) => `${r.programId}|${r.locale}|${r.version}`),
    );
    for (const p of doc.packages) {
      if (revoked.has(`${p.programId}|${p.locale}|${p.version}`)) {
        throw new ReleaseError('revoked_package_listed');
      }
    }
    // Everything this catalog previously offered and no longer lists retires.
    await c.query(
      `UPDATE public.program_version SET status = 'retired'
        WHERE status = 'approved' AND catalog_sequence IS NOT NULL`,
    );
    for (const p of doc.packages) {
      const version = String(p.version);
      const r = await c.query(
        `INSERT INTO public.program_version(program_id, version, locale, content_hash, status, expires_at, title, catalog_sequence)
         VALUES ($1, $2, $3, $4, 'approved', $5, $6, $7)
         ON CONFLICT (program_id, version, locale) DO UPDATE
           SET status = 'approved', expires_at = EXCLUDED.expires_at, title = EXCLUDED.title,
               catalog_sequence = EXCLUDED.catalog_sequence
         WHERE program_version.status <> 'revoked' AND program_version.content_hash = EXCLUDED.content_hash`,
        [
          p.programId,
          version,
          p.locale,
          p.contentHash,
          p.approvalExpiresAt,
          p.title,
          doc.sequence,
        ],
      );
      if (r.rowCount !== 1) throw new ReleaseError('conflicting_package');
      for (const card of p.cardIds) {
        // The card row pins the package hash; card bodies stay in the signed
        // release, which clients verify and read themselves (C60).
        await c.query(
          `INSERT INTO public.program_card(program_id, version, locale, card_id, content_hash)
           VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`,
          [p.programId, version, p.locale, card, p.contentHash],
        );
      }
    }
    for (const r of doc.revocations) {
      await c.query(
        `INSERT INTO public.program_version(program_id, version, locale, content_hash, status, expires_at, catalog_sequence)
         VALUES ($1, $2, $3, $4, 'revoked', $5, $6)
         ON CONFLICT (program_id, version, locale) DO UPDATE SET status = 'revoked', catalog_sequence = EXCLUDED.catalog_sequence`,
        [
          r.programId,
          String(r.version),
          r.locale,
          r.contentHash,
          r.revokedAt,
          doc.sequence,
        ],
      );
    }
    await c.query('COMMIT');
    return {
      sequence: doc.sequence,
      approved: doc.packages.length,
      revoked: doc.revocations.length,
    };
  } catch (e) {
    await c.query('ROLLBACK').catch(() => undefined);
    throw e;
  } finally {
    c.release();
  }
}

/**
 * `CONTENT_PUBLIC_KEYS`: `{"<key id>": "<spki base64>"}` or the admin keyring
 * form `{"<key id>": {"spki": "...", "status": "..."}}`; revoked keys are
 * dropped (INF07).
 */
export function parseKeys(raw: string | undefined): Record<string, string> {
  if (!raw) throw new Error('CONTENT_PUBLIC_KEYS is required');
  const v = JSON.parse(raw) as unknown;
  if (!v || typeof v !== 'object' || Array.isArray(v))
    throw new Error('CONTENT_PUBLIC_KEYS must be an object');
  const out: Record<string, string> = {};
  for (const [k, x] of Object.entries(v)) {
    if (!/^[a-z0-9-]{1,64}$/.test(k))
      throw new Error('bad CONTENT_PUBLIC_KEYS entry');
    if (typeof x === 'string') {
      out[k] = x;
    } else if (
      x &&
      typeof x === 'object' &&
      typeof (x as { spki?: unknown }).spki === 'string' &&
      ['active', 'next', 'retired', 'revoked'].includes(
        (x as { status?: string }).status ?? '',
      )
    ) {
      const e = x as { spki: string; status: string };
      if (e.status !== 'revoked') out[k] = e.spki;
    } else {
      throw new Error('bad CONTENT_PUBLIC_KEYS entry');
    }
  }
  return out;
}
