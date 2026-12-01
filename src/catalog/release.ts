import { createPublicKey, verify } from 'node:crypto';
import { z } from 'zod';
import { canonicalJson } from '../common/canonical';

const programId = z.string().regex(/^[A-Z0-9_-]{1,32}$/);
const locale = z.enum(['ru', 'kk', 'en']);
const hash = z.string().regex(/^[0-9a-f]{64}$/);
const time = z.iso.datetime();

export const CatalogDocument = z.strictObject({
  format: z.literal('mindfriend.catalog/1'),
  sequence: z.number().int().positive(),
  issuedAt: time,
  expiresAt: time,
  keyId: z.string().regex(/^[a-z0-9-]{1,64}$/),
  packages: z
    .array(
      z.strictObject({
        programId,
        locale,
        version: z.number().int().positive(),
        draftId: z.uuid(),
        contentHash: hash,
        manifestHash: hash,
        title: z.string().min(1).max(200),
        cardIds: z.array(z.string().regex(/^[A-Z0-9_-]{1,32}$/)).max(100),
        publishedAt: time,
        approvalExpiresAt: time,
      }),
    )
    .max(1000),
  revocations: z
    .array(
      z.strictObject({
        programId,
        locale,
        version: z.number().int().positive(),
        contentHash: hash,
        revokedAt: time,
      }),
    )
    .max(10000),
});
export type CatalogDocument = z.infer<typeof CatalogDocument>;

export const SignedRelease = z.strictObject({
  body: z
    .string()
    .min(2)
    .max(4 * 1024 * 1024),
  signature: z.string().regex(/^[A-Za-z0-9_-]{86}$/),
  keyId: z.string().regex(/^[a-z0-9-]{1,64}$/),
});
export type SignedRelease = z.infer<typeof SignedRelease>;

export class ReleaseError extends Error {}

/**
 * SEC07: verify the exact bytes against a pinned key before parsing; then
 * require the canonical form and a matching key id, so no second
 * interpretation of the same signature exists.
 */
export function verifyRelease(
  keys: Record<string, string>,
  release: unknown,
): CatalogDocument {
  const r = SignedRelease.safeParse(release);
  if (!r.success) throw new ReleaseError('malformed_release');
  const spki = keys[r.data.keyId];
  if (!spki) throw new ReleaseError('unknown_key');
  const ok = verify(
    null,
    Buffer.from(r.data.body, 'utf8'),
    createPublicKey({
      key: Buffer.from(spki, 'base64'),
      format: 'der',
      type: 'spki',
    }),
    Buffer.from(r.data.signature, 'base64url'),
  );
  if (!ok) throw new ReleaseError('bad_signature');
  let parsed: unknown;
  try {
    parsed = JSON.parse(r.data.body);
  } catch {
    throw new ReleaseError('malformed_body');
  }
  const doc = CatalogDocument.safeParse(parsed);
  if (!doc.success) throw new ReleaseError('malformed_body');
  if (canonicalJson(doc.data) !== r.data.body)
    throw new ReleaseError('not_canonical');
  if (doc.data.keyId !== r.data.keyId) throw new ReleaseError('key_mismatch');
  if (Date.parse(doc.data.expiresAt) <= Date.parse(doc.data.issuedAt)) {
    throw new ReleaseError('malformed_body');
  }
  return doc.data;
}
