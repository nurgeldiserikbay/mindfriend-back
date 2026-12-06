import { createHash, createPublicKey, verify } from 'node:crypto';
import { z } from 'zod';
import { canonicalJson } from '../common/canonical';

const programId = z.string().regex(/^[A-Z0-9_-]{1,32}$/);
const locale = z.enum(['ru', 'kk', 'en']);
const hash = z.string().regex(/^[0-9a-f]{64}$/);
const time = z.iso.datetime();

const cardId = z.string().regex(/^[A-Z0-9_-]{1,32}$/);
/** Plain text as the admin service accepts it: no markup, no control
 * characters other than a line break, no outer whitespace. */
const text = (max: number) =>
  z
    .string()
    .min(1)
    .max(max)
    .refine(
      (v) =>
        v === v.trim() &&
        ![...v].some((ch) => {
          const c = ch.codePointAt(0)!;
          return (
            (c < 0x20 && c !== 0x0a) || c === 0x7f || ch === '<' || ch === '>'
          );
        }),
    );

/** C56/C60: card body inside the signed package (admin CardBody). */
export const CardBody = z
  .strictObject({
    id: cardId,
    number: z.number().int().min(1).max(100),
    stage: z.enum(['selection', 'practice', 'consolidation', 'maintenance']),
    methodId: z.string().regex(/^M[0-9]{2}$/),
    title: text(200),
    instruction: text(2000),
    completionArtifact: text(200),
    durationMin: z.number().int().min(1).max(120),
    durationMax: z.number().int().min(1).max(120),
    sourceIds: z.array(z.string().regex(/^E[0-9]{2}$/)).max(20),
  })
  .refine(
    (c) =>
      c.durationMax >= c.durationMin &&
      new Set(c.sourceIds).size === c.sourceIds.length,
  );
export type CardBody = z.infer<typeof CardBody>;

const https = z
  .string()
  .max(500)
  .refine((v) => {
    try {
      const u = new URL(v);
      return u.protocol === 'https:' && !u.username && !u.password;
    } catch {
      return false;
    }
  });
const date = z.iso.date();

/** A10/doc 55: one safety resource row, as the admin service signs it. */
export const SafetyEntry = z
  .strictObject({
    country: z.string().regex(/^[A-Z]{2}$/),
    id: z.string().regex(/^[a-z0-9-]{1,64}$/),
    kind: z.enum(['emergency', 'helpline', 'text', 'web', 'guidance']),
    locale,
    label: text(200),
    contact: z.string().min(1).max(500).nullable(),
    hours: text(200).nullable(),
    sourceUrl: https,
    verifiedAt: date.nullable(),
    expiresAt: date.nullable(),
    reviewStatus: z.enum(['pending', 'approved', 'retired']),
  })
  .refine(
    (e) =>
      (e.kind === 'guidance') === (e.contact === null) &&
      (e.kind !== 'web' || https.safeParse(e.contact).success) &&
      (e.reviewStatus !== 'approved' ||
        (e.verifiedAt !== null &&
          e.expiresAt !== null &&
          e.expiresAt > e.verifiedAt)),
  );

export const SafetyDirectory = z
  .strictObject({
    revision: z.number().int().positive(),
    contentHash: hash,
    publishedAt: time,
    entries: z.array(SafetyEntry).max(500),
  })
  .refine(
    (d) =>
      new Set(d.entries.map((e) => `${e.country}|${e.id}|${e.locale}`)).size ===
      d.entries.length,
  );

export const CatalogDocument = z.strictObject({
  format: z.literal('mindfriend.catalog/1'),
  sequence: z.number().int().positive(),
  issuedAt: time,
  expiresAt: time,
  keyId: z.string().regex(/^[a-z0-9-]{1,64}$/),
  packages: z
    .array(
      z
        .strictObject({
          programId,
          locale,
          version: z.number().int().positive(),
          draftId: z.uuid(),
          contentHash: hash,
          manifestHash: hash,
          title: z.string().min(1).max(200),
          cardIds: z.array(cardId).max(100),
          cards: z.array(CardBody).max(100).optional(),
          publishedAt: time,
          approvalExpiresAt: time,
        })
        // Bodies, when present, are exactly the listed cards in order.
        .refine(
          (p) =>
            p.cards === undefined ||
            (p.cards.length === p.cardIds.length &&
              p.cards.every((c, i) => c.id === p.cardIds[i]) &&
              new Set(p.cards.map((c) => c.number)).size === p.cards.length),
        ),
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
  /** INF07/ADR-30: content keys revoked for good; absent when none. */
  revokedKeyIds: z
    .array(z.string().regex(/^[a-z0-9-]{1,64}$/))
    .min(1)
    .max(100)
    .optional(),
  /** A10: the published safety resource directory; absent before the first. */
  safetyDirectory: SafetyDirectory.optional(),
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
  const dir = doc.data.safetyDirectory;
  if (
    dir &&
    createHash('sha256').update(canonicalJson(dir.entries)).digest('hex') !==
      dir.contentHash
  ) {
    throw new ReleaseError('malformed_body');
  }
  if (doc.data.revokedKeyIds?.includes(doc.data.keyId)) {
    throw new ReleaseError('revoked_key');
  }
  if (Date.parse(doc.data.expiresAt) <= Date.parse(doc.data.issuedAt)) {
    throw new ReleaseError('malformed_body');
  }
  return doc.data;
}
