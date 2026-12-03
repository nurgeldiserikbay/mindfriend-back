import { Inject, Injectable } from '@nestjs/common';
import type { PoolClient } from 'pg';
import { z } from 'zod';
import type { SessionContext } from '../auth/auth.service';
import { canonicalJson, uuidFromDigest } from '../common/canonical';
import { Errors } from '../common/errors';
import { parse } from '../common/validation';
import { Keys } from '../crypto/keys';
import { Database } from '../db/database';
import { DATABASE, KEYS } from '../tokens';
import { appendChange, consentState, lockFeed } from './feed';

const b64 = (min: number, max: number) =>
  z
    .string()
    .max(256)
    .refine((v) => {
      const bytes = Buffer.from(v, 'base64');
      return (
        bytes.toString('base64') === v &&
        bytes.length >= min &&
        bytes.length <= max
      );
    });

export const JournalKdf = z.strictObject({
  alg: z.literal('argon2id'),
  salt: b64(16, 64),
  memoryKiB: z.number().int().min(19456).max(1048576),
  iterations: z.number().int().min(2).max(10),
  parallelism: z.number().int().min(1).max(4),
});

export const JournalKeyWrite = z.strictObject({
  expectedRevision: z.number().int().min(0),
  keyVersion: z.number().int().min(1),
  kdf: JournalKdf,
  wrappedKey: b64(45, 192),
});

interface KeyRow {
  key_version: number;
  revision: string | number;
  kdf_salt: Buffer;
  kdf_memory_kib: number;
  kdf_iterations: number;
  kdf_parallelism: number;
  wrapped_key: Buffer;
}

export interface JournalKeyEnvelope {
  keyVersion: number;
  revision: number;
  kdf: z.infer<typeof JournalKdf>;
  wrappedKey: string;
}

const view = (r: KeyRow): JournalKeyEnvelope => ({
  keyVersion: r.key_version,
  revision: Number(r.revision),
  kdf: {
    alg: 'argon2id',
    salt: r.kdf_salt.toString('base64'),
    memoryKiB: r.kdf_memory_kib,
    iterations: r.kdf_iterations,
    parallelism: r.kdf_parallelism,
  },
  wrappedKey: r.wrapped_key.toString('base64'),
});

/**
 * ADR-29: the passphrase-wrapped account journal key and explicit cloud
 * journal deletion. The server never sees the passphrase or the key.
 */
@Injectable()
export class JournalService {
  constructor(
    @Inject(DATABASE) private readonly db: Database,
    @Inject(KEYS) private readonly keys: Keys,
  ) {}

  async getKey(s: SessionContext): Promise<JournalKeyEnvelope> {
    return this.db.asOwner(s.ownerId, async (c) => {
      if (!(await consentState(c, s.ownerId)).diarySync)
        throw Errors.consentRequired();
      const r = await c.query<KeyRow>(
        'SELECT * FROM public.journal_key WHERE owner_id = $1',
        [s.ownerId],
      );
      if (!r.rows[0]) throw Errors.notFound();
      return view(r.rows[0]);
    });
  }

  async putKey(
    s: SessionContext,
    body: unknown,
    key: string,
  ): Promise<JournalKeyEnvelope> {
    const req = parse(JournalKeyWrite, body);
    return this.idempotent(s, 'journal_key', key, req, async (c) => {
      if (!(await consentState(c, s.ownerId)).diarySync)
        throw Errors.consentRequired();
      const r = await c.query<KeyRow>(
        'SELECT * FROM public.journal_key WHERE owner_id = $1 FOR UPDATE',
        [s.ownerId],
      );
      const cur = r.rows[0];
      const revision = cur ? Number(cur.revision) : 0;
      if (req.expectedRevision !== revision)
        throw Errors.conflict('stale_revision', 'Journal key changed');
      const allowed = cur ? [cur.key_version, cur.key_version + 1] : [1];
      if (!allowed.includes(req.keyVersion))
        throw Errors.invalid([{ path: 'keyVersion', code: 'key_version' }]);
      const args = [
        s.ownerId,
        req.keyVersion,
        revision + 1,
        Buffer.from(req.kdf.salt, 'base64'),
        req.kdf.memoryKiB,
        req.kdf.iterations,
        req.kdf.parallelism,
        Buffer.from(req.wrappedKey, 'base64'),
      ];
      const saved = await c.query<KeyRow>(
        cur
          ? `UPDATE public.journal_key SET key_version = $2, revision = $3, kdf_salt = $4,
               kdf_memory_kib = $5, kdf_iterations = $6, kdf_parallelism = $7,
               wrapped_key = $8, updated_at = now() WHERE owner_id = $1 RETURNING *`
          : `INSERT INTO public.journal_key(owner_id, key_version, revision, kdf_salt,
               kdf_memory_kib, kdf_iterations, kdf_parallelism, wrapped_key)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING *`,
        args,
      );
      return view(saved.rows[0]!);
    });
  }

  /** Explicit user action: every cloud entry becomes a tombstone. */
  async deleteAll(
    s: SessionContext,
    key: string,
  ): Promise<{ deleted: number }> {
    return this.idempotent(s, 'journal_delete', key, {}, async (c) => {
      const r = await c.query<{ id: string; revision: string }>(
        `UPDATE public.journal_entry SET ciphertext = $2, deleted_at = now(),
           revision = revision + 1
         WHERE owner_id = $1 AND deleted_at IS NULL RETURNING id, revision`,
        [s.ownerId, Buffer.alloc(0)],
      );
      for (const row of r.rows)
        await appendChange(
          c,
          s.ownerId,
          'journalEntry',
          row.id,
          Number(row.revision),
          true,
        );
      return { deleted: r.rowCount ?? 0 };
    });
  }

  /** Exact retries repeat the first outcome; a changed body is rejected. */
  private async idempotent<T>(
    s: SessionContext,
    scope: string,
    key: string,
    req: unknown,
    run: (c: PoolClient) => Promise<T>,
  ): Promise<T> {
    const operationId = uuidFromDigest(
      this.keys.digest('operation', scope, s.ownerId, key),
    );
    const hash = this.keys
      .digest('payload', canonicalJson(req))
      .toString('hex');
    return this.db.asOwner(s.ownerId, async (c) => {
      await lockFeed(c, s.ownerId);
      const prior = await c.query<{ payload_hash: string; result_ref: string }>(
        'SELECT payload_hash, result_ref FROM public.idempotency WHERE owner_id = $1 AND operation_id = $2',
        [s.ownerId, operationId],
      );
      if (prior.rows[0]) {
        if (prior.rows[0].payload_hash !== hash)
          throw Errors.idempotencyMismatch();
        return JSON.parse(prior.rows[0].result_ref) as T;
      }
      const out = await run(c);
      await c.query(
        'INSERT INTO public.idempotency(owner_id, operation_id, payload_hash, result_ref) VALUES ($1, $2, $3, $4)',
        [s.ownerId, operationId, hash, JSON.stringify(out)],
      );
      return out;
    });
  }
}
