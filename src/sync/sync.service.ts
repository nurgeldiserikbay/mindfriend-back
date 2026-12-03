import { Inject, Injectable } from '@nestjs/common';
import type { PoolClient } from 'pg';
import { canonicalJson, uuidFromDigest } from '../common/canonical';
import { Errors } from '../common/errors';
import { parse } from '../common/validation';
import { Keys } from '../crypto/keys';
import { Database } from '../db/database';
import type { SessionContext } from '../auth/auth.service';
import { DATABASE, KEYS } from '../tokens';
import { Outcome, ProgramService } from '../program/program.service';
import {
  EnrollmentChange,
  EnrollmentSync,
  EnrollmentTransition,
  OfflineTaskCreate,
  TaskEvent,
} from '../program/schemas';
import {
  appendChange,
  consentState,
  CursorCodec,
  feedBounds,
  lockFeed,
} from './feed';
import { materialize } from './entities';
import { ConsentRequest, SupportedChange, SyncRequest } from './schemas';

export type SyncStatus =
  'applied' | 'duplicate' | 'conflict' | 'consent_revoked' | 'invalid';
export interface SyncResult {
  operationId: string;
  status: SyncStatus;
  revision: number | null;
  code?: string;
  canonicalId?: string;
}

/** Kinds handled by the program service (shared with direct routes). */
const PROGRAM_KINDS = [
  'taskEvent',
  'enrollmentChange',
  'enrollment',
  'enrollmentTransition',
  'taskCreate',
];

const PAGE = 100;
const uuidRe =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Feed entity type ↔ table and wire payload. */
const TABLES = {
  observation: 'observation',
  checkIn: 'check_in',
  goal: 'goal',
  journalEntry: 'journal_entry',
  journalDelete: 'journal_entry',
} as const;

/** Feed entity type for a change kind (deletion lands on the entry). */
const FEED_KIND = (kind: SupportedChange['kind']) =>
  kind === 'journalDelete' ? 'journalEntry' : kind;

@Injectable()
export class SyncService {
  private readonly cursors: CursorCodec;

  constructor(
    @Inject(DATABASE) private readonly db: Database,
    @Inject(KEYS) private readonly keys: Keys,
    private readonly program: ProgramService,
  ) {
    this.cursors = new CursorCodec(keys);
  }

  /** Dedicated consent route; consent changes take priority (doc 46). */
  async consent(s: SessionContext, body: unknown, key: string) {
    const req = parse(ConsentRequest, body);
    const operationId = uuidFromDigest(
      this.keys.digest('operation', 'consent', s.ownerId, key),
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
        return JSON.parse(prior.rows[0].result_ref) as {
          id: string;
          revision: number;
        };
      }
      const rev = await c.query<{ next: number }>(
        `SELECT coalesce(max(revision), 0) + 1 AS next FROM public.consent
         WHERE owner_id = $1 AND purpose = $2`,
        [s.ownerId, req.purpose],
      );
      const revision = rev.rows[0]!.next;
      const row = await c.query<{ id: string }>(
        `INSERT INTO public.consent(owner_id, purpose, revision, granted, policy_version, recorded_at)
         VALUES ($1, $2, $3, $4, $5, now()) RETURNING id`,
        [
          s.ownerId,
          req.purpose,
          revision,
          req.decision === 'grant',
          req.version,
        ],
      );
      const ack = { id: row.rows[0]!.id, revision };
      await appendChange(c, s.ownerId, 'consent', ack.id, revision);
      await c.query(
        'INSERT INTO public.idempotency(owner_id, operation_id, payload_hash, result_ref) VALUES ($1, $2, $3, $4)',
        [s.ownerId, operationId, hash, JSON.stringify(ack)],
      );
      return ack;
    });
  }

  async sync(s: SessionContext, body: unknown) {
    const req = parse(SyncRequest, body);
    if (req.deviceId !== s.deviceId) {
      throw Errors.invalid([{ path: 'deviceId', code: 'device_mismatch' }]);
    }
    const ops = new Set<string>();
    for (const ch of req.changes) {
      if (ops.has(ch.operationId)) {
        throw Errors.invalid([
          { path: 'changes', code: 'duplicate_operation' },
        ]);
      }
      ops.add(ch.operationId);
    }
    const pre = await this.db.asOwner(s.ownerId, async (c) => ({
      consent: await consentState(c, s.ownerId),
      bounds: await feedBounds(c, s.ownerId),
    }));
    if (!pre.consent.sync) throw Errors.consentRequired();

    let position: number;
    if (req.cursor === null) {
      position = 0;
    } else {
      const decoded = this.cursors.decode(s.ownerId, req.cursor);
      if (decoded === null)
        throw Errors.invalid([{ path: 'cursor', code: 'invalid_cursor' }]);
      position = decoded;
    }
    // Reset applies no submitted mutation (SYNC-46).
    if (
      position < pre.bounds.floor ||
      position > pre.bounds.high ||
      (req.cursor === null && pre.bounds.floor > 0)
    ) {
      return {
        cursor: this.cursors.encode(s.ownerId, pre.bounds.high),
        hasMore: false,
        resetRequired: true,
        results: [],
        changes: [],
      };
    }

    const results: SyncResult[] = [];
    const blocked = new Set<string>();
    for (const raw of req.changes) {
      const r = await this.applyOne(s.ownerId, raw, blocked);
      if (
        r.status === 'conflict' ||
        r.status === 'invalid' ||
        r.status === 'consent_revoked'
      ) {
        blocked.add(raw.entityId);
      }
      results.push(r);
    }
    const page = await this.pull(s.ownerId, position);
    return { ...page, resetRequired: false, results };
  }

  private async applyOne(
    ownerId: string,
    raw: { operationId: string; entityId: string; kind: string },
    blocked: Set<string>,
  ): Promise<SyncResult> {
    const result = (
      status: SyncStatus,
      revision: number | null = null,
      extra: { code?: string; canonicalId?: string } = {},
    ): SyncResult => ({
      operationId: raw.operationId,
      status,
      revision,
      ...extra,
    });
    // Dependent operations stop after a failure on the same entity (SYNC-04).
    if (blocked.has(raw.entityId))
      return result('conflict', null, { code: 'blocked' });
    if (PROGRAM_KINDS.includes(raw.kind))
      return this.applyProgram(ownerId, raw, result);
    const parsed = SupportedChange.safeParse(raw);
    if (!parsed.success) return result('invalid');
    const change = parsed.data;
    const hash = this.keys
      .digest('payload', canonicalJson(change))
      .toString('hex');

    return this.db.asOwner(ownerId, async (c) => {
      await lockFeed(c, ownerId);
      // Consent is rechecked under the feed lock (SYNC-49).
      const consent = await consentState(c, ownerId);
      if (!consent.sync) return result('consent_revoked');
      const journal =
        change.kind === 'journalEntry' || change.kind === 'journalDelete';
      if (journal && !consent.diarySync) return result('consent_revoked');

      const prior = await c.query<{ payload_hash: string; result_ref: string }>(
        'SELECT payload_hash, result_ref FROM public.idempotency WHERE owner_id = $1 AND operation_id = $2',
        [ownerId, change.operationId],
      );
      if (prior.rows[0]) {
        if (prior.rows[0].payload_hash !== hash) return result('invalid');
        return result('duplicate', Number(prior.rows[0].result_ref));
      }
      if (!(await this.valid(c, change))) return result('invalid');

      const table = TABLES[change.kind];
      const current = await c.query<{ revision: number; deleted: boolean }>(
        `SELECT revision, ${journal ? 'deleted_at IS NOT NULL' : 'false'} AS deleted
         FROM public.${table} WHERE owner_id = $1 AND id = $2 FOR UPDATE`,
        [ownerId, change.entityId],
      );
      const now = current.rows[0]?.revision;
      // A tombstone dominates every later write (doc 46, SYNC-09).
      if (current.rows[0]?.deleted)
        return result('conflict', now ?? null, { code: 'deleted' });
      if (change.kind === 'journalDelete' && now === undefined)
        return result('conflict', null, { code: 'not_found' });
      if (
        now === undefined
          ? change.baseRevision !== 0
          : change.baseRevision !== now
      ) {
        return result('conflict', now ?? null, { code: 'stale_revision' });
      }
      const revision = (now ?? 0) + 1;
      await this.write(c, ownerId, change, revision, now === undefined);
      await appendChange(
        c,
        ownerId,
        FEED_KIND(change.kind),
        change.entityId,
        revision,
        change.kind === 'journalDelete',
      );
      await c.query(
        'INSERT INTO public.idempotency(owner_id, operation_id, payload_hash, result_ref) VALUES ($1, $2, $3, $4)',
        [ownerId, change.operationId, hash, String(revision)],
      );
      return result('applied', revision);
    });
  }

  /**
   * Program kinds through the batch: nested operation id and expected
   * version must equal the envelope (SYNC-02); the operation and its
   * idempotency record are shared with the direct routes (SYNC-01).
   */
  private async applyProgram(
    ownerId: string,
    raw: { operationId: string; entityId: string; kind: string },
    result: (
      status: SyncStatus,
      revision?: number | null,
      extra?: { code?: string; canonicalId?: string },
    ) => SyncResult,
  ): Promise<SyncResult> {
    const env = raw as typeof raw & {
      baseRevision?: unknown;
      payload?: unknown;
    };
    if (!uuidRe.test(raw.entityId)) return result('invalid');
    const base = env.baseRevision;
    if (typeof base !== 'number' || !Number.isInteger(base) || base < 0)
      return result('invalid');
    let run: (c: PoolClient) => Promise<Outcome<unknown>>;
    switch (raw.kind) {
      case 'taskEvent': {
        const p = TaskEvent.safeParse(env.payload);
        if (!p.success) return result('invalid');
        if (p.data.expectedVersion !== base) return result('invalid');
        if (p.data.operationId !== raw.operationId) return result('invalid');
        run = (c) => this.program.taskEvent(c, ownerId, raw.entityId, p.data);
        break;
      }
      case 'enrollmentChange': {
        const p = EnrollmentChange.safeParse(env.payload);
        if (!p.success) return result('invalid');
        if (p.data.expectedVersion !== base) return result('invalid');
        run = (c) =>
          this.program.changeEnrollment(
            c,
            ownerId,
            raw.entityId,
            raw.operationId,
            p.data,
          );
        break;
      }
      case 'enrollment': {
        const p = EnrollmentSync.safeParse(env.payload);
        if (!p.success) return result('invalid');
        run = (c) =>
          this.program.upsertEnrollment(
            c,
            ownerId,
            raw.entityId,
            raw.operationId,
            base,
            p.data,
          );
        break;
      }
      case 'enrollmentTransition': {
        const p = EnrollmentTransition.safeParse(env.payload);
        if (!p.success) return result('invalid');
        run = (c) =>
          this.program.appendTransition(
            c,
            ownerId,
            raw.entityId,
            raw.operationId,
            base,
            p.data,
          );
        break;
      }
      default: {
        const p = OfflineTaskCreate.safeParse(env.payload);
        if (!p.success) return result('invalid');
        run = (c) =>
          this.program.createTask(
            c,
            ownerId,
            raw.entityId,
            raw.operationId,
            base,
            p.data,
          );
      }
    }
    const out: Outcome<unknown> = await this.db.asOwner(ownerId, async (c) => {
      await lockFeed(c, ownerId);
      if (!(await consentState(c, ownerId)).sync) {
        return { kind: 'invalid', code: 'consent_revoked' };
      }
      return run(c);
    });
    switch (out.kind) {
      case 'applied':
        return result('applied', out.revision);
      case 'duplicate':
        return result('duplicate', out.revision);
      case 'conflict':
        return result('conflict', out.revision, {
          code: out.code,
          ...(out.canonicalId ? { canonicalId: out.canonicalId } : {}),
        });
      case 'invalid':
        return out.code === 'consent_revoked'
          ? result('consent_revoked')
          : result('invalid', null, { code: out.code });
      case 'mismatch':
        return result('invalid', null, { code: 'idempotency_mismatch' });
      default:
        return result('invalid', null, { code: 'not_found' });
    }
  }

  /** Server-side checks the schema cannot express (zone, day length). */
  private async valid(
    c: PoolClient,
    change: SupportedChange,
  ): Promise<boolean> {
    if (change.kind !== 'observation' && change.kind !== 'checkIn') {
      if (change.kind === 'journalEntry') {
        const bytes = Buffer.from(change.payload.ciphertext, 'base64');
        return (
          bytes.length > 0 &&
          bytes.toString('base64') === change.payload.ciphertext
        );
      }
      return true;
    }
    const p = change.payload;
    const zone = await c.query(
      'SELECT 1 FROM pg_catalog.pg_timezone_names WHERE name = $1',
      [p.timezone],
    );
    if (zone.rowCount !== 1) return false;
    // Actual local day length (23, 24 or 25 hours).
    const r = await c.query<{ minutes: number }>(
      `SELECT extract(epoch FROM (($2::date + 1)::timestamp AT TIME ZONE $1)
         - ($2::date::timestamp AT TIME ZONE $1)) / 60 AS minutes`,
      [p.timezone, p.date],
    );
    const row = r.rows[0]!;
    if (
      change.kind === 'observation' &&
      change.payload.metric === 'screen_minutes' &&
      change.payload.value !== null
    ) {
      return change.payload.value <= Number(row.minutes);
    }
    return true;
  }

  private async write(
    c: PoolClient,
    ownerId: string,
    change: SupportedChange,
    revision: number,
    insert: boolean,
  ): Promise<void> {
    const id = change.entityId;
    switch (change.kind) {
      case 'observation': {
        const p = change.payload;
        const v = [
          ownerId,
          id,
          p.metric,
          p.source,
          p.date,
          p.coverageState,
          p.value,
          p.scopeHash,
          revision,
          p.timezone,
        ];
        await c.query(
          insert
            ? `INSERT INTO public.observation(owner_id, id, metric, source, local_date, coverage, value, scope_hash, revision, timezone)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`
            : `UPDATE public.observation SET metric = $3, source = $4, local_date = $5, coverage = $6,
               value = $7, scope_hash = $8, revision = $9, timezone = $10 WHERE owner_id = $1 AND id = $2`,
          v,
        );
        return;
      }
      case 'checkIn': {
        const p = change.payload;
        const v = [
          ownerId,
          id,
          p.measure,
          p.value,
          p.date,
          revision,
          p.timezone,
        ];
        await c.query(
          insert
            ? `INSERT INTO public.check_in(owner_id, id, measure, value, local_date, revision, timezone)
               VALUES ($1, $2, $3, $4, $5, $6, $7)`
            : `UPDATE public.check_in SET measure = $3, value = $4, local_date = $5, revision = $6,
               timezone = $7 WHERE owner_id = $1 AND id = $2`,
          v,
        );
        return;
      }
      case 'goal': {
        const p = change.payload;
        await c.query(
          insert
            ? 'INSERT INTO public.goal(owner_id, id, metric, target, revision) VALUES ($1, $2, $3, $4, $5)'
            : 'UPDATE public.goal SET metric = $3, target = $4, revision = $5 WHERE owner_id = $1 AND id = $2',
          [ownerId, id, p.metric, p.target, revision],
        );
        return;
      }
      case 'journalDelete': {
        // Explicit deletion: ciphertext cleared, row kept as tombstone.
        await c.query(
          `UPDATE public.journal_entry SET ciphertext = '\\x'::bytea, deleted_at = now(),
             revision = $3 WHERE owner_id = $1 AND id = $2`,
          [ownerId, id, revision],
        );
        return;
      }
      case 'journalEntry': {
        // Ciphertext only; the server never sees journal plaintext.
        const p = change.payload;
        await c.query(
          insert
            ? 'INSERT INTO public.journal_entry(owner_id, id, ciphertext, key_version, revision) VALUES ($1, $2, $3, $4, $5)'
            : 'UPDATE public.journal_entry SET ciphertext = $3, key_version = $4, revision = $5 WHERE owner_id = $1 AND id = $2',
          [
            ownerId,
            id,
            Buffer.from(p.ciphertext, 'base64'),
            p.keyVersion,
            revision,
          ],
        );
        return;
      }
    }
  }

  /** One page of the owner feed after [position], current payloads. */
  private async pull(ownerId: string, position: number) {
    return this.db.asOwner(ownerId, async (c) => {
      const consent = await consentState(c, ownerId);
      const rows = (
        await c.query<{
          cursor: number;
          entity_type: string;
          entity_id: string;
          revision: number;
          tombstone: boolean;
        }>(
          `SELECT cursor, entity_type, entity_id, revision, tombstone FROM public.sync_change
           WHERE owner_id = $1 AND cursor > $2 ORDER BY cursor LIMIT $3`,
          [ownerId, position, PAGE + 1],
        )
      ).rows;
      const hasMore = rows.length > PAGE;
      const page = rows.slice(0, PAGE);
      const next = page.length ? page[page.length - 1]!.cursor : position;
      const changes = await materialize(c, ownerId, page, consent.diarySync);
      return { cursor: this.cursors.encode(ownerId, next), hasMore, changes };
    });
  }
}
