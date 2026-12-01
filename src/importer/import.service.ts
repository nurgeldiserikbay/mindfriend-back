import { Inject, Injectable } from '@nestjs/common';
import { randomUUID } from 'node:crypto';
import type { PoolClient } from 'pg';
import { z } from 'zod';
import type { SessionContext } from '../auth/auth.service';
import { canonicalJson, uuidFromDigest } from '../common/canonical';
import { Errors } from '../common/errors';
import { parse, uuid } from '../common/validation';
import { Keys } from '../crypto/keys';
import { Database } from '../db/database';
import { DATABASE, KEYS } from '../tokens';
import { appendChange, consentState, lockFeed } from '../sync/feed';
import { CheckIn, GoalSync, Observation } from '../sync/schemas';

const SLOT_STATES = ['baseline', 'active', 'maintenance', 'paused'];
const date = z.iso.date();

const EnrollmentView = z.strictObject({
  id: uuid,
  programId: z.string().min(1).max(64),
  version: z.string().min(1).max(32),
  state: z.enum([
    'draft',
    'baseline',
    'active',
    'maintenance',
    'paused',
    'completed',
    'stopped',
  ]),
  safetyHold: z.boolean(),
  revision: z.number().int().min(1),
  holdEpoch: z.number().int().min(0),
});
const TaskView = z.strictObject({
  id: uuid,
  cardId: z.string().min(1).max(64),
  localDate: date,
  status: z.enum([
    'planned',
    'in_progress',
    'done',
    'skipped',
    'cancelled',
    'expired',
  ]),
  revision: z.number().int().min(1),
});

/**
 * Doc 38 record shapes. Enrollment records also carry the IANA zone and
 * content locale, which EnrollmentView lacks (contract gap C38).
 */
const ImportRecord = z.discriminatedUnion('category', [
  z.strictObject({
    category: z.literal('goals'),
    localId: uuid,
    payload: GoalSync,
  }),
  z.strictObject({
    category: z.literal('enrollments'),
    localId: uuid,
    payload: EnrollmentView,
    timezone: z.string().min(1).max(128),
    locale: z.enum(['ru', 'kk', 'en']),
  }),
  z.strictObject({
    category: z.literal('tasks'),
    localId: uuid,
    payload: TaskView,
    enrollmentLocalId: uuid,
  }),
  z.strictObject({
    category: z.literal('observations'),
    localId: uuid,
    payload: Observation,
  }),
  z.strictObject({
    category: z.literal('checkIns'),
    localId: uuid,
    payload: CheckIn,
  }),
]);
type ImportRecord = z.infer<typeof ImportRecord>;

// Journal, restriction state, credentials and app lists are not categories,
// so they cannot be imported (doc 38).
export const ImportPreviewRequest = z.strictObject({
  categories: z
    .array(
      z.enum(['goals', 'enrollments', 'tasks', 'observations', 'checkIns']),
    )
    .min(1)
    .refine((a) => new Set(a).size === a.length, { message: 'unique' }),
  workspaceId: uuid,
  records: z.array(ImportRecord).max(500),
  consentVersion: z.string().min(1).max(64),
});
type PreviewRequest = z.infer<typeof ImportPreviewRequest>;

export const ImportCommitRequest = z.strictObject({
  previewId: uuid,
  decision: z.enum(['keepCloud', 'useGuest', 'noConflict']),
  selectionHash: z.string().regex(/^[0-9a-f]{64}$/),
});

const PREVIEW_TTL = '15 minutes';
const MAX_BYTES = 1024 * 1024;

interface PreviewRow {
  id: string;
  selection_hash: Buffer;
  staged_ciphertext: Buffer;
  consent_revision: number;
  cloud_revision: number;
  expires_at: Date;
  consumed_at: Date | null;
  conflicting: boolean;
}

/** Explicit guest → cloud import (docs 27, 38). Nothing is uploaded automatically. */
@Injectable()
export class ImportService {
  constructor(
    @Inject(DATABASE) private readonly db: Database,
    @Inject(KEYS) private readonly keys: Keys,
  ) {}

  /** Sum of owner enrollment revisions: any cloud enrollment change moves it (IT04). */
  private async cloudRevision(c: PoolClient, ownerId: string): Promise<number> {
    const r = await c.query<{ n: number }>(
      'SELECT coalesce(sum(revision), 0)::bigint AS n FROM public.enrollment WHERE owner_id = $1',
      [ownerId],
    );
    return r.rows[0]!.n;
  }

  private async cloudPrimary(c: PoolClient, ownerId: string) {
    return (
      await c.query<{ id: string; revision: number }>(
        'SELECT id, revision FROM public.enrollment WHERE owner_id = $1 AND state = ANY($2) FOR UPDATE',
        [ownerId, SLOT_STATES],
      )
    ).rows[0];
  }

  private async validate(c: PoolClient, req: PreviewRequest): Promise<void> {
    const issues: { path: string; code: string }[] = [];
    const seen = new Set<string>();
    const enrollments = new Map<
      string,
      Extract<ImportRecord, { category: 'enrollments' }>
    >();
    let primaries = 0;
    req.records.forEach((r, i) => {
      if (!req.categories.includes(r.category))
        issues.push({ path: `records.${i}`, code: 'unselected_category' });
      const key = `${r.category}:${r.localId}`;
      if (seen.has(key))
        issues.push({ path: `records.${i}`, code: 'duplicate_local_id' });
      seen.add(key);
      if (r.category === 'enrollments') {
        enrollments.set(r.localId, r);
        if (SLOT_STATES.includes(r.payload.state)) primaries++;
      }
    });
    if (primaries > 1)
      issues.push({ path: 'records', code: 'multiple_primary_enrollments' });
    for (const [i, r] of req.records.entries()) {
      if (r.category === 'tasks') {
        const e = enrollments.get(r.enrollmentLocalId);
        if (!e) {
          issues.push({ path: `records.${i}`, code: 'missing_dependency' });
          continue;
        }
        const card = await c.query(
          'SELECT 1 FROM public.program_card WHERE program_id = $1 AND version = $2 AND locale = $3 AND card_id = $4',
          [e.payload.programId, e.payload.version, e.locale, r.payload.cardId],
        );
        if (card.rowCount !== 1)
          issues.push({ path: `records.${i}`, code: 'unknown_card' });
      }
      if (r.category === 'enrollments') {
        const pv = await c.query(
          `SELECT 1 FROM public.program_version WHERE program_id = $1 AND version = $2 AND locale = $3
           AND status IN ('approved', 'retired')`,
          [r.payload.programId, r.payload.version, r.locale],
        );
        if (pv.rowCount !== 1)
          issues.push({
            path: `records.${i}`,
            code: 'unsupported_content_version',
          });
      }
      if (
        r.category === 'observations' ||
        r.category === 'checkIns' ||
        r.category === 'enrollments'
      ) {
        const tz =
          r.category === 'enrollments' ? r.timezone : r.payload.timezone;
        const ok = await c.query(
          'SELECT 1 FROM pg_catalog.pg_timezone_names WHERE name = $1',
          [tz],
        );
        if (ok.rowCount !== 1)
          issues.push({ path: `records.${i}`, code: 'unknown_timezone' });
      }
    }
    if (issues.length) throw Errors.invalid(issues.slice(0, 50));
  }

  async preview(s: SessionContext, body: unknown) {
    if (Buffer.byteLength(JSON.stringify(body ?? null)) > MAX_BYTES)
      throw Errors.invalid([{ path: '', code: 'too_large' }]);
    const req = parse(ImportPreviewRequest, body);
    return this.db.asOwner(s.ownerId, async (c) => {
      const consent = await consentState(c, s.ownerId);
      if (!consent.sync) throw Errors.consentRequired();
      await this.validate(c, req);
      // Expired previews are purged (IT08).
      await c.query(
        'DELETE FROM public.import_preview WHERE owner_id = $1 AND expires_at <= now()',
        [s.ownerId],
      );
      const canonical = canonicalJson({
        categories: [...req.categories].sort(),
        records: req.records,
      });
      const selection = this.keys.digest('payload', 'import', canonical);
      const guestPrimary = req.records.some(
        (r) =>
          r.category === 'enrollments' && SLOT_STATES.includes(r.payload.state),
      );
      const conflicting =
        guestPrimary && !!(await this.cloudPrimary(c, s.ownerId));
      const id = randomUUID();
      const row = (
        await c.query<{ expires_at: Date }>(
          `INSERT INTO public.import_preview(owner_id, id, workspace_id, selection_hash, staged_ciphertext,
             consent_revision, cloud_revision, expires_at, conflicting)
           VALUES ($1, $2, $3, $4, $5, $6, $7, now() + $8::interval, $9) RETURNING expires_at`,
          [
            s.ownerId,
            id,
            req.workspaceId,
            selection,
            this.keys.seal(Buffer.from(canonical), `import:${s.ownerId}:${id}`),
            consent.syncRevision,
            await this.cloudRevision(c, s.ownerId),
            PREVIEW_TTL,
            conflicting,
          ],
        )
      ).rows[0]!;
      return {
        previewId: id,
        expiresAt: row.expires_at.toISOString(),
        conflictingEnrollment: conflicting,
        selectionHash: selection.toString('hex'),
      };
    });
  }

  async commit(s: SessionContext, body: unknown, key: string) {
    const req = parse(ImportCommitRequest, body);
    const operationId = uuidFromDigest(
      this.keys.digest('operation', 'import', s.ownerId, key),
    );
    const hash = this.keys
      .digest('payload', canonicalJson(req))
      .toString('hex');
    await this.db.asOwner(s.ownerId, async (c) => {
      await lockFeed(c, s.ownerId);
      const prior = await c.query<{ payload_hash: string }>(
        'SELECT payload_hash FROM public.idempotency WHERE owner_id = $1 AND operation_id = $2',
        [s.ownerId, operationId],
      );
      if (prior.rows[0]) {
        if (prior.rows[0].payload_hash !== hash)
          throw Errors.idempotencyMismatch();
        return; // Exact retry: the import already happened once (IT05, IT21).
      }
      const p = (
        await c.query<PreviewRow>(
          'SELECT * FROM public.import_preview WHERE owner_id = $1 AND id = $2 FOR UPDATE',
          [s.ownerId, req.previewId],
        )
      ).rows[0];
      if (!p || p.consumed_at || p.expires_at.getTime() <= Date.now()) {
        throw Errors.conflict(
          'import_preview_expired',
          'Preview expired; preview again',
        );
      }
      if (p.selection_hash.toString('hex') !== req.selectionHash) {
        throw Errors.conflict(
          'import_selection_changed',
          'Selection changed; preview again',
        );
      }
      const consent = await consentState(c, s.ownerId);
      if (!consent.sync || consent.syncRevision !== p.consent_revision)
        throw Errors.consentRequired();
      if ((await this.cloudRevision(c, s.ownerId)) !== p.cloud_revision) {
        throw Errors.conflict(
          'import_cloud_changed',
          'Cloud data changed; preview again',
        );
      }
      const records = (
        JSON.parse(
          this.keys
            .open(p.staged_ciphertext, `import:${s.ownerId}:${p.id}`)
            .toString(),
        ) as {
          records: ImportRecord[];
        }
      ).records;
      const primary = await this.cloudPrimary(c, s.ownerId);
      const guestPrimary = records.some(
        (r) =>
          r.category === 'enrollments' && SLOT_STATES.includes(r.payload.state),
      );
      const conflict = guestPrimary && !!primary;
      if (conflict && req.decision === 'noConflict') {
        throw Errors.conflict(
          'import_enrollment_conflict',
          'Active program exists on both sides; choose',
        );
      }
      let skipGuestPrimary = false;
      if (conflict && req.decision === 'useGuest') {
        // Explicit choice: the prior cloud program stops, history stays.
        await c.query(
          "UPDATE public.enrollment SET state = 'stopped', revision = revision + 1 WHERE owner_id = $1 AND id = $2",
          [s.ownerId, primary!.id],
        );
        await appendChange(
          c,
          s.ownerId,
          'enrollment',
          primary!.id,
          primary!.revision + 1,
        );
      } else if (conflict) {
        skipGuestPrimary = true; // keepCloud: compatible history only.
      }
      await this.apply(c, s.ownerId, p.id, records, skipGuestPrimary);
      await c.query(
        'UPDATE public.import_preview SET consumed_at = now() WHERE owner_id = $1 AND id = $2',
        [s.ownerId, p.id],
      );
      await c.query(
        'INSERT INTO public.idempotency(owner_id, operation_id, payload_hash, result_ref) VALUES ($1, $2, $3, $4)',
        [s.ownerId, operationId, hash, 'import'],
      );
    });
    return { ok: true as const };
  }

  /** Inserts all records or none; local IDs are kept when free (doc 27). */
  private async apply(
    c: PoolClient,
    ownerId: string,
    previewId: string,
    records: ImportRecord[],
    skipGuestPrimary: boolean,
  ) {
    const serverIds = new Map<string, string>();
    const enrollments = new Map<
      string,
      {
        id: string;
        programId: string;
        version: string;
        locale: string;
        timezone: string;
      }
    >();
    const free = async (table: string, id: string) =>
      (
        await c.query(
          `SELECT 1 FROM public.${table} WHERE owner_id = $1 AND id = $2`,
          [ownerId, id],
        )
      ).rowCount === 0;
    const provenance = async (
      category: string,
      localId: string,
      serverId: string,
    ) =>
      c.query(
        'INSERT INTO public.import_provenance(owner_id, preview_id, category, local_id, server_id) VALUES ($1, $2, $3, $4, $5)',
        [ownerId, previewId, category, localId, serverId],
      );
    const order = ['goals', 'enrollments', 'tasks', 'observations', 'checkIns'];
    const sorted = [...records].sort(
      (a, b) => order.indexOf(a.category) - order.indexOf(b.category),
    );
    const sequences = new Map<string, number>();
    for (const r of sorted) {
      switch (r.category) {
        case 'goals': {
          const id = (await free('goal', r.localId)) ? r.localId : randomUUID();
          await c.query(
            'INSERT INTO public.goal(owner_id, id, metric, target, revision) VALUES ($1, $2, $3, $4, 1)',
            [ownerId, id, r.payload.metric, r.payload.target],
          );
          await appendChange(c, ownerId, 'goal', id, 1);
          await provenance(r.category, r.localId, id);
          break;
        }
        case 'enrollments': {
          if (skipGuestPrimary && SLOT_STATES.includes(r.payload.state)) break;
          const id = (await free('enrollment', r.payload.id))
            ? r.payload.id
            : randomUUID();
          await c.query(
            `INSERT INTO public.enrollment(owner_id, id, program_id, version, locale, state, safety_hold,
               hold_epoch, timezone, revision)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 1)`,
            [
              ownerId,
              id,
              r.payload.programId,
              r.payload.version,
              r.locale,
              r.payload.state,
              r.payload.safetyHold,
              r.payload.holdEpoch,
              r.timezone,
            ],
          );
          enrollments.set(r.localId, {
            id,
            programId: r.payload.programId,
            version: r.payload.version,
            locale: r.locale,
            timezone: r.timezone,
          });
          serverIds.set(r.localId, id);
          await appendChange(c, ownerId, 'enrollment', id, 1);
          await provenance(r.category, r.localId, id);
          break;
        }
        case 'tasks': {
          const e = enrollments.get(r.enrollmentLocalId);
          if (!e) break; // its enrollment stayed out (keepCloud)
          const id = (await free('task_occurrence', r.payload.id))
            ? r.payload.id
            : randomUUID();
          const seqKey = `${e.id}:${r.payload.cardId}`;
          const sequence = (sequences.get(seqKey) ?? 0) + 1;
          sequences.set(seqKey, sequence);
          // A projection snapshot, not events: nothing is fabricated (IT10);
          // `expired` is derived, so it is stored as the planned projection.
          await c.query(
            `INSERT INTO public.task_occurrence(owner_id, id, enrollment_id, card_id, program_id, version, locale,
               sequence, local_date, timezone, revision, effective_status)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 1, $11)`,
            [
              ownerId,
              id,
              e.id,
              r.payload.cardId,
              e.programId,
              e.version,
              e.locale,
              sequence,
              r.payload.localDate,
              e.timezone,
              r.payload.status === 'expired' ? 'planned' : r.payload.status,
            ],
          );
          await appendChange(c, ownerId, 'task', id, 1);
          await provenance(r.category, r.localId, id);
          break;
        }
        case 'observations': {
          const id = (await free('observation', r.localId))
            ? r.localId
            : randomUUID();
          const o = r.payload;
          await c.query(
            `INSERT INTO public.observation(owner_id, id, metric, source, local_date, coverage, value, scope_hash, revision, timezone)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, $9)`,
            [
              ownerId,
              id,
              o.metric,
              o.source,
              o.date,
              o.coverageState,
              o.value,
              o.scopeHash,
              o.timezone,
            ],
          );
          await appendChange(c, ownerId, 'observation', id, 1);
          await provenance(r.category, r.localId, id);
          break;
        }
        case 'checkIns': {
          const id = (await free('check_in', r.localId))
            ? r.localId
            : randomUUID();
          const k = r.payload;
          await c.query(
            `INSERT INTO public.check_in(owner_id, id, measure, value, local_date, revision, timezone)
             VALUES ($1, $2, $3, $4, $5, 1, $6)`,
            [ownerId, id, k.measure, k.value, k.date, k.timezone],
          );
          await appendChange(c, ownerId, 'checkIn', id, 1);
          await provenance(r.category, r.localId, id);
          break;
        }
      }
    }
  }
}
