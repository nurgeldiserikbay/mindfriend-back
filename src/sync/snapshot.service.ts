import { Inject, Injectable } from '@nestjs/common';
import { randomUUID } from 'node:crypto';
import type { PoolClient } from 'pg';
import { z } from 'zod';
import type { SessionContext } from '../auth/auth.service';
import { Errors } from '../common/errors';
import { parse, uuid } from '../common/validation';
import { Keys } from '../crypto/keys';
import { Database } from '../db/database';
import { DATABASE, KEYS } from '../tokens';
import { consentState, CursorCodec, feedBounds, lockFeed } from './feed';

export const SnapshotRequest = z.strictObject({
  deviceId: uuid,
  pageToken: z.string().max(512).nullable(),
});

const PAGE = 100;
/** Proposed item cap; the byte quota needs load testing (doc 46). */
export const MAX_SNAPSHOT_ITEMS = 10_000;
const TTL = '15 minutes';

/** Authorized projection per kind, built in SQL in one consistent read. */
const SOURCES: { kind: string; sql: string; diary?: boolean }[] = [
  {
    kind: 'consent',
    sql: `SELECT id, revision, jsonb_build_object('purpose', purpose, 'version', policy_version,
            'decision', CASE WHEN granted THEN 'grant' ELSE 'revoke' END) AS payload
          FROM public.consent WHERE owner_id = $1`,
  },
  {
    kind: 'goal',
    sql: `SELECT id, revision, jsonb_build_object('metric', metric, 'target', target) AS payload
          FROM public.goal WHERE owner_id = $1 AND deleted_at IS NULL`,
  },
  {
    kind: 'enrollment',
    sql: `SELECT id, revision, jsonb_build_object('id', id, 'programId', program_id, 'version', version,
            'state', state, 'safetyHold', safety_hold, 'revision', revision, 'holdEpoch', hold_epoch,
            'locale', locale, 'timezone', timezone, 'pausedFrom', paused_from,
            'plan', CASE WHEN stage IS NULL THEN NULL ELSE jsonb_build_object('stage', stage,
              'taskCap', task_cap, 'availableStart', available_start, 'availableEnd', available_end,
              'quietStart', quiet_start, 'quietEnd', quiet_end, 'startLocalDate', start_local_date::text,
              'baselineStartLocalDate', baseline_start_local_date::text) END) AS payload
          FROM public.enrollment WHERE owner_id = $1`,
  },
  {
    kind: 'enrollmentTransition',
    sql: `SELECT id, revision, jsonb_build_object('enrollmentId', enrollment_id, 'kind', kind,
            'from', from_value, 'to', to_value,
            'occurredAt', to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')) AS payload
          FROM public.enrollment_transition WHERE owner_id = $1`,
  },
  {
    kind: 'task',
    sql: `SELECT id, revision, jsonb_build_object('id', id, 'enrollmentId', enrollment_id, 'cardId', card_id,
            'sequence', sequence, 'localDate', local_date::text,
            'status', CASE WHEN effective_status IN ('planned', 'in_progress') AND window_end IS NOT NULL
              AND window_end <= now() THEN 'expired' ELSE effective_status END,
            'effectiveStatus', effective_status, 'lastEventSequence', last_event_sequence,
            'intendedTime', to_char(intended_time, 'HH24:MI'), 'timezone', timezone,
            'offsetMinutes', offset_minutes,
            'windowStart', to_char(window_start AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
            'windowEnd', to_char(window_end AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
            'revision', revision) AS payload
          FROM public.task_occurrence WHERE owner_id = $1`,
  },
  {
    kind: 'observation',
    sql: `SELECT id, revision, jsonb_build_object('metric', metric, 'date', local_date::text, 'source', source,
            'coverageState', coverage, 'value', value, 'scopeHash', scope_hash, 'timezone', timezone) AS payload
          FROM public.observation WHERE owner_id = $1`,
  },
  {
    kind: 'checkIn',
    sql: `SELECT id, revision, jsonb_build_object('date', local_date::text, 'measure', measure,
            'value', value, 'timezone', timezone) AS payload
          FROM public.check_in WHERE owner_id = $1`,
  },
  {
    kind: 'journalEntry',
    diary: true,
    sql: `SELECT id, revision, jsonb_build_object('ciphertext', encode(ciphertext, 'base64'),
            'keyVersion', key_version) AS payload
          FROM public.journal_entry WHERE owner_id = $1 AND deleted_at IS NULL`,
  },
];

interface SnapshotRow {
  id: string;
  device_id: string;
  consent_revision: number;
  diary_revision: number;
  snapshot_cursor: number;
  expires_at: Date;
}

/**
 * Immutable server snapshot for cursor reset (doc 46). Captured with the
 * feed watermark under the owner lock; pages are bound to owner, device,
 * snapshot, ordinal and consent revisions.
 */
@Injectable()
export class SnapshotService {
  private readonly cursors: CursorCodec;

  constructor(
    @Inject(DATABASE) private readonly db: Database,
    @Inject(KEYS) private readonly keys: Keys,
  ) {
    this.cursors = new CursorCodec(keys);
  }

  private sign(ownerId: string, snap: SnapshotRow, ordinal: number): string {
    const sig = this.keys
      .digest(
        'cursor',
        'snapshot',
        ownerId,
        snap.device_id,
        snap.id,
        String(ordinal),
        String(snap.consent_revision),
        String(snap.diary_revision),
        snap.expires_at.toISOString(),
      )
      .subarray(0, 16)
      .toString('base64url');
    return `${snap.id}.${ordinal}.${sig}`;
  }

  async page(s: SessionContext, body: unknown) {
    const req = parse(SnapshotRequest, body);
    if (req.deviceId !== s.deviceId) {
      throw Errors.invalid([{ path: 'deviceId', code: 'device_mismatch' }]);
    }
    return this.db.asOwner(s.ownerId, async (c) => {
      if (req.pageToken === null) {
        const snap = await this.create(c, s);
        return this.read(c, s.ownerId, snap, 1);
      }
      const m = /^([0-9a-f-]{36})\.(\d{1,9})\.([A-Za-z0-9_-]{22})$/.exec(
        req.pageToken,
      );
      if (!m)
        throw Errors.invalid([{ path: 'pageToken', code: 'invalid_token' }]);
      const snap = (
        await c.query<SnapshotRow>(
          'SELECT * FROM public.sync_snapshot WHERE owner_id = $1 AND id = $2',
          [s.ownerId, m[1]],
        )
      ).rows[0];
      // Unknown, foreign-device or tampered tokens look the same (SYNC-35/36).
      if (!snap || snap.device_id !== s.deviceId) throw Errors.snapshotReset();
      const ordinal = Number(m[2]);
      if (this.sign(s.ownerId, snap, ordinal) !== req.pageToken)
        throw Errors.snapshotReset();
      if (snap.expires_at.getTime() <= Date.now()) throw Errors.snapshotReset();
      const consent = await consentState(c, s.ownerId);
      if (
        !consent.sync ||
        consent.syncRevision !== snap.consent_revision ||
        consent.diaryRevision !== snap.diary_revision
      ) {
        throw Errors.snapshotReset();
      }
      return this.read(c, s.ownerId, snap, ordinal);
    });
  }

  private async create(c: PoolClient, s: SessionContext): Promise<SnapshotRow> {
    await lockFeed(c, s.ownerId);
    const consent = await consentState(c, s.ownerId);
    if (!consent.sync) throw Errors.consentRequired();
    await c.query(
      'DELETE FROM public.sync_snapshot WHERE owner_id = $1 AND expires_at <= now()',
      [s.ownerId],
    );
    const { high } = await feedBounds(c, s.ownerId);
    const sources = SOURCES.filter((x) => !x.diary || consent.diarySync);
    let total = 0;
    for (const src of sources) {
      const n = await c.query<{ n: number }>(
        `SELECT count(*)::int AS n FROM (${src.sql}) q`,
        [s.ownerId],
      );
      total += n.rows[0]!.n;
    }
    // Explicit failure, nothing partial (SYNC-38).
    if (total > MAX_SNAPSHOT_ITEMS) throw Errors.snapshotTooLarge();
    const snap = (
      await c.query<SnapshotRow>(
        `INSERT INTO public.sync_snapshot(owner_id, id, device_id, consent_revision, diary_revision,
           snapshot_cursor, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, date_trunc('milliseconds', now() + $7::interval))
         RETURNING *`,
        [
          s.ownerId,
          randomUUID(),
          s.deviceId,
          consent.syncRevision,
          consent.diaryRevision,
          high,
          TTL,
        ],
      )
    ).rows[0]!;
    let offset = 0;
    for (const src of sources) {
      const r = await c.query(
        `INSERT INTO public.sync_snapshot_item(owner_id, snapshot_id, ordinal, entity_type, entity_id,
           revision, tombstone, payload)
         SELECT $1, $2, $3 + row_number() OVER (ORDER BY q.id), $4, q.id, q.revision, false, q.payload
         FROM (${src.sql.replace('$1', '$1::uuid')}) q`,
        [s.ownerId, snap.id, offset, src.kind],
      );
      offset += r.rowCount ?? 0;
    }
    return snap;
  }

  private async read(
    c: PoolClient,
    ownerId: string,
    snap: SnapshotRow,
    from: number,
  ) {
    const items = (
      await c.query<{
        ordinal: number;
        entity_type: string;
        entity_id: string;
        revision: number;
        payload: Record<string, unknown>;
      }>(
        `SELECT ordinal, entity_type, entity_id, revision, payload FROM public.sync_snapshot_item
         WHERE owner_id = $1 AND snapshot_id = $2 AND ordinal >= $3 ORDER BY ordinal LIMIT $4`,
        [ownerId, snap.id, from, PAGE + 1],
      )
    ).rows;
    const more = items.length > PAGE;
    const page = items.slice(0, PAGE);
    return {
      snapshotId: snap.id,
      nextPageToken: more
        ? this.sign(ownerId, snap, items[PAGE]!.ordinal)
        : null,
      // Fixed across pages: the feed continues from the captured watermark.
      cursor: this.cursors.encode(ownerId, snap.snapshot_cursor),
      changes: page.map((i) => ({
        entityId: i.entity_id,
        kind: i.entity_type,
        revision: i.revision,
        tombstone: false,
        payload: i.payload,
      })),
      expiresAt: snap.expires_at.toISOString(),
      consentRevision: snap.consent_revision,
    };
  }
}
