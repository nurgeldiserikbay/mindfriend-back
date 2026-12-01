import { Inject, Injectable } from '@nestjs/common';
import type { PoolClient } from 'pg';
import { canonicalJson } from '../common/canonical';
import { Keys } from '../crypto/keys';
import { appendChange } from '../sync/feed';
import { KEYS } from '../tokens';
import type { EnrollmentChange, HoldRelease, TaskEvent } from './schemas';

export interface EnrollmentView {
  id: string;
  programId: string;
  version: string;
  state: string;
  safetyHold: boolean;
  revision: number;
  holdEpoch: number;
}

export interface TaskView {
  id: string;
  cardId: string;
  localDate: string;
  status: string;
  revision: number;
}

export type Outcome<V> =
  | { kind: 'applied'; revision: number; view: V }
  | { kind: 'duplicate'; revision: number; view: V }
  | { kind: 'conflict'; code: string; revision: number | null }
  | { kind: 'invalid'; code: string }
  | { kind: 'mismatch' }
  | { kind: 'not_found' };

type Op = 'enrollmentChange' | 'taskEvent' | 'holdActivate' | 'holdRelease';

const NONTERMINAL_ACTIVE = ['baseline', 'active', 'maintenance'];
const TERMINAL = ['completed', 'stopped'];
const TASK_TERMINAL = ['done', 'skipped', 'cancelled'];

interface EnrollmentRow {
  id: string;
  program_id: string;
  version: string;
  state: string;
  safety_hold: boolean;
  hold_epoch: number;
  revision: number;
  paused_from: string | null;
}

interface TaskRow {
  id: string;
  card_id: string;
  local_date: string;
  effective_status: string;
  revision: number;
  window_end: Date | null;
  last_event_sequence: number;
}

export function enrollmentView(r: EnrollmentRow): EnrollmentView {
  return {
    id: r.id,
    programId: r.program_id,
    version: r.version,
    state: r.state,
    safetyHold: r.safety_hold,
    revision: r.revision,
    holdEpoch: r.hold_epoch,
  };
}

export function taskView(r: TaskRow, now = new Date()): TaskView {
  // Expiry is derived, never stored (doc 38).
  const expired =
    (r.effective_status === 'planned' ||
      r.effective_status === 'in_progress') &&
    r.window_end !== null &&
    r.window_end <= now;
  return {
    id: r.id,
    cardId: r.card_id,
    localDate: r.local_date,
    status: expired ? 'expired' : r.effective_status,
    revision: r.revision,
  };
}

/**
 * Program operations shared by the direct routes and the sync batch (doc
 * 46: one operation id, one canonical payload hash, either route). Every
 * method runs inside the caller's owner transaction after the feed lock
 * and consent check, and locks the entity row before deciding.
 */
@Injectable()
export class ProgramService {
  constructor(@Inject(KEYS) private readonly keys: Keys) {}

  /** Same hash for direct and batch submissions of one operation. */
  hash(op: Op, entityId: string, payload: unknown): string {
    return this.keys
      .digest('payload', canonicalJson({ op, entityId, payload }))
      .toString('hex');
  }

  private async prior<V>(
    c: PoolClient,
    ownerId: string,
    operationId: string,
    hash: string,
  ): Promise<Outcome<V> | null> {
    const r = await c.query<{ payload_hash: string; result_ref: string }>(
      'SELECT payload_hash, result_ref FROM public.idempotency WHERE owner_id = $1 AND operation_id = $2',
      [ownerId, operationId],
    );
    const row = r.rows[0];
    if (!row) return null;
    if (row.payload_hash !== hash) return { kind: 'mismatch' };
    const stored = JSON.parse(row.result_ref) as { revision: number; view: V };
    return { kind: 'duplicate', revision: stored.revision, view: stored.view };
  }

  private async record<V>(
    c: PoolClient,
    ownerId: string,
    operationId: string,
    hash: string,
    revision: number,
    view: V,
  ): Promise<Outcome<V>> {
    await c.query(
      'INSERT INTO public.idempotency(owner_id, operation_id, payload_hash, result_ref) VALUES ($1, $2, $3, $4)',
      [ownerId, operationId, hash, JSON.stringify({ revision, view })],
    );
    return { kind: 'applied', revision, view };
  }

  private async lockEnrollment(
    c: PoolClient,
    ownerId: string,
    id: string,
  ): Promise<EnrollmentRow | undefined> {
    const r = await c.query<EnrollmentRow>(
      'SELECT * FROM public.enrollment WHERE owner_id = $1 AND id = $2 FOR UPDATE',
      [ownerId, id],
    );
    return r.rows[0];
  }

  private async saveEnrollment(
    c: PoolClient,
    ownerId: string,
    e: EnrollmentRow,
  ): Promise<EnrollmentRow> {
    const r = await c.query<EnrollmentRow>(
      `UPDATE public.enrollment SET state = $3, safety_hold = $4, hold_epoch = $5,
         paused_from = $6, revision = revision + 1
       WHERE owner_id = $1 AND id = $2 RETURNING *`,
      [ownerId, e.id, e.state, e.safety_hold, e.hold_epoch, e.paused_from],
    );
    const saved = r.rows[0]!;
    await appendChange(c, ownerId, 'enrollment', saved.id, saved.revision);
    return saved;
  }

  /** PATCH /enrollments/{id} and sync kind enrollmentChange. */
  async changeEnrollment(
    c: PoolClient,
    ownerId: string,
    id: string,
    operationId: string,
    change: EnrollmentChange,
  ): Promise<Outcome<EnrollmentView>> {
    const hash = this.hash('enrollmentChange', id, change);
    const prior = await this.prior<EnrollmentView>(
      c,
      ownerId,
      operationId,
      hash,
    );
    if (prior) return prior;
    const e = await this.lockEnrollment(c, ownerId, id);
    if (!e) return { kind: 'not_found' };
    if (change.expectedVersion !== e.revision) {
      return { kind: 'conflict', code: 'stale_revision', revision: e.revision };
    }
    const next = { ...e };
    switch (change.action) {
      case 'pause':
        if (!NONTERMINAL_ACTIVE.includes(e.state)) return this.transition(e);
        next.paused_from = e.state;
        next.state = 'paused';
        break;
      case 'resume':
        if (e.state !== 'paused') return this.transition(e);
        // Doc 45: generic resume while held is 409; release first.
        if (e.safety_hold) {
          return {
            kind: 'conflict',
            code: 'safety_hold_active',
            revision: e.revision,
          };
        }
        next.state = e.paused_from ?? 'active';
        next.paused_from = null;
        break;
      case 'stop':
        if (TERMINAL.includes(e.state)) return this.transition(e);
        next.state = 'stopped';
        next.paused_from = null;
        break;
      case 'maintenance':
        if (e.state !== 'active') return this.transition(e);
        next.state = 'maintenance';
        break;
    }
    const saved = await this.saveEnrollment(c, ownerId, next);
    return this.record(
      c,
      ownerId,
      operationId,
      hash,
      saved.revision,
      enrollmentView(saved),
    );
  }

  private transition(e: EnrollmentRow): Outcome<never> {
    return {
      kind: 'conflict',
      code: 'invalid_transition',
      revision: e.revision,
    };
  }

  /**
   * Explicit danger signal (doc 45, 54). Every distinct operation raises the
   * epoch, even when already held; an active nonterminal program becomes
   * paused in the same transaction (HOLD-09); pending proposals expire.
   */
  async activateHold(
    c: PoolClient,
    ownerId: string,
    id: string,
    operationId: string,
  ): Promise<Outcome<EnrollmentView>> {
    const hash = this.hash('holdActivate', id, { operationId });
    const prior = await this.prior<EnrollmentView>(
      c,
      ownerId,
      operationId,
      hash,
    );
    if (prior) return prior;
    const e = await this.lockEnrollment(c, ownerId, id);
    if (!e) return { kind: 'not_found' };
    const next = { ...e, safety_hold: true, hold_epoch: e.hold_epoch + 1 };
    if (NONTERMINAL_ACTIVE.includes(e.state)) {
      next.paused_from = e.state;
      next.state = 'paused';
    }
    await c.query(
      `UPDATE public.adaptation_proposal SET status = 'expired'
       WHERE owner_id = $1 AND enrollment_id = $2 AND status = 'pending'`,
      [ownerId, id],
    );
    const saved = await this.saveEnrollment(c, ownerId, next);
    return this.record(
      c,
      ownerId,
      operationId,
      hash,
      saved.revision,
      enrollmentView(saved),
    );
  }

  /**
   * Release needs explicit confirmation and the current epoch and revision;
   * a newer activation always wins (HOLD-05). The program stays paused
   * (HOLD-04); terminal programs stay terminal.
   */
  async releaseHold(
    c: PoolClient,
    ownerId: string,
    id: string,
    req: HoldRelease,
  ): Promise<Outcome<EnrollmentView>> {
    const hash = this.hash('holdRelease', id, req);
    const prior = await this.prior<EnrollmentView>(
      c,
      ownerId,
      req.operationId,
      hash,
    );
    if (prior) return prior;
    const e = await this.lockEnrollment(c, ownerId, id);
    if (!e) return { kind: 'not_found' };
    if (!e.safety_hold) {
      return {
        kind: 'conflict',
        code: 'hold_not_active',
        revision: e.revision,
      };
    }
    if (
      req.expectedHoldEpoch !== e.hold_epoch ||
      req.expectedVersion !== e.revision
    ) {
      return { kind: 'conflict', code: 'stale_hold', revision: e.revision };
    }
    const saved = await this.saveEnrollment(c, ownerId, {
      ...e,
      safety_hold: false,
    });
    return this.record(
      c,
      ownerId,
      req.operationId,
      hash,
      saved.revision,
      enrollmentView(saved),
    );
  }

  /** POST /tasks/{id}/events and sync kind taskEvent (doc 23, 38). */
  async taskEvent(
    c: PoolClient,
    ownerId: string,
    taskId: string,
    ev: TaskEvent,
  ): Promise<Outcome<TaskView>> {
    const hash = this.hash('taskEvent', taskId, ev);
    const prior = await this.prior<TaskView>(c, ownerId, ev.operationId, hash);
    if (prior) return prior;
    const r = await c.query<TaskRow>(
      'SELECT * FROM public.task_occurrence WHERE owner_id = $1 AND id = $2 FOR UPDATE',
      [ownerId, taskId],
    );
    const t = r.rows[0];
    if (!t) return { kind: 'not_found' };
    if (ev.expectedVersion !== t.revision) {
      return { kind: 'conflict', code: 'stale_revision', revision: t.revision };
    }
    const occurredAt = new Date(ev.occurredAt);
    // Small clock skew allowed; events from the future are not.
    if (occurredAt.getTime() > Date.now() + 5 * 60_000) {
      return { kind: 'invalid', code: 'future_event' };
    }
    const ended = t.window_end !== null && t.window_end <= occurredAt;
    const current = t.effective_status;
    const terminal = TASK_TERMINAL.includes(current);
    const bad = (code: string): Outcome<never> => ({
      kind: 'conflict',
      code,
      revision: t.revision,
    });
    let status = current;
    const details: Record<string, unknown> = {};
    switch (ev.type) {
      case 'in_progress':
        if (current !== 'planned') return bad('invalid_transition');
        status = 'in_progress';
        break;
      case 'done':
        if (terminal) return bad('invalid_transition');
        if (ended && ev.lateConfirmed !== true)
          return bad('late_confirmation_required');
        status = 'done';
        if (ended) details.lateConfirmed = true;
        break;
      case 'skipped':
      case 'cancelled':
        if (terminal) return bad('invalid_transition');
        status = ev.type;
        break;
      case 'rescheduled': {
        if (terminal) return bad('invalid_transition');
        if (ended) return bad('reschedule_after_window');
        const start = new Date(ev.windowStart!);
        const end = new Date(ev.windowEnd!);
        if (!(end > start)) return { kind: 'invalid', code: 'window_order' };
        const zone = await c.query(
          'SELECT 1 FROM pg_catalog.pg_timezone_names WHERE name = $1',
          [ev.timezone],
        );
        if (zone.rowCount !== 1) return { kind: 'invalid', code: 'timezone' };
        await c.query(
          `UPDATE public.task_occurrence SET window_start = $3, window_end = $4,
             local_date = $5, timezone = $6 WHERE owner_id = $1 AND id = $2`,
          [ownerId, taskId, start, end, ev.localDate, ev.timezone],
        );
        Object.assign(details, {
          windowStart: ev.windowStart,
          windowEnd: ev.windowEnd,
          localDate: ev.localDate,
          timezone: ev.timezone,
        });
        break;
      }
      case 'corrected': {
        if (!terminal) return bad('correction_not_terminal');
        if (ev.correctedStatus === current)
          return bad('correction_same_status');
        const target = await c.query(
          'SELECT 1 FROM public.task_event WHERE owner_id = $1 AND id = $2 AND occurrence_id = $3',
          [ownerId, ev.correctedEventId, taskId],
        );
        if (target.rowCount !== 1)
          return { kind: 'invalid', code: 'correction_target' };
        status = ev.correctedStatus!;
        Object.assign(details, {
          correctedEventId: ev.correctedEventId,
          correctedStatus: ev.correctedStatus,
        });
        break;
      }
    }
    // Structured fields only; never free text (privacy rule for payload).
    await c.query(
      `INSERT INTO public.task_event(owner_id, id, occurrence_id, operation_id, event_type,
         event_sequence, occurred_at, payload)
       VALUES ($1, $2, $3, $2, $4, $5, $6, $7)`,
      [
        ownerId,
        ev.operationId,
        taskId,
        ev.type,
        t.last_event_sequence + 1,
        occurredAt,
        JSON.stringify(details),
      ],
    );
    const saved = await c.query<TaskRow>(
      `UPDATE public.task_occurrence SET effective_status = $3,
         last_event_sequence = last_event_sequence + 1, revision = revision + 1
       WHERE owner_id = $1 AND id = $2 RETURNING *`,
      [ownerId, taskId, status],
    );
    const row = saved.rows[0]!;
    await appendChange(c, ownerId, 'task', taskId, row.revision);
    return this.record(
      c,
      ownerId,
      ev.operationId,
      hash,
      row.revision,
      taskView(row),
    );
  }
}
