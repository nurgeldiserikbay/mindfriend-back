import { Inject, Injectable } from '@nestjs/common';
import type { PoolClient } from 'pg';
import { canonicalJson } from '../common/canonical';
import { Keys } from '../crypto/keys';
import { appendChange } from '../sync/feed';
import { KEYS } from '../tokens';
import type {
  EnrollmentChange,
  EnrollmentPlan,
  EnrollmentSync,
  EnrollmentTransition,
  HoldRelease,
  OfflineTaskCreate,
  TaskEvent,
} from './schemas';

export interface EnrollmentView {
  id: string;
  programId: string;
  version: string;
  state: string;
  safetyHold: boolean;
  revision: number;
  holdEpoch: number;
  locale: string;
  timezone: string;
  pausedFrom: string | null;
  plan: EnrollmentPlan | null;
}

export interface TaskView {
  id: string;
  enrollmentId: string;
  cardId: string;
  sequence: number;
  localDate: string;
  status: string;
  effectiveStatus: string;
  lastEventSequence: number;
  intendedTime: string | null;
  timezone: string;
  offsetMinutes: number | null;
  windowStart: string | null;
  windowEnd: string | null;
  revision: number;
}

export interface TransitionView {
  enrollmentId: string;
  kind: string;
  from: string | null;
  to: string;
  occurredAt: string;
}

export type Outcome<V> =
  | { kind: 'applied'; revision: number; view: V }
  | { kind: 'duplicate'; revision: number; view: V }
  | {
      kind: 'conflict';
      code: string;
      revision: number | null;
      canonicalId?: string;
    }
  | { kind: 'invalid'; code: string }
  | { kind: 'mismatch' }
  | { kind: 'not_found' };

type Op =
  | 'enrollmentChange'
  | 'enrollmentSync'
  | 'enrollmentTransition'
  | 'taskCreate'
  | 'taskEvent'
  | 'holdActivate'
  | 'holdRelease';

const NONTERMINAL_ACTIVE = ['baseline', 'active', 'maintenance'];
const TERMINAL = ['completed', 'stopped'];
const TASK_TERMINAL = ['done', 'skipped', 'cancelled'];

const STATES_TO = {
  draft: ['draft', 'baseline', 'active', 'stopped'],
  baseline: ['baseline', 'active', 'paused', 'stopped'],
  active: ['active', 'maintenance', 'paused', 'completed', 'stopped'],
  maintenance: ['maintenance', 'paused', 'completed', 'stopped'],
  paused: ['paused', 'baseline', 'active', 'maintenance', 'stopped'],
  completed: ['completed'],
  stopped: ['stopped'],
} as Record<string, string[]>;

export interface EnrollmentRow {
  id: string;
  program_id: string;
  version: string;
  locale: string;
  timezone: string;
  state: string;
  safety_hold: boolean;
  hold_epoch: number;
  revision: number;
  paused_from: string | null;
  stage: string | null;
  task_cap: number | null;
  available_start: number | null;
  available_end: number | null;
  quiet_start: number | null;
  quiet_end: number | null;
  start_local_date: string | null;
  baseline_start_local_date: string | null;
}

export interface TaskRow {
  id: string;
  enrollment_id: string;
  card_id: string;
  sequence: number;
  local_date: string;
  intended_time: string | null;
  timezone: string;
  offset_minutes: number | null;
  window_start: Date | null;
  effective_status: string;
  revision: number;
  window_end: Date | null;
  last_event_sequence: number;
}

export interface TransitionRow {
  enrollment_id: string;
  kind: string;
  from_value: string | null;
  to_value: string;
  occurred_at: Date;
}

export function transitionView(r: TransitionRow): TransitionView {
  return {
    enrollmentId: r.enrollment_id,
    kind: r.kind,
    from: r.from_value,
    to: r.to_value,
    occurredAt: r.occurred_at.toISOString(),
  };
}

function planOf(r: EnrollmentRow): EnrollmentPlan | null {
  if (r.stage === null) return null;
  return {
    stage: r.stage as EnrollmentPlan['stage'],
    taskCap: r.task_cap!,
    availableStart: r.available_start!,
    availableEnd: r.available_end!,
    quietStart: r.quiet_start!,
    quietEnd: r.quiet_end!,
    startLocalDate: r.start_local_date!,
    baselineStartLocalDate: r.baseline_start_local_date,
  };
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
    locale: r.locale,
    timezone: r.timezone,
    pausedFrom: r.paused_from,
    plan: planOf(r),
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
    enrollmentId: r.enrollment_id,
    cardId: r.card_id,
    sequence: r.sequence,
    localDate: r.local_date,
    status: expired ? 'expired' : r.effective_status,
    effectiveStatus: r.effective_status,
    lastEventSequence: Number(r.last_event_sequence),
    intendedTime: r.intended_time ? r.intended_time.slice(0, 5) : null,
    timezone: r.timezone,
    offsetMinutes: r.offset_minutes,
    windowStart: r.window_start ? r.window_start.toISOString() : null,
    windowEnd: r.window_end ? r.window_end.toISOString() : null,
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
        // Date-only reschedule (C69) clears the stored window.
        const start = ev.windowStart ? new Date(ev.windowStart) : null;
        const end = ev.windowEnd ? new Date(ev.windowEnd) : null;
        if (start && end && !(end > start))
          return { kind: 'invalid', code: 'window_order' };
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
          windowStart: ev.windowStart ?? null,
          windowEnd: ev.windowEnd ?? null,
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

  private async zoneValid(c: PoolClient, zone: string): Promise<boolean> {
    const r = await c.query(
      'SELECT 1 FROM pg_catalog.pg_timezone_names WHERE name = $1',
      [zone],
    );
    return r.rowCount === 1;
  }

  /** Another baseline/active/maintenance/paused enrollment holds the slot. */
  private async slotTaken(
    c: PoolClient,
    ownerId: string,
    exceptId: string,
  ): Promise<boolean> {
    const r = await c.query(
      `SELECT 1 FROM public.enrollment WHERE owner_id = $1 AND id <> $2
         AND state IN ('baseline', 'active', 'maintenance', 'paused')`,
      [ownerId, exceptId],
    );
    return (r.rowCount ?? 0) > 0;
  }

  /**
   * Sync kind `enrollment` and POST /enrollments (C24/C64): the device's
   * whole enrollment state and plan under one revision. baseRevision 0
   * creates it. Hold fields are never written here (doc 45).
   */
  async upsertEnrollment(
    c: PoolClient,
    ownerId: string,
    id: string,
    operationId: string,
    baseRevision: number,
    e: EnrollmentSync,
  ): Promise<Outcome<EnrollmentView>> {
    const hash = this.hash('enrollmentSync', id, { baseRevision, e });
    const prior = await this.prior<EnrollmentView>(
      c,
      ownerId,
      operationId,
      hash,
    );
    if (prior) return prior;
    const cur = await this.lockEnrollment(c, ownerId, id);
    const p = e.plan;
    const primary = ['baseline', 'active', 'maintenance', 'paused'];
    if (!(await this.zoneValid(c, e.timezone))) {
      return { kind: 'invalid', code: 'timezone' };
    }
    let saved: EnrollmentRow;
    if (!cur) {
      if (baseRevision !== 0) {
        return { kind: 'conflict', code: 'stale_revision', revision: null };
      }
      if (!['draft', ...primary].includes(e.state)) {
        return { kind: 'invalid', code: 'initial_state' };
      }
      const version = await c.query(
        `SELECT 1 FROM public.program_version WHERE program_id = $1 AND version = $2
           AND locale = $3 AND status = 'approved' AND expires_at > now()`,
        [e.programId, e.version, e.locale],
      );
      if (version.rowCount !== 1) {
        return { kind: 'invalid', code: 'program_version' };
      }
      if (primary.includes(e.state) && (await this.slotTaken(c, ownerId, id))) {
        return {
          kind: 'conflict',
          code: 'primary_enrollment_exists',
          revision: null,
        };
      }
      const r = await c.query<EnrollmentRow>(
        `INSERT INTO public.enrollment(owner_id, id, program_id, version, locale, state,
           timezone, revision, paused_from, stage, task_cap, available_start, available_end,
           quiet_start, quiet_end, start_local_date, baseline_start_local_date)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 1, $8, $9, $10, $11, $12, $13, $14, $15, $16)
         RETURNING *`,
        [
          ownerId,
          id,
          e.programId,
          e.version,
          e.locale,
          e.state,
          e.timezone,
          e.pausedFrom,
          p.stage,
          p.taskCap,
          p.availableStart,
          p.availableEnd,
          p.quietStart,
          p.quietEnd,
          p.startLocalDate,
          p.baselineStartLocalDate,
        ],
      );
      saved = r.rows[0]!;
    } else {
      if (baseRevision !== cur.revision) {
        return {
          kind: 'conflict',
          code: 'stale_revision',
          revision: cur.revision,
        };
      }
      const fixed =
        e.programId === cur.program_id &&
        e.version === cur.version &&
        e.locale === cur.locale &&
        (cur.start_local_date === null ||
          cur.start_local_date === p.startLocalDate) &&
        (cur.baseline_start_local_date === null ||
          cur.baseline_start_local_date === p.baselineStartLocalDate);
      if (!fixed) return { kind: 'invalid', code: 'immutable_field' };
      if (!(STATES_TO[cur.state] ?? []).includes(e.state)) {
        return this.transition(cur);
      }
      // Doc 45: leaving the pause while held is refused; release first.
      if (cur.safety_hold && cur.state === 'paused' && e.state !== 'paused') {
        return {
          kind: 'conflict',
          code: 'safety_hold_active',
          revision: cur.revision,
        };
      }
      if (
        !primary.includes(cur.state) &&
        primary.includes(e.state) &&
        (await this.slotTaken(c, ownerId, id))
      ) {
        return {
          kind: 'conflict',
          code: 'primary_enrollment_exists',
          revision: cur.revision,
        };
      }
      const r = await c.query<EnrollmentRow>(
        `UPDATE public.enrollment SET state = $3, timezone = $4, paused_from = $5, stage = $6,
           task_cap = $7, available_start = $8, available_end = $9, quiet_start = $10,
           quiet_end = $11, start_local_date = $12, baseline_start_local_date = $13,
           revision = revision + 1
         WHERE owner_id = $1 AND id = $2 RETURNING *`,
        [
          ownerId,
          id,
          e.state,
          e.timezone,
          e.pausedFrom,
          p.stage,
          p.taskCap,
          p.availableStart,
          p.availableEnd,
          p.quietStart,
          p.quietEnd,
          p.startLocalDate,
          p.baselineStartLocalDate,
        ],
      );
      saved = r.rows[0]!;
    }
    await appendChange(c, ownerId, 'enrollment', saved.id, saved.revision);
    return this.record(
      c,
      ownerId,
      operationId,
      hash,
      saved.revision,
      enrollmentView(saved),
    );
  }

  /** Sync kind `enrollmentTransition`: append-only codes (C24). */
  async appendTransition(
    c: PoolClient,
    ownerId: string,
    id: string,
    operationId: string,
    baseRevision: number,
    t: EnrollmentTransition,
  ): Promise<Outcome<TransitionView>> {
    const hash = this.hash('enrollmentTransition', id, { baseRevision, t });
    const prior = await this.prior<TransitionView>(
      c,
      ownerId,
      operationId,
      hash,
    );
    if (prior) return prior;
    if (baseRevision !== 0) return { kind: 'invalid', code: 'append_only' };
    const existing = await c.query(
      'SELECT 1 FROM public.enrollment_transition WHERE owner_id = $1 AND id = $2',
      [ownerId, id],
    );
    if (existing.rowCount) {
      return { kind: 'conflict', code: 'append_only', revision: 1 };
    }
    const e = await c.query(
      'SELECT 1 FROM public.enrollment WHERE owner_id = $1 AND id = $2',
      [ownerId, t.enrollmentId],
    );
    if (e.rowCount !== 1) {
      return { kind: 'conflict', code: 'enrollment_unknown', revision: null };
    }
    const at = new Date(t.occurredAt);
    if (at.getTime() > Date.now() + 5 * 60_000) {
      return { kind: 'invalid', code: 'future_event' };
    }
    const r = await c.query<TransitionRow>(
      `INSERT INTO public.enrollment_transition(owner_id, id, enrollment_id, kind,
         from_value, to_value, occurred_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *`,
      [ownerId, id, t.enrollmentId, t.kind, t.from, t.to, at],
    );
    await appendChange(c, ownerId, 'enrollmentTransition', id, 1);
    return this.record(
      c,
      ownerId,
      operationId,
      hash,
      1,
      transitionView(r.rows[0]!),
    );
  }

  /**
   * Sync kind `taskCreate` (C64): a task the device built offline. Natural
   * key enrollment+card+sequence; the first id wins and a later id learns
   * the winner (canonicalId). Refused while held or terminal.
   */
  async createTask(
    c: PoolClient,
    ownerId: string,
    id: string,
    operationId: string,
    baseRevision: number,
    t: OfflineTaskCreate,
  ): Promise<Outcome<TaskView>> {
    const hash = this.hash('taskCreate', id, { baseRevision, t });
    const prior = await this.prior<TaskView>(c, ownerId, operationId, hash);
    if (prior) return prior;
    if (baseRevision !== 0) return { kind: 'invalid', code: 'create_only' };
    const existing = await c.query<{ revision: number }>(
      'SELECT revision FROM public.task_occurrence WHERE owner_id = $1 AND id = $2',
      [ownerId, id],
    );
    if (existing.rows[0]) {
      return {
        kind: 'conflict',
        code: 'task_exists',
        revision: existing.rows[0].revision,
      };
    }
    const e = await this.lockEnrollment(c, ownerId, t.enrollmentId);
    if (!e) {
      return { kind: 'conflict', code: 'enrollment_unknown', revision: null };
    }
    if (e.safety_hold) {
      return { kind: 'conflict', code: 'safety_hold_active', revision: null };
    }
    if (['draft', 'completed', 'stopped'].includes(e.state)) {
      return {
        kind: 'conflict',
        code: 'enrollment_not_active',
        revision: null,
      };
    }
    const card = await c.query(
      `SELECT 1 FROM public.program_card WHERE program_id = $1 AND version = $2
         AND locale = $3 AND card_id = $4`,
      [e.program_id, e.version, e.locale, t.cardId],
    );
    if (card.rowCount !== 1) return { kind: 'invalid', code: 'card' };
    if (!(await this.zoneValid(c, t.timezone))) {
      return { kind: 'invalid', code: 'timezone' };
    }
    if (
      t.windowStart &&
      !(new Date(t.windowEnd!).getTime() > new Date(t.windowStart).getTime())
    ) {
      return { kind: 'invalid', code: 'window_order' };
    }
    const taken = await c.query<{ id: string }>(
      `SELECT id FROM public.task_occurrence WHERE owner_id = $1 AND enrollment_id = $2
         AND card_id = $3 AND sequence = $4`,
      [ownerId, t.enrollmentId, t.cardId, t.sequence],
    );
    if (taken.rows[0]) {
      return {
        kind: 'conflict',
        code: 'natural_key_taken',
        revision: null,
        canonicalId: taken.rows[0].id,
      };
    }
    const r = await c.query<TaskRow>(
      `INSERT INTO public.task_occurrence(owner_id, id, enrollment_id, card_id, program_id,
         version, locale, sequence, local_date, intended_time, timezone, offset_minutes,
         window_start, window_end, revision)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, 1) RETURNING *`,
      [
        ownerId,
        id,
        t.enrollmentId,
        t.cardId,
        e.program_id,
        e.version,
        e.locale,
        t.sequence,
        t.localDate,
        t.intendedTime ?? null,
        t.timezone,
        t.offsetMinutes ?? null,
        t.windowStart ? new Date(t.windowStart) : null,
        t.windowEnd ? new Date(t.windowEnd) : null,
      ],
    );
    await appendChange(c, ownerId, 'task', id, 1);
    return this.record(c, ownerId, operationId, hash, 1, taskView(r.rows[0]!));
  }
}
