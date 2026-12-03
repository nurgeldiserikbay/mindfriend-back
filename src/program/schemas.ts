import { z } from 'zod';
import { uuid } from '../common/validation';

const instant = z.iso.datetime({ offset: true });

export const EnrollmentChange = z.strictObject({
  action: z.enum(['pause', 'resume', 'stop', 'maintenance']),
  expectedVersion: z.number().int().min(1),
});

export const TaskEvent = z
  .strictObject({
    type: z.enum([
      'done',
      'skipped',
      'cancelled',
      'rescheduled',
      'in_progress',
      'corrected',
    ]),
    occurredAt: instant,
    expectedVersion: z.number().int().min(1),
    windowStart: instant.nullable().optional(),
    windowEnd: instant.nullable().optional(),
    localDate: z.iso.date().optional(),
    timezone: z.string().min(1).max(128).optional(),
    correctedEventId: uuid.optional(),
    correctedStatus: z.enum(['done', 'skipped', 'cancelled']).optional(),
    lateConfirmed: z.boolean().optional(),
    operationId: uuid,
  })
  // C69: a reschedule carries the local date and timezone; the window is
  // either fully set (timed) or fully absent (date only).
  .refine(
    (e) =>
      e.type !== 'rescheduled' ||
      (!!e.localDate && !!e.timezone && !!e.windowStart === !!e.windowEnd),
    {
      message:
        'rescheduled needs local date, timezone and a whole or no window',
    },
  )
  .refine(
    (e) =>
      e.type !== 'corrected' || (!!e.correctedEventId && !!e.correctedStatus),
    { message: 'corrected needs the event and status' },
  );

export const HoldActivate = z.strictObject({ operationId: uuid });

export const HoldRelease = z.strictObject({
  operationId: uuid,
  expectedHoldEpoch: z.number().int().min(0),
  expectedVersion: z.number().int().min(1),
  confirmed: z.literal(true),
});

export type EnrollmentChange = z.infer<typeof EnrollmentChange>;
export type TaskEvent = z.infer<typeof TaskEvent>;
export type HoldRelease = z.infer<typeof HoldRelease>;

const minute = (lo: number, hi: number) => z.number().int().min(lo).max(hi);
const code = z.string().regex(/^[a-z_]{1,40}$/);
const hhmm = z.string().regex(/^([01][0-9]|2[0-3]):[0-5][0-9]$/);

/** C24: plan settings, one revision with the enrollment. */
export const EnrollmentPlan = z
  .strictObject({
    stage: z.enum(['selection', 'practice', 'consolidation', 'maintenance']),
    taskCap: minute(0, 3),
    availableStart: minute(0, 1439),
    availableEnd: minute(1, 1440),
    quietStart: minute(0, 1439),
    quietEnd: minute(0, 1439),
    startLocalDate: z.iso.date(),
    baselineStartLocalDate: z.iso.date().nullable(),
  })
  .refine((p) => p.availableEnd > p.availableStart, {
    message: 'empty availability window',
  });

const PausedFrom = z.enum(['baseline', 'active', 'maintenance']).nullable();

/** C24/C64: device-built enrollment state (sync kind `enrollment`). */
export const EnrollmentSync = z
  .strictObject({
    programId: z.string().min(1).max(64),
    version: z.string().min(1).max(64),
    locale: z.enum(['ru', 'kk', 'en']),
    timezone: z.string().min(1).max(128),
    state: z.enum([
      'draft',
      'baseline',
      'active',
      'maintenance',
      'paused',
      'completed',
      'stopped',
    ]),
    pausedFrom: PausedFrom,
    plan: EnrollmentPlan,
  })
  .refine((e) => (e.state === 'paused') === (e.pausedFrom !== null), {
    message: 'pausedFrom is set exactly when paused',
  });

/** POST /enrollments: online creation with a client id. */
export const EnrollmentCreate = z.strictObject({
  id: uuid,
  enrollment: EnrollmentSync,
});

/** C24: one append-only lifecycle record of codes, never free text. */
export const EnrollmentTransition = z.strictObject({
  enrollmentId: uuid,
  kind: z.enum(['state', 'stage', 'cause', 'review']),
  from: code.nullable(),
  to: code,
  occurredAt: instant,
});

/** C64: a task built offline on the device. */
export const OfflineTaskCreate = z
  .strictObject({
    enrollmentId: uuid,
    cardId: z.string().min(1).max(64),
    sequence: z.number().int().min(1),
    localDate: z.iso.date(),
    intendedTime: hhmm.nullable().optional(),
    timezone: z.string().min(1).max(128),
    offsetMinutes: z.number().int().min(-1080).max(1080).nullable().optional(),
    windowStart: instant.nullable().optional(),
    windowEnd: instant.nullable().optional(),
  })
  .refine((t) => !t.windowStart === !t.windowEnd, {
    message: 'window needs start and end',
  });

export type EnrollmentPlan = z.infer<typeof EnrollmentPlan>;
export type EnrollmentSync = z.infer<typeof EnrollmentSync>;
export type EnrollmentTransition = z.infer<typeof EnrollmentTransition>;
export type OfflineTaskCreate = z.infer<typeof OfflineTaskCreate>;
