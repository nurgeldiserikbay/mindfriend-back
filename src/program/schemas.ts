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
  .refine(
    (e) =>
      e.type !== 'rescheduled' ||
      (!!e.windowStart && !!e.windowEnd && !!e.localDate && !!e.timezone),
    { message: 'rescheduled needs window, local date and timezone' },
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
