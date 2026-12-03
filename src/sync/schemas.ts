import { z } from 'zod';
import { uuid } from '../common/validation';

const date = z.iso.date();
const timezone = z.string().min(1).max(128);
const metric = z.enum([
  'screen_minutes',
  'tasks_started',
  'focus_intervals',
  'routine_events',
]);

export const Observation = z
  .strictObject({
    metric,
    date,
    source: z.enum(['manual', 'os']),
    coverageState: z.enum(['full', 'partial', 'missing']),
    value: z.number().min(0).nullable(),
    scopeHash: z.string().min(1).max(128),
    timezone,
  })
  .refine((o) => (o.coverageState === 'missing') === (o.value === null), {
    message: 'missing coverage requires null value',
  })
  .refine(
    (o) =>
      o.metric === 'screen_minutes' ||
      (o.source === 'manual' &&
        (o.value === null || (Number.isInteger(o.value) && o.value <= 1000))),
    { message: 'count metrics are manual integers <= 1000' },
  );

export const CheckIn = z.strictObject({
  date,
  measure: z.enum([
    'perceived_control',
    'perceived_difficulty',
    'perceived_fatigue',
    'perceived_rest',
    'perceived_tension',
    'perceived_functioning',
    'perceived_burden',
    'wellbeing_change',
  ]),
  value: z.number().int().min(0).max(4),
  timezone,
});

export const GoalSync = z
  .strictObject({ metric, target: z.number().min(0).max(1440).nullable() })
  .refine(
    (g) =>
      g.metric === 'screen_minutes' ||
      g.target === null ||
      (Number.isInteger(g.target) && g.target <= 1000),
    { message: 'count goals are integers <= 1000' },
  );

export const JournalSync = z.strictObject({
  ciphertext: z.string().min(1).max(262_144),
  keyVersion: z.number().int().min(1),
});

/** Explicit journal deletion (ADR-29); the feed then carries a tombstone. */
export const JournalDelete = z.strictObject({});

const op = <K extends string, P extends z.ZodType>(kind: K, payload: P) =>
  z.strictObject({
    operationId: uuid,
    entityId: uuid,
    baseRevision: z.number().int().min(0),
    kind: z.literal(kind),
    payload,
  });

/**
 * Generic revisioned kinds. Program kinds (enrollment, enrollmentChange,
 * enrollmentTransition, taskCreate, taskEvent) go through the program
 * service, shared with the direct routes.
 */
export const SupportedChange = z.discriminatedUnion('kind', [
  op('observation', Observation),
  op('checkIn', CheckIn),
  op('goal', GoalSync),
  op('journalEntry', JournalSync),
  op('journalDelete', JournalDelete),
]);

/** Envelope check only; each change is validated on its own. */
export const SyncRequest = z.strictObject({
  cursor: z.string().max(512).nullable(),
  deviceId: uuid,
  changes: z
    .array(
      z.looseObject({
        operationId: uuid,
        entityId: uuid,
        kind: z.string().max(32),
      }),
    )
    .max(100),
});

export const ConsentRequest = z.strictObject({
  purpose: z.enum(['sync', 'diary_sync', 'ai', 'analytics']),
  version: z.string().min(1).max(64),
  decision: z.enum(['grant', 'revoke']),
});

export type SupportedChange = z.infer<typeof SupportedChange>;
