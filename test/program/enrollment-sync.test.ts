import { randomUUID } from 'node:crypto';
import { createTestApp, TestApp } from '../support/harness';
import { Signed, signUp } from '../auth/helpers';

let t: TestApp;
beforeAll(async () => {
  t = await createTestApp();
  await t.db.admin.query(
    "INSERT INTO program_version VALUES ('P03', '1.0.0', 'ru', 'h', 'approved', now() + interval '1 year')",
  );
  await t.db.admin.query(
    "INSERT INTO program_card VALUES ('P03', '1.0.0', 'ru', 'C01', 'h'), ('P03', '1.0.0', 'ru', 'C02', 'h')",
  );
});
afterAll(() => t.close());

const hdr = (s: Signed, key: string = randomUUID()) => ({
  Authorization: `Bearer ${s.accessToken}`,
  'Idempotency-Key': key,
});

async function account(): Promise<Signed> {
  const s = await signUp(t);
  await t
    .http()
    .post('/v1/consents')
    .set(hdr(s))
    .send({ purpose: 'sync', version: 'privacy-test-1', decision: 'grant' });
  return s;
}

const plan = (over: Record<string, unknown> = {}) => ({
  stage: 'selection',
  taskCap: 2,
  availableStart: 480,
  availableEnd: 1260,
  quietStart: 1320,
  quietEnd: 420,
  startLocalDate: '2026-12-01',
  baselineStartLocalDate: '2026-12-01',
  ...over,
});

const enrollment = (over: Record<string, unknown> = {}) => ({
  programId: 'P03',
  version: '1.0.0',
  locale: 'ru',
  timezone: 'Asia/Almaty',
  state: 'baseline',
  pausedFrom: null,
  plan: plan(),
  ...over,
});

const change = (
  kind: string,
  entityId: string,
  payload: unknown,
  baseRevision = 0,
) => ({ operationId: randomUUID(), entityId, baseRevision, kind, payload });

const sync = (s: Signed, changes: unknown[], cursor: string | null = null) =>
  t
    .http()
    .post('/v1/sync')
    .set(hdr(s))
    .send({ cursor, deviceId: s.deviceId, changes });

const task = (enrollmentId: string, over: Record<string, unknown> = {}) => ({
  enrollmentId,
  cardId: 'C01',
  sequence: 1,
  localDate: '2026-12-02',
  intendedTime: '09:30',
  timezone: 'Asia/Almaty',
  offsetMinutes: 300,
  windowStart: '2026-12-02T04:00:00.000Z',
  windowEnd: '2026-12-02T16:00:00.000Z',
  ...over,
});

async function started(s: Signed): Promise<string> {
  const id = randomUUID();
  const r = await sync(s, [change('enrollment', id, enrollment())]);
  expect(r.body.data.results[0]).toMatchObject({
    status: 'applied',
    revision: 1,
  });
  return id;
}

describe('enrollment sync (C24/C64)', () => {
  test('create, feed carries the plan, update replaces state and plan', async () => {
    const s = await account();
    const id = await started(s);
    const feed = await sync(s, []);
    const e = feed.body.data.changes.find(
      (c: { kind: string }) => c.kind === 'enrollment',
    );
    expect(e.payload).toMatchObject({
      id,
      programId: 'P03',
      state: 'baseline',
      locale: 'ru',
      timezone: 'Asia/Almaty',
      pausedFrom: null,
      safetyHold: false,
      plan: plan(),
    });
    const up = await sync(s, [
      change(
        'enrollment',
        id,
        enrollment({ state: 'active', plan: plan({ taskCap: 3 }) }),
        1,
      ),
    ]);
    expect(up.body.data.results[0]).toMatchObject({
      status: 'applied',
      revision: 2,
    });
    const row = await t.db.admin.query(
      'SELECT state, task_cap FROM enrollment WHERE id = $1',
      [id],
    );
    expect(row.rows[0]).toEqual({ state: 'active', task_cap: 3 });
  });

  test('SYNC-36 stale revision conflicts without mutation', async () => {
    const s = await account();
    const id = await started(s);
    const r = await sync(s, [
      change('enrollment', id, enrollment({ plan: plan({ taskCap: 1 }) }), 0),
    ]);
    expect(r.body.data.results[0]).toMatchObject({
      status: 'conflict',
      revision: 1,
      code: 'stale_revision',
    });
    const row = await t.db.admin.query(
      'SELECT task_cap FROM enrollment WHERE id = $1',
      [id],
    );
    expect(row.rows[0].task_cap).toBe(2);
  });

  test('immutable fields, bad plan values and terminal states are refused', async () => {
    const s = await account();
    const id = await started(s);
    const moved = await sync(s, [
      change(
        'enrollment',
        id,
        enrollment({ plan: plan({ startLocalDate: '2026-12-05' }) }),
        1,
      ),
    ]);
    expect(moved.body.data.results[0]).toMatchObject({
      status: 'invalid',
      code: 'immutable_field',
    });
    const capped = await sync(s, [
      change('enrollment', id, enrollment({ plan: plan({ taskCap: 4 }) }), 1),
    ]);
    expect(capped.body.data.results[0].status).toBe('invalid');
    const window = await sync(s, [
      change(
        'enrollment',
        id,
        enrollment({ plan: plan({ availableStart: 600, availableEnd: 600 }) }),
        1,
      ),
    ]);
    expect(window.body.data.results[0].status).toBe('invalid');
    await sync(s, [
      change('enrollment', id, enrollment({ state: 'stopped' }), 1),
    ]);
    const back = await sync(s, [
      change('enrollment', id, enrollment({ state: 'active' }), 2),
    ]);
    expect(back.body.data.results[0]).toMatchObject({
      status: 'conflict',
      code: 'invalid_transition',
    });
  });

  test('a second running program conflicts; unknown version is invalid', async () => {
    const s = await account();
    await started(s);
    const second = await sync(s, [
      change('enrollment', randomUUID(), enrollment()),
    ]);
    expect(second.body.data.results[0]).toMatchObject({
      status: 'conflict',
      code: 'primary_enrollment_exists',
    });
    const other = await account();
    const unknown = await sync(other, [
      change('enrollment', randomUUID(), enrollment({ version: '9.9.9' })),
    ]);
    expect(unknown.body.data.results[0]).toMatchObject({
      status: 'invalid',
      code: 'program_version',
    });
  });

  test('resume while held is refused; hold fields never travel in the kind', async () => {
    const s = await account();
    const id = await started(s);
    const held = await t
      .http()
      .post(`/v1/enrollments/${id}/safety-hold/activate`)
      .set(hdr(s))
      .send({ operationId: randomUUID() });
    expect(held.body.data).toMatchObject({
      state: 'paused',
      pausedFrom: 'baseline',
      safetyHold: true,
      revision: 2,
    });
    const resume = await sync(s, [
      change('enrollment', id, enrollment({ state: 'baseline' }), 2),
    ]);
    expect(resume.body.data.results[0]).toMatchObject({
      status: 'conflict',
      code: 'safety_hold_active',
    });
    const withHold = await sync(s, [
      change(
        'enrollment',
        id,
        {
          ...enrollment({ state: 'paused', pausedFrom: 'baseline' }),
          safetyHold: false,
        },
        2,
      ),
    ]);
    expect(withHold.body.data.results[0].status).toBe('invalid');
    const planOnly = await sync(s, [
      change(
        'enrollment',
        id,
        enrollment({
          state: 'paused',
          pausedFrom: 'baseline',
          plan: plan({ quietStart: 1300 }),
        }),
        2,
      ),
    ]);
    expect(planOnly.body.data.results[0]).toMatchObject({
      status: 'applied',
      revision: 3,
    });
    const row = await t.db.admin.query(
      'SELECT safety_hold, hold_epoch FROM enrollment WHERE id = $1',
      [id],
    );
    expect(row.rows[0]).toEqual({ safety_hold: true, hold_epoch: 1 });
  });

  test('POST /enrollments creates with the client id; exact retry repeats', async () => {
    const s = await account();
    const id = randomUUID();
    const key = randomUUID();
    const body = { id, enrollment: enrollment() };
    const a = await t
      .http()
      .post('/v1/enrollments')
      .set(hdr(s, key))
      .send(body);
    expect(a.status).toBe(201);
    expect(a.body.data).toMatchObject({ id, revision: 1, plan: plan() });
    const b = await t
      .http()
      .post('/v1/enrollments')
      .set(hdr(s, key))
      .send(body);
    expect(b.status).toBe(201);
    expect(b.body.data).toEqual(a.body.data);
    const again = await t
      .http()
      .post('/v1/enrollments')
      .set(hdr(s))
      .send({ id: randomUUID(), enrollment: enrollment() });
    expect(again.status).toBe(409);
    expect(again.body.error.code).toBe('primary_enrollment_exists');
  });
});

describe('enrollment transitions (C24)', () => {
  test('append once, appear in the feed, codes only', async () => {
    const s = await account();
    const id = await started(s);
    const tid = randomUUID();
    const tr = {
      enrollmentId: id,
      kind: 'state',
      from: 'baseline',
      to: 'active',
      occurredAt: '2026-12-02T05:00:00.000Z',
    };
    const op = change('enrollmentTransition', tid, tr);
    const r = await sync(s, [op]);
    expect(r.body.data.results[0]).toMatchObject({
      status: 'applied',
      revision: 1,
    });
    const retry = await sync(s, [op]);
    expect(retry.body.data.results[0].status).toBe('duplicate');
    const again = await sync(s, [change('enrollmentTransition', tid, tr)]);
    expect(again.body.data.results[0]).toMatchObject({
      status: 'conflict',
      code: 'append_only',
    });
    const text = await sync(s, [
      change('enrollmentTransition', randomUUID(), {
        ...tr,
        kind: 'cause',
        to: 'I felt bad',
      }),
    ]);
    expect(text.body.data.results[0].status).toBe('invalid');
    const orphan = await sync(s, [
      change('enrollmentTransition', randomUUID(), {
        ...tr,
        enrollmentId: randomUUID(),
      }),
    ]);
    expect(orphan.body.data.results[0]).toMatchObject({
      status: 'conflict',
      code: 'enrollment_unknown',
    });
    const feed = await sync(s, []);
    const got = feed.body.data.changes.find(
      (c: { kind: string }) => c.kind === 'enrollmentTransition',
    );
    expect(got).toMatchObject({ entityId: tid, revision: 1, payload: tr });
  });
});

describe('offline task creation (C64)', () => {
  test('create, feed carries the schedule, events then apply', async () => {
    const s = await account();
    const eid = await started(s);
    const id = randomUUID();
    const r = await sync(s, [change('taskCreate', id, task(eid))]);
    expect(r.body.data.results[0]).toMatchObject({
      status: 'applied',
      revision: 1,
    });
    const feed = await sync(s, []);
    const got = feed.body.data.changes.find(
      (c: { kind: string }) => c.kind === 'task',
    );
    expect(got.payload).toMatchObject({
      id,
      enrollmentId: eid,
      cardId: 'C01',
      sequence: 1,
      localDate: '2026-12-02',
      intendedTime: '09:30',
      timezone: 'Asia/Almaty',
      offsetMinutes: 300,
      windowStart: '2026-12-02T04:00:00.000Z',
      windowEnd: '2026-12-02T16:00:00.000Z',
      effectiveStatus: 'planned',
      lastEventSequence: 0,
    });
    const op = randomUUID();
    const ev = await sync(s, [
      {
        operationId: op,
        entityId: id,
        baseRevision: 1,
        kind: 'taskEvent',
        payload: {
          type: 'skipped',
          occurredAt: '2026-12-02T05:00:00.000Z',
          expectedVersion: 1,
          operationId: op,
        },
      },
    ]);
    expect(ev.body.data.results[0]).toMatchObject({
      status: 'applied',
      revision: 2,
    });
  });

  test('SYNC-51 a date-only reschedule clears the window in the feed', async () => {
    const s = await account();
    const eid = await started(s);
    const id = randomUUID();
    await sync(s, [change('taskCreate', id, task(eid))]);
    const op = randomUUID();
    const ev = await sync(s, [
      {
        operationId: op,
        entityId: id,
        baseRevision: 1,
        kind: 'taskEvent',
        payload: {
          type: 'rescheduled',
          occurredAt: '2026-12-02T05:00:00.000Z',
          expectedVersion: 1,
          windowStart: null,
          windowEnd: null,
          localDate: '2026-12-04',
          timezone: 'Asia/Almaty',
          operationId: op,
        },
      },
    ]);
    expect(ev.body.data.results[0]).toMatchObject({
      status: 'applied',
      revision: 2,
    });
    const feed = await sync(s, []);
    const got = feed.body.data.changes.find(
      (c: { kind: string; entityId?: string; payload: { id: string } }) =>
        c.kind === 'task' && c.payload.id === id,
    );
    expect(got.payload).toMatchObject({
      localDate: '2026-12-04',
      windowStart: null,
      windowEnd: null,
      effectiveStatus: 'planned',
    });
  });

  test('SYNC-34 a second id for the same natural key learns the winner', async () => {
    const s = await account();
    const eid = await started(s);
    const first = randomUUID();
    await sync(s, [change('taskCreate', first, task(eid))]);
    const r = await sync(s, [change('taskCreate', randomUUID(), task(eid))]);
    expect(r.body.data.results[0]).toMatchObject({
      status: 'conflict',
      code: 'natural_key_taken',
      canonicalId: first,
    });
    const exists = await sync(s, [
      change('taskCreate', first, task(eid, { sequence: 2 })),
    ]);
    expect(exists.body.data.results[0]).toMatchObject({
      status: 'conflict',
      code: 'task_exists',
    });
  });

  test('SYNC-35 refused while held; card must belong to the version', async () => {
    const s = await account();
    const eid = await started(s);
    const card = await sync(s, [
      change('taskCreate', randomUUID(), task(eid, { cardId: 'C99' })),
    ]);
    expect(card.body.data.results[0]).toMatchObject({
      status: 'invalid',
      code: 'card',
    });
    await t
      .http()
      .post(`/v1/enrollments/${eid}/safety-hold/activate`)
      .set(hdr(s))
      .send({ operationId: randomUUID() });
    const held = await sync(s, [change('taskCreate', randomUUID(), task(eid))]);
    expect(held.body.data.results[0]).toMatchObject({
      status: 'conflict',
      code: 'safety_hold_active',
    });
    const none = await sync(s, [
      change('taskCreate', randomUUID(), task(randomUUID())),
    ]);
    expect(none.body.data.results[0]).toMatchObject({
      status: 'conflict',
      code: 'enrollment_unknown',
    });
  });

  test('snapshot payloads match the feed for enrollment, transition and task', async () => {
    const s = await account();
    const eid = await started(s);
    const tid = randomUUID();
    await sync(s, [
      change('taskCreate', tid, task(eid)),
      change('enrollmentTransition', randomUUID(), {
        enrollmentId: eid,
        kind: 'stage',
        from: 'selection',
        to: 'practice',
        occurredAt: '2026-12-02T05:00:00.000Z',
      }),
    ]);
    const feed = (await sync(s, [])).body.data.changes as {
      kind: string;
      payload: unknown;
    }[];
    const snap = await t
      .http()
      .post('/v1/sync/snapshot')
      .set(hdr(s))
      .send({ deviceId: s.deviceId, pageToken: null });
    expect(snap.status).toBe(200);
    for (const kind of ['enrollment', 'enrollmentTransition', 'task']) {
      const a = feed.find((c) => c.kind === kind)!.payload;
      const b = (
        snap.body.data.changes as { kind: string; payload: unknown }[]
      ).find((c) => c.kind === kind)!.payload;
      expect(b).toEqual(a);
    }
  });
});
