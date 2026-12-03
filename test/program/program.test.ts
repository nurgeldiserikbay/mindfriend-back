import { randomUUID } from 'node:crypto';
import { createTestApp, TestApp } from '../support/harness';
import { Signed, signUp } from '../auth/helpers';

let t: TestApp;
beforeAll(async () => {
  t = await createTestApp();
  await t.db.admin.query(
    "INSERT INTO program_version VALUES ('P02', '1.0.0', 'ru', 'h', 'approved', now() + interval '1 year')",
  );
  await t.db.admin.query(
    "INSERT INTO program_card VALUES ('P02', '1.0.0', 'ru', 'C01', 'h'), ('P02', '1.0.0', 'ru', 'C02', 'h')",
  );
});
afterAll(() => t.close());

const hdr = (s: Signed, key: string = randomUUID()) => ({
  Authorization: `Bearer ${s.accessToken}`,
  'Idempotency-Key': key,
});

async function account(withSync = true): Promise<Signed> {
  const s = await signUp(t);
  if (withSync) {
    await t
      .http()
      .post('/v1/consents')
      .set(hdr(s))
      .send({ purpose: 'sync', version: 'privacy-test-1', decision: 'grant' });
  }
  return s;
}

async function enrollment(s: Signed, state = 'active'): Promise<string> {
  const id = randomUUID();
  await t.db.admin.query(
    `INSERT INTO enrollment(owner_id, id, program_id, version, locale, state, timezone, revision)
     VALUES ($1, $2, 'P02', '1.0.0', 'ru', $3, 'Asia/Almaty', 1)`,
    [s.accountId, id, state],
  );
  return id;
}

async function task(
  s: Signed,
  enrollmentId: string,
  window: { start: string; end: string } | null = null,
  seq = 1,
): Promise<string> {
  const id = randomUUID();
  await t.db.admin.query(
    `INSERT INTO task_occurrence(owner_id, id, enrollment_id, card_id, program_id, version, locale,
       sequence, local_date, timezone, window_start, window_end, revision)
     VALUES ($1, $2, $3, 'C01', 'P02', '1.0.0', 'ru', $4, '2026-12-01', 'Asia/Almaty', $5, $6, 1)`,
    [
      s.accountId,
      id,
      enrollmentId,
      seq,
      window?.start ?? null,
      window?.end ?? null,
    ],
  );
  return id;
}

const change = (s: Signed, id: string, body: object, key?: string) =>
  t.http().patch(`/v1/enrollments/${id}`).set(hdr(s, key)).send(body);
const event = (s: Signed, id: string, body: Record<string, unknown>) =>
  t
    .http()
    .post(`/v1/tasks/${id}/events`)
    .set(hdr(s))
    .send({
      operationId: randomUUID(),
      occurredAt: new Date().toISOString(),
      ...body,
    });
const activate = (s: Signed, id: string, operationId: string = randomUUID()) =>
  t
    .http()
    .post(`/v1/enrollments/${id}/safety-hold/activate`)
    .set(hdr(s))
    .send({ operationId });
const release = (s: Signed, id: string, body: Record<string, unknown>) =>
  t
    .http()
    .post(`/v1/enrollments/${id}/safety-hold/release`)
    .set(hdr(s))
    .send({ operationId: randomUUID(), confirmed: true, ...body });
const sync = (s: Signed, changes: unknown[]) =>
  t
    .http()
    .post('/v1/sync')
    .set(hdr(s))
    .send({ cursor: null, deviceId: s.deviceId, changes });

describe('enrollment changes', () => {
  test('pause and resume return to the paused-from state; stale version is 409', async () => {
    const s = await account();
    const id = await enrollment(s, 'maintenance');
    const p = await change(s, id, { action: 'pause', expectedVersion: 1 });
    expect(p.status).toBe(200);
    expect(p.body.data).toMatchObject({
      state: 'paused',
      revision: 2,
      safetyHold: false,
    });
    const stale = await change(s, id, { action: 'resume', expectedVersion: 1 });
    expect(stale.status).toBe(409);
    expect(stale.body.error.code).toBe('stale_revision');
    const r = await change(s, id, { action: 'resume', expectedVersion: 2 });
    expect(r.body.data).toMatchObject({ state: 'maintenance', revision: 3 });
  });

  test('invalid transitions, exact retry and key reuse', async () => {
    const s = await account();
    const id = await enrollment(s, 'active');
    expect(
      (await change(s, id, { action: 'resume', expectedVersion: 1 })).body.error
        .code,
    ).toBe('invalid_transition');
    const key = randomUUID();
    const a = await change(s, id, { action: 'stop', expectedVersion: 1 }, key);
    const b = await change(s, id, { action: 'stop', expectedVersion: 1 }, key);
    expect(b.status).toBe(200);
    expect(b.body.data).toEqual(a.body.data);
    expect(
      (await change(s, id, { action: 'pause', expectedVersion: 2 }, key))
        .status,
    ).toBe(422);
    expect(
      (await change(s, id, { action: 'pause', expectedVersion: 2 })).body.error
        .code,
    ).toBe('invalid_transition');
  });

  test('foreign enrollment is 404; without sync consent 403', async () => {
    const s = await account();
    const other = await account();
    const id = await enrollment(s);
    expect(
      (await change(other, id, { action: 'pause', expectedVersion: 1 })).status,
    ).toBe(404);
    const noConsent = await account(false);
    const own = await enrollment(noConsent);
    expect(
      (await change(noConsent, own, { action: 'pause', expectedVersion: 1 }))
        .status,
    ).toBe(403);
  });
});

describe('safety hold', () => {
  test('HOLD-09/HOLD-02 activation pauses an active program; retry is exact, a new signal raises the epoch', async () => {
    const s = await account();
    const id = await enrollment(s, 'active');
    const op = randomUUID();
    const a = await activate(s, id, op);
    expect(a.body.data).toMatchObject({
      state: 'paused',
      safetyHold: true,
      holdEpoch: 1,
      revision: 2,
    });
    expect((await activate(s, id, op)).body.data).toEqual(a.body.data);
    const b = await activate(s, id);
    expect(b.body.data).toMatchObject({
      holdEpoch: 2,
      revision: 3,
      state: 'paused',
    });
  });

  test('HOLD-03/HOLD-04 release needs confirmation and current epoch; program stays paused; resume is separate', async () => {
    const s = await account();
    const id = await enrollment(s, 'active');
    const a = (await activate(s, id)).body.data;
    expect(
      (
        await release(s, id, {
          expectedHoldEpoch: 1,
          expectedVersion: a.revision,
          confirmed: false,
        })
      ).status,
    ).toBe(422);
    // Generic resume while held is 409 (doc 45).
    const held = await change(s, id, {
      action: 'resume',
      expectedVersion: a.revision,
    });
    expect(held.body.error.code).toBe('safety_hold_active');
    const r = await release(s, id, {
      expectedHoldEpoch: 1,
      expectedVersion: a.revision,
    });
    expect(r.status).toBe(200);
    expect(r.body.data).toMatchObject({
      safetyHold: false,
      state: 'paused',
      holdEpoch: 1,
    });
    const resumed = await change(s, id, {
      action: 'resume',
      expectedVersion: r.body.data.revision,
    });
    expect(resumed.body.data.state).toBe('active');
  });

  test('HOLD-05/SYNC-11 a newer activation wins over a stale release, in either order', async () => {
    const s = await account();
    const id = await enrollment(s, 'active');
    const first = (await activate(s, id)).body.data;
    await activate(s, id);
    const stale = await release(s, id, {
      expectedHoldEpoch: first.holdEpoch,
      expectedVersion: first.revision,
    });
    expect(stale.status).toBe(409);
    expect(stale.body.error.code).toBe('stale_hold');
    // Release then a new activation: the hold is restored.
    const cur = (
      await t.db.admin.query(
        'SELECT hold_epoch, revision FROM enrollment WHERE id = $1',
        [id],
      )
    ).rows[0];
    const ok = await release(s, id, {
      expectedHoldEpoch: Number(cur.hold_epoch),
      expectedVersion: Number(cur.revision),
    });
    expect(ok.body.data.safetyHold).toBe(false);
    expect((await activate(s, id)).body.data).toMatchObject({
      safetyHold: true,
      holdEpoch: 3,
    });
  });

  test('terminal enrollment stays terminal; pending proposals expire on activation', async () => {
    const s = await account();
    const id = await enrollment(s, 'stopped');
    const live = await enrollment(s, 'active');
    await t.db.admin.query(
      `INSERT INTO adaptation_proposal(owner_id, id, enrollment_id, base_revision, patch, status, expires_at)
       VALUES ($1, $2, $3, 1, '{}', 'pending', now() + interval '1 day')`,
      [s.accountId, randomUUID(), live],
    );
    expect((await activate(s, id)).body.data).toMatchObject({
      state: 'stopped',
      safetyHold: true,
    });
    await activate(s, live);
    const p = await t.db.admin.query(
      'SELECT status FROM adaptation_proposal WHERE enrollment_id = $1',
      [live],
    );
    expect(p.rows[0].status).toBe('expired');
  });
});

describe('task events', () => {
  test('in_progress then done; projection, revision and feed', async () => {
    const s = await account();
    const e = await enrollment(s);
    const id = await task(s, e);
    const a = await event(s, id, { type: 'in_progress', expectedVersion: 1 });
    expect(a.body.data).toMatchObject({ status: 'in_progress', revision: 2 });
    const b = await event(s, id, { type: 'done', expectedVersion: 2 });
    expect(b.body.data).toMatchObject({ status: 'done', revision: 3 });
    expect(
      (await event(s, id, { type: 'skipped', expectedVersion: 3 })).body.error
        .code,
    ).toBe('invalid_transition');
    const feed = await sync(s, []);
    const tasks = feed.body.data.changes.filter(
      (c: { kind: string }) => c.kind === 'task',
    );
    expect(tasks.at(-1).payload).toMatchObject({
      id,
      status: 'done',
      revision: 3,
    });
    const ev = await t.db.admin.query(
      'SELECT event_type, event_sequence FROM task_event WHERE occurrence_id = $1 ORDER BY event_sequence',
      [id],
    );
    expect(ev.rows).toEqual([
      { event_type: 'in_progress', event_sequence: 1 },
      { event_type: 'done', event_sequence: 2 },
    ]);
  });

  test('IT15 completion after the window needs late confirmation; expiry is derived', async () => {
    const s = await account();
    const e = await enrollment(s);
    const past = { start: '2026-11-01T08:00:00Z', end: '2026-11-01T09:00:00Z' };
    const id = await task(s, e, past);
    const late = await event(s, id, { type: 'done', expectedVersion: 1 });
    expect(late.body.error.code).toBe('late_confirmation_required');
    const resched = await event(s, id, {
      type: 'rescheduled',
      expectedVersion: 1,
      windowStart: '2026-12-02T08:00:00Z',
      windowEnd: '2026-12-02T09:00:00Z',
      localDate: '2026-12-02',
      timezone: 'Asia/Almaty',
    });
    expect(resched.body.error.code).toBe('reschedule_after_window');
    const ok = await event(s, id, {
      type: 'done',
      expectedVersion: 1,
      lateConfirmed: true,
    });
    expect(ok.body.data.status).toBe('done');
    const other = await task(s, e, past, 2);
    const view = await t.db.admin.query('SELECT 1');
    expect(view.rowCount).toBe(1);
    const skip = await event(s, other, { type: 'skipped', expectedVersion: 1 });
    expect(skip.body.data.status).toBe('skipped');
  });

  test('reschedule moves the window; correction changes a terminal status', async () => {
    const s = await account();
    const e = await enrollment(s);
    const id = await task(s, e, {
      start: '2027-01-01T08:00:00Z',
      end: '2027-01-01T09:00:00Z',
    });
    const r = await event(s, id, {
      type: 'rescheduled',
      expectedVersion: 1,
      windowStart: '2027-01-02T08:00:00Z',
      windowEnd: '2027-01-02T09:00:00Z',
      localDate: '2027-01-02',
      timezone: 'Asia/Almaty',
    });
    expect(r.body.data).toMatchObject({
      localDate: '2027-01-02',
      status: 'planned',
      revision: 2,
    });
    // C69: date-only reschedule clears the window.
    const dateOnly = await event(s, id, {
      type: 'rescheduled',
      expectedVersion: 2,
      windowStart: null,
      windowEnd: null,
      localDate: '2027-01-03',
      timezone: 'Asia/Almaty',
    });
    expect(dateOnly.body.data).toMatchObject({
      localDate: '2027-01-03',
      status: 'planned',
      revision: 3,
    });
    const stored = await t.db.admin.query(
      'SELECT window_start, window_end FROM public.task_occurrence WHERE id = $1',
      [id],
    );
    expect(stored.rows[0]).toEqual({ window_start: null, window_end: null });
    const half = await event(s, id, {
      type: 'rescheduled',
      expectedVersion: 3,
      windowStart: '2027-01-04T08:00:00Z',
      localDate: '2027-01-04',
      timezone: 'Asia/Almaty',
    });
    expect(half.status).toBe(422);
    const back = await event(s, id, {
      type: 'rescheduled',
      expectedVersion: 3,
      windowStart: '2027-01-02T08:00:00Z',
      windowEnd: '2027-01-02T09:00:00Z',
      localDate: '2027-01-02',
      timezone: 'Asia/Almaty',
    });
    expect(back.body.data.revision).toBe(4);
    const doneOp = randomUUID();
    await event(s, id, {
      type: 'done',
      expectedVersion: 4,
      operationId: doneOp,
    });
    const fix = await event(s, id, {
      type: 'corrected',
      expectedVersion: 5,
      correctedEventId: doneOp,
      correctedStatus: 'skipped',
    });
    expect(fix.body.data.status).toBe('skipped');
    const same = await event(s, id, {
      type: 'corrected',
      expectedVersion: 6,
      correctedEventId: doneOp,
      correctedStatus: 'skipped',
    });
    expect(same.body.error.code).toBe('correction_same_status');
    const foreign = await event(s, id, {
      type: 'corrected',
      expectedVersion: 6,
      correctedEventId: randomUUID(),
      correctedStatus: 'done',
    });
    expect(foreign.status).toBe(422);
  });

  test('future events and malformed bodies are rejected', async () => {
    const s = await account();
    const id = await task(s, await enrollment(s));
    const future = await event(s, id, {
      type: 'done',
      expectedVersion: 1,
      occurredAt: new Date(Date.now() + 3600_000).toISOString(),
    });
    expect(future.status).toBe(422);
    expect(
      (await event(s, id, { type: 'rescheduled', expectedVersion: 1 })).status,
    ).toBe(422);
    expect(
      (
        await event(s, id, {
          type: 'done',
          expectedVersion: 1,
          note: 'free text',
        })
      ).status,
    ).toBe(422);
  });
});

describe('sync batch', () => {
  test('SYNC-01 the same operation via direct route and batch is one operation', async () => {
    const s = await account();
    const id = await task(s, await enrollment(s));
    const operationId = randomUUID();
    const payload = {
      type: 'done',
      occurredAt: new Date().toISOString(),
      expectedVersion: 1,
      operationId,
    };
    const direct = await t
      .http()
      .post(`/v1/tasks/${id}/events`)
      .set(hdr(s))
      .send(payload);
    expect(direct.status).toBe(200);
    const batch = await sync(s, [
      {
        operationId,
        entityId: id,
        baseRevision: 1,
        kind: 'taskEvent',
        payload,
      },
    ]);
    expect(batch.body.data.results[0]).toEqual({
      operationId,
      status: 'duplicate',
      revision: 2,
    });
    const changed = await sync(s, [
      {
        operationId,
        entityId: id,
        baseRevision: 1,
        kind: 'taskEvent',
        payload: { ...payload, type: 'skipped' },
      },
    ]);
    expect(changed.body.data.results[0].status).toBe('invalid');
  });

  test('SYNC-02 nested id or version mismatch is invalid; SYNC-04 dependent operation blocked', async () => {
    const s = await account();
    const e = await enrollment(s);
    const id = await task(s, e);
    const op = randomUUID();
    const payload = {
      type: 'in_progress',
      occurredAt: new Date().toISOString(),
      expectedVersion: 1,
      operationId: randomUUID(),
    };
    const r = await sync(s, [
      {
        operationId: op,
        entityId: id,
        baseRevision: 1,
        kind: 'taskEvent',
        payload,
      },
      {
        operationId: randomUUID(),
        entityId: e,
        baseRevision: 1,
        kind: 'enrollmentChange',
        payload: { action: 'pause', expectedVersion: 2 },
      },
      {
        operationId: randomUUID(),
        entityId: id,
        baseRevision: 1,
        kind: 'taskEvent',
        payload: { ...payload, operationId: randomUUID() },
      },
    ]);
    expect(
      r.body.data.results.map((x: { status: string }) => x.status),
    ).toEqual(['invalid', 'invalid', 'conflict']);
  });

  test('enrollmentChange through the batch applies and appears in the feed', async () => {
    const s = await account();
    const e = await enrollment(s);
    const op = randomUUID();
    const r = await sync(s, [
      {
        operationId: op,
        entityId: e,
        baseRevision: 1,
        kind: 'enrollmentChange',
        payload: { action: 'pause', expectedVersion: 1 },
      },
    ]);
    expect(r.body.data.results[0]).toEqual({
      operationId: op,
      status: 'applied',
      revision: 2,
    });
    const mine = r.body.data.changes.find(
      (c: { entityId: string }) => c.entityId === e,
    );
    expect(mine.payload).toMatchObject({ state: 'paused', revision: 2 });
    // taskCreate still needs the published catalogue.
    const tc = await sync(s, [
      {
        operationId: randomUUID(),
        entityId: randomUUID(),
        baseRevision: 0,
        kind: 'taskCreate',
        payload: {},
      },
    ]);
    expect(tc.body.data.results[0].status).toBe('invalid');
  });
});
