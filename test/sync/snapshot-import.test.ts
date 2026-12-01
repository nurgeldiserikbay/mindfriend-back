import { randomUUID } from 'node:crypto';
import { createTestApp, TestApp } from '../support/harness';
import { Signed, signUp } from '../auth/helpers';

let t: TestApp;
beforeAll(async () => {
  t = await createTestApp();
  // Synthetic approved content so enrollments and tasks can be imported.
  await t.db.admin.query(
    "INSERT INTO program_version VALUES ('P02', '1.0.0', 'ru', 'h', 'approved', now() + interval '1 year'), ('PX', '0.1.0', 'ru', 'h', 'draft', now() + interval '1 year')",
  );
  await t.db.admin.query(
    "INSERT INTO program_card VALUES ('P02', '1.0.0', 'ru', 'C01', 'h'), ('P02', '1.0.0', 'ru', 'C02', 'h')",
  );
});
afterAll(() => t.close());

const hdr = (s: Signed, key = randomUUID()) => ({
  Authorization: `Bearer ${s.accessToken}`,
  'Idempotency-Key': key,
});
const grant = (s: Signed, purpose = 'sync') =>
  t
    .http()
    .post('/v1/consents')
    .set(hdr(s))
    .send({ purpose, version: 'privacy-test-1', decision: 'grant' });
const revoke = (s: Signed, purpose = 'sync') =>
  t
    .http()
    .post('/v1/consents')
    .set(hdr(s))
    .send({ purpose, version: 'privacy-test-1', decision: 'revoke' });
const snapshot = (s: Signed, pageToken: string | null, deviceId = s.deviceId) =>
  t.http().post('/v1/sync/snapshot').set(hdr(s)).send({ deviceId, pageToken });
const obs = () => ({
  operationId: randomUUID(),
  entityId: randomUUID(),
  baseRevision: 0,
  kind: 'observation',
  payload: {
    metric: 'tasks_started',
    date: '2026-12-01',
    source: 'manual',
    coverageState: 'full',
    value: 1,
    scopeHash: 's',
    timezone: 'Asia/Almaty',
  },
});
async function push(s: Signed, changes: unknown[]) {
  for (let i = 0; i < changes.length; i += 100) {
    const r = await t
      .http()
      .post('/v1/sync')
      .set(hdr(s))
      .send({
        cursor: null,
        deviceId: s.deviceId,
        changes: changes.slice(i, i + 100),
      });
    expect(r.status).toBe(200);
    const statuses = new Set(
      r.body.data.results.map((x: { status: string }) => x.status),
    );
    expect([...statuses]).toEqual(['applied']);
  }
}

async function account(): Promise<Signed> {
  const s = await signUp(t);
  await grant(s);
  return s;
}

describe('snapshot', () => {
  test('SYNC-24/34 paged, fixed cursor and contents despite concurrent writes', async () => {
    const s = await account();
    await push(s, Array.from({ length: 150 }, obs));
    const p1 = await snapshot(s, null);
    expect(p1.status).toBe(200);
    expect(p1.body.data.changes).toHaveLength(100);
    expect(p1.body.data.nextPageToken).toBeTruthy();
    await push(s, [obs()]);
    const p2 = await snapshot(s, p1.body.data.nextPageToken);
    expect(p2.status).toBe(200);
    // 150 observations + 1 consent, nothing written after capture.
    expect(p2.body.data.changes).toHaveLength(51);
    expect(p2.body.data.nextPageToken).toBeNull();
    expect(p2.body.data.cursor).toBe(p1.body.data.cursor);
    expect(p2.body.data.expiresAt).toBe(p1.body.data.expiresAt);
    // SYNC-19/33: the feed after the snapshot cursor has exactly the later write.
    const after = await t
      .http()
      .post('/v1/sync')
      .set(hdr(s))
      .send({ cursor: p1.body.data.cursor, deviceId: s.deviceId, changes: [] });
    expect(after.body.data.changes).toHaveLength(1);
  });

  test('SYNC-35 another device cannot use the page token', async () => {
    const s = await account();
    await push(s, Array.from({ length: 101 }, obs));
    const p1 = await snapshot(s, null);
    const r = await snapshot(s, p1.body.data.nextPageToken, randomUUID());
    expect(r.status).toBe(422);
  });

  test('SYNC-36 tampered ordinal is rejected', async () => {
    const s = await account();
    await push(s, Array.from({ length: 101 }, obs));
    const p1 = await snapshot(s, null);
    const [id, , sig] = p1.body.data.nextPageToken.split('.');
    const r = await snapshot(s, `${id}.2.${sig}`);
    expect(r.status).toBe(409);
    expect(r.body.error.code).toBe('snapshot_reset_required');
  });

  test('SYNC-17 consent change mid-snapshot invalidates it', async () => {
    const s = await account();
    await push(s, Array.from({ length: 101 }, obs));
    const p1 = await snapshot(s, null);
    await grant(s, 'diary_sync');
    expect((await snapshot(s, p1.body.data.nextPageToken)).status).toBe(409);
    await revoke(s);
    expect((await snapshot(s, null)).status).toBe(403);
  });

  test('SYNC-18/37 expired snapshot resets and is purged with its items', async () => {
    const s = await account();
    await push(s, Array.from({ length: 101 }, obs));
    const p1 = await snapshot(s, null);
    await t.db.admin.query(
      "UPDATE sync_snapshot SET created_at = now() - interval '1 hour', expires_at = now() - interval '1 second' WHERE id = $1",
      [p1.body.data.snapshotId],
    );
    expect((await snapshot(s, p1.body.data.nextPageToken)).status).toBe(409);
    await snapshot(s, null);
    const left = await t.db.admin.query(
      'SELECT count(*)::int AS n FROM sync_snapshot_item WHERE snapshot_id = $1',
      [p1.body.data.snapshotId],
    );
    expect(left.rows[0].n).toBe(0);
  });

  test('SYNC-40 empty feed after purge keeps the watermark', async () => {
    const s = await account();
    await t.db.admin.query('DELETE FROM sync_change WHERE owner_id = $1', [
      s.accountId,
    ]);
    await t.db.admin.query(
      'UPDATE sync_owner_state SET retention_floor = 777777 WHERE owner_id = $1',
      [s.accountId],
    );
    const p = await snapshot(s, null);
    expect(p.body.data.cursor).toMatch(/^v1\.777777\./);
    const feed = await t
      .http()
      .post('/v1/sync')
      .set(hdr(s))
      .send({ cursor: p.body.data.cursor, deviceId: s.deviceId, changes: [] });
    expect(feed.body.data.resetRequired).toBe(false);
  });

  test('journal appears only with diary consent', async () => {
    const s = await account();
    await grant(s, 'diary_sync');
    await push(s, [
      {
        operationId: randomUUID(),
        entityId: randomUUID(),
        baseRevision: 0,
        kind: 'journalEntry',
        payload: {
          ciphertext: Buffer.from('x').toString('base64'),
          keyVersion: 1,
        },
      },
    ]);
    const withDiary = await snapshot(s, null);
    expect(
      withDiary.body.data.changes.some(
        (c: { kind: string }) => c.kind === 'journalEntry',
      ),
    ).toBe(true);
    await revoke(s, 'diary_sync');
    const without = await snapshot(s, null);
    expect(
      without.body.data.changes.some(
        (c: { kind: string }) => c.kind === 'journalEntry',
      ),
    ).toBe(false);
  });
});

const enrollment = (state = 'active', localId = randomUUID()) => ({
  category: 'enrollments',
  localId,
  timezone: 'Asia/Almaty',
  locale: 'ru',
  payload: {
    id: localId,
    programId: 'P02',
    version: '1.0.0',
    state,
    safetyHold: false,
    revision: 3,
    holdEpoch: 0,
  },
});
const task = (enrollmentLocalId: string, status = 'done', cardId = 'C01') => {
  const id = randomUUID();
  return {
    category: 'tasks',
    localId: id,
    enrollmentLocalId,
    payload: { id, cardId, localDate: '2026-11-20', status, revision: 2 },
  };
};
const checkIn = () => ({
  category: 'checkIns',
  localId: randomUUID(),
  payload: {
    date: '2026-11-20',
    measure: 'perceived_control',
    value: 3,
    timezone: 'Asia/Almaty',
  },
});

const preview = (
  s: Signed,
  records: unknown[],
  categories = ['enrollments', 'tasks', 'checkIns'],
) =>
  t.http().post('/v1/me/import/preview').set(hdr(s)).send({
    categories,
    workspaceId: randomUUID(),
    records,
    consentVersion: 'privacy-test-1',
  });
const commit = (
  s: Signed,
  p: { previewId: string; selectionHash: string },
  decision = 'noConflict',
  key = randomUUID(),
) =>
  t
    .http()
    .post('/v1/me/import/commit')
    .set(hdr(s, key))
    .send({ previewId: p.previewId, selectionHash: p.selectionHash, decision });

const count = async (table: string, owner: string) =>
  (
    await t.db.admin.query(
      `SELECT count(*)::int AS n FROM ${table} WHERE owner_id = $1`,
      [owner],
    )
  ).rows[0].n;

describe('guest import', () => {
  test('preview then commit imports all, keeps local ids, no fabricated events', async () => {
    const s = await account();
    const e = enrollment();
    const records = [
      e,
      task(e.localId),
      task(e.localId, 'expired', 'C02'),
      checkIn(),
    ];
    const p = await preview(s, records);
    expect(p.status).toBe(200);
    expect(p.body.data.conflictingEnrollment).toBe(false);
    const c = await commit(s, p.body.data);
    expect(c.status).toBe(200);
    expect(c.body.data).toEqual({ ok: true });
    expect(await count('enrollment', s.accountId)).toBe(1);
    expect(await count('task_occurrence', s.accountId)).toBe(2);
    expect(await count('task_event', s.accountId)).toBe(0);
    expect(await count('import_provenance', s.accountId)).toBe(4);
    const ids = await t.db.admin.query(
      'SELECT id FROM enrollment WHERE owner_id = $1',
      [s.accountId],
    );
    expect(ids.rows[0].id).toBe(e.payload.id);
    const feed = await t
      .http()
      .post('/v1/sync')
      .set(hdr(s))
      .send({ cursor: null, deviceId: s.deviceId, changes: [] });
    expect(feed.body.data.changes.map((x: { kind: string }) => x.kind)).toEqual(
      expect.arrayContaining(['enrollment', 'task', 'checkIn']),
    );
  });

  test('IT01/IT02/IT09 unselected category, missing dependency, duplicate id', async () => {
    const s = await account();
    const e = enrollment();
    expect((await preview(s, [checkIn()], ['goals'])).status).toBe(422);
    expect((await preview(s, [task(randomUUID())], ['tasks'])).status).toBe(
      422,
    );
    const dup = checkIn();
    expect((await preview(s, [dup, dup], ['checkIns'])).status).toBe(422);
    expect((await preview(s, [e, task(e.localId, 'done', 'C99')])).status).toBe(
      422,
    );
  });

  test('journal, restriction state and draft content cannot be imported', async () => {
    const s = await account();
    const journal = {
      category: 'journal',
      localId: randomUUID(),
      payload: { ciphertext: 'eA==', keyVersion: 1 },
    };
    expect((await preview(s, [journal])).status).toBe(422);
    const draft = enrollment();
    draft.payload.programId = 'PX';
    draft.payload.version = '0.1.0';
    expect((await preview(s, [draft])).status).toBe(422);
  });

  test('IT03 consent revoked between preview and commit', async () => {
    const s = await account();
    const p = await preview(s, [checkIn()], ['checkIns']);
    await revoke(s);
    expect((await commit(s, p.body.data)).status).toBe(403);
    expect(await count('check_in', s.accountId)).toBe(0);
  });

  test('IT04 cloud changed after preview', async () => {
    const s = await account();
    const p = await preview(s, [checkIn()], ['checkIns']);
    const other = await preview(s, [enrollment('completed')], ['enrollments']);
    expect((await commit(s, other.body.data)).status).toBe(200);
    const r = await commit(s, p.body.data);
    expect(r.status).toBe(409);
    expect(r.body.error.code).toBe('import_cloud_changed');
  });

  test('IT05/IT21 exact retry returns the prior result; reused key with another body is 422', async () => {
    const s = await account();
    const p = await preview(s, [checkIn()], ['checkIns']);
    const key = randomUUID();
    expect((await commit(s, p.body.data, 'noConflict', key)).status).toBe(200);
    expect((await commit(s, p.body.data, 'noConflict', key)).status).toBe(200);
    expect(await count('check_in', s.accountId)).toBe(1);
    expect((await commit(s, p.body.data, 'keepCloud', key)).status).toBe(422);
    expect((await commit(s, p.body.data)).status).toBe(409);
  });

  test('IT06 a failing record rolls back the whole import', async () => {
    const s = await account();
    const e = enrollment();
    await t.db.admin.query(
      "INSERT INTO program_card VALUES ('P02', '1.0.0', 'ru', 'C09', 'h')",
    );
    const bad = task(e.localId, 'done', 'C09');
    const p = await preview(s, [e, bad, checkIn()]);
    // Make one insert fail inside the commit transaction.
    await t.db.admin.query("DELETE FROM program_card WHERE card_id = 'C09'");
    const r = await commit(s, p.body.data);
    expect(r.status).toBe(503);
    expect(await count('enrollment', s.accountId)).toBe(0);
    expect(await count('check_in', s.accountId)).toBe(0);
    expect(await count('import_provenance', s.accountId)).toBe(0);
  });

  test('IT08 expired preview cannot commit and is purged', async () => {
    const s = await account();
    const p = await preview(s, [checkIn()], ['checkIns']);
    await t.db.admin.query(
      "UPDATE import_preview SET expires_at = now() - interval '1 second' WHERE id = $1",
      [p.body.data.previewId],
    );
    expect((await commit(s, p.body.data)).status).toBe(409);
    await preview(s, [checkIn()], ['checkIns']);
    const left = await t.db.admin.query(
      'SELECT 1 FROM import_preview WHERE id = $1',
      [p.body.data.previewId],
    );
    expect(left.rowCount).toBe(0);
  });

  test('changed selection hash is rejected', async () => {
    const s = await account();
    const p = await preview(s, [checkIn()], ['checkIns']);
    const r = await commit(s, {
      ...p.body.data,
      selectionHash: '0'.repeat(64),
    });
    expect(r.status).toBe(409);
  });

  test('AUTH-13 conflicting active programs need an explicit choice', async () => {
    const s = await account();
    const first = await preview(s, [enrollment()], ['enrollments']);
    await commit(s, first.body.data);
    const g = enrollment();
    const p = await preview(s, [g, task(g.localId), checkIn()]);
    expect(p.body.data.conflictingEnrollment).toBe(true);
    expect((await commit(s, p.body.data, 'noConflict')).status).toBe(409);

    const keep = await commit(s, p.body.data, 'keepCloud');
    expect(keep.status).toBe(200);
    expect(await count('enrollment', s.accountId)).toBe(1);
    expect(await count('check_in', s.accountId)).toBe(1);
  });

  test('useGuest stops the prior cloud program and keeps its history', async () => {
    const s = await account();
    const first = await preview(s, [enrollment()], ['enrollments']);
    await commit(s, first.body.data);
    const p = await preview(s, [enrollment()], ['enrollments']);
    expect((await commit(s, p.body.data, 'useGuest')).status).toBe(200);
    const states = await t.db.admin.query(
      'SELECT state FROM enrollment WHERE owner_id = $1 ORDER BY state',
      [s.accountId],
    );
    expect(states.rows.map((r) => r.state)).toEqual(['active', 'stopped']);
  });

  test('AUTH-12 nothing is imported without sync consent', async () => {
    const s = await signUp(t);
    expect((await preview(s, [checkIn()], ['checkIns'])).status).toBe(403);
  });
});
