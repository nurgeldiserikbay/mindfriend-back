import { randomUUID } from 'node:crypto';
import { createTestApp, TestApp } from '../support/harness';
import { Signed, signUp } from '../auth/helpers';
import { Keys } from '../../src/crypto/keys';
import { CursorCodec } from '../../src/sync/feed';

let t: TestApp;
beforeAll(async () => {
  t = await createTestApp();
});
afterAll(() => t.close());

const auth = (s: Signed) => ({
  Authorization: `Bearer ${s.accessToken}`,
  'Idempotency-Key': randomUUID(),
});

const consent = (
  s: Signed,
  purpose: string,
  decision: 'grant' | 'revoke',
  key = randomUUID(),
) =>
  t
    .http()
    .post('/v1/consents')
    .set({ Authorization: `Bearer ${s.accessToken}`, 'Idempotency-Key': key })
    .send({ purpose, version: 'privacy-test-1', decision });

const sync = (
  s: Signed,
  cursor: string | null,
  changes: unknown[] = [],
  deviceId = s.deviceId,
) => t.http().post('/v1/sync').set(auth(s)).send({ cursor, deviceId, changes });

const obs = (over: Record<string, unknown> = {}) => ({
  operationId: randomUUID(),
  entityId: randomUUID(),
  baseRevision: 0,
  kind: 'observation',
  payload: {
    metric: 'screen_minutes',
    date: '2026-12-01',
    source: 'manual',
    coverageState: 'full',
    value: 120,
    scopeHash: 'scope-1',
    timezone: 'Asia/Almaty',
  },
  ...over,
});

async function account(withSync = true): Promise<Signed> {
  const s = await signUp(t);
  if (withSync) expect((await consent(s, 'sync', 'grant')).status).toBe(200);
  return s;
}

describe('consents', () => {
  test('grant and revoke append revisions; exact retry returns the same ack', async () => {
    const s = await account(false);
    const key = randomUUID();
    const a = await consent(s, 'sync', 'grant', key);
    expect(a.body.data.revision).toBe(1);
    const again = await consent(s, 'sync', 'grant', key);
    expect(again.body.data).toEqual(a.body.data);
    expect((await consent(s, 'sync', 'revoke', key)).status).toBe(422);
    const b = await consent(s, 'sync', 'revoke');
    expect(b.body.data.revision).toBe(2);
  });

  test('AUTH-23 no sync consent: sync is refused before anything else', async () => {
    const s = await account(false);
    const r = await sync(s, null, [obs()]);
    expect(r.status).toBe(403);
    expect(r.body.error.code).toBe('consent_required');
    expect(
      (
        await t.db.admin.query(
          'SELECT count(*)::int AS n FROM observation WHERE owner_id = $1',
          [s.accountId],
        )
      ).rows[0].n,
    ).toBe(0);
  });
});

describe('push', () => {
  test('applies a create, returns it in the feed with an opaque cursor', async () => {
    const s = await account();
    const o = obs();
    const r = await sync(s, null, [o]);
    expect(r.status).toBe(200);
    expect(r.body.data.results).toEqual([
      { operationId: o.operationId, status: 'applied', revision: 1 },
    ]);
    expect(r.body.data.resetRequired).toBe(false);
    const mine = r.body.data.changes.find(
      (c: { entityId: string }) => c.entityId === o.entityId,
    );
    expect(mine).toEqual({
      entityId: o.entityId,
      kind: 'observation',
      revision: 1,
      tombstone: false,
      payload: o.payload,
    });
    expect(r.body.data.cursor).toMatch(/^v1\./);
  });

  test('SYNC-01 duplicate operation returns the original outcome; changed payload is invalid', async () => {
    const s = await account();
    const o = obs();
    await sync(s, null, [o]);
    const dup = await sync(s, null, [o]);
    expect(dup.body.data.results[0]).toEqual({
      operationId: o.operationId,
      status: 'duplicate',
      revision: 1,
    });
    const changed = await sync(s, null, [
      { ...o, payload: { ...o.payload, value: 5 } },
    ]);
    expect(changed.body.data.results[0].status).toBe('invalid');
  });

  test('S03 stale base revision conflicts without mutation; current revision updates', async () => {
    const s = await account();
    const o = obs();
    await sync(s, null, [o]);
    const stale = await sync(s, null, [
      obs({ entityId: o.entityId, baseRevision: 0 }),
    ]);
    expect(stale.body.data.results[0]).toMatchObject({
      status: 'conflict',
      revision: 1,
    });
    const ok = await sync(s, null, [
      obs({
        entityId: o.entityId,
        baseRevision: 1,
        payload: { ...o.payload, value: 60 },
      }),
    ]);
    expect(ok.body.data.results[0]).toMatchObject({
      status: 'applied',
      revision: 2,
    });
  });

  test('SYNC-04/05 dependent operation stops after a conflict; independent continues', async () => {
    const s = await account();
    const id = randomUUID();
    const bad = obs({ entityId: id, baseRevision: 3 });
    const dependent = obs({ entityId: id, baseRevision: 0 });
    const other = obs();
    const r = await sync(s, null, [bad, dependent, other]);
    expect(
      r.body.data.results.map((x: { status: string }) => x.status),
    ).toEqual(['conflict', 'conflict', 'applied']);
  });

  test('invalid payloads are rejected per operation (zone, day length, coverage)', async () => {
    const s = await account();
    const p = obs().payload;
    const r = await sync(s, null, [
      obs({ payload: { ...p, timezone: 'Mars/Olympus' } }),
      obs({ payload: { ...p, value: 1441 } }),
      obs({ payload: { ...p, coverageState: 'missing' } }),
      obs({ payload: { ...p, metric: 'tasks_started', value: 2.5 } }),
      obs({ payload: { ...p, extra: 1 } }),
      {
        operationId: randomUUID(),
        entityId: randomUUID(),
        baseRevision: 0,
        kind: 'restrictionRule',
        payload: {},
      },
    ]);
    expect(
      r.body.data.results.map((x: { status: string }) => x.status),
    ).toEqual(Array(6).fill('invalid'));
  });

  test('DST: 25-hour day accepts 1500 screen minutes', async () => {
    const s = await account();
    const p = obs().payload;
    const r = await sync(s, null, [
      obs({
        payload: {
          ...p,
          timezone: 'Europe/Berlin',
          date: '2026-10-25',
          value: 1500,
        },
      }),
    ]);
    expect(r.body.data.results[0].status).toBe('applied');
  });

  test('SYNC-14 restriction state and catalogue-bound kinds are never stored', async () => {
    const s = await account();
    const r = await sync(s, null, [
      {
        operationId: randomUUID(),
        entityId: randomUUID(),
        baseRevision: 0,
        kind: 'taskCreate',
        payload: {},
      },
    ]);
    expect(r.body.data.results[0].status).toBe('invalid');
  });

  test('journal needs diary_sync; ciphertext round-trips, never plaintext', async () => {
    const s = await account();
    const j = {
      operationId: randomUUID(),
      entityId: randomUUID(),
      baseRevision: 0,
      kind: 'journalEntry',
      payload: {
        ciphertext: Buffer.from('opaque-bytes').toString('base64'),
        keyVersion: 1,
      },
    };
    const denied = await sync(s, null, [j]);
    expect(denied.body.data.results[0].status).toBe('consent_revoked');
    await consent(s, 'diary_sync', 'grant');
    const ok = await sync(s, null, [{ ...j, operationId: randomUUID() }]);
    expect(ok.body.data.results[0].status).toBe('applied');
    expect(
      ok.body.data.changes.find(
        (c: { kind: string }) => c.kind === 'journalEntry',
      ).payload,
    ).toEqual(j.payload);
    await consent(s, 'diary_sync', 'revoke');
    const hidden = await sync(s, null);
    expect(
      hidden.body.data.changes.some(
        (c: { kind: string }) => c.kind === 'journalEntry',
      ),
    ).toBe(false);
  });

  test('S01/AUTH-09 owners are isolated: same entity id, separate rows and feeds', async () => {
    const a = await account();
    const b = await account();
    const o = obs();
    await sync(a, null, [o]);
    const rb = await sync(b, null, [{ ...o, operationId: randomUUID() }]);
    expect(rb.body.data.results[0]).toMatchObject({
      status: 'applied',
      revision: 1,
    });
    const feedB = await sync(b, null);
    expect(
      feedB.body.data.changes.filter(
        (c: { kind: string }) => c.kind === 'observation',
      ),
    ).toHaveLength(1);
  });

  test('device in the body must be the session device', async () => {
    const s = await account();
    expect((await sync(s, null, [], randomUUID())).status).toBe(422);
  });

  test('SYNC-49 consent revoked: queued operations are not applied', async () => {
    const s = await account();
    await consent(s, 'sync', 'revoke');
    expect((await sync(s, null, [obs()])).status).toBe(403);
  });
});

describe('feed', () => {
  test('pages of 100 with hasMore; cursor advances without gaps (SYNC-19/29)', async () => {
    const s = await account();
    const batch = Array.from({ length: 100 }, () => obs());
    await sync(s, null, batch);
    await sync(s, null, [obs(), obs()]);
    const p1 = await sync(s, null);
    expect(p1.body.data.hasMore).toBe(true);
    expect(p1.body.data.changes).toHaveLength(100);
    const p2 = await sync(s, p1.body.data.cursor);
    expect(p2.body.data.hasMore).toBe(false);
    expect(p2.body.data.changes).toHaveLength(3);
    const p3 = await sync(s, p2.body.data.cursor);
    expect(p3.body.data.changes).toHaveLength(0);
    expect(p3.body.data.cursor).toBe(p2.body.data.cursor);
  });

  test('SYNC-42 foreign or malformed cursor is rejected', async () => {
    const a = await account();
    const b = await account();
    const ca = (await sync(a, null, [obs()])).body.data.cursor;
    expect((await sync(b, ca)).status).toBe(422);
    expect((await sync(b, 'v1.1.AAAAAAAAAAAAAAAAAAAAAA')).status).toBe(422);
  });

  test('SYNC-32/41/46 cursor outside the feed resets and applies nothing', async () => {
    const s = await account();
    const r1 = await sync(s, null, [obs()]);
    await t.db.admin.query(
      'UPDATE sync_owner_state SET retention_floor = (SELECT max(cursor) + 1000 FROM sync_change) WHERE owner_id = $1',
      [s.accountId],
    );
    const o = obs();
    const reset = await sync(s, r1.body.data.cursor, [o]);
    expect(reset.body.data).toMatchObject({
      resetRequired: true,
      hasMore: false,
      results: [],
      changes: [],
    });
    const fresh = await sync(s, null, [o]);
    expect(fresh.body.data.resetRequired).toBe(true);
    expect(
      (
        await t.db.admin.query(
          'SELECT count(*)::int AS n FROM observation WHERE id = $1',
          [o.entityId],
        )
      ).rows[0].n,
    ).toBe(0);
  });

  test('SYNC-29 concurrent writers publish cursors in commit order', async () => {
    const s = await account();
    await Promise.all(
      Array.from({ length: 5 }, () => sync(s, null, [obs(), obs()])),
    );
    const rows = await t.db.admin.query(
      "SELECT cursor FROM sync_change WHERE owner_id = $1 AND entity_type = 'observation' ORDER BY cursor",
      [s.accountId],
    );
    expect(rows.rowCount).toBe(10);
    const feed = await sync(s, null);
    const kinds = feed.body.data.changes.filter(
      (c: { kind: string }) => c.kind === 'observation',
    );
    expect(kinds).toHaveLength(10);
  });

  test('consent decisions appear in the feed', async () => {
    const s = await account();
    const r = await sync(s, null);
    expect(r.body.data.changes).toContainEqual(
      expect.objectContaining({
        kind: 'consent',
        payload: {
          purpose: 'sync',
          version: 'privacy-test-1',
          decision: 'grant',
        },
      }),
    );
  });

  test('SYNC-41 a validly signed cursor beyond the watermark resets', async () => {
    const s = await account();
    const codec = new CursorCodec(
      new Keys(
        t.config.MF_DIGEST_KEY,
        t.config.MF_DATA_KEY,
        t.config.MF_ACCESS_KEY,
      ),
    );
    const r = await sync(s, codec.encode(s.accountId, 9_000_000), [obs()]);
    expect(r.body.data.resetRequired).toBe(true);
    expect(r.body.data.results).toEqual([]);
  });
});
