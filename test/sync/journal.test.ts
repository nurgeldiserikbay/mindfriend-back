import { randomBytes, randomUUID } from 'node:crypto';
import { createTestApp, TestApp } from '../support/harness';
import { Signed, signUp } from '../auth/helpers';

let t: TestApp;
beforeAll(async () => {
  t = await createTestApp();
});
afterAll(() => t.close());

const auth = (s: Signed, key = randomUUID()) => ({
  Authorization: `Bearer ${s.accessToken}`,
  'Idempotency-Key': key,
});

const consent = (s: Signed, purpose: string, decision: 'grant' | 'revoke') =>
  t
    .http()
    .post('/v1/consents')
    .set(auth(s))
    .send({ purpose, version: 'privacy-test-1', decision });

const sync = (s: Signed, cursor: string | null, changes: unknown[] = []) =>
  t
    .http()
    .post('/v1/sync')
    .set(auth(s))
    .send({ cursor, deviceId: s.deviceId, changes });

const envelope = (expectedRevision: number, keyVersion = 1) => ({
  expectedRevision,
  keyVersion,
  kdf: {
    alg: 'argon2id',
    salt: randomBytes(16).toString('base64'),
    memoryKiB: 19456,
    iterations: 2,
    parallelism: 1,
  },
  wrappedKey: randomBytes(61).toString('base64'),
});

const putKey = (s: Signed, body: object, key = randomUUID()) =>
  t.http().put('/v1/journal-key').set(auth(s, key)).send(body);

const entry = (
  entityId: string,
  baseRevision: number,
  kind = 'journalEntry',
) => ({
  operationId: randomUUID(),
  entityId,
  baseRevision,
  kind,
  payload:
    kind === 'journalDelete'
      ? {}
      : {
          ciphertext: randomBytes(48).toString('base64'),
          keyVersion: 1,
        },
});

async function diaryAccount(): Promise<Signed> {
  const s = await signUp(t);
  expect((await consent(s, 'sync', 'grant')).status).toBe(200);
  expect((await consent(s, 'diary_sync', 'grant')).status).toBe(200);
  return s;
}

describe('journal key envelope (ADR-29)', () => {
  test('create, read on another session, re-wrap and replace; stale and wrong versions refused', async () => {
    const s = await diaryAccount();
    const missing = await t.http().get('/v1/journal-key').set(auth(s));
    expect(missing.status).toBe(404);
    const first = envelope(0);
    const key = randomUUID();
    const created = await putKey(s, first, key);
    expect(created.status).toBe(200);
    expect(created.body.data).toEqual({
      keyVersion: 1,
      revision: 1,
      kdf: first.kdf,
      wrappedKey: first.wrappedKey,
    });
    // Exact retry repeats; a changed body under the same key is rejected.
    expect((await putKey(s, first, key)).body.data).toEqual(created.body.data);
    expect((await putKey(s, envelope(0), key)).status).toBe(422);
    const read = await t.http().get('/v1/journal-key').set(auth(s));
    expect(read.body.data).toEqual(created.body.data);

    expect((await putKey(s, envelope(0))).body.error.code).toBe(
      'stale_revision',
    );
    expect((await putKey(s, envelope(1, 3))).status).toBe(422);
    const rewrap = await putKey(s, envelope(1, 1));
    expect(rewrap.body.data).toMatchObject({ keyVersion: 1, revision: 2 });
    const reset = await putKey(s, envelope(2, 2));
    expect(reset.body.data).toMatchObject({ keyVersion: 2, revision: 3 });
  });

  test('needs diary_sync; malformed envelopes are invalid', async () => {
    const s = await signUp(t);
    await consent(s, 'sync', 'grant');
    expect((await putKey(s, envelope(0))).status).toBe(403);
    expect((await t.http().get('/v1/journal-key').set(auth(s))).status).toBe(
      403,
    );
    await consent(s, 'diary_sync', 'grant');
    const short = { ...envelope(0), wrappedKey: 'AAAA' };
    expect((await putKey(s, short)).status).toBe(422);
    const weak = envelope(0);
    weak.kdf.memoryKiB = 1024;
    expect((await putKey(s, weak)).status).toBe(422);
    const extra = { ...envelope(0), passphrase: 'never' };
    expect((await putKey(s, extra)).status).toBe(422);
  });
});

describe('journal entries (ADR-29)', () => {
  test('JRN-SYNC-06 delete leaves a tombstone; later writes conflict', async () => {
    const s = await diaryAccount();
    const id = randomUUID();
    const up = await sync(s, null, [entry(id, 0)]);
    expect(up.body.data.results[0]).toMatchObject({
      status: 'applied',
      revision: 1,
    });
    const stale = await sync(s, null, [entry(id, 0, 'journalDelete')]);
    expect(stale.body.data.results[0]).toMatchObject({
      status: 'conflict',
      code: 'stale_revision',
    });
    const del = await sync(s, null, [entry(id, 1, 'journalDelete')]);
    expect(del.body.data.results[0]).toMatchObject({
      status: 'applied',
      revision: 2,
    });
    const feed = await sync(s, null);
    const got = feed.body.data.changes.find(
      (c: { entityId: string }) => c.entityId === id,
    );
    expect(got).toEqual({
      entityId: id,
      kind: 'journalEntry',
      revision: 2,
      tombstone: true,
      payload: null,
    });
    const row = await t.db.admin.query(
      'SELECT octet_length(ciphertext) n, deleted_at FROM public.journal_entry WHERE id = $1',
      [id],
    );
    expect(row.rows[0].n).toBe(0);
    expect(row.rows[0].deleted_at).not.toBeNull();
    const revive = await sync(s, null, [entry(id, 2)]);
    expect(revive.body.data.results[0]).toMatchObject({
      status: 'conflict',
      code: 'deleted',
    });
    const unknown = await sync(s, null, [
      entry(randomUUID(), 0, 'journalDelete'),
    ]);
    expect(unknown.body.data.results[0]).toMatchObject({
      status: 'conflict',
      code: 'not_found',
    });
  });

  test('JRN-SYNC-08 without diary_sync journal kinds are refused', async () => {
    const s = await signUp(t);
    await consent(s, 'sync', 'grant');
    const r = await sync(s, null, [entry(randomUUID(), 0)]);
    expect(r.body.data.results[0].status).toBe('consent_revoked');
  });

  test('DELETE /journal purges the cloud copy without device tombstones and keeps the envelope', async () => {
    const s = await diaryAccount();
    await putKey(s, envelope(0));
    const a = randomUUID();
    const b = randomUUID();
    await sync(s, null, [entry(a, 0), entry(b, 0)]);
    const before = await sync(s, null);
    const key = randomUUID();
    const del = await t.http().delete('/v1/journal').set(auth(s, key));
    expect(del.status).toBe(200);
    expect(del.body.data).toEqual({ ok: true });
    expect(
      (await t.http().delete('/v1/journal').set(auth(s, key))).status,
    ).toBe(200);
    const after = await sync(s, before.body.data.cursor);
    expect(after.body.data.changes).toEqual([]);
    const rows = await t.db.admin.query(
      'SELECT octet_length(ciphertext) n, deleted_at FROM public.journal_entry WHERE owner_id = (SELECT owner_id FROM public.journal_entry WHERE id = $1)',
      [a],
    );
    expect(rows.rows.every((r) => r.n === 0 && r.deleted_at !== null)).toBe(
      true,
    );
    const edit = await sync(s, null, [entry(a, 2)]);
    expect(edit.body.data.results[0]).toMatchObject({
      status: 'conflict',
      code: 'deleted',
    });
    expect((await t.http().get('/v1/journal-key').set(auth(s))).status).toBe(
      200,
    );
  });
});
