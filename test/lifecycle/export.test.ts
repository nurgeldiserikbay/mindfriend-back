import { randomUUID } from 'node:crypto';
import { Signed } from '../auth/helpers';
import { unzip } from '../../src/export/zip';
import {
  bearer,
  consent,
  createEnv,
  Env,
  populated,
  staleAuth,
} from './helpers';

let env: Env;
beforeAll(async () => {
  env = await createEnv();
});
afterAll(() => env.close());

const http = () => env.t.http();

const requestExport = (s: Signed, key: string = randomUUID()) =>
  http().post('/v1/me/export').set(bearer(s, key)).send({});
const status = (s: Signed, id: string) =>
  http().get(`/v1/me/export/${id}`).set(bearer(s));
const download = (s: Signed, id: string, key: string = randomUUID()) =>
  http().post(`/v1/me/export/${id}/download`).set(bearer(s, key)).send();
const redeem = (s: Signed, id: string, downloadToken: string) =>
  http()
    .post(`/v1/me/export/${id}/redeem`)
    .set(bearer(s))
    .buffer(true)
    .parse((res, cb) => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () => cb(null, Buffer.concat(chunks)));
    })
    .send({ downloadToken });

/** Requests an export and runs the worker until it is completed. */
async function completed(s: Signed): Promise<string> {
  const r = await requestExport(s);
  expect(r.status).toBe(200);
  expect(await env.exportWorker().runOnce()).toBe('completed');
  return r.body.data.id;
}

const job = async (id: string) =>
  (await env.t.db.admin.query('SELECT * FROM export_job WHERE id = $1', [id]))
    .rows[0];

describe('export flow', () => {
  test('request, worker, token, redeem: a readable archive without owner ids', async () => {
    const s = await populated(env.t);
    const key = randomUUID();
    const r = await requestExport(s, key);
    expect(r.status).toBe(200);
    expect(r.body.data.status).toBe('pending');
    const id = r.body.data.id;
    // Exact retry and a new key while pending both return the running job.
    expect((await requestExport(s, key)).body.data.id).toBe(id);
    expect((await requestExport(s)).body.data.id).toBe(id);
    expect((await status(s, id)).body.data).toEqual({ id, status: 'pending' });

    expect(await env.exportWorker().runOnce()).toBe('completed');
    expect(await env.exportWorker().runOnce()).toBe('idle');
    expect((await status(s, id)).body.data.status).toBe('completed');

    const d = await download(s, id);
    expect(d.status).toBe(200);
    expect(d.headers['cache-control']).toBe('no-store');
    expect(d.body.data.downloadToken.length).toBeGreaterThanOrEqual(32);
    const z = await redeem(s, id, d.body.data.downloadToken);
    expect(z.status).toBe(200);
    expect(z.headers['content-type']).toBe('application/zip');
    expect(z.headers['cache-control']).toBe('no-store');
    const files = unzip(z.body as Buffer);
    const manifest = JSON.parse(files.get('manifest.json')!.toString());
    expect(manifest.counts.observations).toBe(1);
    expect(manifest.counts.journalEntries).toBe(1);
    const account = JSON.parse(files.get('account.json')!.toString());
    expect(account[0].email).toMatch(/@example\.invalid$/);
    const journal = JSON.parse(files.get('journalEntries.json')!.toString());
    expect(journal[0].ciphertext).toBe(
      Buffer.from('device-encrypted-bytes').toString('base64'),
    );
    for (const [, data] of files) {
      expect(data.toString()).not.toContain('owner_id');
      expect(data.toString()).not.toContain(s.accountId);
    }
    // The stored object is sealed, never the plain archive.
    const row = await job(id);
    const sealed = (await env.store.get(row.object_key))!;
    expect(sealed.includes(Buffer.from('manifest.json'))).toBe(false);
  });

  test('PF-32/PF-35 one redemption wins; a used token needs a new download', async () => {
    const s = await populated(env.t);
    const id = await completed(s);
    const token = (await download(s, id)).body.data.downloadToken;
    const [a, b] = await Promise.all([
      redeem(s, id, token),
      redeem(s, id, token),
    ]);
    expect([a.status, b.status].sort()).toEqual([200, 409]);
    const again = await redeem(s, id, token);
    expect(again.status).toBe(409);
    expect(again.body.toString()).toContain('download_token_invalid');
    const fresh = (await download(s, id)).body.data.downloadToken;
    expect((await redeem(s, id, fresh)).status).toBe(200);
  });

  test('download idempotency: exact replay, no second token, key reuse rejected', async () => {
    const s = await populated(env.t);
    const id = await completed(s);
    const key = randomUUID();
    const first = await download(s, id, key);
    const replay = await download(s, id, key);
    expect(replay.body.data).toEqual(first.body.data);
    expect(
      (
        await env.t.db.admin.query(
          'SELECT count(*)::int AS n FROM export_token WHERE job_id = $1',
          [id],
        )
      ).rows[0].n,
    ).toBe(1);
    expect((await redeem(s, id, first.body.data.downloadToken)).status).toBe(
      200,
    );
    const used = await download(s, id, key);
    expect(used.status).toBe(409);
    expect(used.body.error.code).toBe('download_token_used');
  });

  test('PF-33 token never outlives its job', async () => {
    const s = await populated(env.t);
    const id = await completed(s);
    await env.t.db.admin.query(
      "UPDATE export_job SET expires_at = now() + interval '1 minute' WHERE id = $1",
      [id],
    );
    const d = await download(s, id);
    const exp = new Date(d.body.data.expiresAt).getTime();
    expect(exp).toBeLessThanOrEqual(
      new Date((await job(id)).expires_at).getTime(),
    );
  });

  test('recent authentication is required to request, download and redeem', async () => {
    const s = await populated(env.t);
    const id = await completed(s);
    const token = (await download(s, id)).body.data.downloadToken;
    await staleAuth(env.t, s);
    expect((await requestExport(s)).status).toBe(403);
    expect((await download(s, id)).body.error.code).toBe(
      'recent_auth_required',
    );
    expect((await redeem(s, id, token)).status).toBe(403);
  });

  test('not ready, foreign and unknown jobs', async () => {
    const s = await populated(env.t);
    const other = await populated(env.t);
    const id = (await requestExport(s)).body.data.id;
    const early = await download(s, id);
    expect(early.status).toBe(409);
    expect(early.body.error.code).toBe('export_not_ready');
    expect((await status(other, id)).status).toBe(404);
    expect((await download(other, id)).status).toBe(404);
    expect((await status(s, randomUUID())).status).toBe(404);
    await env.exportWorker().runOnce();
  });

  test('PF-34 a revoked session cannot replay an issued token', async () => {
    const s = await populated(env.t);
    const id = await completed(s);
    const key = randomUUID();
    await download(s, id, key);
    await http().post('/v1/auth/logout').set(bearer(s)).send();
    expect((await download(s, id, key)).status).toBe(401);
  });
});

describe('consent and authorization rechecks', () => {
  test('RET-02/RET-10 consent changed after request fails the job; regrant does not revive it', async () => {
    const s = await populated(env.t);
    const id = (await requestExport(s)).body.data.id;
    await consent(env.t, s, 'diary_sync', 'revoke');
    await consent(env.t, s, 'diary_sync', 'grant');
    expect(await env.exportWorker().runOnce()).toBe('failed');
    expect((await job(id)).failure).toBe('consent_changed');
    expect((await status(s, id)).body.data.status).toBe('failed');
    expect(await env.exportWorker().runOnce()).toBe('idle');
  });

  test('journal is excluded while diary sync is revoked', async () => {
    const s = await populated(env.t);
    await consent(env.t, s, 'diary_sync', 'revoke');
    const id = await completed(s);
    const token = (await download(s, id)).body.data.downloadToken;
    const files = unzip((await redeem(s, id, token)).body as Buffer);
    expect(JSON.parse(files.get('journalEntries.json')!.toString())).toEqual(
      [],
    );
    expect(JSON.parse(files.get('observations.json')!.toString())).toHaveLength(
      1,
    );
  });

  test('PF-36 stream authorization check turns false on revocation', async () => {
    const s = await populated(env.t);
    const id = await completed(s);
    const check = () =>
      env.t.db.admin.query<{ ok: boolean }>(
        'SELECT public.export_stream_check($1, $2, $3) AS ok',
        [s.sessionId, s.deviceId, id],
      );
    expect((await check()).rows[0]!.ok).toBe(true);
    await http().post('/v1/auth/logout').set(bearer(s)).send();
    expect((await check()).rows[0]!.ok).toBe(false);
  });
});

describe('worker leases', () => {
  test('PF-04 concurrent claims: one worker gets the job', async () => {
    const s = await populated(env.t);
    await requestExport(s);
    const claim = () =>
      env.exportPool.query(
        "SELECT * FROM public.export_claim($1, $2, interval '60 seconds')",
        [randomUUID(), randomUUID()],
      );
    const [a, b] = await Promise.all([claim(), claim()]);
    expect(a.rows.length + b.rows.length).toBe(1);
    await env.t.db.admin.query(
      'UPDATE export_job SET lease_id = NULL, lease_until = NULL, worker_id = NULL WHERE owner_id = $1',
      [s.accountId],
    );
    expect(await env.exportWorker().runOnce()).toBe('completed');
  });

  test('PF-05/PF-06/RET-25 stale lease cannot read or publish; its object is queued for cleanup', async () => {
    const s = await populated(env.t);
    const id = (await requestExport(s)).body.data.id;
    const stale = randomUUID();
    await env.exportPool.query(
      "SELECT * FROM public.export_claim($1, $2, interval '60 seconds')",
      [randomUUID(), stale],
    );
    const intent = await env.exportPool.query(
      'SELECT object_key FROM public.export_begin_upload($1, $2)',
      [id, stale],
    );
    const staleKey = intent.rows[0].object_key;
    await expect(
      env.exportPool.query(
        "SELECT * FROM public.export_read_page($1, $2, 'goals', NULL, 10)",
        [id, randomUUID()],
      ),
    ).rejects.toThrow('lease_lost');
    // The lease runs out; another worker takes over and finishes.
    await env.t.db.admin.query(
      "UPDATE export_job SET lease_until = now() - interval '1 second' WHERE id = $1",
      [id],
    );
    expect(await env.exportWorker().runOnce()).toBe('completed');
    await env.store.put(staleKey, Buffer.from('late upload'));
    const late = await env.exportPool.query(
      'SELECT public.export_finish($1, $2, $3, $4, $5) AS r',
      [id, stale, staleKey, Buffer.alloc(32), 1],
    );
    expect(late.rows[0].r).toBe('lease_lost');
    const queued = await env.t.db.admin.query(
      'SELECT next_attempt_at <= now() AS due FROM artifact_cleanup WHERE object_key = $1',
      [staleKey],
    );
    expect(queued.rows[0].due).toBe(true);
  });
});

describe('artifact cleanup', () => {
  async function due(id: string) {
    await env.t.db.admin.query(
      "UPDATE export_job SET expires_at = created_at + interval '1 millisecond' WHERE id = $1",
      [id],
    );
    await env.t.db.admin.query(
      "UPDATE artifact_cleanup SET next_attempt_at = now(), upload_until = now() - interval '1 second' WHERE job_id = $1",
      [id],
    );
  }

  const drain = async () => {
    for (let i = 0; i < 20; i++) {
      if ((await env.cleanupWorker().runOnce()) === 'idle') return;
    }
  };

  test('a live export is never removed; an expired one is, with verification', async () => {
    const s = await populated(env.t);
    const id = await completed(s);
    const key = (await job(id)).object_key;
    await env.t.db.admin.query(
      'UPDATE artifact_cleanup SET next_attempt_at = now() WHERE object_key = $1',
      [key],
    );
    await drain();
    expect(await env.store.exists(key)).toBe(true);
    await due(id);
    await drain();
    expect(await env.store.exists(key)).toBe(false);
    const row = await job(id);
    expect(row.status).toBe('expired');
    expect(row.object_key).toBeNull();
    expect((await status(s, id)).body.data.status).toBe('expired');
  });

  test('RET-24 storage failure is retried with backoff before verification', async () => {
    const s = await populated(env.t);
    const id = await completed(s);
    const key = (await job(id)).object_key;
    await drain();
    await due(id);
    env.store.failDeletes = 1;
    expect(await env.cleanupWorker().runOnce()).toBe('requeued');
    const q = await env.t.db.admin.query(
      'SELECT attempts, next_attempt_at > now() AS later, verified_deleted_at FROM artifact_cleanup WHERE object_key = $1',
      [key],
    );
    expect(q.rows[0]).toMatchObject({
      attempts: 1,
      later: true,
      verified_deleted_at: null,
    });
    expect(await env.store.exists(key)).toBe(true);
    await env.t.db.admin.query(
      'UPDATE artifact_cleanup SET next_attempt_at = now() WHERE object_key = $1',
      [key],
    );
    expect(await env.cleanupWorker().runOnce()).toBe('verified');
    expect(await env.store.exists(key)).toBe(false);
  });

  test('RET-25 an outstanding upload window blocks verification', async () => {
    const s = await populated(env.t);
    const id = await completed(s);
    const key = (await job(id)).object_key;
    await drain();
    await due(id);
    await env.t.db.admin.query(
      "UPDATE artifact_cleanup SET upload_until = now() + interval '1 minute' WHERE object_key = $1",
      [key],
    );
    expect(await env.cleanupWorker().runOnce()).toBe('requeued');
    const q = await env.t.db.admin.query(
      'SELECT verified_deleted_at, next_attempt_at >= upload_until AS waits FROM artifact_cleanup WHERE object_key = $1',
      [key],
    );
    expect(q.rows[0]).toEqual({ verified_deleted_at: null, waits: true });
  });
});
