import { randomUUID } from 'node:crypto';
import { Signed, refresh, signUp } from '../auth/helpers';
import {
  bearer,
  createEnv,
  Env,
  observation,
  ownerRows,
  populated,
  staleAuth,
} from './helpers';
import { OwnerInactiveError } from '../../src/db/database';

let env: Env;
beforeAll(async () => {
  env = await createEnv();
});
afterAll(() => env.close());

const http = () => env.t.http();
const admin = () => env.t.db.admin;

const deleteMe = (s: Signed, key: string = randomUUID()) =>
  http().delete('/v1/me').set(bearer(s, key)).send();

async function exportCompleted(s: Signed): Promise<string> {
  const r = await http().post('/v1/me/export').set(bearer(s)).send({});
  expect(await env.exportWorker().runOnce()).toBe('completed');
  return r.body.data.id;
}

/** Runs cleanup and deletion workers until the queue is empty. */
async function purgeAll(): Promise<void> {
  for (let i = 0; i < 50; i++) {
    const c = await env.cleanupWorker().runOnce();
    const d = await env.deletionWorker().runOnce();
    if (c === 'idle' && d === 'idle') return;
  }
  throw new Error('purge did not settle');
}

describe('deletion request', () => {
  test('needs recent authentication', async () => {
    const s = await signUp(env.t);
    await staleAuth(env.t, s);
    const r = await deleteMe(s);
    expect(r.status).toBe(403);
    expect(r.body.error.code).toBe('recent_auth_required');
    expect(
      (
        await admin().query('SELECT status FROM account WHERE id = $1', [
          s.accountId,
        ])
      ).rows[0].status,
    ).toBe('active');
  });

  test('AUTH-16/RET-19 marks deleting, writes ledger and job, revokes every session and retry', async () => {
    const s = await populated(env.t);
    const other = await signUp(env.t);
    const r = await deleteMe(s);
    expect(r.status).toBe(200);
    expect(r.body.data.status).toBe('pending');
    const a = await admin().query('SELECT status FROM account WHERE id = $1', [
      s.accountId,
    ]);
    expect(a.rows[0].status).toBe('deleting');
    const ledger = await admin().query(
      'SELECT requested_at, retain_until > requested_at AS ok, live_purged_at FROM deletion_ledger WHERE owner_id = $1',
      [s.accountId],
    );
    expect(ledger.rows[0]).toMatchObject({ ok: true, live_purged_at: null });
    const sessions = await admin().query(
      'SELECT count(*)::int AS n FROM auth_session WHERE owner_id = $1 AND revoked_at IS NULL',
      [s.accountId],
    );
    expect(sessions.rows[0].n).toBe(0);
    // Every path is closed for the deleting account, including refresh.
    expect(
      (
        await http()
          .post('/v1/sync')
          .set(bearer(s))
          .send({
            cursor: null,
            deviceId: s.deviceId,
            changes: [observation()],
          })
      ).status,
    ).toBe(401);
    expect((await refresh(env.t, s.refreshToken, s.deviceId)).status).toBe(401);
    // Unrelated accounts are untouched.
    expect(
      (
        await admin().query('SELECT status FROM account WHERE id = $1', [
          other.accountId,
        ])
      ).rows[0].status,
    ).toBe('active');
  });

  test('RET-13 exact retry returns the same job; other keys and devices do not', async () => {
    const s = await signUp(env.t);
    const key = randomUUID();
    const first = await deleteMe(s, key);
    expect(first.status).toBe(200);
    const again = await deleteMe(s, key);
    expect(again.status).toBe(200);
    expect(again.body.data.id).toBe(first.body.data.id);
    expect((await deleteMe(s)).status).toBe(401);
    expect(
      (
        await admin().query(
          'SELECT count(*)::int AS n FROM deletion_job WHERE owner_id = $1',
          [s.accountId],
        )
      ).rows[0].n,
    ).toBe(1);
  });

  test('PF-08/RET-03 deletion cancels exports and invalidates download tokens', async () => {
    const s = await populated(env.t);
    const done = await exportCompleted(s);
    const token = (
      await http().post(`/v1/me/export/${done}/download`).set(bearer(s)).send()
    ).body.data.downloadToken;
    // A second, still pending export.
    await admin().query(
      "INSERT INTO export_job(owner_id, id, status, created_at, expires_at) VALUES ($1, $2, 'pending', now(), now() + interval '1 hour')",
      [s.accountId, randomUUID()],
    );
    expect((await deleteMe(s)).status).toBe(200);
    expect(
      (
        await http()
          .post(`/v1/me/export/${done}/redeem`)
          .set(bearer(s))
          .send({ downloadToken: token })
      ).status,
    ).toBe(401);
    const jobs = await admin().query(
      'SELECT status, failure FROM export_job WHERE owner_id = $1 ORDER BY status',
      [s.accountId],
    );
    expect(jobs.rows).toEqual([
      { status: 'completed', failure: null },
      { status: 'failed', failure: 'cancelled' },
    ]);
    const tokens = await admin().query(
      'SELECT count(*)::int AS n FROM export_token WHERE owner_id = $1',
      [s.accountId],
    );
    expect(tokens.rows[0].n).toBe(0);
    const due = await admin().query(
      'SELECT bool_and(next_attempt_at <= now()) AS due FROM artifact_cleanup WHERE owner_id = $1',
      [s.accountId],
    );
    expect(due.rows[0].due).toBe(true);
    expect(await env.exportWorker().runOnce()).toBe('idle');
  });

  test('RET-09 a running owner mutation and deletion are serialized on the account row', async () => {
    const s = await populated(env.t);
    let deleted = false;
    await env.t.database.asOwner(s.accountId, async (c) => {
      await c.query('SELECT 1 FROM goal WHERE owner_id = $1', [s.accountId]);
      const pending = deleteMe(s).then((r) => {
        deleted = true;
        return r;
      });
      await new Promise((r) => setTimeout(r, 300));
      expect(deleted).toBe(false);
      (globalThis as { pendingDelete?: Promise<unknown> }).pendingDelete =
        pending;
    });
    const r = (await (
      globalThis as { pendingDelete?: Promise<{ status: number }> }
    ).pendingDelete)!;
    expect(r.status).toBe(200);
    await expect(
      env.t.database.asOwner(s.accountId, async () => undefined),
    ).rejects.toBeInstanceOf(OwnerInactiveError);
  });

  test('RET-14/RET-16 a deleting identity cannot sign in or enroll again', async () => {
    const { email, challenge, verify } = await import('../auth/helpers');
    const addr = email();
    const s = await signUp(env.t, addr);
    expect((await deleteMe(s)).status).toBe(200);
    const deviceId = randomUUID();
    await admin().query(
      "UPDATE auth_challenge SET created_at = created_at - interval '1 hour'",
    );
    const c = await challenge(env.t, addr, deviceId);
    const v = await verify(
      env.t,
      c.body.data.challengeId,
      env.t.mailer.lastCodeFor(addr)!,
      deviceId,
    );
    expect(v.status).toBe(401);
  });
});

describe('purge', () => {
  test('RET-27/RET-28/PF-10 purges every owner record and artifact; others and catalog stay', async () => {
    const s = await populated(env.t);
    const keep = await populated(env.t);
    const exportId = await exportCompleted(s);
    const objectKey = (
      await admin().query('SELECT object_key FROM export_job WHERE id = $1', [
        exportId,
      ])
    ).rows[0].object_key;
    await http().post('/v1/sync/snapshot').set(bearer(s)).send({});
    const keepBefore = await ownerRows(env.t, keep.accountId);
    const catalog = await admin().query(
      'SELECT count(*)::int AS n FROM program_version',
    );
    expect(
      Object.keys(await ownerRows(env.t, s.accountId)).length,
    ).toBeGreaterThan(8);

    expect((await deleteMe(s)).status).toBe(200);
    await purgeAll();

    expect(await ownerRows(env.t, s.accountId)).toEqual({});
    expect(await env.store.exists(objectKey)).toBe(false);
    expect(await ownerRows(env.t, keep.accountId)).toEqual(keepBefore);
    expect(
      (await admin().query('SELECT count(*)::int AS n FROM program_version'))
        .rows[0].n,
    ).toBe(catalog.rows[0].n);
    const job = await admin().query(
      'SELECT status, completed_at IS NOT NULL AS done, lease_id FROM deletion_job WHERE owner_id = $1',
      [s.accountId],
    );
    expect(job.rows[0]).toEqual({
      status: 'completed',
      done: true,
      lease_id: null,
    });
    const ledger = await admin().query(
      'SELECT live_purged_at IS NOT NULL AS purged FROM deletion_ledger WHERE owner_id = $1',
      [s.accountId],
    );
    expect(ledger.rows[0].purged).toBe(true);
    // Old credentials stay dead; the address can start a brand-new account.
    expect((await refresh(env.t, s.refreshToken, s.deviceId)).status).toBe(401);
  });

  test('RET-26 completion waits for verified artifact cleanup', async () => {
    const s = await populated(env.t);
    await exportCompleted(s);
    expect((await deleteMe(s)).status).toBe(200);
    env.store.failDeletes = 100;
    for (let i = 0; i < 5; i++) {
      await env.cleanupWorker().runOnce();
      await env.deletionWorker().runOnce();
    }
    const job = await admin().query(
      'SELECT status FROM deletion_job WHERE owner_id = $1',
      [s.accountId],
    );
    expect(job.rows[0].status).toBe('pending');
    expect(await ownerRows(env.t, s.accountId)).toEqual({});
    env.store.failDeletes = 0;
    await admin().query(
      'UPDATE artifact_cleanup SET next_attempt_at = now() WHERE owner_id = $1',
      [s.accountId],
    );
    await purgeAll();
    expect(
      (
        await admin().query(
          'SELECT status FROM deletion_job WHERE owner_id = $1',
          [s.accountId],
        )
      ).rows[0].status,
    ).toBe('completed');
  });

  test('RET-29/PF-05 a crashed worker is fenced and another one finishes', async () => {
    const s = await populated(env.t);
    expect((await deleteMe(s)).status).toBe(200);
    const lease = randomUUID();
    const claim = await env.deletionPool.query(
      "SELECT job_id FROM public.deletion_claim($1, $2, interval '60 seconds')",
      [randomUUID(), lease],
    );
    const jobId = claim.rows[0].job_id;
    await env.deletionPool.query(
      'SELECT * FROM public.deletion_purge_batch($1, $2, 1)',
      [jobId, lease],
    );
    // Concurrent claim cannot take a live lease (PF-04).
    expect(await env.deletionWorker().runOnce()).toBe('idle');
    await admin().query(
      "UPDATE deletion_job SET lease_until = now() - interval '1 second' WHERE id = $1",
      [jobId],
    );
    await purgeAll();
    await expect(
      env.deletionPool.query(
        'SELECT * FROM public.deletion_purge_batch($1, $2, 10)',
        [jobId, lease],
      ),
    ).rejects.toThrow('lease_lost');
    expect(
      (
        await admin().query('SELECT status FROM deletion_job WHERE id = $1', [
          jobId,
        ])
      ).rows[0].status,
    ).toBe('completed');
  });

  test('RET-30 the purge manifest covers every owner-scoped table', async () => {
    const manifest = (
      await admin().query<{ m: string[] }>(
        'SELECT public.deletion_manifest() AS m',
      )
    ).rows[0]!.m;
    const owned = await admin().query<{ table_name: string }>(
      `SELECT DISTINCT table_name FROM information_schema.columns
       WHERE table_schema = 'public' AND column_name IN ('owner_id', 'email_digest')
         AND table_name NOT IN ('deletion_job', 'deletion_ledger', 'artifact_cleanup')`,
    );
    for (const { table_name } of owned.rows)
      expect(manifest).toContain(table_name);
    const tables = await admin().query<{ tablename: string }>(
      "SELECT tablename FROM pg_tables WHERE schemaname = 'public'",
    );
    const all = tables.rows.map((r) => r.tablename);
    for (const t of manifest) expect(all).toContain(t);
  });
});

describe('privileges (PF-11, PF-12)', () => {
  test('no PUBLIC execute on any function; roles reach only their own functions', async () => {
    const pub = await admin().query(
      `SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
       WHERE n.nspname = 'public' AND has_function_privilege('public', p.oid, 'EXECUTE')`,
    );
    expect(pub.rows).toEqual([]);
    const can = async (role: string, fn: string) =>
      (
        await admin().query<{ ok: boolean }>(
          `SELECT bool_or(has_function_privilege($1, p.oid, 'EXECUTE')) AS ok
           FROM pg_proc p WHERE p.proname = $2`,
          [role, fn],
        )
      ).rows[0]!.ok;
    expect(await can('mf_api_user', 'export_claim')).toBe(false);
    expect(await can('mf_api_user', 'deletion_purge_batch')).toBe(false);
    expect(await can('mf_api_auth', 'deletion_purge_batch')).toBe(false);
    expect(await can('mf_worker_export', 'deletion_claim')).toBe(false);
    expect(await can('mf_worker_export', 'account_request_deletion')).toBe(
      false,
    );
    expect(await can('mf_worker_deletion', 'export_read_page')).toBe(false);
    expect(await can('mf_worker_deletion', 'deletion_purge_batch')).toBe(true);
    expect(await can('mf_api_auth', 'account_request_deletion')).toBe(true);
    // Runtime and workers have no direct table access to lifecycle tables.
    for (const role of [
      'mf_api_user',
      'mf_worker_export',
      'mf_worker_deletion',
      'mf_api_auth',
    ]) {
      for (const t of [
        'export_job',
        'export_token',
        'deletion_job',
        'deletion_ledger',
        'artifact_cleanup',
      ]) {
        const r = await admin().query<{ ok: boolean }>(
          "SELECT has_table_privilege($1, $2, 'SELECT') AS ok",
          [role, `public.${t}`],
        );
        expect([role, t, r.rows[0]!.ok]).toEqual([role, t, false]);
      }
    }
  });
});
