import { randomUUID } from 'node:crypto';
import { readFile, rm, writeFile } from 'node:fs/promises';
import { Signed, refresh, signUp } from '../auth/helpers';
import { RetentionWorker } from '../../src/worker/retention-worker';
import { restoreGate } from '../../src/recovery/restore';
import { bearer, createEnv, Env, populated } from './helpers';

let env: Env;
beforeAll(async () => {
  env = await createEnv();
});
afterAll(() => env.close());

const http = () => env.t.http();
const admin = () => env.t.db.admin;
const count = async (sql: string, args: unknown[] = []) =>
  (await admin().query<{ n: number }>(sql, args)).rows[0]!.n;
const retention = () => new RetentionWorker(env.deletionPool);
const deleteMe = (s: Signed, key: string = randomUUID()) =>
  http().delete('/v1/me').set(bearer(s, key)).send();

describe('retention purge', () => {
  test('RET-01/RET-15 challenges go after expiry plus grace; pending credentials when expired', async () => {
    const s = await signUp(env.t);
    const ids = [randomUUID(), randomUUID()];
    await admin().query(
      `INSERT INTO auth_challenge(id, email_digest, device_id, code_digest, expires_at, email_ciphertext)
       VALUES ($1, '\\x01', $3, '\\x02', now() - interval '25 hours', '\\x03'),
              ($2, '\\x01', $3, '\\x02', now() - interval '23 hours', '\\x03')`,
      [...ids, s.deviceId],
    );
    await admin().query(
      `INSERT INTO pending_enrollment(id, credential_digest, email_digest, email_ciphertext, device_id,
         terms_version, issued_at, expires_at)
       VALUES ($1, $2, '\\x01', '\\x03', $3, 't', now() - interval '20 minutes', now() - interval '10 minutes')`,
      [randomUUID(), Buffer.from(randomUUID()), s.deviceId],
    );
    expect(await retention().runOnce()).toBe('purged');
    expect(
      await count(
        'SELECT count(*)::int AS n FROM auth_challenge WHERE id = ANY($1)',
        [ids],
      ),
    ).toBe(1);
    expect(
      await count(
        'SELECT count(*)::int AS n FROM pending_enrollment WHERE expires_at < now() OR consumed_at IS NOT NULL',
      ),
    ).toBe(0);
  });

  test('RET-18 expired retry ciphertext is purged and never served before that', async () => {
    const s = await signUp(env.t);
    const op = randomUUID();
    const first = await refresh(env.t, s.refreshToken, s.deviceId, op);
    expect(first.status).toBe(200);
    expect(
      await count(
        'SELECT count(*)::int AS n FROM refresh_retry WHERE owner_id = $1',
        [s.accountId],
      ),
    ).toBe(1);
    await admin().query(
      "UPDATE refresh_retry SET created_at = now() - interval '40 seconds', expires_at = now() - interval '15 seconds' WHERE owner_id = $1",
      [s.accountId],
    );
    // Before cleanup: the exact retry is not replayed.
    expect((await refresh(env.t, s.refreshToken, s.deviceId, op)).status).toBe(
      401,
    );
    await retention().runOnce();
    expect(
      await count(
        'SELECT count(*)::int AS n FROM refresh_retry WHERE owner_id = $1',
        [s.accountId],
      ),
    ).toBe(0);
  });

  test('RET-04 old feed entries move the floor; an older cursor must reset', async () => {
    const s = await populated(env.t);
    await admin().query(
      "UPDATE sync_change SET created_at = now() - interval '91 days' WHERE owner_id = $1",
      [s.accountId],
    );
    await retention().runOnce();
    const floor = await count(
      'SELECT retention_floor::int AS n FROM sync_owner_state WHERE owner_id = $1',
      [s.accountId],
    );
    expect(floor).toBeGreaterThan(0);
    const r = await http()
      .post('/v1/sync')
      .set(bearer(s))
      .send({ cursor: null, deviceId: s.deviceId, changes: [] });
    expect(r.body.data.resetRequired).toBe(true);
  });

  test('pending exports past expiry expire; RET-07 a re-run finds nothing new', async () => {
    const s = await populated(env.t);
    const r = await http().post('/v1/me/export').set(bearer(s)).send({});
    await admin().query(
      "UPDATE export_job SET created_at = now() - interval '2 hours', expires_at = now() - interval '1 hour' WHERE id = $1",
      [r.body.data.id],
    );
    await retention().runOnce();
    expect(
      (
        await admin().query('SELECT status FROM export_job WHERE id = $1', [
          r.body.data.id,
        ])
      ).rows[0].status,
    ).toBe('expired');
    for (let i = 0; i < 5; i++) await retention().runOnce();
    expect(await retention().runOnce()).toBe('idle');
  });

  test('PF-16 deletion evidence stays until its deadline, then goes', async () => {
    const s = await signUp(env.t);
    expect((await deleteMe(s)).status).toBe(200);
    for (let i = 0; i < 10; i++) {
      if ((await env.deletionWorker().runOnce()) === 'idle') break;
    }
    await retention().runOnce();
    expect(
      await count(
        'SELECT count(*)::int AS n FROM deletion_ledger WHERE owner_id = $1',
        [s.accountId],
      ),
    ).toBe(1);
    await admin().query(
      "UPDATE deletion_ledger SET requested_at = now() - interval '61 days', retain_until = now() - interval '1 day' WHERE owner_id = $1",
      [s.accountId],
    );
    await retention().runOnce();
    await retention().runOnce();
    expect(
      await count(
        'SELECT count(*)::int AS n FROM deletion_ledger WHERE owner_id = $1',
        [s.accountId],
      ),
    ).toBe(0);
    expect(
      await count(
        'SELECT count(*)::int AS n FROM deletion_job WHERE owner_id = $1',
        [s.accountId],
      ),
    ).toBe(0);
  });
});

describe('independent ledger', () => {
  test('deletion is acknowledged only after the ledger append; retries do not duplicate', async () => {
    const s = await signUp(env.t);
    const key = randomUUID();
    expect((await deleteMe(s, key)).status).toBe(200);
    expect((await deleteMe(s, key)).status).toBe(200);
    const mine = (await env.ledger.read()).filter(
      (e) => e.ownerId === s.accountId,
    );
    expect(mine).toHaveLength(1);
    const seq = await count('SELECT ledger_seq::int AS n FROM recovery_state');
    expect(seq).toBe((await env.ledger.read()).length);
  });

  test('ledger unavailable: 503, and the same key succeeds once it is back', async () => {
    const s = await signUp(env.t);
    const saved = await readFile(env.ledgerPath, 'utf8');
    await rm(env.ledgerPath);
    const key = randomUUID();
    expect((await deleteMe(s, key)).status).toBe(503);
    await writeFile(env.ledgerPath, saved);
    const r = await deleteMe(s, key);
    expect(r.status).toBe(200);
    expect(
      (await env.ledger.read()).some((e) => e.ownerId === s.accountId),
    ).toBe(true);
  });
});

describe('restore gate', () => {
  /** Rewinds one deleted account to "before the deletion", as a backup would hold it. */
  async function rewind(s: Signed, seq: number) {
    await admin().query('DELETE FROM deletion_job WHERE owner_id = $1', [
      s.accountId,
    ]);
    await admin().query('DELETE FROM deletion_ledger WHERE owner_id = $1', [
      s.accountId,
    ]);
    await admin().query("UPDATE account SET status = 'active' WHERE id = $1", [
      s.accountId,
    ]);
    await admin().query(
      'UPDATE auth_session SET revoked_at = NULL WHERE owner_id = $1',
      [s.accountId],
    );
    await admin().query(
      'UPDATE refresh_token_history SET revoked_at = NULL WHERE owner_id = $1',
      [s.accountId],
    );
    await admin().query('UPDATE recovery_state SET ledger_seq = $1', [seq]);
  }

  test('DR01/DR06/RET-06/DR03 deletion after the backup is replayed; old tokens are dead; re-run is harmless', async () => {
    const s = await populated(env.t);
    expect((await deleteMe(s)).status).toBe(200);
    const entry = (await env.ledger.read()).find(
      (e) => e.ownerId === s.accountId,
    )!;
    await rewind(s, entry.seq - 1);
    expect(
      (
        await admin().query('SELECT status FROM account WHERE id = $1', [
          s.accountId,
        ])
      ).rows[0].status,
    ).toBe('active');

    const report = await restoreGate(env.deletionPool, env.ledger);
    expect(report.replayed).toBeGreaterThanOrEqual(1);
    expect(report.cutoffSeq).toBe((await env.ledger.read()).length);
    expect(
      (
        await admin().query('SELECT status FROM account WHERE id = $1', [
          s.accountId,
        ])
      ).rows[0].status,
    ).toBe('deleting');
    expect(
      await count(
        'SELECT count(*)::int AS n FROM deletion_job WHERE owner_id = $1',
        [s.accountId],
      ),
    ).toBe(1);
    expect((await refresh(env.t, s.refreshToken, s.deviceId)).status).toBe(401);
    // Replaying the same entry again changes nothing (DR03).
    const again = await env.deletionPool.query<{ r: string }>(
      'SELECT public.recovery_replay_deletion($1, $2, $3, $4) AS r',
      [entry.seq, entry.ownerId, entry.requestedAt, entry.retainUntil],
    );
    expect(again.rows[0]!.r).toBe('already_applied');
    const second = await restoreGate(env.deletionPool, env.ledger);
    expect(second.replayed).toBe(0);
    // The purge then completes as usual.
    for (let i = 0; i < 20; i++) {
      const c = await env.cleanupWorker().runOnce();
      const d = await env.deletionWorker().runOnce();
      if (c === 'idle' && d === 'idle') break;
    }
    expect(
      await count('SELECT count(*)::int AS n FROM account WHERE id = $1', [
        s.accountId,
      ]),
    ).toBe(0);
  });

  test('DR13/DR14/DR15/DR16 restored credentials, tokens, exports and leases are invalidated', async () => {
    const s = await populated(env.t);
    const op = randomUUID();
    await refresh(env.t, s.refreshToken, s.deviceId, op);
    const r = await http().post('/v1/me/export').set(bearer(s)).send({});
    expect(await env.exportWorker().runOnce()).toBe('completed');
    const exportId = r.body.data.id;
    await http()
      .post(`/v1/me/export/${exportId}/download`)
      .set(bearer(s))
      .send();
    const pending = await http().post('/v1/me/export').set(bearer(s)).send({});
    const lease = randomUUID();
    await env.exportPool.query(
      "SELECT * FROM public.export_claim($1, $2, interval '60 seconds')",
      [randomUUID(), lease],
    );
    const before = await count('SELECT generation AS n FROM recovery_state');

    const report = await restoreGate(env.deletionPool, env.ledger);
    expect(report.generation).toBe(before + 1);
    expect(
      await count(
        'SELECT count(*)::int AS n FROM refresh_retry WHERE owner_id = $1',
        [s.accountId],
      ),
    ).toBe(0);
    expect(
      await count(
        'SELECT count(*)::int AS n FROM export_token WHERE owner_id = $1',
        [s.accountId],
      ),
    ).toBe(0);
    expect(
      await count(
        'SELECT count(*)::int AS n FROM auth_session WHERE owner_id = $1 AND revoked_at IS NULL',
        [s.accountId],
      ),
    ).toBe(0);
    const jobs = await admin().query(
      'SELECT id, status FROM export_job WHERE owner_id = $1',
      [s.accountId],
    );
    const byId = new Map(jobs.rows.map((j) => [j.id, j.status]));
    expect(byId.get(exportId)).toBe('expired');
    expect(byId.get(pending.body.data.id)).toBe('failed');
    expect(
      await count(
        'SELECT count(*)::int AS n FROM artifact_cleanup WHERE owner_id = $1 AND (verified_deleted_at IS NOT NULL OR next_attempt_at > now())',
        [s.accountId],
      ),
    ).toBe(0);
    // A pre-restore worker is fenced.
    const stale = await env.exportPool.query<{ ok: boolean }>(
      "SELECT public.export_heartbeat($1, $2, interval '60 seconds') AS ok",
      [pending.body.data.id, lease],
    );
    expect(stale.rows[0]!.ok).toBe(false);
  });

  test('DR04/RET-12 missing ledger blocks the gate before anything changes', async () => {
    const saved = await readFile(env.ledgerPath, 'utf8');
    const gen = await count('SELECT generation AS n FROM recovery_state');
    await rm(env.ledgerPath);
    await expect(restoreGate(env.deletionPool, env.ledger)).rejects.toThrow(
      'ledger_missing',
    );
    expect(await count('SELECT generation AS n FROM recovery_state')).toBe(gen);
    await writeFile(env.ledgerPath, saved);
  });

  test('DR17 a sequence gap or a tampered entry blocks the gate', async () => {
    const saved = await readFile(env.ledgerPath, 'utf8');
    const lines = saved.split('\n').filter(Boolean);
    expect(lines.length).toBeGreaterThanOrEqual(2);
    await writeFile(env.ledgerPath, `${lines.slice(1).join('\n')}\n`);
    await expect(restoreGate(env.deletionPool, env.ledger)).rejects.toThrow(
      'ledger_gap',
    );
    const forged = JSON.parse(lines[0]!);
    forged.ownerId = randomUUID();
    await writeFile(
      env.ledgerPath,
      `${[JSON.stringify(forged), ...lines.slice(1)].join('\n')}\n`,
    );
    await expect(restoreGate(env.deletionPool, env.ledger)).rejects.toThrow(
      'ledger_integrity',
    );
    await writeFile(env.ledgerPath, saved);
    await expect(
      env.deletionPool.query(
        "SELECT public.recovery_replay_deletion($1, $2, now(), now() + interval '1 day')",
        [lines.length + 5, randomUUID()],
      ),
    ).rejects.toThrow('ledger_gap');
  });
});
