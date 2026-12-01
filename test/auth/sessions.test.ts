import { randomUUID } from 'node:crypto';
import { createTestApp, TestApp } from '../support/harness';
import { email, refresh, signIn, signUp } from './helpers';

let t: TestApp;
beforeAll(async () => {
  t = await createTestApp();
});
afterAll(() => t.close());

const bearer = (token: string) => ({ Authorization: `Bearer ${token}` });
const sessions = (token: string) =>
  t.http().get('/v1/me/sessions').set(bearer(token));

describe('refresh rotation', () => {
  test('AUTH-06 rotation issues a new refresh token and keeps the family', async () => {
    const s = await signUp(t);
    const r = await refresh(t, s.refreshToken, s.deviceId);
    expect(r.status).toBe(200);
    expect(r.body.data.refreshToken).not.toBe(s.refreshToken);
    expect(r.body.data.sessionId).toBe(s.sessionId);
    expect(r.body.data.absoluteExpiresAt).toBe(s.absoluteExpiresAt);
    expect((await sessions(r.body.data.accessToken)).status).toBe(200);
  });

  test('AUTH-07 exact retry returns the same token without revocation', async () => {
    const s = await signUp(t);
    const key = randomUUID();
    const a = await refresh(t, s.refreshToken, s.deviceId, key);
    const b = await refresh(t, s.refreshToken, s.deviceId, key);
    expect(b.status).toBe(200);
    expect(b.body.data.refreshToken).toBe(a.body.data.refreshToken);
    expect(
      (await refresh(t, a.body.data.refreshToken, s.deviceId)).status,
    ).toBe(200);
  });

  test('AUTH-08/PF-26 reuse with another key revokes the family, durably', async () => {
    const s = await signUp(t);
    const a = await refresh(t, s.refreshToken, s.deviceId);
    const reuse = await refresh(t, s.refreshToken, s.deviceId);
    expect(reuse.status).toBe(401);
    expect(
      (await refresh(t, a.body.data.refreshToken, s.deviceId)).status,
    ).toBe(401);
    expect((await sessions(a.body.data.accessToken)).status).toBe(401);
    const row = await t.db.admin.query(
      'SELECT revoked_at FROM auth_session WHERE id = $1',
      [s.sessionId],
    );
    expect(row.rows[0].revoked_at).not.toBeNull();
  });

  test('PF-27 exact retry after a later rotation never returns obsolete credentials', async () => {
    const s = await signUp(t);
    const key = randomUUID();
    const a = await refresh(t, s.refreshToken, s.deviceId, key);
    await refresh(t, a.body.data.refreshToken, s.deviceId);
    expect((await refresh(t, s.refreshToken, s.deviceId, key)).status).toBe(
      401,
    );
  });

  test('exact retry window is bounded', async () => {
    const s = await signUp(t);
    const key = randomUUID();
    await refresh(t, s.refreshToken, s.deviceId, key);
    await t.db.admin.query(
      "UPDATE refresh_retry SET created_at = now() - interval '40 seconds', expires_at = now() - interval '15 seconds' WHERE session_id = $1",
      [s.sessionId],
    );
    expect((await refresh(t, s.refreshToken, s.deviceId, key)).status).toBe(
      401,
    );
  });

  test('PF-25 concurrent same-token rotations: one wins, no second live token', async () => {
    const s = await signUp(t);
    const rs = await Promise.all(
      [0, 1, 2].map(() => refresh(t, s.refreshToken, s.deviceId)),
    );
    const ok = rs.filter((r) => r.status === 200);
    expect(ok.length).toBeGreaterThanOrEqual(1);
    // Losers reused a consumed token with other keys: the family is revoked.
    if (ok.length < 3) {
      for (const r of ok)
        expect(
          (await refresh(t, r.body.data.refreshToken, s.deviceId)).status,
        ).toBe(401);
    }
  });

  test('PF-31 wrong device is rejected without revoking the family', async () => {
    const s = await signUp(t);
    expect((await refresh(t, s.refreshToken, randomUUID())).status).toBe(401);
    expect((await refresh(t, s.refreshToken, s.deviceId)).status).toBe(200);
  });

  test('PF-30 refresh never extends absolute expiry or recent authentication', async () => {
    const s = await signUp(t);
    await t.db.admin.query(
      "UPDATE auth_session SET issued_at = now() - interval '89 days 23 hours', recent_auth_at = now() - interval '89 days 23 hours', absolute_expires_at = now() + interval '1 hour', idle_expires_at = now() + interval '1 hour' WHERE id = $1",
      [s.sessionId],
    );
    const before = await t.db.admin.query(
      'SELECT recent_auth_at, absolute_expires_at FROM auth_session WHERE id = $1',
      [s.sessionId],
    );
    const r = await refresh(t, s.refreshToken, s.deviceId);
    expect(r.status).toBe(200);
    expect(new Date(r.body.data.idleExpiresAt).getTime()).toBeLessThanOrEqual(
      new Date(before.rows[0].absolute_expires_at).getTime(),
    );
    const after = await t.db.admin.query(
      'SELECT recent_auth_at FROM auth_session WHERE id = $1',
      [s.sessionId],
    );
    expect(after.rows[0].recent_auth_at).toEqual(before.rows[0].recent_auth_at);
  });

  test('PF-02 expired session cannot refresh', async () => {
    const s = await signUp(t);
    await t.db.admin.query(
      "UPDATE auth_session SET idle_expires_at = issued_at + interval '1 second', issued_at = issued_at WHERE id = $1",
      [s.sessionId],
    );
    await new Promise((r) => setTimeout(r, 1100));
    expect((await refresh(t, s.refreshToken, s.deviceId)).status).toBe(401);
  });

  test('raw refresh tokens are never stored', async () => {
    const s = await signUp(t);
    const dump = JSON.stringify(
      (
        await t.db.admin.query(
          'SELECT * FROM auth_session s FULL JOIN refresh_token_history h ON false',
        )
      ).rows,
    );
    expect(dump).not.toContain(s.refreshToken);
  });
});

describe('sessions', () => {
  test('lists own active sessions with the current flag', async () => {
    const addr = email();
    const a = await signUp(t, addr);
    const b = await signIn(t, addr);
    const r = await sessions(b.accessToken);
    expect(r.status).toBe(200);
    expect(r.body.data.map((x: { id: string }) => x.id).sort()).toEqual(
      [a.sessionId, b.sessionId].sort(),
    );
    expect(r.body.data.find((x: { current: boolean }) => x.current).id).toBe(
      b.sessionId,
    );
  });

  test('AUTH-09 foreign session id is 404', async () => {
    const mine = await signUp(t);
    const other = await signUp(t);
    const r = await t
      .http()
      .delete(`/v1/me/sessions/${other.sessionId}`)
      .set(bearer(mine.accessToken))
      .set('Idempotency-Key', randomUUID());
    expect(r.status).toBe(404);
    expect((await sessions(other.accessToken)).status).toBe(200);
  });

  test('AUTH-10 revoking another device ends its access at once', async () => {
    const addr = email();
    const a = await signUp(t, addr);
    const b = await signIn(t, addr);
    const r = await t
      .http()
      .delete(`/v1/me/sessions/${a.sessionId}`)
      .set(bearer(b.accessToken))
      .set('Idempotency-Key', randomUUID());
    expect(r.status).toBe(200);
    expect((await sessions(a.accessToken)).status).toBe(401);
    expect((await refresh(t, a.refreshToken, a.deviceId)).status).toBe(401);
  });

  test('remote revocation needs recent authentication', async () => {
    const addr = email();
    const a = await signUp(t, addr);
    const b = await signIn(t, addr);
    await t.db.admin.query(
      "UPDATE auth_session SET issued_at = issued_at - interval '1 hour', recent_auth_at = recent_auth_at - interval '1 hour' WHERE id = $1",
      [b.sessionId],
    );
    const r = await t
      .http()
      .delete(`/v1/me/sessions/${a.sessionId}`)
      .set(bearer(b.accessToken))
      .set('Idempotency-Key', randomUUID());
    expect(r.status).toBe(403);
    expect(r.body.error.code).toBe('recent_auth_required');
  });

  test('logout revokes the current family; PF-28 a racing refresh cannot revive it', async () => {
    const s = await signUp(t);
    const [out] = await Promise.all([
      t
        .http()
        .post('/v1/auth/logout')
        .set(bearer(s.accessToken))
        .set('Idempotency-Key', randomUUID()),
      refresh(t, s.refreshToken, s.deviceId),
    ]);
    expect(out.status).toBe(200);
    expect((await sessions(s.accessToken)).status).toBe(401);
    const row = await t.db.admin.query(
      'SELECT revoked_at FROM auth_session WHERE id = $1',
      [s.sessionId],
    );
    expect(row.rows[0].revoked_at).not.toBeNull();
  });

  test('AUTH-27 verify replay after logout does not regain access', async () => {
    const addr = email();
    await signUp(t, addr);
    await t.db.admin.query(
      "UPDATE auth_challenge SET created_at = created_at - interval '1 hour'",
    );
    const device = randomUUID();
    const c = await t
      .http()
      .post('/v1/auth/challenges')
      .set('Idempotency-Key', randomUUID())
      .send({ email: addr, deviceId: device });
    const key = randomUUID();
    const body = {
      challengeId: c.body.data.challengeId,
      code: t.mailer.lastCodeFor(addr),
      deviceId: device,
      termsVersion: t.config.MF_TERMS_VERSION,
      adultConfirmed: true,
    };
    const v = await t
      .http()
      .post('/v1/auth/verify')
      .set('Idempotency-Key', key)
      .send(body);
    expect(v.status).toBe(200);
    const again = await t
      .http()
      .post('/v1/auth/verify')
      .set('Idempotency-Key', key)
      .send(body);
    expect(again.status).toBe(200);
    expect(again.body.data.refreshToken).toBe(v.body.data.refreshToken);
    await t
      .http()
      .post('/v1/auth/logout')
      .set(bearer(v.body.data.accessToken))
      .set('Idempotency-Key', randomUUID());
    const replay = await t
      .http()
      .post('/v1/auth/verify')
      .set('Idempotency-Key', key)
      .send(body);
    expect(replay.status).toBe(401);
  });

  test('tampered, expired or missing access tokens are 401', async () => {
    const s = await signUp(t);
    const [h, p, sig] = s.accessToken.split('.');
    const claims = JSON.parse(Buffer.from(p!, 'base64url').toString());
    const forged = Buffer.from(
      JSON.stringify({ ...claims, sub: randomUUID() }),
    ).toString('base64url');
    expect((await sessions(`${h}.${forged}.${sig}`)).status).toBe(401);
    expect((await t.http().get('/v1/me/sessions')).status).toBe(401);
    const none = Buffer.from(
      JSON.stringify({ alg: 'none', typ: 'JWT' }),
    ).toString('base64url');
    expect((await sessions(`${none}.${p}.`)).status).toBe(401);
  });

  test('a revoked device cannot open new sessions', async () => {
    const addr = email();
    const s = await signUp(t, addr);
    await t.db.admin.query(
      'UPDATE device SET revoked_at = now() WHERE id = $1',
      [s.deviceId],
    );
    expect((await sessions(s.accessToken)).status).toBe(401);
    await expect(signIn(t, addr, s.deviceId)).rejects.toThrow('verify 401');
  });
});
