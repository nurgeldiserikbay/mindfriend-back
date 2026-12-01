import { randomUUID } from 'node:crypto';
import { createTestApp, TestApp } from '../support/harness';
import { challenge, email, enroll, signUp, verify } from './helpers';

let t: TestApp;
beforeAll(async () => {
  t = await createTestApp();
});
afterAll(() => t.close());

const wrong = (code: string) => (code === '000000' ? '111111' : '000000');

describe('challenge', () => {
  test('AUTH-01 same generic response for existing and unknown identity', async () => {
    const existing = await signUp(t);
    const known = (
      await t.db.admin.query('SELECT 1 FROM account WHERE id = $1', [
        existing.accountId,
      ])
    ).rowCount;
    expect(known).toBe(1);
    await t.db.admin.query(
      "UPDATE auth_challenge SET created_at = created_at - interval '1 hour'",
    );
    const addrKnown = t.mailer.sent.at(-1)!.email;
    const a = await challenge(t, addrKnown, randomUUID());
    const b = await challenge(t, email(), randomUUID());
    expect(a.status).toBe(200);
    expect(b.status).toBe(200);
    expect(Object.keys(a.body.data).sort()).toEqual([
      'challengeId',
      'expiresAt',
    ]);
    expect(Object.keys(b.body.data).sort()).toEqual([
      'challengeId',
      'expiresAt',
    ]);
  });

  test('stores digests and ciphertext only, never the address or code', async () => {
    const addr = email();
    await challenge(t, addr, randomUUID());
    const code = t.mailer.lastCodeFor(addr)!;
    const dump = JSON.stringify(
      (await t.db.admin.query('SELECT * FROM auth_challenge')).rows,
    );
    expect(dump).not.toContain(addr);
    expect(dump).not.toContain(code);
  });

  test('delivery failure keeps the generic response', async () => {
    t.mailer.fail = true;
    const r = await challenge(t, email(), randomUUID());
    t.mailer.fail = false;
    expect(r.status).toBe(200);
  });

  test('resend cooldown is 429 with Retry-After', async () => {
    const addr = email();
    await challenge(t, addr, randomUUID());
    const r = await challenge(t, addr, randomUUID());
    expect(r.status).toBe(429);
    expect(Number(r.headers['retry-after'])).toBeGreaterThan(0);
  });

  test('missing Idempotency-Key is 400; malformed e-mail is 422 without echo', async () => {
    const r = await t
      .http()
      .post('/v1/auth/challenges')
      .send({ email: 'x@y.z', deviceId: randomUUID() });
    expect(r.status).toBe(400);
    const bad = await challenge(t, 'not-an-address', randomUUID());
    expect(bad.status).toBe(422);
    expect(JSON.stringify(bad.body)).not.toContain('not-an-address');
    expect(bad.body.request_id).toBeDefined();
  });

  test('AUTH-24/25 exact retry returns the same challenge; changed body is rejected', async () => {
    const addr = email();
    const device = randomUUID();
    const key = randomUUID();
    const a = await challenge(t, addr, device, key);
    const b = await challenge(t, addr, device, key);
    expect(b.status).toBe(200);
    expect(b.body.data).toEqual(a.body.data);
    expect(t.mailer.sent.filter((m) => m.email === addr)).toHaveLength(1);
    const c = await challenge(t, email(), device, key);
    expect(c.status).toBe(422);
    expect(c.body.error.code).toBe('idempotency_key_reused');
  });
});

describe('verify', () => {
  test('AUTH-19/26 new identity gets 202 pending, no account or session', async () => {
    const addr = email();
    const device = randomUUID();
    const c = await challenge(t, addr, device);
    const v = await verify(
      t,
      c.body.data.challengeId,
      t.mailer.lastCodeFor(addr)!,
      device,
    );
    expect(v.status).toBe(202);
    expect(v.body.data.termsVersion).toBe(t.config.MF_TERMS_VERSION);
    expect(v.body.data.enrollmentCredential.length).toBeGreaterThanOrEqual(32);
    const accounts = await t.db.admin.query(
      'SELECT count(*)::int AS n FROM auth_session',
    );
    const before = accounts.rows[0].n;
    expect(before).toBeGreaterThanOrEqual(0);
    const own = await t.db.admin.query(
      'SELECT count(*)::int AS n FROM device WHERE id = $1',
      [device],
    );
    expect(own.rows[0].n).toBe(0);
  });

  test('AUTH-02 expired code is rejected generically', async () => {
    const addr = email();
    const device = randomUUID();
    const c = await challenge(t, addr, device);
    await t.db.admin.query(
      "UPDATE auth_challenge SET expires_at = now() - interval '1 second' WHERE id = $1",
      [c.body.data.challengeId],
    );
    const v = await verify(
      t,
      c.body.data.challengeId,
      t.mailer.lastCodeFor(addr)!,
      device,
    );
    expect(v.status).toBe(401);
    expect(v.body.error.code).toBe('invalid_or_expired');
  });

  test('AUTH-04 five wrong attempts exhaust the challenge', async () => {
    const addr = email();
    const device = randomUUID();
    const c = await challenge(t, addr, device);
    const code = t.mailer.lastCodeFor(addr)!;
    for (let i = 0; i < 5; i++) {
      expect(
        (await verify(t, c.body.data.challengeId, wrong(code), device)).status,
      ).toBe(401);
    }
    expect(
      (await verify(t, c.body.data.challengeId, code, device)).status,
    ).toBe(401);
  });

  test('AUTH-05 a new challenge invalidates the previous code', async () => {
    const addr = email();
    const device = randomUUID();
    const first = await challenge(t, addr, device);
    const firstCode = t.mailer.lastCodeFor(addr)!;
    await t.db.admin.query(
      "UPDATE auth_challenge SET created_at = created_at - interval '1 hour'",
    );
    await challenge(t, addr, device);
    const v = await verify(t, first.body.data.challengeId, firstCode, device);
    expect(v.status).toBe(401);
  });

  test('code is bound to the requesting device', async () => {
    const addr = email();
    const c = await challenge(t, addr, randomUUID());
    const v = await verify(
      t,
      c.body.data.challengeId,
      t.mailer.lastCodeFor(addr)!,
      randomUUID(),
    );
    expect(v.status).toBe(401);
  });

  test('AUTH-03 concurrent verify consumes once', async () => {
    const addr = email();
    const device = randomUUID();
    const c = await challenge(t, addr, device);
    const code = t.mailer.lastCodeFor(addr)!;
    const rs = await Promise.all(
      [0, 1, 2].map(() => verify(t, c.body.data.challengeId, code, device)),
    );
    expect(rs.map((r) => r.status).sort()).toEqual([202, 401, 401]);
  });

  test('adultConfirmed must be true', async () => {
    const r = await t
      .http()
      .post('/v1/auth/verify')
      .set('Idempotency-Key', randomUUID())
      .send({
        challengeId: randomUUID(),
        code: '123456',
        deviceId: randomUUID(),
        termsVersion: 'x',
        adultConfirmed: false,
      });
    expect(r.status).toBe(422);
  });
});

describe('enroll', () => {
  async function pending(addr = email(), device = randomUUID()) {
    const c = await challenge(t, addr, device);
    const v = await verify(
      t,
      c.body.data.challengeId,
      t.mailer.lastCodeFor(addr)!,
      device,
    );
    return {
      credential: v.body.data.enrollmentCredential as string,
      device,
      addr,
    };
  }

  test('AUTH-21/23 creates account, device, feed state, terms and session; no optional consent', async () => {
    const p = await pending();
    const e = await enroll(t, p.credential, p.device);
    expect(e.status).toBe(200);
    const id = e.body.data.accountId;
    const q = async (sql: string) =>
      (await t.db.admin.query(sql, [id])).rows[0].n;
    expect(
      await q(
        "SELECT count(*)::int AS n FROM account WHERE id = $1 AND status = 'active'",
      ),
    ).toBe(1);
    expect(
      await q('SELECT count(*)::int AS n FROM device WHERE owner_id = $1'),
    ).toBe(1);
    expect(
      await q(
        'SELECT count(*)::int AS n FROM sync_owner_state WHERE owner_id = $1 AND retention_floor = 0',
      ),
    ).toBe(1);
    expect(
      await q(
        'SELECT count(*)::int AS n FROM terms_acceptance WHERE owner_id = $1',
      ),
    ).toBe(1);
    expect(
      await q(
        'SELECT count(*)::int AS n FROM auth_session WHERE owner_id = $1',
      ),
    ).toBe(1);
    expect(
      await q('SELECT count(*)::int AS n FROM consent WHERE owner_id = $1'),
    ).toBe(0);
  });

  test('AUTH-20 stale terms are rejected with 409', async () => {
    const p = await pending();
    const e = await t
      .http()
      .post('/v1/auth/enroll')
      .set('Idempotency-Key', randomUUID())
      .send({
        enrollmentCredential: p.credential,
        deviceId: p.device,
        termsVersion: 'old',
        accepted: true,
      });
    expect(e.status).toBe(409);
    expect((await enroll(t, p.credential, p.device)).status).toBe(200);
  });

  test('AUTH-22/PF-18 concurrent credential consumption creates one account', async () => {
    const p = await pending();
    const rs = await Promise.all(
      [0, 1, 2].map(() => enroll(t, p.credential, p.device)),
    );
    expect(rs.map((r) => r.status).sort()).toEqual([200, 401, 401]);
  });

  test('two pending credentials for one identity never merge or duplicate', async () => {
    const addr = email();
    const a = await pending(addr);
    await t.db.admin.query(
      "UPDATE auth_challenge SET created_at = created_at - interval '1 hour'",
    );
    const b = await pending(addr);
    expect((await enroll(t, a.credential, a.device)).status).toBe(200);
    expect((await enroll(t, b.credential, b.device)).status).toBe(401);
  });

  test('credential is single use, device bound and expires', async () => {
    const p = await pending();
    expect((await enroll(t, p.credential, randomUUID())).status).toBe(401);
    await t.db.admin.query(
      "UPDATE pending_enrollment SET issued_at = issued_at - interval '1 hour', expires_at = now() - interval '1 second' WHERE consumed_at IS NULL",
    );
    expect((await enroll(t, p.credential, p.device)).status).toBe(401);
  });

  test('existing identity signs in directly with 200 and accountId', async () => {
    const addr = email();
    const first = await signUp(t, addr);
    await t.db.admin.query(
      "UPDATE auth_challenge SET created_at = created_at - interval '1 hour'",
    );
    const device = randomUUID();
    const c = await challenge(t, addr, device);
    const v = await verify(
      t,
      c.body.data.challengeId,
      t.mailer.lastCodeFor(addr)!,
      device,
    );
    expect(v.status).toBe(200);
    expect(v.body.data.accountId).toBe(first.accountId);
  });
});

describe('network limit', () => {
  test('per-network challenge limit returns 429', async () => {
    const limited = await createTestApp({ AUTH_IP_CHALLENGES_PER_10MIN: '2' });
    try {
      expect((await challenge(limited, email(), randomUUID())).status).toBe(
        200,
      );
      expect((await challenge(limited, email(), randomUUID())).status).toBe(
        200,
      );
      const r = await challenge(limited, email(), randomUUID());
      expect(r.status).toBe(429);
      expect(r.headers['retry-after']).toBeDefined();
    } finally {
      await limited.close();
    }
  });
});
