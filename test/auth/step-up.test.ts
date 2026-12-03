import { randomUUID } from 'node:crypto';
import { createTestApp, TestApp } from '../support/harness';
import { email, signIn, signUp, verify } from './helpers';

let t: TestApp;
beforeAll(async () => {
  t = await createTestApp();
});
afterAll(() => t.close());

const bearer = (token: string) => ({ Authorization: `Bearer ${token}` });
const age = (sessionId: string) =>
  t.db.admin.query(
    "UPDATE auth_session SET issued_at = issued_at - interval '1 hour', recent_auth_at = recent_auth_at - interval '1 hour' WHERE id = $1",
    [sessionId],
  );
const cool = () =>
  t.db.admin.query(
    "UPDATE auth_challenge SET created_at = created_at - interval '1 hour'",
  );
const ask = (token: string, key = randomUUID()) =>
  t
    .http()
    .post('/v1/auth/step-up/challenge')
    .set(bearer(token))
    .set('Idempotency-Key', key)
    .send();
const confirm = (
  token: string,
  challengeId: string,
  code: string,
  key = randomUUID(),
) =>
  t
    .http()
    .post('/v1/auth/step-up/verify')
    .set(bearer(token))
    .set('Idempotency-Key', key)
    .send({ challengeId, code });
const revoke = (token: string, target: string) =>
  t
    .http()
    .delete(`/v1/me/sessions/${target}`)
    .set(bearer(token))
    .set('Idempotency-Key', randomUUID());

describe('C65 step-up on the user API', () => {
  test('a code to the own account renews recent auth for this session only', async () => {
    const addr = email();
    const a = await signUp(t, addr);
    const b = await signIn(t, addr);
    const c = await signIn(t, addr);
    await age(b.sessionId);
    await age(c.sessionId);
    expect((await revoke(b.accessToken, a.sessionId)).status).toBe(403);
    await cool();
    const ch = await ask(b.accessToken);
    expect(ch.status).toBe(200);
    expect(Object.keys(ch.body.data).sort()).toEqual([
      'challengeId',
      'expiresAt',
    ]);
    const code = t.mailer.lastCodeFor(addr)!;
    const ok = await confirm(b.accessToken, ch.body.data.challengeId, code);
    expect(ok.status).toBe(200);
    expect(typeof ok.body.data.recentAuthAt).toBe('string');
    // No new session or tokens; the same session continues.
    expect(ok.body.data.accessToken).toBeUndefined();
    expect((await revoke(b.accessToken, a.sessionId)).status).toBe(200);
    // Another session of the account is not renewed.
    expect((await revoke(c.accessToken, b.sessionId)).status).toBe(403);
  });

  test('a code is bound to its session and is single use', async () => {
    const addr = email();
    const a = await signUp(t, addr);
    const b = await signIn(t, addr);
    await cool();
    const ch = await ask(a.accessToken);
    const code = t.mailer.lastCodeFor(addr)!;
    const id = ch.body.data.challengeId;
    expect((await confirm(b.accessToken, id, code)).status).toBe(409);
    const key = randomUUID();
    expect((await confirm(a.accessToken, id, code, key)).status).toBe(200);
    // Exact retry replays; a new attempt on a consumed code fails.
    expect((await confirm(a.accessToken, id, code, key)).status).toBe(200);
    expect((await confirm(a.accessToken, id, code)).status).toBe(409);
  });

  test('a step-up code never opens a session through sign-in verify', async () => {
    const addr = email();
    const a = await signUp(t, addr);
    await cool();
    const ch = await ask(a.accessToken);
    const v = await verify(
      t,
      ch.body.data.challengeId,
      t.mailer.lastCodeFor(addr)!,
      a.deviceId,
    );
    expect(v.status).toBe(401);
    expect(v.body.data).toBeUndefined();
  });

  test('wrong codes are capped; cooldown and auth are enforced', async () => {
    const addr = email();
    const a = await signUp(t, addr);
    await cool();
    const ch = await ask(a.accessToken);
    // Same mailbox cooldown as sign-in.
    expect((await ask(a.accessToken)).status).toBe(429);
    const code = t.mailer.lastCodeFor(addr)!;
    const wrong = code === '000000' ? '111111' : '000000';
    for (let i = 0; i < 5; i++) {
      expect(
        (await confirm(a.accessToken, ch.body.data.challengeId, wrong)).status,
      ).toBe(409);
    }
    expect(
      (await confirm(a.accessToken, ch.body.data.challengeId, code)).status,
    ).toBe(409);
    expect(
      (
        await t
          .http()
          .post('/v1/auth/step-up/challenge')
          .set('Idempotency-Key', randomUUID())
          .send()
      ).status,
    ).toBe(401);
    const row = await t.db.admin.query(
      'SELECT purpose, session_id FROM auth_challenge WHERE id = $1',
      [ch.body.data.challengeId],
    );
    expect(row.rows[0]).toEqual({
      purpose: 'step_up',
      session_id: a.sessionId,
    });
  });
});
