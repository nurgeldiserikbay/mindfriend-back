import { randomUUID } from 'node:crypto';
import { TestApp } from '../support/harness';

export interface Signed {
  accountId: string;
  sessionId: string;
  deviceId: string;
  accessToken: string;
  refreshToken: string;
  absoluteExpiresAt: string;
  idleExpiresAt: string;
}

let n = 0;
/** Synthetic addresses only (no real personal data in fixtures). */
export const email = () =>
  `user${++n}.${randomUUID().slice(0, 8)}@example.invalid`;

export async function challenge(
  t: TestApp,
  addr: string,
  deviceId: string,
  key: string = randomUUID(),
) {
  const r = await t
    .http()
    .post('/v1/auth/challenges')
    .set('Idempotency-Key', key)
    .send({ email: addr, deviceId });
  return r;
}

export async function verify(
  t: TestApp,
  challengeId: string,
  code: string,
  deviceId: string,
  key = randomUUID(),
) {
  return t.http().post('/v1/auth/verify').set('Idempotency-Key', key).send({
    challengeId,
    code,
    deviceId,
    termsVersion: t.config.MF_TERMS_VERSION,
    adultConfirmed: true,
  });
}

export async function enroll(
  t: TestApp,
  credential: string,
  deviceId: string,
  key: string = randomUUID(),
) {
  return t.http().post('/v1/auth/enroll').set('Idempotency-Key', key).send({
    enrollmentCredential: credential,
    deviceId,
    termsVersion: t.config.MF_TERMS_VERSION,
    accepted: true,
  });
}

/** Full new-account path: challenge → verify (202) → enroll (200). */
export async function signUp(
  t: TestApp,
  addr = email(),
  deviceId: string = randomUUID(),
): Promise<Signed> {
  const c = await challenge(t, addr, deviceId);
  const v = await verify(
    t,
    c.body.data.challengeId,
    t.mailer.lastCodeFor(addr)!,
    deviceId,
  );
  if (v.status !== 202) throw new Error(`verify ${v.status}`);
  const e = await enroll(t, v.body.data.enrollmentCredential, deviceId);
  if (e.status !== 200) throw new Error(`enroll ${e.status}`);
  return { ...e.body.data, deviceId };
}

/** Existing account signs in on [deviceId]; clears the resend cooldown first. */
export async function signIn(
  t: TestApp,
  addr: string,
  deviceId: string = randomUUID(),
): Promise<Signed> {
  await t.db.admin.query(
    "UPDATE auth_challenge SET created_at = created_at - interval '1 hour'",
  );
  const c = await challenge(t, addr, deviceId);
  const v = await verify(
    t,
    c.body.data.challengeId,
    t.mailer.lastCodeFor(addr)!,
    deviceId,
  );
  if (v.status !== 200) throw new Error(`verify ${v.status}`);
  return { ...v.body.data, deviceId };
}

export const refresh = (
  t: TestApp,
  token: string,
  deviceId: string,
  key: string = randomUUID(),
) =>
  t
    .http()
    .post('/v1/auth/refresh')
    .set('Idempotency-Key', key)
    .send({ refreshToken: token, deviceId });
