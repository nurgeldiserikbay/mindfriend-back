import { RateLimiter } from '../src/common/rate-limit';
import { normalizeEmail } from '../src/common/validation';
import { loadConfig } from '../src/config';
import { signAccess, verifyAccess } from '../src/crypto/access-token';
import { Keys } from '../src/crypto/keys';
import { createTestApp } from './support/harness';

const k = 'a'.repeat(43) + '=';

describe('units', () => {
  test('e-mail normalization lowercases the domain only', () => {
    expect(normalizeEmail('  John.Doe+X@Example.INVALID ')).toBe(
      'John.Doe+X@example.invalid',
    );
    expect(normalizeEmail('no-at-sign')).toBeNull();
    expect(normalizeEmail('a@b')).toBeNull();
    expect(normalizeEmail('a b@example.invalid')).toBeNull();
  });

  test('config refuses a missing provider and the outbox in production', () => {
    const base = {
      DATABASE_URL_USER: 'x',
      DATABASE_URL_AUTH: 'x',
      MF_DIGEST_KEY: k,
      MF_DATA_KEY: k,
      MF_ACCESS_KEY: k,
      MF_TERMS_VERSION: 't',
    };
    expect(() => loadConfig(base)).toThrow(/owner decision/);
    expect(() =>
      loadConfig({ ...base, NODE_ENV: 'production', MAIL_TRANSPORT: 'outbox' }),
    ).toThrow(/production/);
    expect(() =>
      loadConfig({ ...base, MF_DIGEST_KEY: 'short', MAIL_TRANSPORT: 'outbox' }),
    ).toThrow();
  });

  test('sealed data is bound to its purpose', () => {
    const keys = new Keys(k, k, k);
    const sealed = keys.seal(Buffer.from('x'), 'email');
    expect(keys.open(sealed, 'email').toString()).toBe('x');
    expect(() => keys.open(sealed, 'replay:verify')).toThrow();
    expect(keys.digest('email', 'a').equals(keys.digest('refresh', 'a'))).toBe(
      false,
    );
  });

  test('access tokens expire and reject other keys', () => {
    const key = Buffer.alloc(32, 1);
    const token = signAccess(key, {
      sub: 'a',
      sid: 'b',
      did: 'c',
      iat: 0,
      exp: 100,
    });
    expect(verifyAccess(key, token, 99)?.sub).toBe('a');
    expect(verifyAccess(key, token, 100)).toBeNull();
    expect(verifyAccess(Buffer.alloc(32, 2), token, 0)).toBeNull();
  });

  test('rate limiter windows', () => {
    let now = 0;
    const l = new RateLimiter(2, 1000, () => now);
    expect([l.take('a'), l.take('a'), l.take('a') > 0]).toEqual([0, 0, true]);
    now = 1000;
    expect(l.take('a')).toBe(0);
  });
});

describe('http', () => {
  test('INF09 health: liveness and bounded readiness; errors use the envelope', async () => {
    const t = await createTestApp();
    try {
      expect((await t.http().get('/health/live')).body).toEqual({ ok: true });
      expect((await t.http().get('/health/ready')).status).toBe(200);
      const nf = await t.http().get('/v1/nope');
      expect(nf.status).toBe(404);
      expect(nf.body.error.code).toBe('not_found');
      expect(nf.headers['x-powered-by']).toBeUndefined();
      const big = await t
        .http()
        .post('/v1/auth/challenges')
        .set('Idempotency-Key', 'k')
        .set('Content-Type', 'application/json')
        .send(JSON.stringify({ email: 'x'.repeat(20_000) }));
      expect(big.status).toBe(413);
      const broken = await t
        .http()
        .post('/v1/auth/challenges')
        .set('Idempotency-Key', 'k')
        .set('Content-Type', 'application/json')
        .send('{not json');
      expect(broken.status).toBe(400);
    } finally {
      await t.close();
    }
  });
});
