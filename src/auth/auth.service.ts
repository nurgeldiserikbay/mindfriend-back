import { Inject, Injectable, Logger } from '@nestjs/common';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { AuthPolicy, Config } from '../config';
import { signAccess } from '../crypto/access-token';
import { Keys, otpCode, randomToken } from '../crypto/keys';
import { Database } from '../db/database';
import { Errors } from '../common/errors';
import { normalizeEmail, parse, uuid } from '../common/validation';
import { RateLimiter } from '../common/rate-limit';
import { OTP_MAILER, OtpMailer } from './mailer';
import { CONFIG, DATABASE, KEYS } from '../tokens';

export const ChallengeRequest = z.strictObject({
  email: z.string().max(254),
  deviceId: uuid,
});
export const VerifyRequest = z.strictObject({
  challengeId: uuid,
  code: z.string().regex(/^[0-9]{6}$/),
  deviceId: uuid,
  termsVersion: z.string().min(1).max(64),
  adultConfirmed: z.literal(true),
});
export const EnrollRequest = z.strictObject({
  enrollmentCredential: z.string().min(32).max(128),
  deviceId: uuid,
  termsVersion: z.string().min(1).max(64),
  accepted: z.literal(true),
});
export const StepUpVerifyRequest = z.strictObject({
  challengeId: uuid,
  code: z.string().regex(/^[0-9]{6}$/),
});
export const RefreshRequest = z.strictObject({
  refreshToken: z.string().min(32).max(128),
  deviceId: uuid,
});

export interface TokenView {
  accessToken: string;
  refreshToken: string;
  expiresIn: number;
  sessionId: string;
  idleExpiresAt: string;
  absoluteExpiresAt: string;
  accountId: string;
}

export type VerifyResult =
  | { status: 200; data: TokenView }
  | {
      status: 202;
      data: {
        enrollmentCredential: string;
        expiresAt: string;
        termsVersion: string;
      };
    };

export interface SessionContext {
  ownerId: string;
  sessionId: string;
  deviceId: string;
}

type Route = 'challenge' | 'verify' | 'enroll';

const iso = (d: Date | string) => new Date(d).toISOString();

@Injectable()
export class AuthService {
  private readonly log = new Logger('auth');
  private readonly challengeLimiter: RateLimiter;
  private readonly verifyLimiter: RateLimiter;

  constructor(
    @Inject(DATABASE) private readonly db: Database,
    @Inject(KEYS) private readonly keys: Keys,
    @Inject(CONFIG) private readonly config: Config,
    @Inject(OTP_MAILER) private readonly mailer: OtpMailer,
  ) {
    // Per instance only; a shared limiter arrives with deployment.
    this.challengeLimiter = new RateLimiter(
      config.AUTH_IP_CHALLENGES_PER_10MIN,
      10 * 60_000,
    );
    this.verifyLimiter = new RateLimiter(
      config.AUTH_IP_VERIFIES_PER_10MIN,
      10 * 60_000,
    );
  }

  private limit(limiter: RateLimiter, network: string) {
    const wait = limiter.take(
      this.keys.digest('network', network).toString('hex'),
    );
    if (wait > 0) throw Errors.throttled(wait);
  }

  private async replay(
    route: Route,
    key: string,
    deviceId: string,
    request: Buffer,
  ) {
    const keyDigest = this.keys.digest('operation', route, key, deviceId);
    const r = await this.db.auth.query<{
      status: string;
      result_ciphertext: Buffer | null;
    }>('SELECT * FROM public.auth_replay_get($1, $2, $3)', [
      route,
      keyDigest,
      request,
    ]);
    const row = r.rows[0]!;
    if (row.status === 'mismatch') throw Errors.idempotencyMismatch();
    // A replay of a revoked or rotated session never regains access (AUTH-27).
    if (row.status === 'stale') throw Errors.invalidOrExpired();
    return {
      keyDigest,
      hit:
        row.status === 'hit'
          ? JSON.parse(
              this.keys
                .open(row.result_ciphertext!, `replay:${route}`)
                .toString(),
            )
          : undefined,
    };
  }

  private async remember(
    route: Route,
    keyDigest: Buffer,
    request: Buffer,
    result: unknown,
    ttl: string,
    session?: { ownerId: string; sessionId: string; refreshToken: string },
  ) {
    await this.db.auth.query(
      'SELECT public.auth_replay_put($1, $2, $3, $4, $5, $6, $7, $8::interval)',
      [
        route,
        keyDigest,
        request,
        this.keys.seal(Buffer.from(JSON.stringify(result)), `replay:${route}`),
        session?.ownerId ?? null,
        session?.sessionId ?? null,
        session ? this.keys.digest('refresh', session.refreshToken) : null,
        ttl,
      ],
    );
  }

  private access(ownerId: string, sessionId: string, deviceId: string): string {
    const now = Math.floor(Date.now() / 1000);
    return signAccess(this.keys.accessKey, {
      sub: ownerId,
      sid: sessionId,
      did: deviceId,
      iat: now,
      exp: now + AuthPolicy.accessTtlSeconds,
    });
  }

  private tokenView(
    ownerId: string,
    sessionId: string,
    deviceId: string,
    refreshToken: string,
    idle: Date,
    absolute: Date,
  ): TokenView {
    return {
      accessToken: this.access(ownerId, sessionId, deviceId),
      refreshToken,
      expiresIn: AuthPolicy.accessTtlSeconds,
      sessionId,
      idleExpiresAt: iso(idle),
      absoluteExpiresAt: iso(absolute),
      accountId: ownerId,
    };
  }

  /** Generic 200 whether or not an account exists (AUTH-01). */
  async challenge(body: unknown, key: string, network: string) {
    const req = parse(ChallengeRequest, body);
    const email = normalizeEmail(req.email);
    if (!email)
      throw Errors.invalid([{ path: 'email', code: 'invalid_format' }]);
    this.limit(this.challengeLimiter, network);
    const request = this.keys.digest(
      'request',
      'challenge',
      email,
      req.deviceId,
    );
    const { keyDigest, hit } = await this.replay(
      'challenge',
      key,
      req.deviceId,
      request,
    );
    if (hit) return hit as { challengeId: string; expiresAt: string };

    const challengeId = randomUUID();
    const code = otpCode();
    const r = await this.db.auth.query<{
      status: string;
      expires_at: Date | null;
      retry_after: number;
    }>(
      'SELECT * FROM public.auth_create_challenge($1, $2, $3, $4, $5, $6::interval, $7::interval, $8)',
      [
        challengeId,
        this.keys.digest('email', email),
        this.keys.seal(Buffer.from(email), 'email'),
        req.deviceId,
        this.keys.digest('otp', challengeId, code),
        AuthPolicy.otpTtl,
        AuthPolicy.resendCooldown,
        AuthPolicy.deviceChallengesPerHour,
      ],
    );
    const row = r.rows[0]!;
    if (row.status === 'throttled') throw Errors.throttled(row.retry_after);
    try {
      await this.mailer.sendCode(email, code);
    } catch {
      // Same response either way; the failure is counted, not described.
      this.log.warn('otp_delivery_failed');
    }
    const result = { challengeId, expiresAt: iso(row.expires_at!) };
    await this.remember(
      'challenge',
      keyDigest,
      request,
      result,
      AuthPolicy.challengeReplayTtl,
    );
    return result;
  }

  async verify(
    body: unknown,
    key: string,
    network: string,
  ): Promise<VerifyResult> {
    const req = parse(VerifyRequest, body);
    this.limit(this.verifyLimiter, network);
    const request = this.keys.digest(
      'request',
      'verify',
      req.challengeId,
      req.code,
      req.deviceId,
      req.termsVersion,
    );
    const { keyDigest, hit } = await this.replay(
      'verify',
      key,
      req.deviceId,
      request,
    );
    if (hit) return hit as VerifyResult;

    const sessionId = randomUUID();
    const refreshToken = randomToken();
    const credential = randomToken();
    const r = await this.db.auth.query<{
      status: string;
      account_id: string | null;
      idle_expires_at: Date | null;
      absolute_expires_at: Date | null;
      pending_expires_at: Date | null;
    }>(
      `SELECT * FROM public.auth_verify_challenge($1, $2, $3, $4, $5, $6, $7::interval,
        $8::interval, $9, $10, $11::interval, $12)`,
      [
        req.challengeId,
        this.keys.digest('otp', req.challengeId, req.code),
        req.deviceId,
        AuthPolicy.otpMaxAttempts,
        sessionId,
        this.keys.digest('refresh', refreshToken),
        AuthPolicy.refreshIdle,
        AuthPolicy.refreshAbsolute,
        randomUUID(),
        this.keys.digest('credential', credential),
        AuthPolicy.pendingTtl,
        this.config.MF_TERMS_VERSION,
      ],
    );
    const row = r.rows[0]!;
    if (row.status === 'session') {
      const result: VerifyResult = {
        status: 200,
        data: this.tokenView(
          row.account_id!,
          sessionId,
          req.deviceId,
          refreshToken,
          row.idle_expires_at!,
          row.absolute_expires_at!,
        ),
      };
      await this.remember(
        'verify',
        keyDigest,
        request,
        result,
        AuthPolicy.retryWindow,
        {
          ownerId: row.account_id!,
          sessionId,
          refreshToken,
        },
      );
      return result;
    }
    if (row.status === 'pending') {
      // Verification is not acceptance of cloud terms (AUTH-26).
      const result: VerifyResult = {
        status: 202,
        data: {
          enrollmentCredential: credential,
          expiresAt: iso(row.pending_expires_at!),
          termsVersion: this.config.MF_TERMS_VERSION,
        },
      };
      await this.remember(
        'verify',
        keyDigest,
        request,
        result,
        AuthPolicy.retryWindow,
      );
      return result;
    }
    throw Errors.invalidOrExpired();
  }

  async enroll(body: unknown, key: string): Promise<TokenView> {
    const req = parse(EnrollRequest, body);
    const request = this.keys.digest(
      'request',
      'enroll',
      req.enrollmentCredential,
      req.deviceId,
      req.termsVersion,
    );
    const { keyDigest, hit } = await this.replay(
      'enroll',
      key,
      req.deviceId,
      request,
    );
    if (hit) return hit as TokenView;

    const accountId = randomUUID();
    const sessionId = randomUUID();
    const refreshToken = randomToken();
    const r = await this.db.auth.query<{
      status: string;
      account_id: string | null;
      idle_expires_at: Date | null;
      absolute_expires_at: Date | null;
    }>(
      'SELECT * FROM public.auth_enroll($1, $2, $3, $4, $5, $6, $7, $8::interval, $9::interval)',
      [
        this.keys.digest('credential', req.enrollmentCredential),
        req.deviceId,
        this.config.MF_TERMS_VERSION,
        req.termsVersion,
        accountId,
        sessionId,
        this.keys.digest('refresh', refreshToken),
        AuthPolicy.refreshIdle,
        AuthPolicy.refreshAbsolute,
      ],
    );
    const row = r.rows[0]!;
    if (row.status === 'stale_terms') throw Errors.staleTerms();
    if (row.status !== 'session') throw Errors.invalidOrExpired();
    const result = this.tokenView(
      accountId,
      sessionId,
      req.deviceId,
      refreshToken,
      row.idle_expires_at!,
      row.absolute_expires_at!,
    );
    await this.remember(
      'enroll',
      keyDigest,
      request,
      result,
      AuthPolicy.retryWindow,
      {
        ownerId: accountId,
        sessionId,
        refreshToken,
      },
    );
    return result;
  }

  async refresh(body: unknown, key: string): Promise<TokenView> {
    const req = parse(RefreshRequest, body);
    const next = randomToken();
    const r = await this.db.auth.query<{
      status: string;
      owner_id: string | null;
      session_id: string | null;
      idle_expires_at: Date | null;
      absolute_expires_at: Date | null;
      replay_ciphertext: Buffer | null;
    }>(
      'SELECT * FROM public.auth_rotate($1, $2, $3, $4, $5, $6, $7::interval, $8::interval)',
      [
        this.keys.digest('refresh', req.refreshToken),
        req.deviceId,
        this.keys.digest('refresh', next),
        this.keys.digest('operation', 'refresh', key),
        this.keys.digest('request', 'refresh', req.refreshToken, req.deviceId),
        this.keys.seal(Buffer.from(next), 'refresh-retry'),
        AuthPolicy.refreshIdle,
        AuthPolicy.retryWindow,
      ],
    );
    const row = r.rows[0]!;
    if (row.status === 'rotated' || row.status === 'replay') {
      const token =
        row.status === 'rotated'
          ? next
          : this.keys.open(row.replay_ciphertext!, 'refresh-retry').toString();
      return this.tokenView(
        row.owner_id!,
        row.session_id!,
        req.deviceId,
        token,
        row.idle_expires_at!,
        row.absolute_expires_at!,
      );
    }
    throw Errors.invalidOrExpired();
  }

  /**
   * C65: e-mail code to the session's own account; with it the same session
   * regains recent authentication for export, deletion and session revoke.
   */
  async stepUpChallenge(s: SessionContext, key: string, network: string) {
    this.limit(this.challengeLimiter, network);
    const request = this.keys.digest(
      'request',
      'step-up-challenge',
      s.sessionId,
      s.deviceId,
    );
    const { keyDigest, hit } = await this.replay(
      'challenge',
      key,
      s.deviceId,
      request,
    );
    if (hit) return hit as { challengeId: string; expiresAt: string };
    const challengeId = randomUUID();
    const code = otpCode();
    const r = await this.db.auth.query<{
      status: string;
      email_ciphertext: Buffer | null;
      expires_at: Date | null;
      retry_after: number;
    }>(
      'SELECT * FROM public.auth_step_up_challenge($1, $2, $3, $4, $5::interval, $6::interval, $7)',
      [
        s.sessionId,
        s.deviceId,
        challengeId,
        this.keys.digest('otp', challengeId, code),
        AuthPolicy.otpTtl,
        AuthPolicy.resendCooldown,
        AuthPolicy.deviceChallengesPerHour,
      ],
    );
    const row = r.rows[0]!;
    if (row.status === 'throttled') throw Errors.throttled(row.retry_after);
    if (row.status !== 'ok') throw Errors.unauthenticated();
    try {
      await this.mailer.sendCode(
        this.keys.open(row.email_ciphertext!, 'email').toString(),
        code,
      );
    } catch {
      this.log.warn('otp_delivery_failed');
    }
    const result = { challengeId, expiresAt: iso(row.expires_at!) };
    await this.remember(
      'challenge',
      keyDigest,
      request,
      result,
      AuthPolicy.challengeReplayTtl,
    );
    return result;
  }

  async stepUpVerify(
    s: SessionContext,
    body: unknown,
    key: string,
    network: string,
  ) {
    const req = parse(StepUpVerifyRequest, body);
    this.limit(this.verifyLimiter, network);
    const request = this.keys.digest(
      'request',
      'step-up-verify',
      s.sessionId,
      s.deviceId,
      req.challengeId,
      req.code,
    );
    const { keyDigest, hit } = await this.replay(
      'verify',
      key,
      s.deviceId,
      request,
    );
    if (hit) return hit as { recentAuthAt: string };
    const r = await this.db.auth.query<{
      status: string;
      recent_auth_at: Date | null;
    }>('SELECT * FROM public.auth_step_up_verify($1, $2, $3, $4, $5)', [
      s.sessionId,
      s.deviceId,
      req.challengeId,
      this.keys.digest('otp', req.challengeId, req.code),
      AuthPolicy.otpMaxAttempts,
    ]);
    const row = r.rows[0]!;
    if (row.status === 'unauthenticated') throw Errors.unauthenticated();
    // Not 401: the session itself stays valid, only the code failed.
    if (row.status !== 'ok')
      throw Errors.conflict('invalid_code', 'Invalid or expired code');
    const result = { recentAuthAt: iso(row.recent_auth_at!) };
    await this.remember(
      'verify',
      keyDigest,
      request,
      result,
      AuthPolicy.retryWindow,
    );
    return result;
  }

  async check(sessionId: string, deviceId: string): Promise<string | null> {
    const r = await this.db.auth.query<{ owner_id: string }>(
      'SELECT owner_id FROM public.auth_session_check($1, $2)',
      [sessionId, deviceId],
    );
    return r.rows[0]?.owner_id ?? null;
  }

  async logout(s: SessionContext): Promise<void> {
    const r = await this.db.auth.query<{ ok: boolean }>(
      'SELECT public.auth_logout($1, $2) AS ok',
      [s.sessionId, s.deviceId],
    );
    if (!r.rows[0]?.ok) throw Errors.unauthenticated();
  }

  async sessions(s: SessionContext) {
    const r = await this.db.auth.query<{
      id: string;
      device_id: string;
      expires_at: Date;
      current: boolean;
    }>('SELECT * FROM public.auth_list_sessions($1, $2)', [
      s.sessionId,
      s.deviceId,
    ]);
    return r.rows.map((x) => ({
      id: x.id,
      deviceId: x.device_id,
      expiresAt: iso(x.expires_at),
      current: x.current,
    }));
  }

  async revoke(s: SessionContext, target: string): Promise<void> {
    const r = await this.db.auth.query<{ status: string }>(
      'SELECT public.auth_revoke_session($1, $2, $3, $4::interval) AS status',
      [s.sessionId, s.deviceId, target, AuthPolicy.recentAuth],
    );
    const status = r.rows[0]?.status;
    if (status === 'ok') return;
    if (status === 'recent_auth_required') throw Errors.recentAuthRequired();
    if (status === 'not_found') throw Errors.notFound();
    throw Errors.unauthenticated();
  }
}
