import { z } from 'zod';

const key = z
  .string()
  .regex(/^[A-Za-z0-9+/=_-]{43,}$/, 'expected >= 32 random bytes, base64');

const schema = z.object({
  NODE_ENV: z
    .enum(['development', 'test', 'production'])
    .default('development'),
  PORT: z.coerce.number().int().positive().default(3000),
  DATABASE_URL_USER: z.string().min(1),
  DATABASE_URL_AUTH: z.string().min(1),
  /** HMAC key for identity, code, token and idempotency digests. */
  MF_DIGEST_KEY: key,
  /** AES-256-GCM key for e-mail and exact-retry ciphertexts. */
  MF_DATA_KEY: key,
  /** HS256 key for 10-minute access tokens. */
  MF_ACCESS_KEY: key,
  MF_TERMS_VERSION: z.string().min(1),
  /** No e-mail provider is chosen yet (owner decision); dev/test use a file outbox. */
  MAIL_TRANSPORT: z.enum(['outbox']).optional(),
  MAIL_OUTBOX_DIR: z.string().default('outbox'),
  /** Per-instance network limits (proposed; need security review). */
  AUTH_IP_CHALLENGES_PER_10MIN: z.coerce.number().int().positive().default(20),
  AUTH_IP_VERIFIES_PER_10MIN: z.coerce.number().int().positive().default(60),
  DB_PROBE_TIMEOUT_MS: z.coerce.number().int().positive().default(1000),
  /** No object storage provider/region is chosen yet (owner decision); dev/test use a directory. */
  ARTIFACT_STORE: z.enum(['filesystem']).default('filesystem'),
  ARTIFACT_DIR: z.string().default('artifacts'),
  /** Independent deletion ledger (doc 53). Production: a separate Postgres
   * database (C68, owner decision 2026-12-03); filesystem is dev/test only. */
  LEDGER_STORE: z.enum(['filesystem', 'postgres']).default('filesystem'),
  LEDGER_PATH: z.string().default('ledger/deletions.jsonl'),
  /** Writer login of the ledger database (SELECT and INSERT only). */
  LEDGER_DATABASE_URL: z.string().optional(),
});

export type Config = z.infer<typeof schema>;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const config = schema.parse(env);
  if (config.NODE_ENV === 'production' && config.MAIL_TRANSPORT === 'outbox') {
    throw new Error('outbox mail transport is not allowed in production');
  }
  if (
    config.NODE_ENV === 'production' &&
    config.ARTIFACT_STORE === 'filesystem'
  ) {
    throw new Error(
      'filesystem artifact store is not allowed in production; the object storage provider is an owner decision',
    );
  }
  if (
    config.NODE_ENV === 'production' &&
    config.LEDGER_STORE === 'filesystem'
  ) {
    throw new Error(
      'filesystem deletion ledger is not allowed in production; use LEDGER_STORE=postgres with a separate database',
    );
  }
  if (config.LEDGER_STORE === 'postgres') {
    if (!config.LEDGER_DATABASE_URL) {
      throw new Error(
        'LEDGER_DATABASE_URL is required for the postgres ledger',
      );
    }
    const ledger = new URL(config.LEDGER_DATABASE_URL);
    for (const main of [config.DATABASE_URL_USER, config.DATABASE_URL_AUTH]) {
      const m = new URL(main);
      if (m.host === ledger.host && m.pathname === ledger.pathname) {
        throw new Error('the deletion ledger must use a separate database');
      }
    }
  }
  if (!config.MAIL_TRANSPORT) {
    throw new Error(
      'MAIL_TRANSPORT is not configured; the e-mail provider is an owner decision',
    );
  }
  return config;
}

/** Proposed defaults from doc 27; tuning needs security review. */
export const AuthPolicy = {
  otpTtl: '10 minutes',
  otpTtlMs: 10 * 60_000,
  otpMaxAttempts: 5,
  resendCooldown: '60 seconds',
  deviceChallengesPerHour: 10,
  pendingTtl: '10 minutes',
  accessTtlSeconds: 600,
  refreshIdle: '30 days',
  refreshAbsolute: '90 days',
  recentAuth: '10 minutes',
  retryWindow: '30 seconds',
  challengeReplayTtl: '10 minutes',
} as const;

/** Proposed defaults from docs 50 and 51; need owner/legal/security approval. */
export const LifecyclePolicy = {
  exportTtl: '24 hours',
  downloadTokenTtl: '5 minutes',
  /** Ledger outlives the 30-day encrypted backups it must be replayed into. */
  ledgerRetain: '60 days',
  ledgerRetainMs: 60 * 24 * 3600 * 1000,
  leaseFor: '60 seconds',
  exportPageSize: 500,
  /** Uncompressed archive bound; larger exports fail with too_large. */
  exportMaxBytes: 50 * 1024 * 1024,
  purgeBatch: 500,
  /** Grace after expiry before staging/tokens/challenges are removed. */
  purgeGrace: '24 hours',
  /** Change feed and idempotency receipts. */
  feedRetention: '90 days',
  /** Verified cleanup receipts. */
  receiptRetention: '30 days',
} as const;
