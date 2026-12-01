import {
  Controller,
  Delete,
  Headers,
  HttpCode,
  Inject,
  Req,
} from '@nestjs/common';
import type { Request } from 'express';
import { randomUUID } from 'node:crypto';
import { Errors } from '../common/errors';
import { idempotencyKey } from '../common/validation';
import { AuthPolicy, LifecyclePolicy } from '../config';
import { verifyAccess } from '../crypto/access-token';
import { Keys } from '../crypto/keys';
import { Database } from '../db/database';
import { DeletionLedger } from '../recovery/ledger';
import { DATABASE, DELETION_LEDGER, KEYS } from '../tokens';

/**
 * DELETE /v1/me (doc 50, 51). One transaction marks the account deleting,
 * writes the ledger and durable job, revokes every session and cancels
 * exports. The usual session guard is not used: an exact retry from the
 * requesting session, which this request itself revoked, must still read
 * its job (RET-13); the database function decides.
 */
@Controller('v1/me')
export class AccountController {
  constructor(
    @Inject(DATABASE) private readonly db: Database,
    @Inject(KEYS) private readonly keys: Keys,
    @Inject(DELETION_LEDGER) private readonly ledger: DeletionLedger,
  ) {}

  @Delete()
  @HttpCode(200)
  async delete(@Req() req: Request, @Headers('idempotency-key') key: string) {
    const header = req.headers.authorization;
    if (!header?.startsWith('Bearer ')) throw Errors.unauthenticated();
    const claims = verifyAccess(
      this.keys.accessKey,
      header.slice(7),
      Math.floor(Date.now() / 1000),
    );
    if (!claims) throw Errors.unauthenticated();
    const k = idempotencyKey(key);
    const r = await this.db.auth.query<{
      status: string;
      job_id: string;
      job_status: string;
    }>(
      'SELECT * FROM public.account_request_deletion($1, $2, $3, $4, $5::interval, $6::interval)',
      [
        claims.sid,
        claims.did,
        randomUUID(),
        this.keys.digest('operation', 'delete-account', claims.sub, k),
        AuthPolicy.recentAuth,
        LifecyclePolicy.ledgerRetain,
      ],
    );
    const row = r.rows[0]!;
    if (row.status === 'recent_auth_required')
      throw Errors.recentAuthRequired();
    if (row.status !== 'ok' && row.status !== 'replay')
      throw Errors.unauthenticated();
    // Never acknowledge before the independent ledger has it (doc 53). A
    // failure here is retryable: the same key replays and appends again.
    try {
      const now = new Date();
      const entry = await this.ledger.append({
        ownerId: claims.sub,
        requestedAt: now.toISOString(),
        retainUntil: new Date(
          now.getTime() + LifecyclePolicy.ledgerRetainMs,
        ).toISOString(),
      });
      await this.db.auth.query('SELECT public.recovery_mark_ledger($1)', [
        entry.seq,
      ]);
    } catch {
      throw Errors.unavailable();
    }
    return { data: { id: row.job_id, status: row.job_status } };
  }
}
