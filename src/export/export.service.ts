import { Inject, Injectable } from '@nestjs/common';
import { createHash, randomUUID } from 'node:crypto';
import { z } from 'zod';
import type { SessionContext } from '../auth/auth.service';
import { Errors } from '../common/errors';
import { parse } from '../common/validation';
import { AuthPolicy, LifecyclePolicy } from '../config';
import { Keys, randomToken } from '../crypto/keys';
import { Database } from '../db/database';
import type { ArtifactStore } from '../storage/artifact-store';
import { ARTIFACT_STORE, DATABASE, KEYS } from '../tokens';
import { artifactAad } from '../worker/export-worker';

export const RedeemRequest = z.strictObject({
  downloadToken: z.string().min(32).max(128),
});
export const EmptyRequest = z.strictObject({});

export interface JobView {
  id: string;
  status: string;
}

/**
 * Export API (doc 51 Export issuance and redemption transaction). All
 * state changes go through scoped functions on the auth pool.
 */
@Injectable()
export class ExportService {
  constructor(
    @Inject(DATABASE) private readonly db: Database,
    @Inject(KEYS) private readonly keys: Keys,
    @Inject(ARTIFACT_STORE) private readonly store: ArtifactStore,
  ) {}

  async request(
    s: SessionContext,
    key: string,
    body: unknown,
  ): Promise<JobView> {
    parse(EmptyRequest, body ?? {});
    const r = await this.db.auth.query<{
      status: string;
      job_id: string;
      job_status: string;
    }>(
      'SELECT * FROM public.export_request($1, $2, $3, $4, $5::interval, $6::interval)',
      [
        s.sessionId,
        s.deviceId,
        randomUUID(),
        this.keys.digest('operation', 'export', s.ownerId, key),
        AuthPolicy.recentAuth,
        LifecyclePolicy.exportTtl,
      ],
    );
    const row = r.rows[0]!;
    this.check(row.status);
    return { id: row.job_id, status: row.job_status };
  }

  async status(s: SessionContext, id: string): Promise<JobView> {
    const r = await this.db.auth.query<{ status: string; job_status: string }>(
      'SELECT * FROM public.export_status($1, $2, $3)',
      [s.sessionId, s.deviceId, id],
    );
    this.check(r.rows[0]!.status);
    return { id, status: r.rows[0]!.job_status };
  }

  async issue(
    s: SessionContext,
    id: string,
    key: string,
  ): Promise<{ downloadToken: string; expiresAt: string }> {
    const token = randomToken(32);
    const keyDigest = this.keys.digest('operation', 'download', s.ownerId, key);
    const requestDigest = this.keys.digest(
      'request',
      'download',
      id,
      s.deviceId,
    );
    const aad = `export-download:${s.ownerId}:${id}`;
    const r = await this.db.auth.query<{
      status: string;
      expires_at: Date | null;
      result_ciphertext: Buffer | null;
    }>(
      'SELECT * FROM public.export_issue_token($1, $2, $3, $4, $5, $6, $7, $8::interval, $9::interval)',
      [
        s.sessionId,
        s.deviceId,
        id,
        keyDigest,
        requestDigest,
        this.keys.digest('credential', 'download', token),
        this.keys.seal(Buffer.from(token), aad),
        LifecyclePolicy.downloadTokenTtl,
        AuthPolicy.recentAuth,
      ],
    );
    const row = r.rows[0]!;
    switch (row.status) {
      case 'ok':
        return {
          downloadToken: token,
          expiresAt: row.expires_at!.toISOString(),
        };
      case 'replay':
        return {
          downloadToken: this.keys
            .open(row.result_ciphertext!, aad)
            .toString('utf8'),
          expiresAt: row.expires_at!.toISOString(),
        };
      case 'not_ready':
        throw Errors.conflict('export_not_ready', 'Export is not ready');
      case 'key_mismatch':
        throw Errors.idempotencyMismatch();
      case 'token_used':
        throw Errors.conflict(
          'download_token_used',
          'This request was already used; request a new download',
        );
      default:
        this.check(row.status);
        throw Errors.unauthenticated();
    }
  }

  /**
   * Consumes the token (committed before any byte is sent) and returns the
   * decrypted archive plus a live authorization recheck for streaming.
   */
  async redeem(
    s: SessionContext,
    id: string,
    body: unknown,
  ): Promise<{ archive: Buffer; stillAuthorized: () => Promise<boolean> }> {
    const { downloadToken } = parse(RedeemRequest, body);
    const r = await this.db.auth.query<{
      status: string;
      object_key: string;
      artifact_digest: Buffer;
    }>('SELECT * FROM public.export_redeem($1, $2, $3, $4, $5::interval)', [
      s.sessionId,
      s.deviceId,
      id,
      this.keys.digest('credential', 'download', downloadToken),
      AuthPolicy.recentAuth,
    ]);
    const row = r.rows[0]!;
    if (row.status === 'invalid') {
      // Unknown, used or expired token: never reveal which (PF-35).
      throw Errors.conflict(
        'download_token_invalid',
        'Download link is invalid or used; request a new one',
      );
    }
    this.check(row.status);
    const sealed = await this.store.get(row.object_key);
    if (
      !sealed ||
      !createHash('sha256').update(sealed).digest().equals(row.artifact_digest)
    ) {
      throw Errors.unavailable();
    }
    const archive = this.keys.open(sealed, artifactAad(row.object_key));
    return {
      archive,
      stillAuthorized: async () => {
        const c = await this.db.auth.query<{ ok: boolean }>(
          'SELECT public.export_stream_check($1, $2, $3) AS ok',
          [s.sessionId, s.deviceId, id],
        );
        return c.rows[0]?.ok === true;
      },
    };
  }

  private check(status: string): void {
    switch (status) {
      case 'ok':
      case 'replay':
        return;
      case 'recent_auth_required':
        throw Errors.recentAuthRequired();
      case 'not_found':
        throw Errors.notFound();
      default:
        throw Errors.unauthenticated();
    }
  }
}
