import type { PoolClient } from 'pg';
import { Keys } from '../crypto/keys';

/**
 * Every feed-producing transaction takes the owner feed lock before any
 * cursor is allocated, so cursor order equals commit order per owner
 * (doc 46 Commit ordering, SYNC-29).
 */
export async function lockFeed(c: PoolClient, ownerId: string): Promise<void> {
  const r = await c.query(
    'SELECT 1 FROM public.sync_owner_state WHERE owner_id = $1 FOR UPDATE',
    [ownerId],
  );
  if (r.rowCount !== 1) throw new Error('feed state missing');
}

export async function appendChange(
  c: PoolClient,
  ownerId: string,
  entityType: string,
  entityId: string,
  revision: number,
  tombstone = false,
): Promise<number> {
  const r = await c.query<{ cursor: number }>(
    `INSERT INTO public.sync_change(owner_id, entity_type, entity_id, revision, tombstone)
     VALUES ($1, $2, $3, $4, $5) RETURNING cursor`,
    [ownerId, entityType, entityId, revision, tombstone],
  );
  return r.rows[0]!.cursor;
}

export interface ConsentState {
  sync: boolean;
  diarySync: boolean;
  syncRevision: number;
  diaryRevision: number;
}

/** Latest decision per purpose; absent means denied (doc 27 AUTH-23). */
export async function consentState(
  c: PoolClient,
  ownerId: string,
): Promise<ConsentState> {
  const r = await c.query<{
    purpose: string;
    granted: boolean;
    revision: number;
  }>(
    `SELECT DISTINCT ON (purpose) purpose, granted, revision FROM public.consent
     WHERE owner_id = $1 AND purpose IN ('sync', 'diary_sync')
     ORDER BY purpose, revision DESC`,
    [ownerId],
  );
  const by = new Map(r.rows.map((x) => [x.purpose, x]));
  const sync = by.get('sync');
  return {
    sync: sync?.granted ?? false,
    // Journal needs both purposes (doc 46 Outbox routing).
    diarySync:
      (sync?.granted ?? false) && (by.get('diary_sync')?.granted ?? false),
    syncRevision: sync?.revision ?? 0,
    diaryRevision: by.get('diary_sync')?.revision ?? 0,
  };
}

/** Owner high watermark: never the global sequence (doc 46). */
export async function feedBounds(
  c: PoolClient,
  ownerId: string,
): Promise<{ floor: number; high: number }> {
  const r = await c.query<{ floor: number; high: number }>(
    `SELECT s.retention_floor AS floor,
       greatest(s.retention_floor, coalesce((SELECT max(cursor) FROM public.sync_change
         WHERE owner_id = $1), 0)) AS high
     FROM public.sync_owner_state s WHERE s.owner_id = $1`,
    [ownerId],
  );
  return r.rows[0]!;
}

/** Opaque cursor bound to owner and protocol version (SYNC-42). */
export class CursorCodec {
  constructor(private readonly keys: Keys) {}

  encode(ownerId: string, cursor: number): string {
    const sig = this.keys
      .digest('cursor', 'v1', ownerId, String(cursor))
      .subarray(0, 16);
    return `v1.${cursor}.${sig.toString('base64url')}`;
  }

  /** null for malformed or foreign tokens. */
  decode(ownerId: string, token: string): number | null {
    const m = /^v1\.(\d{1,15})\.([A-Za-z0-9_-]{22})$/.exec(token);
    if (!m) return null;
    const cursor = Number(m[1]);
    return this.encode(ownerId, cursor) === token ? cursor : null;
  }
}
