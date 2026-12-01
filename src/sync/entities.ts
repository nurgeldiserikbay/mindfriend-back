import type { PoolClient } from 'pg';

export interface RemoteChange {
  entityId: string;
  kind: string;
  revision: number;
  tombstone: boolean;
  payload: Record<string, unknown> | null;
}

export interface FeedRow {
  entity_type: string;
  entity_id: string;
  revision: number;
  tombstone: boolean;
}

/** Current wire payload of one owner entity (SyncRemoteChange variants). */
export async function currentEntity(
  c: PoolClient,
  ownerId: string,
  kind: string,
  id: string,
): Promise<{ revision: number; payload: Record<string, unknown> } | null> {
  const one = async (sql: string) =>
    (await c.query(sql, [ownerId, id])).rows[0];
  switch (kind) {
    case 'observation': {
      const r = await one(
        'SELECT * FROM public.observation WHERE owner_id = $1 AND id = $2',
      );
      return r
        ? { revision: r.revision, payload: observationPayload(r) }
        : null;
    }
    case 'checkIn': {
      const r = await one(
        'SELECT * FROM public.check_in WHERE owner_id = $1 AND id = $2',
      );
      return r
        ? {
            revision: r.revision,
            payload: {
              date: r.local_date,
              measure: r.measure,
              value: r.value,
              timezone: r.timezone,
            },
          }
        : null;
    }
    case 'goal': {
      const r = await one(
        'SELECT * FROM public.goal WHERE owner_id = $1 AND id = $2',
      );
      return r
        ? {
            revision: r.revision,
            payload: { metric: r.metric, target: r.target },
          }
        : null;
    }
    case 'journalEntry': {
      const r = await one(
        'SELECT * FROM public.journal_entry WHERE owner_id = $1 AND id = $2',
      );
      return r
        ? {
            revision: r.revision,
            payload: {
              ciphertext: (r.ciphertext as Buffer).toString('base64'),
              keyVersion: r.key_version,
            },
          }
        : null;
    }
    case 'consent': {
      const r = await one(
        'SELECT * FROM public.consent WHERE owner_id = $1 AND id = $2',
      );
      return r
        ? {
            revision: r.revision,
            payload: {
              purpose: r.purpose,
              version: r.policy_version,
              decision: r.granted ? 'grant' : 'revoke',
            },
          }
        : null;
    }
    case 'enrollment': {
      const r = await one(
        'SELECT * FROM public.enrollment WHERE owner_id = $1 AND id = $2',
      );
      return r
        ? {
            revision: r.revision,
            payload: {
              id: r.id,
              programId: r.program_id,
              version: r.version,
              state: r.state,
              safetyHold: r.safety_hold,
              revision: r.revision,
              holdEpoch: r.hold_epoch,
            },
          }
        : null;
    }
    case 'task': {
      const r = await one(
        'SELECT * FROM public.task_occurrence WHERE owner_id = $1 AND id = $2',
      );
      return r
        ? {
            revision: r.revision,
            payload: {
              id: r.id,
              cardId: r.card_id,
              localDate: r.local_date,
              status: r.effective_status,
              revision: r.revision,
            },
          }
        : null;
    }
    default:
      return null;
  }
}

function observationPayload(r: Record<string, unknown>) {
  return {
    metric: r.metric,
    date: r.local_date,
    source: r.source,
    coverageState: r.coverage,
    value: r.value,
    scopeHash: r.scope_hash,
    timezone: r.timezone,
  };
}

/** Feed rows → remote changes; latest row per entity wins inside a page. */
export async function materialize(
  c: PoolClient,
  ownerId: string,
  rows: FeedRow[],
  diary: boolean,
): Promise<RemoteChange[]> {
  const latest = new Map<string, FeedRow>();
  for (const r of rows) {
    if (r.entity_type === 'journalEntry' && !diary) continue;
    const k = `${r.entity_type}:${r.entity_id}`;
    latest.delete(k);
    latest.set(k, r);
  }
  const out: RemoteChange[] = [];
  for (const r of latest.values()) {
    if (r.tombstone) {
      out.push({
        entityId: r.entity_id,
        kind: r.entity_type,
        revision: r.revision,
        tombstone: true,
        payload: null,
      });
      continue;
    }
    const cur = await currentEntity(c, ownerId, r.entity_type, r.entity_id);
    if (!cur) continue;
    out.push({
      entityId: r.entity_id,
      kind: r.entity_type,
      revision: cur.revision,
      tombstone: false,
      payload: cur.payload,
    });
  }
  return out;
}
