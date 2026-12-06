import type { Pool } from 'pg';
import { DeletionLedger, lastSeq } from './ledger';

export interface RestoreReport {
  generation: number;
  backupSeq: number;
  cutoffSeq: number;
  replayed: number;
}

/**
 * Restore gate (doc 53): run against an isolated restored database before
 * any traffic. Verifies the independent ledger, invalidates restored
 * credentials, leases and exports, starts a new generation and replays
 * every deletion after the backup's ledger watermark. Throws (and the
 * database must stay isolated) when the ledger is missing, broken or
 * gapped, or the replay does not reach the cutoff.
 */
export async function restoreGate(
  pool: Pool,
  ledger: DeletionLedger,
): Promise<RestoreReport> {
  const state = await ledger.readState();
  const cutoffSeq = lastSeq(state);
  const before = await pool.query<{ ledger_seq: number }>(
    'SELECT ledger_seq FROM public.recovery_status()',
  );
  const backupSeq = before.rows[0]!.ledger_seq;
  if (backupSeq > cutoffSeq) throw new Error('ledger_behind_backup');
  // Entries this backup would need were pruned: it is older than the
  // ledger's retention and must not be restored (doc 50).
  if (state.checkpoint && backupSeq < state.checkpoint.throughSeq) {
    throw new Error('ledger_pruned_past_backup');
  }
  const g = await pool.query<{ g: number }>(
    'SELECT public.recovery_invalidate() AS g',
  );
  let replayed = 0;
  for (const e of state.entries.filter((x) => x.seq > backupSeq)) {
    await pool.query('SELECT public.recovery_replay_deletion($1, $2, $3, $4)', [
      e.seq,
      e.ownerId,
      e.requestedAt,
      e.retainUntil,
    ]);
    replayed++;
  }
  const after = await pool.query<{ ledger_seq: number }>(
    'SELECT ledger_seq FROM public.recovery_status()',
  );
  if (after.rows[0]!.ledger_seq !== cutoffSeq)
    throw new Error('replay_incomplete');
  return { generation: g.rows[0]!.g, backupSeq, cutoffSeq, replayed };
}
