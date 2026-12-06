import { appendFile, mkdir, readFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { Pool, type PoolClient } from 'pg';
import { Keys } from '../crypto/keys';

/** One acknowledged deletion; no e-mail, no content (doc 50). */
export interface LedgerEntry {
  seq: number;
  ownerId: string;
  requestedAt: string;
  retainUntil: string;
  prev: string;
  mac: string;
}

export class LedgerError extends Error {}

/**
 * Pruning checkpoint (doc 50): the last entry it covers. Entries up to
 * `throughSeq` may be gone; the remaining chain starts from `throughMac`.
 */
export interface LedgerCheckpoint {
  n: number;
  throughSeq: number;
  throughMac: string;
  prev: string;
  mac: string;
}

/** The verified ledger: the newest checkpoint (if any) and what follows it. */
export interface LedgerState {
  checkpoint: LedgerCheckpoint | null;
  entries: LedgerEntry[];
}

/**
 * Independent deletion ledger (doc 53): append-only, contiguous sequence,
 * each entry authenticated and chained to the previous one. It lives
 * outside the database so a restored backup can be brought up to date.
 */
export interface DeletionLedger {
  /** Idempotent per owner: returns the existing entry when present. */
  append(e: {
    ownerId: string;
    requestedAt: string;
    retainUntil: string;
  }): Promise<LedgerEntry>;
  /** Verified entries; throws LedgerError when missing, broken or gapped. */
  read(): Promise<LedgerEntry[]>;
  /** Verified entries with the checkpoint they continue from. */
  readState(): Promise<LedgerState>;
  /** Releases connections, where there are any. */
  close?(): Promise<void>;
}

export function entryMac(keys: Keys, e: Omit<LedgerEntry, 'mac'>): string {
  return keys
    .digest(
      'ledger',
      String(e.seq),
      e.ownerId,
      e.requestedAt,
      e.retainUntil,
      e.prev,
    )
    .toString('base64url');
}

export function checkpointMac(
  keys: Keys,
  c: Omit<LedgerCheckpoint, 'mac'>,
): string {
  return keys
    .digest(
      'ledger_checkpoint',
      String(c.n),
      String(c.throughSeq),
      c.throughMac,
      c.prev,
    )
    .toString('base64url');
}

/** Checkpoints are contiguous, chained and authenticated. */
export function verifyCheckpoints(
  keys: Keys,
  checkpoints: LedgerCheckpoint[],
): LedgerCheckpoint | null {
  let prev = '';
  let through = 0;
  checkpoints.forEach((c, i) => {
    if (c.n !== i + 1 || c.throughSeq <= through) {
      throw new LedgerError('ledger_gap');
    }
    if (c.prev !== prev) throw new LedgerError('ledger_chain');
    if (checkpointMac(keys, c) !== c.mac) {
      throw new LedgerError('ledger_integrity');
    }
    prev = c.mac;
    through = c.throughSeq;
  });
  return checkpoints[checkpoints.length - 1] ?? null;
}

/** The chain continues from [from] (a checkpoint) or from the start. */
export function verifyChain(
  keys: Keys,
  entries: LedgerEntry[],
  from: LedgerCheckpoint | null = null,
): void {
  let prev = from?.throughMac ?? '';
  const first = (from?.throughSeq ?? 0) + 1;
  entries.forEach((e, i) => {
    if (e.seq !== first + i) throw new LedgerError('ledger_gap');
    if (e.prev !== prev) throw new LedgerError('ledger_chain');
    if (entryMac(keys, e) !== e.mac) throw new LedgerError('ledger_integrity');
    prev = e.mac;
  });
}

/** Sequence of the last acknowledged deletion, pruned or not. */
export function lastSeq(state: LedgerState): number {
  return (
    state.entries[state.entries.length - 1]?.seq ??
    state.checkpoint?.throughSeq ??
    0
  );
}

/**
 * Development store: one JSON line per entry. Single writer per file; a
 * production ledger needs a separately durable provider (owner decision).
 */
export class FileDeletionLedger implements DeletionLedger {
  private queue: Promise<unknown> = Promise.resolve();

  constructor(
    private readonly path: string,
    private readonly keys: Keys,
  ) {}

  async readState(): Promise<LedgerState> {
    return { checkpoint: null, entries: await this.read() };
  }

  async read(): Promise<LedgerEntry[]> {
    let text: string;
    try {
      text = await readFile(this.path, 'utf8');
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'ENOENT') {
        throw new LedgerError('ledger_missing');
      }
      throw e;
    }
    let entries: LedgerEntry[];
    try {
      entries = text
        .split('\n')
        .filter((l) => l.length > 0)
        .map((l) => JSON.parse(l) as LedgerEntry);
    } catch {
      throw new LedgerError('ledger_integrity');
    }
    verifyChain(this.keys, entries);
    return entries;
  }

  /** Creates an empty ledger (deployment step), so absence means loss. */
  async init(): Promise<void> {
    await mkdir(dirname(this.path), { recursive: true });
    await appendFile(this.path, '');
  }

  append(e: {
    ownerId: string;
    requestedAt: string;
    retainUntil: string;
  }): Promise<LedgerEntry> {
    const run = this.queue.then(async () => {
      const entries = await this.read();
      const existing = entries.find((x) => x.ownerId === e.ownerId);
      if (existing) return existing;
      const last = entries[entries.length - 1];
      const base = {
        seq: entries.length + 1,
        ownerId: e.ownerId,
        requestedAt: e.requestedAt,
        retainUntil: e.retainUntil,
        prev: last?.mac ?? '',
      };
      const entry = { ...base, mac: entryMac(this.keys, base) };
      await appendFile(this.path, `${JSON.stringify(entry)}\n`, {
        flush: true,
      });
      return entry;
    });
    this.queue = run.catch(() => undefined);
    return run;
  }
}

/**
 * Production ledger (C68, owner decision 2026-12-03): a separate Postgres
 * database, append-only by grants and triggers. Appends are serialized by
 * an advisory lock; the chain is verified before every append.
 */
export class PostgresDeletionLedger implements DeletionLedger {
  constructor(
    private readonly pool: Pool,
    private readonly keys: Keys,
  ) {}

  private async state(c: Pool | PoolClient): Promise<LedgerState> {
    let rows: {
      seq: string;
      owner_id: string;
      requested_at: string;
      retain_until: string;
      prev: string;
      mac: string;
    }[];
    let cps: {
      n: string;
      through_seq: string;
      through_mac: string;
      prev: string;
      mac: string;
    }[];
    try {
      cps = (
        await c.query(
          `SELECT n, through_seq, through_mac, prev, mac
             FROM public.deletion_ledger_checkpoint ORDER BY n`,
        )
      ).rows;
      rows = (
        await c.query(
          `SELECT seq, owner_id, requested_at, retain_until, prev, mac
             FROM public.deletion_ledger_entry ORDER BY seq`,
        )
      ).rows;
    } catch (e) {
      // An absent ledger is loss, never an empty ledger (doc 53).
      if ((e as { code?: string }).code === '42P01') {
        throw new LedgerError('ledger_missing');
      }
      throw e;
    }
    const checkpoint = verifyCheckpoints(
      this.keys,
      cps.map((r) => ({
        n: Number(r.n),
        throughSeq: Number(r.through_seq),
        throughMac: r.through_mac,
        prev: r.prev,
        mac: r.mac,
      })),
    );
    const entries = rows.map((r) => ({
      seq: Number(r.seq),
      ownerId: r.owner_id,
      requestedAt: r.requested_at,
      retainUntil: r.retain_until,
      prev: r.prev,
      mac: r.mac,
    }));
    verifyChain(this.keys, entries, checkpoint);
    return { checkpoint, entries };
  }

  readState(): Promise<LedgerState> {
    return this.state(this.pool);
  }

  /** Inside a caller's transaction (pruning). */
  stateWith(c: PoolClient): Promise<LedgerState> {
    return this.state(c);
  }

  async read(): Promise<LedgerEntry[]> {
    return (await this.state(this.pool)).entries;
  }

  close(): Promise<void> {
    return this.pool.end();
  }

  async append(e: {
    ownerId: string;
    requestedAt: string;
    retainUntil: string;
  }): Promise<LedgerEntry> {
    const c = await this.pool.connect();
    try {
      await c.query('BEGIN');
      await c.query(
        "SELECT pg_advisory_xact_lock(hashtextextended('mf_deletion_ledger', 0))",
      );
      const state = await this.state(c);
      const existing = state.entries.find((x) => x.ownerId === e.ownerId);
      if (existing) {
        await c.query('COMMIT');
        return existing;
      }
      const last = state.entries[state.entries.length - 1];
      const base = {
        seq: lastSeq(state) + 1,
        ownerId: e.ownerId,
        requestedAt: e.requestedAt,
        retainUntil: e.retainUntil,
        prev: last?.mac ?? state.checkpoint?.throughMac ?? '',
      };
      const entry = { ...base, mac: entryMac(this.keys, base) };
      await c.query(
        `INSERT INTO public.deletion_ledger_entry(seq, owner_id, requested_at, retain_until, prev, mac)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [
          entry.seq,
          entry.ownerId,
          entry.requestedAt,
          entry.retainUntil,
          entry.prev,
          entry.mac,
        ],
      );
      await c.query('COMMIT');
      return entry;
    } catch (err) {
      await c.query('ROLLBACK').catch(() => undefined);
      throw err;
    } finally {
      c.release();
    }
  }
}

/** The configured ledger: Postgres in production, a file in dev/test. */
export function ledgerFromConfig(
  c: {
    LEDGER_STORE: 'filesystem' | 'postgres';
    LEDGER_PATH: string;
    LEDGER_DATABASE_URL?: string;
  },
  keys: Keys,
): DeletionLedger {
  if (c.LEDGER_STORE === 'postgres') {
    return new PostgresDeletionLedger(
      new Pool({ connectionString: c.LEDGER_DATABASE_URL, max: 4 }),
      keys,
    );
  }
  return new FileDeletionLedger(c.LEDGER_PATH, keys);
}

export interface PruneReport {
  checkpoint: number | null;
  throughSeq: number;
  pruned: number;
  remaining: number;
}

/**
 * Removes the longest prefix of entries whose retain_until has passed
 * (doc 50: kept until every affected backup has expired), behind a new
 * checkpoint, in one transaction: the remaining chain stays verifiable and
 * the restore gate refuses a backup older than the checkpoint. Run with the
 * pruner login (`npm run ledger:prune`); bounded by [limit].
 */
export async function pruneLedger(
  pool: Pool,
  keys: Keys,
  now: Date = new Date(),
  limit = 10_000,
): Promise<PruneReport> {
  const ledger = new PostgresDeletionLedger(pool, keys);
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    await c.query(
      "SELECT pg_advisory_xact_lock(hashtextextended('mf_deletion_ledger', 0))",
    );
    const state = await ledger.stateWith(c);
    let n = 0;
    while (
      n < state.entries.length &&
      n < limit &&
      Date.parse(state.entries[n]!.retainUntil) < now.getTime()
    ) {
      n++;
    }
    if (n === 0) {
      await c.query('COMMIT');
      return {
        checkpoint: state.checkpoint?.n ?? null,
        throughSeq: state.checkpoint?.throughSeq ?? 0,
        pruned: 0,
        remaining: state.entries.length,
      };
    }
    const anchor = state.entries[n - 1]!;
    const base = {
      n: (state.checkpoint?.n ?? 0) + 1,
      throughSeq: anchor.seq,
      throughMac: anchor.mac,
      prev: state.checkpoint?.mac ?? '',
    };
    const cp = { ...base, mac: checkpointMac(keys, base) };
    await c.query(
      `INSERT INTO public.deletion_ledger_checkpoint(n, through_seq, through_mac, prev, mac)
       VALUES ($1, $2, $3, $4, $5)`,
      [cp.n, cp.throughSeq, cp.throughMac, cp.prev, cp.mac],
    );
    const del = await c.query(
      'DELETE FROM public.deletion_ledger_entry WHERE seq <= $1',
      [cp.throughSeq],
    );
    if (del.rowCount !== n) throw new LedgerError('ledger_prune_mismatch');
    await c.query('COMMIT');
    return {
      checkpoint: cp.n,
      throughSeq: cp.throughSeq,
      pruned: n,
      remaining: state.entries.length - n,
    };
  } catch (err) {
    await c.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    c.release();
  }
}
