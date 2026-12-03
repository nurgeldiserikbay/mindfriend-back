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

export function verifyChain(keys: Keys, entries: LedgerEntry[]): void {
  let prev = '';
  entries.forEach((e, i) => {
    if (e.seq !== i + 1) throw new LedgerError('ledger_gap');
    if (e.prev !== prev) throw new LedgerError('ledger_chain');
    if (entryMac(keys, e) !== e.mac) throw new LedgerError('ledger_integrity');
    prev = e.mac;
  });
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

  private async entries(c: Pool | PoolClient): Promise<LedgerEntry[]> {
    let rows: {
      seq: string;
      owner_id: string;
      requested_at: string;
      retain_until: string;
      prev: string;
      mac: string;
    }[];
    try {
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
    const entries = rows.map((r) => ({
      seq: Number(r.seq),
      ownerId: r.owner_id,
      requestedAt: r.requested_at,
      retainUntil: r.retain_until,
      prev: r.prev,
      mac: r.mac,
    }));
    verifyChain(this.keys, entries);
    return entries;
  }

  read(): Promise<LedgerEntry[]> {
    return this.entries(this.pool);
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
      const entries = await this.entries(c);
      const existing = entries.find((x) => x.ownerId === e.ownerId);
      if (existing) {
        await c.query('COMMIT');
        return existing;
      }
      const last = entries[entries.length - 1];
      const base = {
        seq: entries.length + 1,
        ownerId: e.ownerId,
        requestedAt: e.requestedAt,
        retainUntil: e.retainUntil,
        prev: last?.mac ?? '',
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
