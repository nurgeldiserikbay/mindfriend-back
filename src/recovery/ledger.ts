import { appendFile, mkdir, readFile } from 'node:fs/promises';
import { dirname } from 'node:path';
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
