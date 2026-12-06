import { execFileSync } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { Client, Pool } from 'pg';
import { loadConfig } from '../../src/config';
import { Keys } from '../../src/crypto/keys';
import { loadMigrations, migrate } from '../../src/db/migrate';
import {
  LedgerError,
  PostgresDeletionLedger,
  pruneLedger,
} from '../../src/recovery/ledger';
import { LEDGER_MIGRATIONS_DIR } from '../../src/recovery/ledger-migrate-cli';
import { restoreGate } from '../../src/recovery/restore';
import { DELETION_LEDGER } from '../../src/tokens';
import { signUp } from '../auth/helpers';
import { ADMIN_URL, createTestApp, TestApp } from '../support/harness';

const PW = 'test-only';
const key = () => randomBytes(32).toString('base64');
const keys = new Keys(key(), key(), key());

function url(user: string, db: string): string {
  const u = new URL(ADMIN_URL);
  u.username = user;
  u.password = PW;
  u.pathname = `/${db}`;
  return u.toString();
}

/** A separate ledger database, as in production (C68). */
async function createLedgerDb() {
  execFileSync(
    'psql',
    [
      ADMIN_URL,
      '-q',
      '-v',
      `ledger_migrator_pw=${PW}`,
      '-v',
      `ledger_writer_pw=${PW}`,
      '-v',
      `ledger_pruner_pw=${PW}`,
      '-f',
      join(__dirname, '..', '..', 'db', 'ledger-roles.sql'),
    ],
    {
      stdio: ['ignore', 'ignore', 'inherit'],
      env: { ...process.env, PGOPTIONS: '-c client_min_messages=warning' },
    },
  );
  const name = `mf_ledger_${randomBytes(6).toString('hex')}`;
  const root = new Client({ connectionString: ADMIN_URL });
  await root.connect();
  await root.query(`CREATE DATABASE ${name} OWNER mf_ledger_migrator`);
  await root.end();
  const migratorUrl = url('mf_ledger_migrator', name);
  const writerUrl = url('mf_ledger_writer', name);
  const prunerUrl = url('mf_ledger_pruner', name);
  const su = new URL(ADMIN_URL);
  su.pathname = `/${name}`;
  return {
    name,
    migratorUrl,
    writerUrl,
    prunerUrl,
    superUrl: su.toString(),
    async drop() {
      const c = new Client({ connectionString: ADMIN_URL });
      await c.connect();
      await c.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
      await c.end();
    },
  };
}

type LedgerDb = Awaited<ReturnType<typeof createLedgerDb>>;
let db: LedgerDb;
let pool: Pool;
let su: Client;
beforeAll(async () => {
  db = await createLedgerDb();
  expect(
    await migrate(db.migratorUrl, loadMigrations(LEDGER_MIGRATIONS_DIR)),
  ).toEqual([1, 2]);
  pool = new Pool({ connectionString: db.writerUrl, max: 8 });
  su = new Client({ connectionString: db.superUrl });
  await su.connect();
});
afterAll(async () => {
  await pool.end();
  await su.end();
  await db.drop();
});

const entry = (ownerId = randomUUID()) => ({
  ownerId,
  requestedAt: new Date().toISOString(),
  retainUntil: new Date(Date.now() + 60 * 86400_000).toISOString(),
});

describe('C68 Postgres deletion ledger', () => {
  test('appends a chained entry, idempotent per owner', async () => {
    const ledger = new PostgresDeletionLedger(pool, keys);
    const e = entry();
    const a = await ledger.append(e);
    const b = await ledger.append({
      ...e,
      requestedAt: new Date(0).toISOString(),
    });
    expect(b).toEqual(a);
    const all = await ledger.read();
    expect(all[all.length - 1]).toEqual(a);
  });

  test('concurrent appends get a contiguous, verified chain', async () => {
    const ledger = new PostgresDeletionLedger(pool, keys);
    const before = (await ledger.read()).length;
    const out = await Promise.all(
      Array.from({ length: 12 }, () => ledger.append(entry())),
    );
    expect(new Set(out.map((x) => x.seq)).size).toBe(12);
    const all = await ledger.read();
    expect(all).toHaveLength(before + 12);
    expect(all.map((x) => x.seq)).toEqual(all.map((_, i) => i + 1));
  });

  test('append-only: the writer cannot change or remove entries', async () => {
    for (const sql of [
      'UPDATE public.deletion_ledger_entry SET retain_until = retain_until',
      'DELETE FROM public.deletion_ledger_entry',
      'TRUNCATE public.deletion_ledger_entry',
    ]) {
      await expect(pool.query(sql)).rejects.toMatchObject({ code: '42501' });
    }
  });

  test('append-only even for the owner and a superuser', async () => {
    for (const sql of [
      'UPDATE public.deletion_ledger_entry SET retain_until = retain_until',
      'DELETE FROM public.deletion_ledger_entry',
      'TRUNCATE public.deletion_ledger_entry',
    ]) {
      await expect(su.query(sql)).rejects.toThrow(/append-only/);
    }
  });

  test('a tampered entry or a key other than the writer key breaks the chain', async () => {
    const own = await createLedgerDb();
    await migrate(own.migratorUrl, loadMigrations(LEDGER_MIGRATIONS_DIR));
    const p = new Pool({ connectionString: own.writerUrl });
    const root = new Client({ connectionString: own.superUrl });
    await root.connect();
    try {
      const ledger = new PostgresDeletionLedger(p, keys);
      await ledger.append(entry());
      await expect(
        new PostgresDeletionLedger(p, new Keys(key(), key(), key())).read(),
      ).rejects.toThrow(new LedgerError('ledger_integrity'));
      await root.query(
        'ALTER TABLE public.deletion_ledger_entry DISABLE TRIGGER USER',
      );
      await root.query(
        "UPDATE public.deletion_ledger_entry SET retain_until = '2099-01-01T00:00:00.000Z' WHERE seq = 1",
      );
      await expect(ledger.read()).rejects.toThrow(
        new LedgerError('ledger_integrity'),
      );
      await expect(ledger.append(entry())).rejects.toThrow(
        new LedgerError('ledger_integrity'),
      );
    } finally {
      await root.end();
      await p.end();
      await own.drop();
    }
  });

  test('an unmigrated ledger database is loss, not an empty ledger', async () => {
    const other = await createLedgerDb();
    const p = new Pool({ connectionString: other.writerUrl });
    try {
      await expect(new PostgresDeletionLedger(p, keys).read()).rejects.toThrow(
        new LedgerError('ledger_missing'),
      );
    } finally {
      await p.end();
      await other.drop();
    }
  });
});

describe('C68 configuration', () => {
  const base = {
    NODE_ENV: 'test',
    DATABASE_URL_USER: 'postgres://u@main.example.test/mf',
    DATABASE_URL_AUTH: 'postgres://a@main.example.test/mf',
    MF_DIGEST_KEY: key(),
    MF_DATA_KEY: key(),
    MF_ACCESS_KEY: key(),
    MF_TERMS_VERSION: 't',
    MAIL_TRANSPORT: 'outbox',
  };

  test('the postgres ledger needs its own database', () => {
    const cfg = (env: Record<string, string>) => () =>
      loadConfig({ ...base, ...env });
    expect(cfg({ LEDGER_STORE: 'postgres' })).toThrow(/LEDGER_DATABASE_URL/);
    expect(
      cfg({
        LEDGER_STORE: 'postgres',
        LEDGER_DATABASE_URL: 'postgres://w@main.example.test/mf',
      }),
    ).toThrow(/separate database/);
    expect(
      cfg({
        LEDGER_STORE: 'postgres',
        LEDGER_DATABASE_URL: 'postgres://w@ledger.example.test/mf_ledger',
      })().LEDGER_STORE,
    ).toBe('postgres');
  });
});

describe('C68 account deletion writes the separate ledger', () => {
  let t: TestApp;
  let own: LedgerDb;
  let root: Client;
  beforeAll(async () => {
    // Its own ledger database: the app signs entries with its own key.
    own = await createLedgerDb();
    await migrate(own.migratorUrl, loadMigrations(LEDGER_MIGRATIONS_DIR));
    root = new Client({ connectionString: own.superUrl });
    await root.connect();
    t = await createTestApp({
      LEDGER_STORE: 'postgres',
      LEDGER_DATABASE_URL: own.writerUrl,
    });
  });
  afterAll(async () => {
    await t.app.get<PostgresDeletionLedger>(DELETION_LEDGER).close();
    await t.close();
    await root.end();
    await own.drop();
  });

  test('DELETE /v1/me is acknowledged only after the ledger has the entry', async () => {
    const s = await signUp(t);
    const r = await t
      .http()
      .delete('/v1/me')
      .set({
        Authorization: `Bearer ${s.accessToken}`,
        'Idempotency-Key': randomUUID(),
      })
      .send();
    expect(r.status).toBe(200);
    const row = await root.query(
      'SELECT seq FROM public.deletion_ledger_entry WHERE owner_id = $1',
      [s.accountId],
    );
    expect(row.rows).toHaveLength(1);
  });
});

describe('C68 pruning behind a chain checkpoint (doc 50)', () => {
  let own: LedgerDb;
  let writer: Pool;
  let pruner: Pool;
  let root: Client;
  const at = (days: number) => new Date(Date.now() + days * 86400_000);
  const past = (ownerId = randomUUID()) => ({
    ownerId,
    requestedAt: at(-400).toISOString(),
    retainUntil: at(-10).toISOString(),
  });

  beforeAll(async () => {
    own = await createLedgerDb();
    await migrate(own.migratorUrl, loadMigrations(LEDGER_MIGRATIONS_DIR));
    writer = new Pool({ connectionString: own.writerUrl, max: 2 });
    pruner = new Pool({ connectionString: own.prunerUrl, max: 2 });
    root = new Client({ connectionString: own.superUrl });
    await root.connect();
  });
  afterAll(async () => {
    await writer.end();
    await pruner.end();
    await root.end();
    await own.drop();
  });

  test('prunes only the expired prefix; the rest stays a verified chain', async () => {
    const ledger = new PostgresDeletionLedger(writer, keys);
    await ledger.append(past());
    await ledger.append(past());
    // Still retained for two seconds.
    await ledger.append({
      ...entry(),
      retainUntil: at(2 / 86400).toISOString(),
    });
    await ledger.append(past()); // expired, but behind a retained entry
    const r = await pruneLedger(pruner, keys);
    expect(r).toEqual({
      checkpoint: 1,
      throughSeq: 2,
      pruned: 2,
      remaining: 2,
    });
    const state = await ledger.readState();
    expect(state.checkpoint?.throughSeq).toBe(2);
    expect(state.entries.map((e) => e.seq)).toEqual([3, 4]);
    // Nothing more to prune until entry 3 expires; a second run is a no-op.
    expect((await pruneLedger(pruner, keys)).pruned).toBe(0);
    // Once entry 3 expires (the database checks its own clock too), a second
    // checkpoint chains to the first.
    await new Promise((r) => setTimeout(r, 2500));
    const later = await pruneLedger(pruner, keys);
    expect(later).toEqual({
      checkpoint: 2,
      throughSeq: 4,
      pruned: 2,
      remaining: 0,
    });
    // Appends continue the sequence after the checkpoint.
    const next = await ledger.append(entry());
    expect(next.seq).toBe(5);
    expect((await ledger.read()).map((e) => e.seq)).toEqual([5]);
  });

  test('only the pruner may delete, and only covered, expired entries; nobody may update', async () => {
    await expect(
      writer.query('DELETE FROM public.deletion_ledger_entry'),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      writer.query(
        "INSERT INTO public.deletion_ledger_checkpoint(n, through_seq, through_mac, prev, mac) VALUES (9, 9, $1, '', $1)",
        ['A'.repeat(43)],
      ),
    ).rejects.toMatchObject({ code: '42501' });
    // Entry 5 is retained and not covered by a checkpoint.
    await expect(
      pruner.query('DELETE FROM public.deletion_ledger_entry WHERE seq = 5'),
    ).rejects.toThrow(/append-only/);
    await expect(
      pruner.query(
        'UPDATE public.deletion_ledger_entry SET retain_until = retain_until',
      ),
    ).rejects.toMatchObject({ code: '42501' });
    await expect(
      root.query('DELETE FROM public.deletion_ledger_checkpoint'),
    ).rejects.toThrow(/append-only/);
  });

  test('a checkpoint must anchor on a real entry and move forward', async () => {
    const e5 = (await new PostgresDeletionLedger(writer, keys).read())[0]!;
    await expect(
      pruner.query(
        "INSERT INTO public.deletion_ledger_checkpoint(n, through_seq, through_mac, prev, mac) VALUES (3, 5, $1, '', $1)",
        ['B'.repeat(43)],
      ),
    ).rejects.toThrow(/anchor/);
    await expect(
      pruner.query(
        "INSERT INTO public.deletion_ledger_checkpoint(n, through_seq, through_mac, prev, mac) VALUES (2, 5, $1, '', $1)",
        [e5.mac],
      ),
    ).rejects.toThrow(/forward/);
  });

  test('a forged checkpoint breaks verification', async () => {
    const ledger = new PostgresDeletionLedger(writer, keys);
    await root.query(
      'ALTER TABLE public.deletion_ledger_checkpoint DISABLE TRIGGER USER',
    );
    try {
      await root.query(
        'UPDATE public.deletion_ledger_checkpoint SET through_mac = $1 WHERE n = 2',
        ['C'.repeat(43)],
      );
      await expect(ledger.read()).rejects.toThrow(
        new LedgerError('ledger_integrity'),
      );
    } finally {
      await root.query(
        'ALTER TABLE public.deletion_ledger_checkpoint ENABLE TRIGGER USER',
      );
    }
  });
});

describe('C68 restore gate and pruned entries', () => {
  const fakePool = (ledgerSeq: number) =>
    ({
      query: () => Promise.resolve({ rows: [{ ledger_seq: ledgerSeq }] }),
    }) as unknown as Pool;
  const ledger = (throughSeq: number) => ({
    append: () => Promise.reject(new Error('unused')),
    read: () => Promise.resolve([]),
    readState: () =>
      Promise.resolve({
        checkpoint: {
          n: 1,
          throughSeq,
          throughMac: 'A'.repeat(43),
          prev: '',
          mac: 'B'.repeat(43),
        },
        entries: [],
      }),
  });

  test('a backup older than the checkpoint is refused before any change', async () => {
    await expect(restoreGate(fakePool(2), ledger(5))).rejects.toThrow(
      'ledger_pruned_past_backup',
    );
  });
});
