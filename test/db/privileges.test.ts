import { randomUUID } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from 'pg';
import { Database } from '../../src/db/database';
import { loadMigrations, migrate } from '../../src/db/migrate';
import { createTestDb, TestDb } from '../support/harness';

let db: TestDb;
let user: Client;
let auth: Client;

beforeAll(async () => {
  db = await createTestDb();
  user = new Client({ connectionString: db.userUrl });
  auth = new Client({ connectionString: db.authUrl });
  await Promise.all([user.connect(), auth.connect()]);
  await db.admin.query(
    "INSERT INTO account(id, status, email_digest, email_ciphertext) VALUES ($1, 'active', '\\x01', '\\x01'), ($2, 'active', '\\x02', '\\x02')",
    [A, B],
  );
  await db.admin.query(
    "INSERT INTO program_version VALUES ('p', '1', 'ru', 'h', 'approved', now() + interval '1 day')",
  );
});
afterAll(async () => {
  await Promise.all([user.end(), auth.end()]);
  await db.drop();
});

const A = randomUUID();
const B = randomUUID();

async function denied(c: Client, sql: string, params: unknown[] = []) {
  await c.query('BEGIN');
  try {
    await expect(c.query(sql, params)).rejects.toThrow();
  } finally {
    await c.query('ROLLBACK');
  }
}

async function asOwner<T>(
  c: Client,
  owner: string,
  fn: () => Promise<T>,
): Promise<T> {
  await c.query('BEGIN');
  try {
    await c.query("SELECT set_config('app.owner_id', $1, true)", [owner]);
    return await fn();
  } finally {
    await c.query('ROLLBACK');
  }
}

const enrollmentSql =
  "INSERT INTO enrollment(owner_id, id, program_id, version, locale, state, timezone, revision) VALUES ($1, $2, 'p', '1', 'ru', 'active', 'UTC', 1)";

test('PRIV-01 runtime roles cannot create tables', async () => {
  await denied(user, 'CREATE TABLE x(id int)');
  await denied(auth, 'CREATE TABLE x(id int)');
});

test('PRIV-02 runtime roles cannot manage roles', async () => {
  await denied(user, 'CREATE ROLE evil');
  await denied(user, 'ALTER ROLE mf_api_user BYPASSRLS');
  await denied(auth, 'GRANT mf_fn_auth TO mf_api_auth');
});

test('PRIV-03 cross-owner write and read are denied by RLS', async () => {
  await asOwner(user, A, async () => {
    await user.query(enrollmentSql, [A, randomUUID()]);
    await user.query('SAVEPOINT s');
    await expect(user.query(enrollmentSql, [B, randomUUID()])).rejects.toThrow(
      /row-level security/,
    );
    await user.query('ROLLBACK TO SAVEPOINT s');
    expect((await user.query('SELECT id FROM account')).rows).toEqual([
      { id: A },
    ]);
  });
  await asOwner(user, B, async () => {
    expect((await user.query('SELECT * FROM enrollment')).rowCount).toBe(0);
  });
});

test('runtime sees no account identity columns', async () => {
  await asOwner(user, A, async () => {
    await user.query('SAVEPOINT s');
    await expect(
      user.query('SELECT email_ciphertext FROM account'),
    ).rejects.toThrow(/permission denied/);
    await user.query('ROLLBACK TO SAVEPOINT s');
  });
});

test('PRIV-04 owner context does not leak across pooled connections', async () => {
  const pool = Database.connect(db.authUrl, db.userUrl);
  try {
    await pool.asOwner(A, async (c) => {
      expect(
        (await c.query("SELECT current_setting('app.owner_id', true) AS o"))
          .rows[0].o,
      ).toBe(A);
    });
    const c = await pool.user.connect();
    try {
      const o = (
        await c.query("SELECT current_setting('app.owner_id', true) AS o")
      ).rows[0].o;
      expect(o ?? '').toBe('');
      expect((await c.query('SELECT * FROM enrollment')).rowCount).toBe(0);
    } finally {
      c.release();
    }
    await expect(
      pool.asOwner(A, async (c) => {
        await c.query('SELECT 1/0');
      }),
    ).rejects.toThrow();
  } finally {
    await pool.close();
  }
});

test('PRIV-05/PF-12 user runtime cannot execute auth functions', async () => {
  await denied(user, 'SELECT * FROM auth_session_check($1, $1)', [A]);
  const pub = await db.admin.query(
    "SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname LIKE 'auth\\_%' AND has_function_privilege('public', p.oid, 'EXECUTE')",
  );
  expect(pub.rows).toEqual([]);
});

test('PRIV-06 auth service cannot read tables directly', async () => {
  for (const t of [
    'journal_entry',
    'observation',
    'account',
    'auth_session',
    'auth_challenge',
  ]) {
    await denied(auth, `SELECT * FROM ${t}`);
  }
});

test('PRIV-14 auth functions pin search_path and are owned by the function role', async () => {
  const r = await db.admin.query(
    "SELECT p.proname, pg_get_userbyid(p.proowner) AS owner, p.prosecdef, p.proconfig FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname LIKE 'auth\\_%'",
  );
  expect(r.rowCount).toBeGreaterThanOrEqual(10);
  for (const f of r.rows) {
    expect(f.owner).toBe('mf_fn_auth');
    expect(f.prosecdef).toBe(true);
    expect(f.proconfig).toContain('search_path=pg_catalog, pg_temp');
  }
  const owner = await db.admin.query(
    "SELECT rolcanlogin, rolbypassrls FROM pg_roles WHERE rolname = 'mf_fn_auth'",
  );
  expect(owner.rows[0]).toEqual({ rolcanlogin: false, rolbypassrls: false });
});

test('runtime login roles are not superuser and cannot bypass RLS', async () => {
  const r = await db.admin.query(
    "SELECT rolname, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolname IN ('mf_api_user', 'mf_api_auth', 'mf_migrator')",
  );
  for (const row of r.rows) {
    expect([
      row.rolsuper,
      row.rolbypassrls,
      row.rolcreaterole,
      row.rolcreatedb,
    ]).toEqual([false, false, false, false]);
  }
});

test('PRIV-13 runtime credentials cannot apply migrations', async () => {
  await expect(migrate(db.userUrl)).rejects.toThrow();
});

test('migrations are idempotent and refuse edited files', async () => {
  expect(await migrate(db.migratorUrl)).toEqual([]);
  const dir = mkdtempSync(join(tmpdir(), 'mf-mig-'));
  for (const m of loadMigrations()) writeFileSync(join(dir, m.name), m.sql);
  writeFileSync(join(dir, '0001_reference_schema.sql'), '-- edited\n');
  await expect(migrate(db.migratorUrl, loadMigrations(dir))).rejects.toThrow(
    /changed/,
  );
});

test('a failing migration rolls back completely', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'mf-mig-'));
  for (const m of loadMigrations()) writeFileSync(join(dir, m.name), m.sql);
  writeFileSync(
    join(dir, '9999_broken.sql'),
    'CREATE TABLE half_done(id int); SELECT 1/0;',
  );
  await expect(migrate(db.migratorUrl, loadMigrations(dir))).rejects.toThrow(
    /9999_broken/,
  );
  const r = await db.admin.query("SELECT to_regclass('public.half_done') AS t");
  expect(r.rows[0].t).toBeNull();
});
