import 'reflect-metadata';
import { execFileSync } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { Test } from '@nestjs/testing';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { Client } from 'pg';
import request from 'supertest';
import { AppModule } from '../../src/app.module';
import { MemoryMailer } from '../../src/auth/mailer';
import { Config, loadConfig } from '../../src/config';
import { Database } from '../../src/db/database';
import { migrate } from '../../src/db/migrate';
import { configure } from '../../src/main';

/** Superuser connection for disposable test databases only. */
export const ADMIN_URL =
  process.env.PG_ADMIN_URL ?? 'postgres://postgres@localhost:5432/postgres';
const PW = 'test-only';

function url(user: string, db: string): string {
  const u = new URL(ADMIN_URL);
  u.username = user;
  u.password = PW;
  u.pathname = `/${db}`;
  return u.toString();
}

export interface TestDb {
  name: string;
  admin: Client;
  migratorUrl: string;
  userUrl: string;
  authUrl: string;
  exportWorkerUrl: string;
  deletionWorkerUrl: string;
  catalogImportUrl: string;
  drop(): Promise<void>;
}

export async function createTestDb(): Promise<TestDb> {
  execFileSync(
    'psql',
    [
      ADMIN_URL,
      '-q',
      '-v',
      `migrator_pw=${PW}`,
      '-v',
      `api_user_pw=${PW}`,
      '-v',
      `api_auth_pw=${PW}`,
      '-v',
      `export_worker_pw=${PW}`,
      '-v',
      `deletion_worker_pw=${PW}`,
      '-v',
      `catalog_import_pw=${PW}`,
      '-f',
      join(__dirname, '..', '..', 'db', 'roles.sql'),
    ],
    {
      stdio: ['ignore', 'ignore', 'inherit'],
      env: { ...process.env, PGOPTIONS: '-c client_min_messages=warning' },
    },
  );
  const name = `mf_test_${randomBytes(6).toString('hex')}`;
  const root = new Client({ connectionString: ADMIN_URL });
  await root.connect();
  await root.query(`CREATE DATABASE ${name} OWNER mf_migrator`);
  await root.end();
  const migratorUrl = url('mf_migrator', name);
  await migrate(migratorUrl);
  const adminUrl = new URL(ADMIN_URL);
  adminUrl.pathname = `/${name}`;
  const admin = new Client({ connectionString: adminUrl.toString() });
  await admin.connect();
  return {
    name,
    admin,
    migratorUrl,
    userUrl: url('mf_api_user', name),
    authUrl: url('mf_api_auth', name),
    exportWorkerUrl: url('mf_worker_export', name),
    deletionWorkerUrl: url('mf_worker_deletion', name),
    catalogImportUrl: url('mf_catalog_import', name),
    async drop() {
      await admin.end();
      const c = new Client({ connectionString: ADMIN_URL });
      await c.connect();
      await c.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
      await c.end();
    },
  };
}

const key = () => randomBytes(32).toString('base64');

export interface TestApp {
  db: TestDb;
  database: Database;
  app: NestExpressApplication;
  mailer: MemoryMailer;
  config: Config;
  http: () => ReturnType<typeof request>;
  close(): Promise<void>;
}

export async function createTestApp(
  env: Record<string, string> = {},
): Promise<TestApp> {
  const db = await createTestDb();
  const config = loadConfig({
    NODE_ENV: 'test',
    DATABASE_URL_USER: db.userUrl,
    DATABASE_URL_AUTH: db.authUrl,
    MF_DIGEST_KEY: key(),
    MF_DATA_KEY: key(),
    MF_ACCESS_KEY: key(),
    MF_TERMS_VERSION: 'cloud-terms-test-1',
    MAIL_TRANSPORT: 'outbox',
    AUTH_IP_CHALLENGES_PER_10MIN: '10000',
    AUTH_IP_VERIFIES_PER_10MIN: '10000',
    ...env,
  });
  const database = Database.connect(db.authUrl, db.userUrl);
  const mailer = new MemoryMailer();
  const moduleRef = await Test.createTestingModule({
    imports: [AppModule.create({ config, database, mailer })],
  }).compile();
  const app = moduleRef.createNestApplication<NestExpressApplication>({
    logger: false,
    bodyParser: false,
  });
  configure(app);
  await app.init();
  return {
    db,
    database,
    app,
    mailer,
    config,
    http: () => request(app.getHttpServer()),
    async close() {
      await app.close();
      await database.close();
      await db.drop();
    },
  };
}

export const newKey = () => randomUUID();
