# mindfriend-back

Optional cloud API for MindFriend (stage S4 in `mindfriend-docs/12-delivery-plan.md`).
The mobile app works fully offline without it; nothing here is deployed and
the client does not call it until S4-03 acceptance (AGENTS.md).

Stack (doc 34): NestJS 11, Node 22, PostgreSQL 16, plain parameterized SQL,
forward-only SQL migrations.

## Layout

- `migrations/` versioned SQL, applied in order with the migration credential only.
- `db/roles.sql` development/CI role provisioning (production roles come from the secret manager).
- `src/auth` doc 27 endpoints. All auth data access goes through `SECURITY DEFINER`
  functions owned by the non-login role `mf_fn_auth` (doc 51).
- `src/catalog` signed catalog import (content publisher login) and public `GET /v1/catalog` (S5-02b).
- `src/program` enrollment changes, task events and safety hold (S4-04).
- `src/export`, `src/account`, `src/worker` export, account deletion and the
  background workers (export, purge, artifact cleanup), through functions owned
  by `mf_fn_export` / `mf_fn_deletion`.
- `src/db/database.ts` two pools, two credentials: `mf_api_auth` (auth functions only)
  and `mf_api_user` (row-level security with a transaction-local owner).

## Local run

```sh
npm ci
# PostgreSQL 16 superuser for disposable test databases
export PG_ADMIN_URL=postgres://postgres@localhost:5432/postgres
npm test
```

Running the server needs `DATABASE_URL_AUTH`, `DATABASE_URL_USER`, three
32-byte keys (`MF_DIGEST_KEY`, `MF_DATA_KEY`, `MF_ACCESS_KEY`),
`MF_TERMS_VERSION` and `MAIL_TRANSPORT`. Only `outbox` exists (development and
tests); production refuses to start until an e-mail provider is chosen.

Workers: `npm run worker` with `DATABASE_URL_EXPORT_WORKER`,
`DATABASE_URL_DELETION_WORKER`, the same keys and `ARTIFACT_DIR`. Only a
filesystem artifact store exists; production refuses it until an object
storage provider is chosen.

Restore: `npm run restore-gate` (see `docs/s4-03-export-deletion.md`).

Status and open decisions: `docs/s4-01-auth.md`, `docs/s4-02-sync.md`,
`docs/s4-03-export-deletion.md`.
