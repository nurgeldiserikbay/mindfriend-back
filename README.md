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

Status and open decisions: `docs/s4-01-auth.md`.
