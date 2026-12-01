# S4-01 Optional cloud account and scoped auth functions

Sources: docs 27, 47, 51, contracts `postgres-draft.sql`, `postgres-grants-draft.sql`, `openapi.json` (docs main d34e321).

## Done

- `POST /v1/auth/challenges`, `/auth/verify`, `/auth/enroll`, `/auth/refresh`, `/auth/logout`, `GET /v1/me/sessions`, `DELETE /v1/me/sessions/{id}` with the OpenAPI envelope and error codes from doc 27.
- OTP: 6 digits from a CSPRNG, 10 min, 5 attempts, 60 s identity cooldown, 10 challenges per device per hour, a new challenge voids earlier ones. Only keyed digests (HMAC-SHA256, purpose-separated) of e-mail, code, refresh token, credential and idempotency key are stored. E-mail is kept as AES-256-GCM ciphertext for later delivery and export.
- New identity: verify returns 202 with a single-use pending credential bound to device and current terms. Enrollment creates account, device, `sync_owner_state`, terms acceptance and session in one function call; no optional consent.
- Sessions: 10-minute HS256 access token, refresh idle 30 days and absolute 90 days, rotation on every refresh, reuse outside an exact retry revokes the family, wrong device is rejected without touching the family. Exact retry replays an encrypted result for 30 s only while the returned refresh token is still current. Every authenticated request rechecks the session, device and account.
- Database: 0001 is the reference schema verbatim, 0002 adds auth adjustments and functions, 0003 the runtime grants. Auth functions are `SECURITY DEFINER`, owned by the non-login `mf_fn_auth`, `search_path` pinned, `EXECUTE` revoked from PUBLIC and granted only to `mf_auth_service`. The function owner has narrow policies on auth tables; the API's auth login can call functions and read nothing. The user login works under FORCE RLS with `app.owner_id` set per transaction.
- No request logging, no bodies in errors, `Cache-Control: no-store` on errors, 16 kB JSON limit.
- CI: format, lint, typecheck, build, `npm audit`, integration tests against PostgreSQL 16.

## Tests (56)

AUTH-01..10, 19..27; PF-02, 12, 18, 25..28, 30, 31; PRIV-01..06, 13, 14; INF05 (no echo), INF09; migration idempotency, edited-file refusal and rollback.

## Contract gaps (proposed for doc 36)

- C30 `account.email` plaintext replaced by `email_digest` (unique) + `email_ciphertext`.
- C31 `auth_challenge` needs `email_ciphertext` and `created_at` for delivery and cooldown.
- C32 `auth_replay` table for exact retry of challenge/verify/enroll (AUTH-24..27); the draft only covered refresh.
- C33 Access token format is not specified; HS256 with `sub`, `sid`, `did`, 10 min is used.

## Open owner decisions (block deployment, not development)

- E-mail provider for codes: none chosen; production refuses to start without one.
- Rate-limit thresholds and the shared limiter: current values are proposals from doc 27; network limits are per instance.
- Retention of challenges, replay rows and token history: no purge job until legal review (doc 50).
- Region and hosting provider (doc 34): nothing provisioned.
