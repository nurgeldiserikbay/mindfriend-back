# S4-02 Consents, change feed, snapshot and guest import

Sources: docs 26, 46, OpenAPI `Sync`, `SyncChange`, `SyncResponse`, `Consent`.

## Done

- `POST /v1/consents` (sync, diary_sync, ai, analytics): append-only revisions, change-feed entry, exact retry by Idempotency-Key returns the same Ack, a reused key with another body is 422.
- `POST /v1/sync`: up to 100 changes per batch, then one page of the owner feed.
  - Kinds handled now: `observation`, `checkIn`, `goal`, `journalEntry`. `taskEvent`, `enrollmentChange` and `taskCreate` need the published catalogue and the guest import; until then each such operation is answered `invalid` and nothing is stored.
  - Sync consent is required for the whole request (403 `consent_required`); journal needs `sync` and `diary_sync` and is hidden from the feed without them.
  - Every operation is its own transaction: owner feed lock, consent recheck under the lock, idempotency by operation id and canonical payload hash, revision check (`baseRevision` 0 creates, otherwise must equal current), write, feed append. Duplicates return the original revision; a changed payload under the same operation id is `invalid`; a later operation on an entity that already failed in the batch is `conflict`.
  - Server-side checks: IANA zone exists, screen minutes ≤ actual local day length (23/24/25 h), coverage/value and count-metric rules.
  - Cursor tokens are opaque, HMAC-bound to owner and protocol version. Null cursor starts from zero only while the retention floor is zero. Below floor or above the owner high watermark returns `resetRequired` with no mutation applied.
- Request body limit: 2 MB on `/v1/sync`, 16 kB elsewhere.

## Tests (18 new)

SYNC-01, 04, 05, 14, 19, 29, 32, 41, 42, 46, 49; S01, S03, S05; AUTH-23; journal consent; DST day length.

## S4-02b Snapshot and guest import

- `POST /v1/sync/snapshot`: the first call captures, under the owner feed lock, the feed watermark and an immutable projection (consents, goals, enrollments, tasks, observations, check-ins, journal ciphertext only with diary consent). Pages of 100 with a token bound to owner, device, snapshot, ordinal, consent revisions and expiry (15 min). Unknown, tampered, foreign-device, expired or consent-changed tokens return 409 `snapshot_reset_required`. More than 10 000 items fails with 422 and nothing partial (proposed cap; the byte quota needs load testing). Expired snapshots are purged with their items on the next capture.
- `POST /v1/me/import/preview` and `/commit` (doc 38): explicit categories only (goals, enrollments, tasks, observations, check-ins; journal, restrictions and credentials cannot be expressed), at most 500 records and 1 MiB, rejects unselected categories, duplicate local ids, missing dependencies, unknown cards, unapproved content versions and unknown zones. The selection is staged encrypted and bound to the sync consent revision and the cloud enrollment revision. Commit rechecks all of them under the feed lock, applies everything or nothing, keeps local ids when free, writes provenance and feed entries and never creates task events from imported status. Conflicting active programs need `keepCloud` (guest history only) or `useGuest` (cloud program stopped, history kept); `noConflict` then fails with 409. Exact retry with the same Idempotency-Key returns the earlier result.

Tests (19 new): SYNC-17, 18, 19, 24, 33–37, 40; IT01–IT06, IT08, IT09, IT10, IT21; AUTH-12, AUTH-13.

## Still open

- `taskEvent`, `enrollmentChange` and `taskCreate` sync kinds, safety-hold endpoints, direct entity routes: next, together with the catalogue publication from S5.
- Snapshot and import tables are reached by the runtime role under FORCE RLS; doc 46 asks for scoped functions before direct grants. Review item.

## Contract gaps

- C34 `consent` needs a stable `id` for the Ack and the change feed.
- C35 No delete operation exists for observation, check-in, goal or journal; tombstones currently only come from account deletion (S4-03).
- C37 Import commit returns only `Success`; the client cannot learn server ids. Local ids are kept when free, so mapping is usually identity; provenance stores it.
- C38 Enrollment import records need `timezone` and `locale`, which `EnrollmentView` lacks; added at record level.
- C36 Batch-level Idempotency-Key on `/sync` is required by the OpenAPI but per-operation ids already deduplicate; the header is validated and otherwise unused.
