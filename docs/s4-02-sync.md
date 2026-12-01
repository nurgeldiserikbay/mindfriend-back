# S4-02a Consents and change feed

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

## Next (S4-02b)

Snapshot (`/sync/snapshot`, SYNC-17/18/34–40), guest import preview/commit (doc 38 IT01–IT21) and the catalogue-bound kinds.

## Contract gaps

- C34 `consent` needs a stable `id` for the Ack and the change feed.
- C35 No delete operation exists for observation, check-in, goal or journal; tombstones currently only come from account deletion (S4-03).
- C36 Batch-level Idempotency-Key on `/sync` is required by the OpenAPI but per-operation ids already deduplicate; the header is validated and otherwise unused.
