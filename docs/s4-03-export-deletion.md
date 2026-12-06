# S4-03a Export, account deletion, artifact cleanup

Docs: 50 (retention and deletion contract, purge manifest, durable object
cleanup), 51 (privileged functions, export issuance and redemption), 27
(recent authentication). Migration `0006_export_deletion.sql`.

## Boundaries

Every lifecycle path is a `SECURITY DEFINER` function with a fixed
`search_path`, owned by a non-login role with narrow RLS policies:

| Owner | Functions | Callers |
|---|---|---|
| `mf_fn_export` | `export_request`, `export_status`, `export_issue_token`, `export_redeem`, `export_stream_check` | `mf_auth_service` (API) |
| `mf_fn_export` | `export_claim`, `export_heartbeat`, `export_read_page`, `export_begin_upload`, `export_finish`, `export_fail` | `mf_export_worker` |
| `mf_fn_deletion` | `account_request_deletion` | `mf_auth_service` |
| `mf_fn_deletion` | `deletion_claim`, `deletion_heartbeat`, `deletion_purge_batch`, `deletion_finish`, `deletion_release`, `cleanup_claim`, `cleanup_done` | `mf_deletion_worker` |
| `mf_fn_deletion` | `owner_lock_active` | `mf_user_runtime` |

No function takes an owner id: the API passes session and device ids, the
workers pass job and lease ids. Nothing has PUBLIC execute; no runtime or
worker login can read lifecycle tables directly (tested).

New logins in `db/roles.sql`: `mf_worker_export`, `mf_worker_deletion`.
Worker process: `npm run worker` (`src/worker/main.ts`) with
`DATABASE_URL_EXPORT_WORKER`, `DATABASE_URL_DELETION_WORKER`, the three keys
and `ARTIFACT_DIR`.

## Export

- `POST /v1/me/export` (recent auth ≤ 10 min): one pending job per owner; an
  exact retry or a new key while pending returns the running job. The job
  records the sync and diary consent revisions it was created under.
- Worker: lease 60 s with `SKIP LOCKED`, heartbeat per page; every page
  rechecks lease, active account and consent revisions. A changed revision
  (revoke, even if regranted) fails the job `consent_changed` (RET-02, RET-10).
  Journal ciphertext stays device-encrypted and is included only while both
  sync and diary sync are granted. The archive is a ZIP (`manifest.json`,
  `account.json` with the decrypted e-mail, one JSON file per category, no
  owner ids), sealed with AES-256-GCM under the data key and bound to its
  object key. Upload intent is registered in `artifact_cleanup` before the
  write; a stale lease can neither read nor publish, and its object is due for
  cleanup (PF-05, RET-25).
- `POST /v1/me/export/{id}/download` (recent auth): random token, only its
  keyed digest stored, expiry `min(now + 5 min, job expiry)`, bound to session
  and device. Exact replay of the same Idempotency-Key returns the same token
  from an encrypted receipt while it is live and unused; afterwards 409
  `download_token_used`, never a second token. `Cache-Control: no-store`.
- `POST /v1/me/export/{id}/redeem` (recent auth): consumption commits before
  any byte; one of concurrent requests wins (PF-32); used, expired or unknown
  tokens answer 409 `download_token_invalid`. The archive is verified against
  its SHA-256 digest, decrypted and streamed in 64 KiB chunks with an
  authorization recheck every 1 MiB; revocation ends the stream (PF-36).

## Deletion

- `DELETE /v1/me` (recent auth): one transaction under the identity lock and
  the account row lock marks the account `deleting`, writes `deletion_job` and
  the minimal `deletion_ledger` row (owner id, timestamps, retain-until),
  revokes every session family and refresh history, deletes retry ciphertext
  and auth replays, consumes pending enrollment credentials and challenges for
  the identity, deletes download tokens, cancels pending exports and makes all
  artifacts due for cleanup.
- Exact retry (RET-13): the requesting session was revoked by the request
  itself, so the route verifies only the access token signature and lets the
  function accept a replay from exactly that session with the same key.
- Serialization (RET-09): every user-runtime transaction calls
  `owner_lock_active()`, which share-locks the account row and requires it
  active; deletion takes the row exclusively. A deleting account gets 401 on
  every route, refresh included.
- Purge worker: bounded batches (500 rows) in the doc 50 manifest order
  (`deletion_manifest()`): identity credentials, export tokens/jobs after
  durable artifact handoff, snapshots, retries, refresh history, sessions,
  program state, remaining owner records, device, account. Lease-fenced;
  a crashed worker's lease expires and another worker continues (RET-29).
- `deletion_finish` completes only when no row with the owner id is left in
  any table found from the catalog (not the manifest) and every artifact is
  verified deleted (RET-26); then `live_purged_at` is recorded. Job and ledger
  have no account FK and survive.

## Artifact cleanup

`artifact_cleanup` holds every object key from upload intent on: due at job
expiry, or immediately on failure, cancellation, deletion or a lost lease.
The worker deletes, then checks absence; verification is refused while an
upload may still land (`upload_until`) and failures back off exponentially
up to one hour (RET-24, RET-25). A live, deliverable export is never removed.
After verified removal an expired job loses its object reference and reads
`expired`.

## Tests (26 new)

Export: flow and archive content, PF-32/35 single redemption, download
idempotency, PF-33, recent auth on all three routes, not-ready/foreign/unknown
jobs, PF-34, RET-02/RET-10, journal exclusion, PF-36 stream check, PF-04
concurrent claim, PF-05/06 stale lease and late upload, live vs expired
cleanup, RET-24, RET-25.
Deletion: recent auth, AUTH-16/RET-19 revocation and closed paths, RET-13,
PF-08/RET-03, RET-09 serialization, RET-14/RET-16, RET-27/28/PF-10 full purge
with unrelated owner and catalog preserved, RET-26, RET-29, RET-30 manifest vs
schema, PF-11/PF-12 privileges.

## Owner decisions (deployment blockers)

- Object storage provider and region, including how "all versions deleted" is
  verified. Only a filesystem store exists; production refuses to start.
- Proposed values: export lifetime 24 h, download token 5 min, export size
  cap 50 MiB uncompressed, ledger retention 60 days (covers 30-day backups),
  worker lease 60 s, purge batch 500. All need owner/legal/security approval.

## Next (S4-03b)

Retention purge of expired staging, tokens, challenges, retries, feed and
idempotency receipts; independent deletion ledger outside the database;
restore replay and recovery gate (doc 53 DR-*).

## Contract gaps

- C39 `export_job` needs consent revisions, artifact digest/size,
  completion time, failure reason and an idempotency key digest.
- C40 `export_token` needs session, device, idempotency key, request digest
  and the sealed issuance result for exact replay.
- C41 `artifact_cleanup` needs `job_id` and an upload deadline to fence late
  uploads; `deletion_job` needs the request key digest for exact retry.
- C42 Export, deletion and lease functions need `mf_fn_export` and
  `mf_fn_deletion` owners and two worker logins not named in doc 47.

# S4-03b Retention purge and restore replay

Migration `0007_retention_recovery.sql`; docs 50 and 53.

## Retention purge

`retention_purge(limit, grace, feedAge, receiptAge)` (worker loop
`retention`), bounded per item and idempotent (RET-07):

| Item | Removed when |
|---|---|
| OTP challenge | expiry + 24 h |
| Pending enrollment | expired or consumed (RET-15) |
| Refresh retry, auth replay | expired (read paths already refuse them: RET-18) |
| Snapshot and import staging | expired |
| Download token digest | expiry + 24 h |
| Pending export | past expiry → `expired`, intents due; failed/expired jobs removed once the artifact is verified gone |
| Refresh history, session | 24 h after the family's absolute expiry |
| Idempotency receipts | older than 90 days |
| Change feed | older than 90 days, per owner under the feed lock; the retention floor moves so older cursors reset (RET-04) |
| Cleanup receipts | 30 days after verified deletion |
| Deletion job and ledger row | after `retain_until`, only once live purge is complete (PF-16) |

## Independent deletion ledger

`DELETE /v1/me` is acknowledged only after the entry is appended to an
independent ledger (append-only, contiguous sequence, each entry HMAC'd and
chained to the previous). A failed append answers 503; the same key retried
appends once (idempotent per owner). The ledger sequence is mirrored into
`recovery_state` so a backup records how far it is covered.

Production store (C68, owner decision 2026-12-03): a separate Postgres
database (`LEDGER_STORE=postgres`, `LEDGER_DATABASE_URL`), never the main
one (config refuses the same host and database). Roles from
`db/ledger-roles.sql`: `mf_ledger_migrator` owns the database and runs
`npm run ledger:migrate` (`LEDGER_DATABASE_URL_MIGRATOR`,
`ledger-migrations/`); the API and restore gate log in as
`mf_ledger_writer`, which may only SELECT and INSERT. Triggers refuse
UPDATE, DELETE and TRUNCATE for everyone, owner included. Appends are
serialized with an advisory lock and verify the whole chain first; an
unmigrated database is `ledger_missing`, never an empty ledger. The file
ledger (`LEDGER_PATH`) is for development and tests; production refuses it.

Pruning (doc 50: the ledger is kept until every affected backup expired,
then removed), ledger migration `0002_checkpoint_pruning.sql`:
`npm run ledger:prune` (`LEDGER_DATABASE_URL_PRUNER`, login
`mf_ledger_pruner`, roles var `ledger_pruner_pw`; schedule daily) removes
the longest prefix of entries whose `retain_until` has passed, in one
transaction with a new checkpoint. A checkpoint stores the sequence and MAC
of the last entry it covers, is HMAC'd and chained to the previous
checkpoint, and is never removed; it holds no owner id. The remaining chain
is verified from the newest checkpoint, and sequences continue after it.
The database enforces the rule as well: only the pruner may DELETE, only
entries covered by a checkpoint and past `retain_until` by the database's
own clock; a checkpoint must anchor on an existing entry and move forward;
nobody may UPDATE. The restore gate refuses a backup whose watermark is
older than the newest checkpoint (`ledger_pruned_past_backup`): such a
backup is past retention and must not be restored. `retain_until`
(`LifecyclePolicy.ledgerRetainMs`) must therefore cover the backup
retention period; both values still need owner/legal approval.

## Restore gate

`npm run restore-gate` (`src/recovery/restore.ts`) on an isolated restore:
verify the ledger (missing, gap or tampering → exit 1 before any change:
DR04, DR17, RET-12), then `recovery_invalidate()` revokes every session and
refresh family, drops retry ciphertext, replays, enrollment credentials,
challenges, download tokens, snapshot and import staging, never republishes
restored exports (completed → expired, pending → cancelled), re-verifies
every cleanup receipt, clears all leases and bumps the generation (DR06,
DR09, DR13–DR16). Then every ledger entry after the backup's watermark is
replayed in sequence (`recovery_replay_deletion`: deletion wins, a gap
raises, a repeat is a no-op: DR01, DR03, DR05). The gate fails unless the
replay reaches the cutoff. Switching traffic is infrastructure and stays an
owner/ops step.

Tests (11 new): RET-01, RET-15, RET-18, RET-04, RET-07, PF-16, ledger
acknowledgement and outage, DR01/DR03/DR06/RET-06, DR13–DR16, DR04/RET-12,
DR17.

## Still open

- Atomic cutover/fencing mechanism (doc 53).
- DR02 (purpose consent revocation replay) needs consent revocations in the
  ledger; today a restore re-revokes sessions, so the client re-syncs consent
  state before any upload.
- DR08 content revocation reconciliation arrives with signed content (S5).
- DR10–DR12 are drills on real backups, not unit tests.

## Contract gaps

- C43 `recovery_state` (generation, ledger watermark) is not in the reference
  DDL.
