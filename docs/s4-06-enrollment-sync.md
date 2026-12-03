# S4-06: enrollment plan, lifecycle history and offline tasks (C24/C64)

Owner decision 2026-12-03: the device builds the plan and tasks offline; the
server validates and stores them and other devices receive them. Contract:
docs API 0.15 and `46-sync-reconciliation.md` (C24/C64 section).

## Migration 0010

- `enrollment` gains the plan: `stage`, `task_cap` (0–3), `available_start`,
  `available_end`, `quiet_start`, `quiet_end` (minutes of the local day),
  `start_local_date`, `baseline_start_local_date`. Set together; rows from
  before C24 have no plan (`plan: null` in views).
- `enrollment_transition`: append-only codes (`state`, `stage`, `cause`,
  `review`; `^[a-z_]{1,40}$`), RLS, runtime `SELECT, INSERT` only; included
  in the purge manifest and the export (`enrollmentTransitions.json`).
- Feed and snapshot entity types include `enrollmentTransition`.

## Sync kinds

| kind | rules |
|---|---|
| `enrollment` | whole state and plan under one revision. baseRevision 0 creates (approved, unexpired version; `draft`, `baseline`, `active` or `paused`); later revisions replace. Program, version, locale and start dates are immutable (`invalid`, `immutable_field`); terminal stays terminal (`invalid_transition`); leaving the pause while held is `safety_hold_active`; a second running program is `primary_enrollment_exists`. Hold fields are not accepted. |
| `enrollmentTransition` | created once (`append_only` for a second write); enrollment must exist (`enrollment_unknown`). |
| `taskCreate` | card must belong to the pinned version (`invalid`, `card`); refused while held (`safety_hold_active`) or when draft/terminal (`enrollment_not_active`); a paused program still accepts tasks made before the pause. Natural key enrollment+card+sequence: a later id gets `natural_key_taken` with `canonicalId`. |

`SyncResult` now carries `code` for conflicts and invalid results, and
`canonicalId` for `natural_key_taken`. `POST /v1/enrollments` (`{id,
enrollment}`) applies the `enrollment` rules online and answers 201.

Enrollment and task views are fuller: enrollment adds `locale`, `timezone`,
`pausedFrom`, `plan`; task adds `enrollmentId`, `sequence`, the stored
`effectiveStatus` next to the derived `status`, `lastEventSequence` and the
schedule (`intendedTime`, `timezone`, `offsetMinutes`, `windowStart`,
`windowEnd`). Snapshot payloads equal the feed payloads (tested).

Stage changes come only from an accepted weekly-review proposal on the
device; the server checks values, not origin.

Tests: `test/program/enrollment-sync.test.ts`.

## C69: date-only reschedule

`rescheduled` needs `localDate` and `timezone`; `windowStart`/`windowEnd` are both set or both null/absent. A date-only reschedule clears the stored window (docs 46 C69, openapi 0.16.0-draft). Tests: `program.test.ts` (clear, half window refused, timed again) and SYNC-51 in `enrollment-sync.test.ts`.

## ADR-29: end-to-end encrypted journal sync

`GET/PUT /v1/journal-key` store the passphrase-wrapped account journal key (migration 0011 `journal_key`, needs sync + diary_sync; PUT checks expectedRevision and keyVersion current or current+1). Sync kind `journalDelete` clears the ciphertext, sets deleted_at and emits a `journalEntry` tombstone; any later write on a deleted entry is `conflict` `deleted`. `DELETE /v1/journal` purges the cloud copy (ciphertext cleared, deleted_at set, no feed tombstones, so devices keep their entries; later writes conflict `deleted`) and keeps the envelope. Account deletion removes `journal_key`. Tests: `test/sync/journal.test.ts`.
