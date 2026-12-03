# S4-04 Enrollment changes, task events, safety hold

Docs: 23 (program states), 38 (task events, lateness), 45 (safety hold),
54 (sync operations). Migration `0008_program_operations.sql`.

All routes run as the owner (`mf_api_user`, row-level security), take an
`Idempotency-Key`, require the `sync` consent (403 otherwise) and append to
the change feed in the same transaction. The same operation sent through the
direct route and through `POST /v1/sync` is one operation (SYNC-01): the
idempotency row stores the canonical digest of `{op, entityId, payload}` and
the resulting view; an exact retry returns it, a changed payload is invalid
(422 / `invalid`).

## Enrollment changes

`PATCH /v1/enrollments/:id` with `{action, expectedVersion}`:

| action | from | to |
|---|---|---|
| `pause` | baseline, active, maintenance | paused (`paused_from` kept) |
| `resume` | paused, no safety hold | `paused_from` |
| `stop` | any non-terminal | stopped |
| `maintenance` | active | maintenance |

Stale `expectedVersion` is 409 `stale_revision`; any other move is 409
`invalid_transition`; `resume` while held is 409 `safety_hold_active`.

## Safety hold

- `POST /v1/enrollments/:id/safety-hold/activate` `{operationId}`: raises
  `hold_epoch`, sets the hold, pauses a non-terminal program (keeping
  `paused_from`) and expires pending adaptation proposals. Terminal programs
  stay terminal. Every new signal raises the epoch (HOLD-02, HOLD-09).
- `POST .../safety-hold/release` `{operationId, expectedHoldEpoch,
  expectedVersion, confirmed: true}`: needs the current epoch, otherwise 409
  `stale_hold`, so a newer activation always wins (HOLD-05, SYNC-11). The
  program stays paused; resume is a separate, explicit change (HOLD-04).
- No free text is accepted or stored; the hold records no reason.

## Task events

`POST /v1/tasks/:id/events` with `{operationId, type, occurredAt,
expectedVersion, ...}`. Types and transitions mirror the client
(`task_transitions`): `in_progress`, `done`, `skipped`, `rescheduled`
(new window, local date, time zone; only before the window ends),
`corrected` (names an earlier terminal event and a different status).
Completion after the window needs `lateConfirmed: true` (409
`late_confirmation_required`, IT15). Events more than 5 minutes in the future
are invalid. `expired` is derived, never stored. Unknown fields (notes,
free text) are rejected by strict schemas.

## Sync batch

`taskEvent` and `enrollmentChange` are now applied in `POST /v1/sync`. The
nested `operationId` must equal the outer one and `expectedVersion` must equal
`baseRevision` (SYNC-02); a later operation on the same entity in a batch
after a failure is `conflict` (SYNC-04). `enrollment`, `enrollmentTransition`
and `taskCreate` are applied too (C24/C64, see `s4-06-enrollment-sync.md`).

## Contract gaps

- C44 Server pause, stop and hold do not cancel task occurrences; the client
  records its own task events and syncs them. Doc 23 leaves it open.
- C45 `task_event.id` equals its `operation_id`, so an offline client can
  name the event it corrects before the server has seen it.
