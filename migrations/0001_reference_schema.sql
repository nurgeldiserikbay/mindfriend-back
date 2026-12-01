-- 0001: reference schema from mindfriend-docs contracts/postgres-draft.sql (docs main d34e321), applied verbatim.
-- Later migrations adjust it; contract gaps are listed in docs/s4-01-auth.md.
-- Documentation reference only; not a production migration.
-- PostgreSQL 15+. Retention, RLS deployment and migration tests pending.
CREATE TABLE account (
 id uuid PRIMARY KEY, email text NOT NULL UNIQUE,
 status text NOT NULL CHECK(status IN ('pending','active','deleting')),
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE device (
 owner_id uuid REFERENCES account(id), id uuid NOT NULL,
 revoked_at timestamptz, PRIMARY KEY(owner_id,id)
);
CREATE TABLE consent (
 owner_id uuid REFERENCES account(id), purpose text NOT NULL,
 revision bigint CHECK(revision>0), granted boolean NOT NULL,
 policy_version text NOT NULL, recorded_at timestamptz NOT NULL,
 PRIMARY KEY(owner_id,purpose,revision)
);
CREATE TABLE program_version (
 program_id text, version text, locale text CHECK(locale IN ('ru','kk','en')),
 content_hash text NOT NULL, status text NOT NULL CHECK(status IN ('draft','approved','revoked','retired')),
 expires_at timestamptz NOT NULL, PRIMARY KEY(program_id,version,locale)
);
CREATE TABLE program_card (
 program_id text NOT NULL, version text NOT NULL, locale text NOT NULL, card_id text NOT NULL,
 content_hash text NOT NULL, PRIMARY KEY(program_id,version,locale,card_id),
 FOREIGN KEY(program_id,version,locale) REFERENCES program_version
);
CREATE TABLE goal (
 owner_id uuid REFERENCES account(id), id uuid, metric text NOT NULL CHECK(metric IN ('screen_minutes','tasks_started','focus_intervals','routine_events')),
 target numeric CHECK(target IS NULL OR (target>=0 AND ((metric='screen_minutes' AND target<=1440) OR (metric<>'screen_minutes' AND target<=1000 AND target=trunc(target))))), revision bigint NOT NULL CHECK(revision>0), deleted_at timestamptz,
 PRIMARY KEY(owner_id,id)
);
CREATE TABLE enrollment (
 owner_id uuid REFERENCES account(id), id uuid,
 program_id text NOT NULL, version text NOT NULL, locale text NOT NULL,
 state text NOT NULL CHECK(state IN ('draft','baseline','active','maintenance','paused','completed','stopped')),
 safety_hold boolean NOT NULL DEFAULT false, hold_epoch bigint NOT NULL DEFAULT 0 CHECK(hold_epoch>=0), timezone text NOT NULL,
 revision bigint NOT NULL CHECK(revision>0),
 PRIMARY KEY(owner_id,id), UNIQUE(owner_id,id,program_id,version,locale),
 FOREIGN KEY(program_id,version,locale) REFERENCES program_version
);
CREATE UNIQUE INDEX one_primary_enrollment ON enrollment(owner_id)
 WHERE state IN ('baseline','active','maintenance','paused');
CREATE TABLE task_occurrence (
 owner_id uuid, id uuid, enrollment_id uuid NOT NULL, card_id text NOT NULL,
 program_id text NOT NULL, version text NOT NULL, locale text NOT NULL,
 sequence integer NOT NULL CHECK(sequence>0), local_date date NOT NULL,
 intended_time time, timezone text NOT NULL, offset_minutes integer,
 window_start timestamptz, window_end timestamptz, revision bigint NOT NULL CHECK(revision>0),
 PRIMARY KEY(owner_id,id), FOREIGN KEY(owner_id,enrollment_id,program_id,version,locale) REFERENCES enrollment(owner_id,id,program_id,version,locale),
 FOREIGN KEY(program_id,version,locale,card_id) REFERENCES program_card,
 UNIQUE(owner_id,enrollment_id,card_id,sequence),
 CHECK((window_start IS NULL AND window_end IS NULL) OR
 (window_start IS NOT NULL AND window_end IS NOT NULL AND window_end>window_start))
);
CREATE TABLE task_event (
 owner_id uuid, id uuid, occurrence_id uuid NOT NULL, operation_id uuid NOT NULL,
 event_type text NOT NULL CHECK(event_type IN ('in_progress','done','skipped','cancelled','rescheduled','corrected')),
 event_sequence bigint NOT NULL CHECK(event_sequence>0), occurred_at timestamptz NOT NULL, payload jsonb NOT NULL DEFAULT '{}',
 PRIMARY KEY(owner_id,id), UNIQUE(owner_id,operation_id), UNIQUE(owner_id,occurrence_id,event_sequence),
 FOREIGN KEY(owner_id,occurrence_id) REFERENCES task_occurrence
);
CREATE TABLE observation (timezone text NOT NULL, 
 owner_id uuid REFERENCES account(id), id uuid, metric text NOT NULL CHECK(metric IN ('screen_minutes','tasks_started','focus_intervals','routine_events')),
 source text NOT NULL CHECK(source IN ('manual','os')), local_date date NOT NULL,
 coverage text NOT NULL CHECK(coverage IN ('full','partial','missing')),
 value numeric, scope_hash text NOT NULL, revision bigint NOT NULL CHECK(revision>0),
 CHECK(value IS NULL OR (value>=0 AND (metric='screen_minutes' OR (source='manual' AND value<=1000 AND value=trunc(value))))), CHECK(metric='screen_minutes' OR source='manual'), PRIMARY KEY(owner_id,id), CHECK((coverage='missing' AND value IS NULL) OR (coverage<>'missing' AND value IS NOT NULL))
);
CREATE TABLE check_in (timezone text NOT NULL, 
 owner_id uuid REFERENCES account(id), id uuid, measure text NOT NULL CHECK(measure IN ('perceived_control','perceived_difficulty','perceived_fatigue','perceived_rest','perceived_tension','perceived_functioning','perceived_burden','wellbeing_change')),
 value numeric NOT NULL CHECK(value IN (0,1,2,3,4)), local_date date NOT NULL, revision bigint NOT NULL CHECK(revision>0),
 PRIMARY KEY(owner_id,id)
);
CREATE TABLE journal_entry (
 owner_id uuid REFERENCES account(id), id uuid, ciphertext bytea NOT NULL,
 key_version integer NOT NULL CHECK(key_version>0), revision bigint NOT NULL CHECK(revision>0),
 deleted_at timestamptz, PRIMARY KEY(owner_id,id)
);
CREATE TABLE adaptation_proposal (
 owner_id uuid, id uuid, enrollment_id uuid NOT NULL, base_revision bigint NOT NULL CHECK(base_revision>0),
 patch jsonb NOT NULL, status text NOT NULL CHECK(status IN ('pending','accepted','rejected','expired')),
 expires_at timestamptz NOT NULL, PRIMARY KEY(owner_id,id),
 FOREIGN KEY(owner_id,enrollment_id) REFERENCES enrollment
);
CREATE TABLE sync_change (
 owner_id uuid REFERENCES account(id), cursor bigint GENERATED ALWAYS AS IDENTITY,
 entity_type text NOT NULL CHECK(entity_type IN ('enrollment','task','observation','checkIn','consent','goal','journalEntry')), entity_id uuid NOT NULL, revision bigint NOT NULL CHECK(revision>0),
 tombstone boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(owner_id,cursor)
);
CREATE TABLE idempotency (
 owner_id uuid REFERENCES account(id), operation_id uuid, payload_hash text NOT NULL,
 result_ref text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(owner_id,operation_id)
);
CREATE TABLE content_approval (
 id uuid PRIMARY KEY, content_hash text NOT NULL, reviewer_id uuid NOT NULL,
 locale text NOT NULL CHECK(locale IN ('ru','kk','en')), decision text NOT NULL CHECK(decision IN ('approved','rejected')),
 expires_at timestamptz NOT NULL
);
CREATE TABLE audit_event (
 id uuid PRIMARY KEY, actor_id uuid NOT NULL, action text NOT NULL, target_id uuid,
 recorded_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE auth_session (
 owner_id uuid, id uuid, device_id uuid NOT NULL, refresh_digest bytea NOT NULL UNIQUE,
 issued_at timestamptz NOT NULL, recent_auth_at timestamptz NOT NULL, idle_expires_at timestamptz NOT NULL, absolute_expires_at timestamptz NOT NULL, revoked_at timestamptz,
 CHECK(recent_auth_at>=issued_at AND recent_auth_at<absolute_expires_at),
 CHECK(issued_at < idle_expires_at AND idle_expires_at <= absolute_expires_at),
 PRIMARY KEY(owner_id,id), FOREIGN KEY(owner_id,device_id) REFERENCES device
);
-- Restriction rules deliberately absent: local only.
-- Pending: OTP challenge storage, session rotation history, pending enrollment,
-- card-version FK, RLS roles/policies, tombstone retention, local SQLite counterpart,
-- transaction-level transition checks and executable migration validation.


-- Authentication extension; all digests keyed, no raw OTP or refresh tokens.
CREATE TABLE auth_challenge (
 id uuid PRIMARY KEY, email_digest bytea NOT NULL, device_id uuid NOT NULL,
 code_digest bytea NOT NULL, attempts integer NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5),
 expires_at timestamptz NOT NULL, consumed_at timestamptz
);
CREATE TABLE refresh_token_history (
 digest bytea PRIMARY KEY, owner_id uuid NOT NULL, session_id uuid NOT NULL,
 issued_at timestamptz NOT NULL, consumed_at timestamptz, revoked_at timestamptz,
 UNIQUE(owner_id,session_id,digest),
 FOREIGN KEY(owner_id,session_id) REFERENCES auth_session
);
CREATE TABLE import_preview (
 owner_id uuid REFERENCES account(id), id uuid, workspace_id uuid NOT NULL,
 selection_hash bytea NOT NULL, staged_ciphertext bytea NOT NULL, consent_revision bigint NOT NULL CHECK(consent_revision>0), cloud_revision bigint NOT NULL CHECK(cloud_revision>=0), expires_at timestamptz NOT NULL, consumed_at timestamptz,
 PRIMARY KEY(owner_id,id)
);
-- Example owner isolation. Runtime role must not own tables or have BYPASSRLS.
-- Set app.owner_id using transaction-local trusted server context, never client input.
ALTER TABLE device ENABLE ROW LEVEL SECURITY;
ALTER TABLE device FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON device USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
ALTER TABLE consent ENABLE ROW LEVEL SECURITY;
ALTER TABLE consent FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON consent USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
ALTER TABLE goal ENABLE ROW LEVEL SECURITY;
ALTER TABLE goal FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON goal USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
ALTER TABLE enrollment ENABLE ROW LEVEL SECURITY;
ALTER TABLE enrollment FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON enrollment USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
ALTER TABLE task_occurrence ENABLE ROW LEVEL SECURITY;
ALTER TABLE task_occurrence FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON task_occurrence USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
ALTER TABLE task_event ENABLE ROW LEVEL SECURITY;
ALTER TABLE task_event FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON task_event USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
ALTER TABLE observation ENABLE ROW LEVEL SECURITY;
ALTER TABLE observation FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON observation USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
ALTER TABLE check_in ENABLE ROW LEVEL SECURITY;
ALTER TABLE check_in FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON check_in USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
ALTER TABLE journal_entry ENABLE ROW LEVEL SECURITY;
ALTER TABLE journal_entry FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON journal_entry USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
ALTER TABLE adaptation_proposal ENABLE ROW LEVEL SECURITY;
ALTER TABLE adaptation_proposal FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON adaptation_proposal USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
ALTER TABLE sync_change ENABLE ROW LEVEL SECURITY;
ALTER TABLE sync_change FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON sync_change USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
ALTER TABLE idempotency ENABLE ROW LEVEL SECURITY;
ALTER TABLE idempotency FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON idempotency USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
ALTER TABLE auth_session ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_session FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON auth_session USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
ALTER TABLE refresh_token_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE refresh_token_history FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON refresh_token_history USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
ALTER TABLE import_preview ENABLE ROW LEVEL SECURITY;
ALTER TABLE import_preview FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON import_preview USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
-- Privileged auth lookup, deletion, background jobs and admin roles need separate
-- narrowly scoped reviewed policies; do not grant unrestricted runtime bypass.

-- Paused enrollment reserves the primary slot; stop it before starting another.
-- Owner account lookup must use a separately reviewed authentication role.

-- Export jobs and single-use token digests; atomic redemption checks owner, expiry and consent/deletion status.
CREATE TABLE export_job (
 owner_id uuid REFERENCES account(id), id uuid, status text NOT NULL CHECK(status IN ('pending','completed','failed','expired')),
 created_at timestamptz NOT NULL, expires_at timestamptz NOT NULL, object_key text,
 PRIMARY KEY(owner_id,id), CHECK(status <> 'completed' OR object_key IS NOT NULL),
 CHECK(expires_at>created_at AND expires_at<=created_at+interval '24 hours')
);
CREATE TABLE export_token (
 digest bytea PRIMARY KEY, owner_id uuid NOT NULL, job_id uuid NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL, consumed_at timestamptz,
 CHECK(expires_at>created_at AND expires_at<=created_at+interval '5 minutes'),
 CHECK(consumed_at IS NULL OR (consumed_at>=created_at AND consumed_at<expires_at)),
 FOREIGN KEY(owner_id,job_id) REFERENCES export_job ON DELETE CASCADE
);
ALTER TABLE export_job ENABLE ROW LEVEL SECURITY;
ALTER TABLE export_job FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON export_job USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
ALTER TABLE export_token ENABLE ROW LEVEL SECURITY;
ALTER TABLE export_token FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON export_token USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);

-- Projection is updated atomically with event append; expiry remains derived.
ALTER TABLE task_occurrence ADD COLUMN effective_status text NOT NULL DEFAULT 'planned' CHECK(effective_status IN ('planned','in_progress','done','skipped','cancelled'));
ALTER TABLE task_occurrence ADD COLUMN last_event_sequence bigint NOT NULL DEFAULT 0 CHECK(last_event_sequence>=0);
CREATE TABLE import_provenance (
 owner_id uuid NOT NULL, preview_id uuid NOT NULL, category text NOT NULL, local_id uuid NOT NULL, server_id uuid NOT NULL,
 PRIMARY KEY(owner_id,preview_id,category,local_id), FOREIGN KEY(owner_id) REFERENCES account(id)
 -- preview_id is a historical correlation identifier, not a live staging FK.
);
ALTER TABLE import_provenance ENABLE ROW LEVEL SECURITY;
ALTER TABLE import_provenance FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON import_provenance USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
-- Imported task snapshots must not be treated as verified events; provenance retained separately from staged payload.

-- Background worker persistence; scoped worker functions must be reviewed before grants.
ALTER TABLE export_job ADD COLUMN lease_id uuid, ADD COLUMN lease_until timestamptz, ADD COLUMN worker_id uuid;
ALTER TABLE export_job ADD CONSTRAINT export_lease_consistency CHECK ((lease_id IS NULL AND lease_until IS NULL AND worker_id IS NULL) OR (lease_id IS NOT NULL AND lease_until IS NOT NULL AND worker_id IS NOT NULL));
CREATE TABLE deletion_job (
 id uuid PRIMARY KEY, owner_id uuid NOT NULL UNIQUE, status text NOT NULL CHECK(status IN ('pending','running','completed','failed')),
 created_at timestamptz NOT NULL, completed_at timestamptz, lease_id uuid, lease_until timestamptz, worker_id uuid,
 CHECK ((lease_id IS NULL AND lease_until IS NULL AND worker_id IS NULL) OR (lease_id IS NOT NULL AND lease_until IS NOT NULL AND worker_id IS NOT NULL)),
 CHECK ((status='completed') = (completed_at IS NOT NULL))
);
-- No account FK: deletion evidence must survive account removal.
CREATE TABLE deletion_ledger (
 owner_id uuid PRIMARY KEY, requested_at timestamptz NOT NULL, live_purged_at timestamptz,
 retain_until timestamptz NOT NULL CHECK(retain_until>requested_at)
);
CREATE INDEX deletion_claim ON deletion_job(status,lease_until,created_at);
CREATE INDEX export_claim ON export_job(status,lease_until,created_at);
-- No runtime grants to deletion tables. Restore replay and worker functions are privileged.

-- Lease ownership is legal only while a job is eligible for processing.
ALTER TABLE export_job ADD CONSTRAINT export_lease_status CHECK (lease_id IS NULL OR status='pending');
ALTER TABLE deletion_job ADD CONSTRAINT deletion_lease_status CHECK ((status='running') = (lease_id IS NOT NULL));

-- Serialize owner feed publication before allocating a cursor; identity alone is not commit order.
CREATE TABLE sync_owner_state (
 owner_id uuid PRIMARY KEY REFERENCES account(id), retention_floor bigint NOT NULL DEFAULT 0 CHECK(retention_floor>=0)
);
ALTER TABLE sync_owner_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE sync_owner_state FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON sync_owner_state USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
CREATE INDEX sync_change_retention ON sync_change(owner_id,created_at,cursor);

-- Server snapshot materialization: immutable authorized projection, never live pagination.
CREATE TABLE sync_snapshot (
 owner_id uuid NOT NULL, id uuid NOT NULL, device_id uuid NOT NULL,
 consent_revision bigint NOT NULL CHECK(consent_revision>0), snapshot_cursor bigint NOT NULL CHECK(snapshot_cursor>=0),
 created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL,
 PRIMARY KEY(owner_id,id), FOREIGN KEY(owner_id,device_id) REFERENCES device,
 CHECK(expires_at>created_at)
);
CREATE TABLE sync_snapshot_item (
 owner_id uuid NOT NULL, snapshot_id uuid NOT NULL, ordinal bigint NOT NULL CHECK(ordinal>0),
 entity_type text NOT NULL CHECK(entity_type IN ('enrollment','task','observation','checkIn','consent','goal','journalEntry')), entity_id uuid NOT NULL, revision bigint NOT NULL CHECK(revision>0),
 tombstone boolean NOT NULL, payload jsonb,
 PRIMARY KEY(owner_id,snapshot_id,ordinal), UNIQUE(owner_id,snapshot_id,entity_type,entity_id),
 FOREIGN KEY(owner_id,snapshot_id) REFERENCES sync_snapshot(owner_id,id) ON DELETE CASCADE,
 CHECK((tombstone AND payload IS NULL) OR (NOT tombstone AND payload IS NOT NULL AND jsonb_typeof(payload)='object'))
);
ALTER TABLE sync_snapshot ENABLE ROW LEVEL SECURITY;
ALTER TABLE sync_snapshot FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON sync_snapshot USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
ALTER TABLE sync_snapshot_item ENABLE ROW LEVEL SECURITY;
ALTER TABLE sync_snapshot_item FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON sync_snapshot_item USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
CREATE INDEX sync_snapshot_expiry ON sync_snapshot(expires_at);

-- Pending enrollment is not an account. Encrypt normalized email using a service-managed key.
CREATE TABLE pending_enrollment (
 id uuid PRIMARY KEY, credential_digest bytea NOT NULL UNIQUE,
 email_digest bytea NOT NULL, email_ciphertext bytea NOT NULL, device_id uuid NOT NULL,
 terms_version text NOT NULL, issued_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL,
 consumed_at timestamptz, CHECK(expires_at>issued_at), CHECK(consumed_at IS NULL OR (consumed_at>=issued_at AND consumed_at<expires_at))
);
CREATE INDEX pending_enrollment_expiry ON pending_enrollment(expires_at);
CREATE TABLE terms_acceptance (
 owner_id uuid NOT NULL REFERENCES account(id), terms_version text NOT NULL,
 accepted_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(owner_id,terms_version)
);
ALTER TABLE terms_acceptance ENABLE ROW LEVEL SECURITY;
ALTER TABLE terms_acceptance FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON terms_acceptance USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);
-- No runtime grants on pending credentials or terms mutation; scoped auth transaction required.

-- Optional encrypted exact-retry result; never grant direct runtime access.
CREATE TABLE refresh_retry (
 owner_id uuid NOT NULL, session_id uuid NOT NULL, operation_key_digest bytea NOT NULL,
 request_digest bytea NOT NULL, consumed_digest bytea NOT NULL UNIQUE,
 result_refresh_digest bytea NOT NULL, result_ciphertext bytea NOT NULL, key_version integer NOT NULL CHECK(key_version>0),
 created_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
 CHECK(expires_at>created_at AND expires_at<=created_at+interval '30 seconds'),
 PRIMARY KEY(owner_id,session_id,operation_key_digest), FOREIGN KEY(owner_id,session_id) REFERENCES auth_session ON DELETE CASCADE,
 FOREIGN KEY(owner_id,session_id,consumed_digest) REFERENCES refresh_token_history(owner_id,session_id,digest) ON DELETE CASCADE
);
ALTER TABLE refresh_retry ENABLE ROW LEVEL SECURITY;
ALTER TABLE refresh_retry FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON refresh_retry USING (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid) WITH CHECK (owner_id = nullif(current_setting('app.owner_id',true),'')::uuid);

-- Durable artifact cleanup survives account and export-job removal.
CREATE TABLE artifact_cleanup (
 id uuid PRIMARY KEY, owner_id uuid NOT NULL, object_key text NOT NULL UNIQUE,
 created_at timestamptz NOT NULL DEFAULT now(), next_attempt_at timestamptz NOT NULL DEFAULT now(),
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts>=0),
 lease_id uuid, lease_until timestamptz, worker_id uuid, verified_deleted_at timestamptz,
 CHECK ((lease_id IS NULL AND lease_until IS NULL AND worker_id IS NULL) OR
        (lease_id IS NOT NULL AND lease_until IS NOT NULL AND worker_id IS NOT NULL)),
 CHECK (verified_deleted_at IS NULL OR (verified_deleted_at>=created_at AND lease_id IS NULL))
);
CREATE INDEX artifact_cleanup_claim ON artifact_cleanup(next_attempt_at,lease_until) WHERE verified_deleted_at IS NULL;
ALTER TABLE artifact_cleanup ENABLE ROW LEVEL SECURITY;
ALTER TABLE artifact_cleanup FORCE ROW LEVEL SECURITY;
-- No runtime policy or direct grant; scoped worker functions pending.
