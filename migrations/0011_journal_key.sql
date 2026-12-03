-- 0011: ADR-29 end-to-end encrypted journal sync. The server keeps the
-- account journal key only wrapped by a passphrase-derived key and can
-- never unwrap it (docs 40 ADR-29, 46 Journal sync).
CREATE TABLE public.journal_key (
  owner_id uuid PRIMARY KEY REFERENCES public.account(id),
  key_version integer NOT NULL CHECK (key_version > 0),
  revision bigint NOT NULL CHECK (revision > 0),
  kdf_salt bytea NOT NULL CHECK (octet_length(kdf_salt) BETWEEN 16 AND 64),
  kdf_memory_kib integer NOT NULL CHECK (kdf_memory_kib BETWEEN 19456 AND 1048576),
  kdf_iterations integer NOT NULL CHECK (kdf_iterations BETWEEN 2 AND 10),
  kdf_parallelism integer NOT NULL CHECK (kdf_parallelism BETWEEN 1 AND 4),
  wrapped_key bytea NOT NULL CHECK (octet_length(wrapped_key) BETWEEN 45 AND 192),
  updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.journal_key ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.journal_key FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON public.journal_key
  USING (owner_id = nullif(current_setting('app.owner_id', true), '')::uuid)
  WITH CHECK (owner_id = nullif(current_setting('app.owner_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE ON public.journal_key TO mf_user_runtime;
CREATE POLICY fn_deletion ON public.journal_key TO mf_fn_deletion USING (true) WITH CHECK (true);
GRANT SELECT, INSERT, UPDATE, DELETE ON public.journal_key TO mf_fn_deletion;

-- Account deletion removes the envelope with the entries. Replaced as its
-- owner, as in 0010.
GRANT CREATE ON SCHEMA public TO mf_fn_deletion;
SET ROLE mf_fn_deletion;
CREATE OR REPLACE FUNCTION public.deletion_manifest()
RETURNS text[]
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT ARRAY[
    -- 1 identity-bound credentials (by e-mail digest) and auth replays
    'pending_enrollment', 'auth_challenge', 'auth_replay',
    -- 2 export tokens and jobs after durable artifact handoff
    'export_token', 'export_job',
    -- 3 staging and sessions
    'sync_snapshot_item', 'sync_snapshot', 'refresh_retry', 'refresh_token_history', 'auth_session',
    -- 4 program state
    'task_event', 'task_occurrence', 'adaptation_proposal', 'enrollment_transition', 'enrollment',
    -- 5 remaining owner records
    'goal', 'observation', 'check_in', 'journal_entry', 'journal_key', 'consent', 'terms_acceptance',
    'import_preview', 'import_provenance', 'idempotency', 'sync_change', 'sync_owner_state',
    -- 6 device, then the account itself
    'device', 'account']
$$;
RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM mf_fn_deletion;
