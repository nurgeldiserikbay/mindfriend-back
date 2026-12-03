-- 0010: enrollment plan, lifecycle history and offline task creation
-- (C24/C64, owner decision 2026-12-03). The device builds the plan and
-- tasks offline; the server validates and stores them. The plan shares the
-- enrollment row and revision; rows from before C24 have no plan.
ALTER TABLE public.enrollment
  ADD COLUMN stage text CHECK (stage IN ('selection', 'practice', 'consolidation', 'maintenance')),
  ADD COLUMN task_cap integer CHECK (task_cap BETWEEN 0 AND 3),
  ADD COLUMN available_start integer CHECK (available_start BETWEEN 0 AND 1439),
  ADD COLUMN available_end integer CHECK (available_end BETWEEN 1 AND 1440),
  ADD COLUMN quiet_start integer CHECK (quiet_start BETWEEN 0 AND 1439),
  ADD COLUMN quiet_end integer CHECK (quiet_end BETWEEN 0 AND 1439),
  ADD COLUMN start_local_date date,
  ADD COLUMN baseline_start_local_date date,
  ADD CONSTRAINT enrollment_plan_complete CHECK (
    (stage IS NULL) = (task_cap IS NULL) AND (stage IS NULL) = (available_start IS NULL)
    AND (stage IS NULL) = (available_end IS NULL) AND (stage IS NULL) = (quiet_start IS NULL)
    AND (stage IS NULL) = (quiet_end IS NULL) AND (stage IS NULL) = (start_local_date IS NULL)),
  ADD CONSTRAINT enrollment_plan_window CHECK (available_end IS NULL OR available_end > available_start);

-- Append-only lifecycle history: codes only, never free text.
CREATE TABLE public.enrollment_transition (
  owner_id uuid, id uuid, enrollment_id uuid NOT NULL,
  kind text NOT NULL CHECK (kind IN ('state', 'stage', 'cause', 'review')),
  from_value text CHECK (from_value IS NULL OR from_value ~ '^[a-z_]{1,40}$'),
  to_value text NOT NULL CHECK (to_value ~ '^[a-z_]{1,40}$'),
  occurred_at timestamptz NOT NULL,
  revision bigint NOT NULL DEFAULT 1 CHECK (revision = 1),
  PRIMARY KEY (owner_id, id),
  FOREIGN KEY (owner_id, enrollment_id) REFERENCES public.enrollment
);
CREATE INDEX enrollment_transition_enrollment
  ON public.enrollment_transition(owner_id, enrollment_id, occurred_at);
ALTER TABLE public.enrollment_transition ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.enrollment_transition FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON public.enrollment_transition
  USING (owner_id = nullif(current_setting('app.owner_id', true), '')::uuid)
  WITH CHECK (owner_id = nullif(current_setting('app.owner_id', true), '')::uuid);
GRANT SELECT, INSERT ON public.enrollment_transition TO mf_user_runtime;
CREATE POLICY fn_export ON public.enrollment_transition FOR SELECT TO mf_fn_export USING (true);
GRANT SELECT ON public.enrollment_transition TO mf_fn_export;
CREATE POLICY fn_deletion ON public.enrollment_transition TO mf_fn_deletion USING (true) WITH CHECK (true);
GRANT SELECT, INSERT, UPDATE, DELETE ON public.enrollment_transition TO mf_fn_deletion;

ALTER TABLE public.sync_change DROP CONSTRAINT sync_change_entity_type_check,
  ADD CONSTRAINT sync_change_entity_type_check CHECK (entity_type IN
    ('enrollment', 'enrollmentTransition', 'task', 'observation', 'checkIn', 'consent', 'goal', 'journalEntry'));
ALTER TABLE public.sync_snapshot_item DROP CONSTRAINT sync_snapshot_item_entity_type_check,
  ADD CONSTRAINT sync_snapshot_item_entity_type_check CHECK (entity_type IN
    ('enrollment', 'enrollmentTransition', 'task', 'observation', 'checkIn', 'consent', 'goal', 'journalEntry'));

-- Purge manifest and export categories include the transition history.
-- Replaced as their owners, as in 0006.
GRANT CREATE ON SCHEMA public TO mf_fn_export, mf_fn_deletion;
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
    'goal', 'observation', 'check_in', 'journal_entry', 'consent', 'terms_acceptance',
    'import_preview', 'import_provenance', 'idempotency', 'sync_change', 'sync_owner_state',
    -- 6 device, then the account itself
    'device', 'account']
$$;
RESET ROLE;
SET ROLE mf_fn_export;
CREATE OR REPLACE FUNCTION public.export_read_page(
  p_job uuid, p_lease uuid, p_kind text, p_after uuid, p_limit int)
RETURNS TABLE(id uuid, body jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE j public.export_job := public.export_leased(p_job, p_lease); b text; v_table text;
  v_diary boolean;
BEGIN
  IF j.id IS NULL THEN RAISE EXCEPTION 'lease_lost'; END IF;
  b := public.export_blocker(j);
  IF b IS NOT NULL THEN RAISE EXCEPTION '%', b; END IF;
  IF p_limit < 1 OR p_limit > 500 THEN RAISE EXCEPTION 'bad_limit'; END IF;
  IF p_kind = 'account' THEN
    RETURN QUERY SELECT a.id, jsonb_build_object('createdAt', a.created_at,
        'emailCiphertext', encode(a.email_ciphertext, 'base64'))
      FROM public.account a WHERE a.id = j.owner_id AND (p_after IS NULL OR a.id > p_after);
    RETURN;
  END IF;
  IF p_kind = 'journalEntries' THEN
    SELECT coalesce((SELECT c.granted FROM public.consent c WHERE c.owner_id = j.owner_id
        AND c.purpose = 'diary_sync' ORDER BY c.revision DESC LIMIT 1), false)
      AND coalesce((SELECT c.granted FROM public.consent c WHERE c.owner_id = j.owner_id
        AND c.purpose = 'sync' ORDER BY c.revision DESC LIMIT 1), false)
      INTO v_diary;
    IF NOT v_diary THEN RETURN; END IF;
    RETURN QUERY SELECT x.id, (to_jsonb(x) - 'owner_id' - 'ciphertext')
        || jsonb_build_object('ciphertext', encode(x.ciphertext, 'base64'))
      FROM public.journal_entry x
      WHERE x.owner_id = j.owner_id AND x.deleted_at IS NULL
        AND (p_after IS NULL OR x.id > p_after)
      ORDER BY x.id LIMIT p_limit;
    RETURN;
  END IF;
  v_table := CASE p_kind
    WHEN 'devices' THEN 'device'
    WHEN 'consents' THEN 'consent'
    WHEN 'termsAcceptances' THEN 'terms_acceptance'
    WHEN 'goals' THEN 'goal'
    WHEN 'enrollments' THEN 'enrollment'
    WHEN 'tasks' THEN 'task_occurrence'
    WHEN 'taskEvents' THEN 'task_event'
    WHEN 'enrollmentTransitions' THEN 'enrollment_transition'
    WHEN 'observations' THEN 'observation'
    WHEN 'checkIns' THEN 'check_in'
    WHEN 'adaptationProposals' THEN 'adaptation_proposal'
  END;
  IF v_table IS NULL THEN RAISE EXCEPTION 'bad_kind'; END IF;
  IF v_table = 'terms_acceptance' THEN
    -- No key column: a stable synthetic id from the row content.
    RETURN QUERY SELECT k.id, k.body FROM (
        SELECT md5(to_jsonb(t)::text)::uuid AS id, to_jsonb(t) - 'owner_id' AS body
        FROM public.terms_acceptance t WHERE t.owner_id = j.owner_id) k
      WHERE p_after IS NULL OR k.id > p_after ORDER BY k.id LIMIT p_limit;
    RETURN;
  END IF;
  RETURN QUERY EXECUTE format(
    'SELECT t.id, to_jsonb(t) - ''owner_id'' FROM public.%I t
     WHERE t.owner_id = $1 AND ($2::uuid IS NULL OR t.id > $2) ORDER BY t.id LIMIT $3', v_table)
    USING j.owner_id, p_after, p_limit;
END $$;
RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM mf_fn_export, mf_fn_deletion;
