-- 0006: account export, account deletion and durable artifact cleanup
-- (docs 50, 51; S4-03). Every path is a scoped SECURITY DEFINER function:
-- the API calls them as mf_auth_service, workers as mf_export_worker /
-- mf_deletion_worker. No caller ever supplies an owner id.

-- Export job: consent revisions it was created under, artifact metadata
-- and an idempotency key digest (contract gap C39).
ALTER TABLE public.export_job
  ADD COLUMN sync_revision bigint NOT NULL DEFAULT 0,
  ADD COLUMN diary_revision bigint NOT NULL DEFAULT 0,
  ADD COLUMN request_key_digest bytea,
  ADD COLUMN artifact_digest bytea,
  ADD COLUMN artifact_size bigint CHECK (artifact_size >= 0),
  ADD COLUMN completed_at timestamptz,
  ADD COLUMN failure text CHECK (failure IN
    ('cancelled', 'consent_changed', 'account_inactive', 'too_large', 'error')),
  ADD CONSTRAINT export_completed_fields CHECK (status <> 'completed' OR
    (artifact_digest IS NOT NULL AND artifact_size IS NOT NULL AND completed_at IS NOT NULL)),
  ADD CONSTRAINT export_failure_status CHECK ((failure IS NULL) = (status <> 'failed'));
CREATE UNIQUE INDEX export_job_request ON public.export_job(owner_id, request_key_digest);
CREATE UNIQUE INDEX export_job_one_pending ON public.export_job(owner_id) WHERE status = 'pending';

-- Download token: bound to the issuing session and device; the encrypted
-- issuance result allows exact replay of the same Idempotency-Key only.
ALTER TABLE public.export_token
  ADD COLUMN session_id uuid NOT NULL,
  ADD COLUMN device_id uuid NOT NULL,
  ADD COLUMN key_digest bytea NOT NULL,
  ADD COLUMN request_digest bytea NOT NULL,
  ADD COLUMN result_ciphertext bytea NOT NULL;
CREATE UNIQUE INDEX export_token_key ON public.export_token(owner_id, key_digest);
CREATE INDEX export_token_expiry ON public.export_token(expires_at);

-- Upload intent: an object key is registered before any external write and
-- cannot be verified deleted while an upload may still land (RET-25).
ALTER TABLE public.artifact_cleanup
  ADD COLUMN job_id uuid,
  ADD COLUMN upload_until timestamptz NOT NULL DEFAULT now();

-- Deletion replay: the request key lets an exact retry from the revoked
-- requesting session read its own job (RET-13).
ALTER TABLE public.deletion_job ADD COLUMN request_key_digest bytea;
ALTER TABLE public.deletion_job ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.deletion_job FORCE ROW LEVEL SECURITY;
ALTER TABLE public.deletion_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.deletion_ledger FORCE ROW LEVEL SECURITY;

-- Narrow policies for the two function owners (doc 51 Security).
DO $$
DECLARE t text;
BEGIN
  -- Row locks (FOR SHARE) need UPDATE privilege; export bodies never update these.
  FOREACH t IN ARRAY ARRAY['account','device','auth_session'] LOOP
    EXECUTE format('CREATE POLICY fn_export ON public.%I TO mf_fn_export USING (true)', t);
    EXECUTE format('GRANT SELECT, UPDATE ON public.%I TO mf_fn_export', t);
  END LOOP;
  FOREACH t IN ARRAY ARRAY['consent','goal','enrollment',
    'task_occurrence','task_event','observation','check_in','journal_entry',
    'adaptation_proposal','terms_acceptance'] LOOP
    EXECUTE format('CREATE POLICY fn_export ON public.%I FOR SELECT TO mf_fn_export USING (true)', t);
    EXECUTE format('GRANT SELECT ON public.%I TO mf_fn_export', t);
  END LOOP;
  FOREACH t IN ARRAY ARRAY['export_job','export_token','artifact_cleanup'] LOOP
    EXECUTE format('CREATE POLICY fn_export ON public.%I TO mf_fn_export USING (true) WITH CHECK (true)', t);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON public.%I TO mf_fn_export', t);
  END LOOP;
  FOREACH t IN ARRAY ARRAY['account','device','consent','goal','enrollment','task_occurrence',
    'task_event','observation','check_in','journal_entry','adaptation_proposal','sync_change',
    'idempotency','auth_session','auth_challenge','refresh_token_history','import_preview',
    'export_job','export_token','import_provenance','deletion_job','deletion_ledger',
    'sync_owner_state','sync_snapshot','sync_snapshot_item','pending_enrollment',
    'terms_acceptance','refresh_retry','artifact_cleanup','auth_replay'] LOOP
    EXECUTE format('CREATE POLICY fn_deletion ON public.%I TO mf_fn_deletion USING (true) WITH CHECK (true)', t);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON public.%I TO mf_fn_deletion', t);
  END LOOP;
END $$;
GRANT USAGE ON SCHEMA public TO mf_fn_export, mf_fn_deletion;

-- ---------------------------------------------------------------------------
-- Owner serialization (doc 50 concurrency contract): every user-runtime
-- transaction share-locks its own account row and requires it active, so a
-- deletion (which takes the row exclusively) and a mutation never interleave.
-- The owner comes from the transaction-local verified session context.
CREATE FUNCTION public.owner_lock_active()
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE v_owner uuid := nullif(current_setting('app.owner_id', true), '')::uuid;
BEGIN
  IF v_owner IS NULL THEN RETURN false; END IF;
  PERFORM 1 FROM public.account WHERE id = v_owner AND status = 'active' FOR SHARE;
  RETURN FOUND;
END $$;

-- ---------------------------------------------------------------------------
-- Account deletion initiation (DELETE /v1/me).
-- Result: ok | replay | invalid | recent_auth_required.
CREATE FUNCTION public.account_request_deletion(
  p_session uuid, p_device uuid, p_job uuid, p_key_digest bytea,
  p_recent interval, p_ledger_retain interval)
RETURNS TABLE(status text, job_id uuid, job_status text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE s public.auth_session; a public.account; j public.deletion_job; ident bytea;
BEGIN
  SELECT * INTO s FROM public.auth_session x WHERE x.id = p_session AND x.device_id = p_device;
  IF NOT FOUND THEN RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::text; RETURN; END IF;
  -- Identity boundary first (same order as auth_enroll), then the account row.
  SELECT x.email_digest INTO ident FROM public.account x WHERE x.id = s.owner_id;
  IF NOT FOUND THEN RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::text; RETURN; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(encode(ident, 'hex'), 1));
  SELECT * INTO a FROM public.account x WHERE x.id = s.owner_id FOR UPDATE;
  IF a.status = 'deleting' THEN
    SELECT * INTO j FROM public.deletion_job x WHERE x.owner_id = a.id;
    -- Only the requesting session, revoked by this very request, may replay.
    IF FOUND AND s.revoked_at = j.created_at AND j.request_key_digest = p_key_digest THEN
      RETURN QUERY SELECT 'replay'::text, j.id, j.status; RETURN;
    END IF;
    RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::text; RETURN;
  END IF;
  SELECT * INTO s FROM public.auth_session x
    WHERE x.owner_id = a.id AND x.id = p_session FOR UPDATE;
  IF a.status <> 'active' OR s.revoked_at IS NOT NULL OR s.idle_expires_at <= now()
     OR s.absolute_expires_at <= now()
     OR NOT EXISTS (SELECT 1 FROM public.device d
                    WHERE d.owner_id = a.id AND d.id = p_device AND d.revoked_at IS NULL) THEN
    RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::text; RETURN;
  END IF;
  IF s.recent_auth_at + p_recent < now() THEN
    RETURN QUERY SELECT 'recent_auth_required'::text, NULL::uuid, NULL::text; RETURN;
  END IF;

  UPDATE public.account SET status = 'deleting' WHERE id = a.id;
  INSERT INTO public.deletion_job(id, owner_id, status, created_at, request_key_digest)
    VALUES (p_job, a.id, 'pending', now(), p_key_digest);
  INSERT INTO public.deletion_ledger(owner_id, requested_at, retain_until)
    VALUES (a.id, now(), now() + p_ledger_retain)
    ON CONFLICT (owner_id) DO NOTHING;
  -- Revoke every session family and its retry ciphertext (RET-19, AUTH-16).
  UPDATE public.auth_session SET revoked_at = now() WHERE owner_id = a.id AND revoked_at IS NULL;
  UPDATE public.refresh_token_history SET revoked_at = now()
    WHERE owner_id = a.id AND revoked_at IS NULL;
  DELETE FROM public.refresh_retry WHERE owner_id = a.id;
  DELETE FROM public.auth_replay WHERE owner_id = a.id;
  -- Pending credentials and challenges for the identity (RET-16, PF-21).
  UPDATE public.pending_enrollment SET consumed_at = now()
    WHERE email_digest = a.email_digest AND consumed_at IS NULL AND expires_at > now();
  UPDATE public.auth_challenge SET consumed_at = now()
    WHERE email_digest = a.email_digest AND consumed_at IS NULL;
  -- Cancel exports and invalidate tokens; artifacts become due for cleanup (PF-08).
  DELETE FROM public.export_token WHERE owner_id = a.id;
  UPDATE public.export_job SET status = 'failed', failure = 'cancelled',
      lease_id = NULL, lease_until = NULL, worker_id = NULL
    WHERE owner_id = a.id AND status = 'pending';
  UPDATE public.artifact_cleanup SET next_attempt_at = now()
    WHERE owner_id = a.id AND verified_deleted_at IS NULL AND next_attempt_at > now();
  RETURN QUERY SELECT 'ok'::text, p_job, 'pending'::text;
END $$;

-- ---------------------------------------------------------------------------
-- Export: API side. Locks account (share), device, session, job, token in
-- that order (doc 51 Export issuance and redemption transaction).

-- Internal: verified owner for an active session on an active device.
CREATE FUNCTION public.export_session(p_session uuid, p_device uuid)
RETURNS TABLE(owner_id uuid, recent_auth_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE s public.auth_session;
BEGIN
  SELECT * INTO s FROM public.auth_session x WHERE x.id = p_session AND x.device_id = p_device;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM 1 FROM public.account a WHERE a.id = s.owner_id AND a.status = 'active' FOR SHARE;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM 1 FROM public.device d
    WHERE d.owner_id = s.owner_id AND d.id = p_device AND d.revoked_at IS NULL FOR SHARE;
  IF NOT FOUND THEN RETURN; END IF;
  SELECT * INTO s FROM public.auth_session x
    WHERE x.owner_id = s.owner_id AND x.id = p_session FOR SHARE;
  IF s.revoked_at IS NOT NULL OR s.idle_expires_at <= now() OR s.absolute_expires_at <= now() THEN
    RETURN;
  END IF;
  RETURN QUERY SELECT s.owner_id, s.recent_auth_at;
END $$;

CREATE FUNCTION public.export_consent_revision(p_owner uuid, p_purpose text)
RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce(max(c.revision), 0) FROM public.consent c
  WHERE c.owner_id = p_owner AND c.purpose = p_purpose
$$;

-- Result: ok | invalid | recent_auth_required.
CREATE FUNCTION public.export_request(
  p_session uuid, p_device uuid, p_job uuid, p_key_digest bytea, p_recent interval,
  p_ttl interval)
RETURNS TABLE(status text, job_id uuid, job_status text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE c record; j public.export_job;
BEGIN
  SELECT * INTO c FROM public.export_session(p_session, p_device);
  IF c.owner_id IS NULL THEN RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::text; RETURN; END IF;
  SELECT * INTO j FROM public.export_job x
    WHERE x.owner_id = c.owner_id AND x.request_key_digest = p_key_digest;
  IF FOUND THEN
    RETURN QUERY SELECT 'ok'::text, j.id,
      CASE WHEN j.status = 'completed' AND j.expires_at <= now() THEN 'expired' ELSE j.status END;
    RETURN;
  END IF;
  IF c.recent_auth_at + p_recent < now() THEN
    RETURN QUERY SELECT 'recent_auth_required'::text, NULL::uuid, NULL::text; RETURN;
  END IF;
  -- One pending export per owner: a new key joins the running job.
  SELECT * INTO j FROM public.export_job x
    WHERE x.owner_id = c.owner_id AND x.status = 'pending' FOR UPDATE;
  IF FOUND THEN RETURN QUERY SELECT 'ok'::text, j.id, j.status; RETURN; END IF;
  INSERT INTO public.export_job(owner_id, id, status, created_at, expires_at,
      sync_revision, diary_revision, request_key_digest)
    VALUES (c.owner_id, p_job, 'pending', now(), now() + p_ttl,
      public.export_consent_revision(c.owner_id, 'sync'),
      public.export_consent_revision(c.owner_id, 'diary_sync'), p_key_digest);
  RETURN QUERY SELECT 'ok'::text, p_job, 'pending'::text;
END $$;

-- Result: ok | invalid | not_found.
CREATE FUNCTION public.export_status(p_session uuid, p_device uuid, p_job uuid)
RETURNS TABLE(status text, job_status text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE c record; j public.export_job;
BEGIN
  SELECT * INTO c FROM public.export_session(p_session, p_device);
  IF c.owner_id IS NULL THEN RETURN QUERY SELECT 'invalid'::text, NULL::text; RETURN; END IF;
  SELECT * INTO j FROM public.export_job x WHERE x.owner_id = c.owner_id AND x.id = p_job;
  IF NOT FOUND THEN RETURN QUERY SELECT 'not_found'::text, NULL::text; RETURN; END IF;
  RETURN QUERY SELECT 'ok'::text,
    CASE WHEN j.status IN ('pending', 'completed') AND j.expires_at <= now() THEN 'expired'
         ELSE j.status END;
END $$;

-- Download token issuance (PF-33, PF-34). The token's random value is made
-- by the service; only its keyed digest and the sealed result are stored.
-- Result: ok | replay | invalid | recent_auth_required | not_found |
--         not_ready | key_mismatch | token_used.
CREATE FUNCTION public.export_issue_token(
  p_session uuid, p_device uuid, p_job uuid, p_key_digest bytea, p_request_digest bytea,
  p_token_digest bytea, p_result_ciphertext bytea, p_ttl interval, p_recent interval)
RETURNS TABLE(status text, expires_at timestamptz, result_ciphertext bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE c record; j public.export_job; t public.export_token; v_exp timestamptz;
BEGIN
  SELECT * INTO c FROM public.export_session(p_session, p_device);
  IF c.owner_id IS NULL THEN
    RETURN QUERY SELECT 'invalid'::text, NULL::timestamptz, NULL::bytea; RETURN;
  END IF;
  IF c.recent_auth_at + p_recent < now() THEN
    RETURN QUERY SELECT 'recent_auth_required'::text, NULL::timestamptz, NULL::bytea; RETURN;
  END IF;
  SELECT * INTO j FROM public.export_job x
    WHERE x.owner_id = c.owner_id AND x.id = p_job FOR SHARE;
  IF NOT FOUND THEN RETURN QUERY SELECT 'not_found'::text, NULL::timestamptz, NULL::bytea; RETURN; END IF;
  SELECT * INTO t FROM public.export_token x
    WHERE x.owner_id = c.owner_id AND x.key_digest = p_key_digest FOR UPDATE;
  IF FOUND THEN
    IF t.job_id <> p_job OR t.request_digest <> p_request_digest OR t.device_id <> p_device THEN
      RETURN QUERY SELECT 'key_mismatch'::text, NULL::timestamptz, NULL::bytea; RETURN;
    END IF;
    -- Exact replay only with live authorization and an unconsumed token;
    -- never mint a second token for the same key.
    IF t.consumed_at IS NOT NULL OR t.expires_at <= now() OR t.session_id <> p_session
       OR j.status <> 'completed' OR j.expires_at <= now() THEN
      RETURN QUERY SELECT 'token_used'::text, NULL::timestamptz, NULL::bytea; RETURN;
    END IF;
    RETURN QUERY SELECT 'replay'::text, t.expires_at, t.result_ciphertext; RETURN;
  END IF;
  IF j.status <> 'completed' OR j.expires_at <= now() THEN
    RETURN QUERY SELECT 'not_ready'::text, NULL::timestamptz, NULL::bytea; RETURN;
  END IF;
  v_exp := least(now() + p_ttl, j.expires_at);
  INSERT INTO public.export_token(digest, owner_id, job_id, created_at, expires_at, session_id,
      device_id, key_digest, request_digest, result_ciphertext)
    VALUES (p_token_digest, c.owner_id, p_job, now(), v_exp, p_session, p_device,
      p_key_digest, p_request_digest, p_result_ciphertext);
  RETURN QUERY SELECT 'ok'::text, v_exp, NULL::bytea;
END $$;

-- Redemption: exactly one concurrent request wins; the consumption commits
-- before any byte is streamed (PF-32, PF-35). The object key never leaves
-- the service. Result: ok | invalid | recent_auth_required | not_found.
CREATE FUNCTION public.export_redeem(
  p_session uuid, p_device uuid, p_job uuid, p_token_digest bytea, p_recent interval)
RETURNS TABLE(status text, object_key text, artifact_digest bytea, artifact_size bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE c record; j public.export_job; n int;
BEGIN
  SELECT * INTO c FROM public.export_session(p_session, p_device);
  IF c.owner_id IS NULL THEN
    RETURN QUERY SELECT 'invalid'::text, NULL::text, NULL::bytea, NULL::bigint; RETURN;
  END IF;
  IF c.recent_auth_at + p_recent < now() THEN
    RETURN QUERY SELECT 'recent_auth_required'::text, NULL::text, NULL::bytea, NULL::bigint; RETURN;
  END IF;
  SELECT * INTO j FROM public.export_job x
    WHERE x.owner_id = c.owner_id AND x.id = p_job FOR SHARE;
  IF NOT FOUND OR j.status <> 'completed' OR j.expires_at <= now() THEN
    RETURN QUERY SELECT 'not_found'::text, NULL::text, NULL::bytea, NULL::bigint; RETURN;
  END IF;
  UPDATE public.export_token x SET consumed_at = now()
    WHERE x.digest = p_token_digest AND x.owner_id = c.owner_id AND x.job_id = p_job
      AND x.device_id = p_device AND x.consumed_at IS NULL AND x.expires_at > now();
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n = 0 THEN
    RETURN QUERY SELECT 'invalid'::text, NULL::text, NULL::bytea, NULL::bigint; RETURN;
  END IF;
  RETURN QUERY SELECT 'ok'::text, j.object_key, j.artifact_digest, j.artifact_size;
END $$;

-- Rechecked while streaming; revocation stops the stream (PF-36).
CREATE FUNCTION public.export_stream_check(p_session uuid, p_device uuid, p_job uuid)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.auth_session s
    JOIN public.account a ON a.id = s.owner_id
    JOIN public.device d ON d.owner_id = s.owner_id AND d.id = s.device_id
    JOIN public.export_job j ON j.owner_id = s.owner_id AND j.id = p_job
    WHERE s.id = p_session AND s.device_id = p_device AND s.revoked_at IS NULL
      AND s.idle_expires_at > now() AND s.absolute_expires_at > now()
      AND a.status = 'active' AND d.revoked_at IS NULL
      AND j.status = 'completed' AND j.expires_at > now())
$$;

-- ---------------------------------------------------------------------------
-- Export: worker side (PF-04..07). Leases are row-locked with SKIP LOCKED;
-- every call checks the lease and rechecks account and consent.

CREATE FUNCTION public.export_claim(p_worker uuid, p_lease uuid, p_lease_for interval)
RETURNS TABLE(job_id uuid, lease_until timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE j public.export_job;
BEGIN
  SELECT x.* INTO j FROM public.export_job x
    JOIN public.account a ON a.id = x.owner_id AND a.status = 'active'
    WHERE x.status = 'pending' AND (x.lease_until IS NULL OR x.lease_until <= now())
      AND x.expires_at > now()
    ORDER BY x.created_at
    LIMIT 1 FOR UPDATE OF x SKIP LOCKED;
  IF NOT FOUND THEN RETURN; END IF;
  -- Whatever a previous lease holder registered can never be published.
  UPDATE public.artifact_cleanup SET next_attempt_at = now()
    WHERE public.artifact_cleanup.job_id = j.id AND verified_deleted_at IS NULL;
  UPDATE public.export_job SET lease_id = p_lease, lease_until = now() + p_lease_for,
      worker_id = p_worker
    WHERE owner_id = j.owner_id AND id = j.id;
  RETURN QUERY SELECT j.id, now() + p_lease_for;
END $$;

-- Internal: the leased job, locked, or NULL when the lease is not live.
CREATE FUNCTION public.export_leased(p_job uuid, p_lease uuid)
RETURNS public.export_job
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE j public.export_job;
BEGIN
  SELECT * INTO j FROM public.export_job x
    WHERE x.id = p_job AND x.lease_id = p_lease AND x.lease_until > now()
      AND x.status = 'pending' FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  RETURN j;
END $$;

-- Internal: why a leased job may no longer be processed, or NULL.
CREATE FUNCTION public.export_blocker(j public.export_job)
RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.account a WHERE a.id = j.owner_id AND a.status = 'active') THEN
    RETURN 'account_inactive';
  END IF;
  IF public.export_consent_revision(j.owner_id, 'sync') <> j.sync_revision
     OR public.export_consent_revision(j.owner_id, 'diary_sync') <> j.diary_revision THEN
    RETURN 'consent_changed';
  END IF;
  RETURN NULL;
END $$;

CREATE FUNCTION public.export_heartbeat(p_job uuid, p_lease uuid, p_lease_for interval)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE j public.export_job := public.export_leased(p_job, p_lease);
BEGIN
  IF j.id IS NULL THEN RETURN false; END IF;
  UPDATE public.export_job SET lease_until = now() + p_lease_for
    WHERE owner_id = j.owner_id AND id = j.id;
  RETURN true;
END $$;

-- Bounded authorized projection of one category, keyset-paginated by id.
-- Journal ciphertext stays client-encrypted and is included only while
-- diary sync is granted. Raises 'lease_lost' or a blocker code.
CREATE FUNCTION public.export_read_page(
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

-- Upload intent: registered for cleanup before the external write, with a
-- fresh non-reusable key; due at job expiry unless published earlier.
CREATE FUNCTION public.export_begin_upload(p_job uuid, p_lease uuid)
RETURNS TABLE(object_key text, upload_until timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE j public.export_job := public.export_leased(p_job, p_lease); v_key text;
BEGIN
  IF j.id IS NULL THEN RETURN; END IF;
  v_key := 'exports/' || gen_random_uuid()::text;
  INSERT INTO public.artifact_cleanup(id, owner_id, object_key, job_id, next_attempt_at, upload_until)
    VALUES (gen_random_uuid(), j.owner_id, v_key, j.id, j.expires_at, j.lease_until);
  RETURN QUERY SELECT v_key, j.lease_until;
END $$;

-- Result: completed | rejected (artifact queued for cleanup) | lease_lost.
CREATE FUNCTION public.export_finish(
  p_job uuid, p_lease uuid, p_object_key text, p_digest bytea, p_size bigint)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE j public.export_job := public.export_leased(p_job, p_lease); b text;
BEGIN
  IF j.id IS NULL THEN
    UPDATE public.artifact_cleanup SET next_attempt_at = now()
      WHERE object_key = p_object_key AND job_id = p_job AND verified_deleted_at IS NULL;
    RETURN 'lease_lost';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public.artifact_cleanup c
                 WHERE c.object_key = p_object_key AND c.job_id = j.id
                   AND c.verified_deleted_at IS NULL) THEN
    RAISE EXCEPTION 'unregistered_object';
  END IF;
  b := public.export_blocker(j);
  IF b IS NOT NULL OR j.expires_at <= now() THEN
    UPDATE public.export_job SET status = 'failed', failure = coalesce(b, 'error'),
        lease_id = NULL, lease_until = NULL, worker_id = NULL
      WHERE owner_id = j.owner_id AND id = j.id;
    UPDATE public.artifact_cleanup SET next_attempt_at = now()
      WHERE job_id = j.id AND verified_deleted_at IS NULL;
    RETURN 'rejected';
  END IF;
  UPDATE public.export_job SET status = 'completed', object_key = p_object_key,
      artifact_digest = p_digest, artifact_size = p_size, completed_at = now(),
      lease_id = NULL, lease_until = NULL, worker_id = NULL
    WHERE owner_id = j.owner_id AND id = j.id;
  -- The published object is the job's; any other intent for it is orphaned.
  UPDATE public.artifact_cleanup SET upload_until = now()
    WHERE object_key = p_object_key;
  UPDATE public.artifact_cleanup SET next_attempt_at = now()
    WHERE job_id = j.id AND object_key <> p_object_key AND verified_deleted_at IS NULL;
  RETURN 'completed';
END $$;

CREATE FUNCTION public.export_fail(p_job uuid, p_lease uuid, p_failure text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE j public.export_job := public.export_leased(p_job, p_lease);
BEGIN
  IF j.id IS NULL THEN RETURN false; END IF;
  UPDATE public.export_job SET status = 'failed', failure = p_failure,
      lease_id = NULL, lease_until = NULL, worker_id = NULL
    WHERE owner_id = j.owner_id AND id = j.id;
  UPDATE public.artifact_cleanup SET next_attempt_at = now()
    WHERE job_id = j.id AND verified_deleted_at IS NULL;
  RETURN true;
END $$;

-- ---------------------------------------------------------------------------
-- Deletion worker (doc 50 Owner purge dependency manifest).

CREATE FUNCTION public.deletion_claim(p_worker uuid, p_lease uuid, p_lease_for interval)
RETURNS TABLE(job_id uuid, lease_until timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE j public.deletion_job;
BEGIN
  SELECT * INTO j FROM public.deletion_job x
    WHERE x.status = 'pending' OR (x.status = 'running' AND x.lease_until <= now())
    ORDER BY x.created_at
    LIMIT 1 FOR UPDATE SKIP LOCKED;
  IF NOT FOUND THEN RETURN; END IF;
  UPDATE public.deletion_job SET status = 'running', lease_id = p_lease,
      lease_until = now() + p_lease_for, worker_id = p_worker
    WHERE id = j.id;
  RETURN QUERY SELECT j.id, now() + p_lease_for;
END $$;

CREATE FUNCTION public.deletion_leased(p_job uuid, p_lease uuid)
RETURNS public.deletion_job
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE j public.deletion_job;
BEGIN
  SELECT * INTO j FROM public.deletion_job x
    WHERE x.id = p_job AND x.lease_id = p_lease AND x.lease_until > now()
      AND x.status = 'running' FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  RETURN j;
END $$;

CREATE FUNCTION public.deletion_heartbeat(p_job uuid, p_lease uuid, p_lease_for interval)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE j public.deletion_job := public.deletion_leased(p_job, p_lease);
BEGIN
  IF j.id IS NULL THEN RETURN false; END IF;
  UPDATE public.deletion_job SET lease_until = now() + p_lease_for WHERE id = j.id;
  RETURN true;
END $$;

-- The purge manifest, in dependency order. Every owner-scoped table must be
-- listed (RET-30: a test compares this list with the live schema).
CREATE FUNCTION public.deletion_manifest()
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
    'task_event', 'task_occurrence', 'adaptation_proposal', 'enrollment',
    -- 5 remaining owner records
    'goal', 'observation', 'check_in', 'journal_entry', 'consent', 'terms_acceptance',
    'import_preview', 'import_provenance', 'idempotency', 'sync_change', 'sync_owner_state',
    -- 6 device, then the account itself
    'device', 'account']
$$;

-- Removes up to p_limit rows of the first non-empty manifest table.
-- Result: (table, removed); removed = 0 means nothing is left to purge.
CREATE FUNCTION public.deletion_purge_batch(p_job uuid, p_lease uuid, p_limit int)
RETURNS TABLE(step text, removed int)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE j public.deletion_job := public.deletion_leased(p_job, p_lease); t text; n int;
  ident bytea;
BEGIN
  IF j.id IS NULL THEN RAISE EXCEPTION 'lease_lost'; END IF;
  IF p_limit < 1 OR p_limit > 5000 THEN RAISE EXCEPTION 'bad_limit'; END IF;
  SELECT a.email_digest INTO ident FROM public.account a WHERE a.id = j.owner_id;
  FOREACH t IN ARRAY public.deletion_manifest() LOOP
    IF t IN ('pending_enrollment', 'auth_challenge') THEN
      IF ident IS NULL THEN CONTINUE; END IF;
      EXECUTE format('DELETE FROM public.%I WHERE ctid IN (SELECT ctid FROM public.%I
          WHERE email_digest = $1 LIMIT $2)', t, t) USING ident, p_limit;
    ELSIF t = 'account' THEN
      DELETE FROM public.account WHERE id = j.owner_id;
    ELSE
      IF t = 'export_token' THEN
        -- Durable handoff: every artifact reference is queued and due before
        -- the job rows disappear (RET-23); the queue has no account FK.
        INSERT INTO public.artifact_cleanup(id, owner_id, object_key, job_id, next_attempt_at)
          SELECT gen_random_uuid(), x.owner_id, x.object_key, x.id, now()
          FROM public.export_job x
          WHERE x.owner_id = j.owner_id AND x.object_key IS NOT NULL
        ON CONFLICT (object_key) DO NOTHING;
        UPDATE public.artifact_cleanup SET next_attempt_at = now()
          WHERE owner_id = j.owner_id AND verified_deleted_at IS NULL AND next_attempt_at > now();
      END IF;
      EXECUTE format('DELETE FROM public.%I WHERE ctid IN (SELECT ctid FROM public.%I
          WHERE owner_id = $1 LIMIT $2)', t, t) USING j.owner_id, p_limit;
    END IF;
    GET DIAGNOSTICS n = ROW_COUNT;
    IF n > 0 THEN RETURN QUERY SELECT t, n; RETURN; END IF;
  END LOOP;
  RETURN QUERY SELECT NULL::text, 0;
END $$;

-- Result: completed | retry. Completion requires no owner row in any
-- owner-scoped table (found from the catalog, not the manifest) and every
-- artifact verified deleted (RET-26, RET-27).
CREATE FUNCTION public.deletion_finish(p_job uuid, p_lease uuid)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE j public.deletion_job := public.deletion_leased(p_job, p_lease); t text; found_row boolean;
BEGIN
  IF j.id IS NULL THEN RETURN 'lease_lost'; END IF;
  IF EXISTS (SELECT 1 FROM public.account a WHERE a.id = j.owner_id) THEN RETURN 'retry'; END IF;
  FOR t IN SELECT c.table_name::text FROM information_schema.columns c
      WHERE c.table_schema = 'public' AND c.column_name = 'owner_id'
        AND c.table_name NOT IN ('deletion_job', 'deletion_ledger', 'artifact_cleanup') LOOP
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM public.%I WHERE owner_id = $1)', t)
      INTO found_row USING j.owner_id;
    IF found_row THEN RETURN 'retry'; END IF;
  END LOOP;
  IF EXISTS (SELECT 1 FROM public.artifact_cleanup c
             WHERE c.owner_id = j.owner_id AND c.verified_deleted_at IS NULL) THEN
    RETURN 'retry';
  END IF;
  UPDATE public.deletion_job SET status = 'completed', completed_at = now(),
      lease_id = NULL, lease_until = NULL, worker_id = NULL
    WHERE id = j.id;
  UPDATE public.deletion_ledger SET live_purged_at = now() WHERE owner_id = j.owner_id;
  RETURN 'completed';
END $$;

-- Gives up the lease so another worker can retry after a failure.
CREATE FUNCTION public.deletion_release(p_job uuid, p_lease uuid)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE j public.deletion_job := public.deletion_leased(p_job, p_lease);
BEGIN
  IF j.id IS NULL THEN RETURN false; END IF;
  UPDATE public.deletion_job SET status = 'pending', lease_id = NULL, lease_until = NULL,
      worker_id = NULL WHERE id = j.id;
  RETURN true;
END $$;

-- ---------------------------------------------------------------------------
-- Artifact cleanup worker (doc 50 Durable object cleanup).

CREATE FUNCTION public.cleanup_claim(p_worker uuid, p_lease uuid, p_lease_for interval)
RETURNS TABLE(id uuid, object_key text, upload_until timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE c public.artifact_cleanup;
BEGIN
  LOOP
    SELECT * INTO c FROM public.artifact_cleanup x
      WHERE x.verified_deleted_at IS NULL AND x.next_attempt_at <= now()
        AND (x.lease_until IS NULL OR x.lease_until <= now())
      ORDER BY x.next_attempt_at
      LIMIT 1 FOR UPDATE SKIP LOCKED;
    IF NOT FOUND THEN RETURN; END IF;
    -- Never remove the object of a live, deliverable export.
    IF EXISTS (SELECT 1 FROM public.export_job j JOIN public.account a ON a.id = j.owner_id
               WHERE j.object_key = c.object_key AND j.status = 'completed'
                 AND j.expires_at > now() AND a.status = 'active') THEN
      UPDATE public.artifact_cleanup x SET next_attempt_at = (SELECT j.expires_at
          FROM public.export_job j WHERE j.object_key = c.object_key LIMIT 1)
        WHERE x.id = c.id;
      CONTINUE;
    END IF;
    UPDATE public.artifact_cleanup x SET lease_id = p_lease, lease_until = now() + p_lease_for,
        worker_id = p_worker, attempts = x.attempts + 1
      WHERE x.id = c.id;
    RETURN QUERY SELECT c.id, c.object_key, c.upload_until;
    RETURN;
  END LOOP;
END $$;

-- p_absent: storage confirmed the object (all versions) is gone.
-- Result: verified | requeued | lease_lost.
CREATE FUNCTION public.cleanup_done(p_id uuid, p_lease uuid, p_absent boolean)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE c public.artifact_cleanup;
BEGIN
  SELECT * INTO c FROM public.artifact_cleanup x
    WHERE x.id = p_id AND x.lease_id = p_lease AND x.lease_until > now() FOR UPDATE;
  IF NOT FOUND THEN RETURN 'lease_lost'; END IF;
  IF p_absent AND c.upload_until <= now() THEN
    UPDATE public.artifact_cleanup x SET verified_deleted_at = now(), lease_id = NULL,
        lease_until = NULL, worker_id = NULL WHERE x.id = p_id;
    -- The last reference goes only after verified removal.
    UPDATE public.export_job j SET object_key = NULL,
        status = CASE WHEN j.status = 'completed' THEN 'expired' ELSE j.status END
      WHERE j.object_key = c.object_key;
    RETURN 'verified';
  END IF;
  -- Bounded exponential backoff; an outstanding upload is waited out.
  UPDATE public.artifact_cleanup x SET lease_id = NULL, lease_until = NULL, worker_id = NULL,
      next_attempt_at = greatest(c.upload_until,
        now() + least(interval '1 hour', interval '30 seconds' * power(2, least(c.attempts, 10))))
    WHERE x.id = p_id;
  RETURN 'requeued';
END $$;

-- ---------------------------------------------------------------------------
-- Ownership and explicit EXECUTE only (PF-12).
GRANT EXECUTE ON FUNCTION public.owner_lock_active() TO mf_user_runtime;
GRANT EXECUTE ON FUNCTION
  public.account_request_deletion(uuid, uuid, uuid, bytea, interval, interval),
  public.export_request(uuid, uuid, uuid, bytea, interval, interval),
  public.export_status(uuid, uuid, uuid),
  public.export_issue_token(uuid, uuid, uuid, bytea, bytea, bytea, bytea, interval, interval),
  public.export_redeem(uuid, uuid, uuid, bytea, interval),
  public.export_stream_check(uuid, uuid, uuid)
TO mf_auth_service;
GRANT EXECUTE ON FUNCTION
  public.export_claim(uuid, uuid, interval),
  public.export_heartbeat(uuid, uuid, interval),
  public.export_read_page(uuid, uuid, text, uuid, int),
  public.export_begin_upload(uuid, uuid),
  public.export_finish(uuid, uuid, text, bytea, bigint),
  public.export_fail(uuid, uuid, text)
TO mf_export_worker;
GRANT EXECUTE ON FUNCTION
  public.deletion_claim(uuid, uuid, interval),
  public.deletion_heartbeat(uuid, uuid, interval),
  public.deletion_purge_batch(uuid, uuid, int),
  public.deletion_finish(uuid, uuid),
  public.deletion_release(uuid, uuid),
  public.cleanup_claim(uuid, uuid, interval),
  public.cleanup_done(uuid, uuid, boolean)
TO mf_deletion_worker;
GRANT USAGE ON SCHEMA public TO mf_export_worker, mf_deletion_worker;

GRANT CREATE ON SCHEMA public TO mf_fn_export, mf_fn_deletion;
DO $$
DECLARE f regprocedure; o text;
BEGIN
  FOR f, o IN SELECT p.oid::regprocedure,
      CASE WHEN p.proname LIKE 'export\_%' THEN 'mf_fn_export' ELSE 'mf_fn_deletion' END
    FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public' AND (p.proname LIKE 'export\_%' OR p.proname LIKE 'deletion\_%'
      OR p.proname LIKE 'cleanup\_%' OR p.proname IN ('account_request_deletion', 'owner_lock_active')) LOOP
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('ALTER FUNCTION %s OWNER TO %I', f, o);
  END LOOP;
END $$;
REVOKE CREATE ON SCHEMA public FROM mf_fn_export, mf_fn_deletion;
