-- 0007: retention purge and restore replay (docs 50, 53; S4-03b).
-- Both run as mf_deletion_worker through functions owned by mf_fn_deletion.

-- One row: the active recovery generation and the last ledger sequence
-- replayed into this database. A restore bumps the generation, which fences
-- every lease taken before it (DR16).
CREATE TABLE public.recovery_state (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  generation integer NOT NULL DEFAULT 1 CHECK (generation > 0),
  ledger_seq bigint NOT NULL DEFAULT 0 CHECK (ledger_seq >= 0),
  restored_at timestamptz
);
INSERT INTO public.recovery_state DEFAULT VALUES;
ALTER TABLE public.recovery_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recovery_state FORCE ROW LEVEL SECURITY;
CREATE POLICY fn_deletion ON public.recovery_state TO mf_fn_deletion USING (true) WITH CHECK (true);
GRANT SELECT, UPDATE ON public.recovery_state TO mf_fn_deletion;

CREATE INDEX auth_challenge_expiry ON public.auth_challenge(expires_at);
CREATE INDEX refresh_retry_expiry ON public.refresh_retry(expires_at);
CREATE INDEX import_preview_expiry ON public.import_preview(expires_at);
CREATE INDEX idempotency_age ON public.idempotency(created_at);

-- ---------------------------------------------------------------------------
-- Retention purge (doc 50 table). Every step is bounded by p_limit and
-- idempotent; expired data is never served even before it is purged, because
-- every read path checks expiry itself (RET-18). Ages are parameters so the
-- proposed values stay in one place (LifecyclePolicy) pending approval.
CREATE FUNCTION public.retention_purge(
  p_limit int, p_grace interval, p_feed_age interval, p_receipt_age interval)
RETURNS TABLE(item text, removed int)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE n int; o record; m bigint;
BEGIN
  IF p_limit < 1 OR p_limit > 10000 THEN RAISE EXCEPTION 'bad_limit'; END IF;

  -- OTP challenges: expiry plus grace.
  DELETE FROM public.auth_challenge WHERE ctid IN (SELECT ctid FROM public.auth_challenge
    WHERE expires_at + p_grace < now() LIMIT p_limit);
  GET DIAGNOSTICS n = ROW_COUNT; RETURN QUERY SELECT 'auth_challenge', n;

  -- Pending enrollment credentials: expired or consumed (RET-15).
  DELETE FROM public.pending_enrollment WHERE ctid IN (SELECT ctid FROM public.pending_enrollment
    WHERE expires_at < now() OR consumed_at IS NOT NULL LIMIT p_limit);
  GET DIAGNOSTICS n = ROW_COUNT; RETURN QUERY SELECT 'pending_enrollment', n;

  -- Retry ciphertext and auth replays: expired.
  DELETE FROM public.refresh_retry WHERE ctid IN (SELECT ctid FROM public.refresh_retry
    WHERE expires_at <= now() LIMIT p_limit);
  GET DIAGNOSTICS n = ROW_COUNT; RETURN QUERY SELECT 'refresh_retry', n;
  DELETE FROM public.auth_replay WHERE ctid IN (SELECT ctid FROM public.auth_replay
    WHERE expires_at <= now() LIMIT p_limit);
  GET DIAGNOSTICS n = ROW_COUNT; RETURN QUERY SELECT 'auth_replay', n;

  -- Snapshot and import staging (items cascade).
  DELETE FROM public.sync_snapshot WHERE ctid IN (SELECT ctid FROM public.sync_snapshot
    WHERE expires_at <= now() LIMIT p_limit);
  GET DIAGNOSTICS n = ROW_COUNT; RETURN QUERY SELECT 'sync_snapshot', n;
  DELETE FROM public.import_preview WHERE ctid IN (SELECT ctid FROM public.import_preview
    WHERE expires_at <= now() LIMIT p_limit);
  GET DIAGNOSTICS n = ROW_COUNT; RETURN QUERY SELECT 'import_preview', n;

  -- Download token digests: within grace after expiry.
  DELETE FROM public.export_token WHERE ctid IN (SELECT ctid FROM public.export_token
    WHERE expires_at + p_grace < now() LIMIT p_limit);
  GET DIAGNOSTICS n = ROW_COUNT; RETURN QUERY SELECT 'export_token', n;

  -- Export jobs past expiry: pending ones expire and their intents become
  -- due; finished jobs go once their artifact is verified gone.
  UPDATE public.export_job SET status = 'expired', lease_id = NULL, lease_until = NULL,
      worker_id = NULL
    WHERE ctid IN (SELECT ctid FROM public.export_job
      WHERE status = 'pending' AND expires_at <= now() LIMIT p_limit);
  GET DIAGNOSTICS n = ROW_COUNT;
  UPDATE public.artifact_cleanup c SET next_attempt_at = now()
    FROM public.export_job j
    WHERE c.job_id = j.id AND j.status IN ('expired', 'failed')
      AND c.verified_deleted_at IS NULL AND c.next_attempt_at > now();
  RETURN QUERY SELECT 'export_job_expired', n;
  DELETE FROM public.export_job WHERE ctid IN (SELECT j.ctid FROM public.export_job j
    WHERE j.status IN ('expired', 'failed') AND j.expires_at + p_grace < now()
      AND j.object_key IS NULL
      AND NOT EXISTS (SELECT 1 FROM public.artifact_cleanup c
                      WHERE c.job_id = j.id AND c.verified_deleted_at IS NULL)
    LIMIT p_limit);
  GET DIAGNOSTICS n = ROW_COUNT; RETURN QUERY SELECT 'export_job', n;

  -- Session families past absolute expiry: history, then the session.
  DELETE FROM public.refresh_token_history WHERE ctid IN (SELECT h.ctid
    FROM public.refresh_token_history h JOIN public.auth_session s
      ON s.owner_id = h.owner_id AND s.id = h.session_id
    WHERE s.absolute_expires_at + p_grace < now() LIMIT p_limit);
  GET DIAGNOSTICS n = ROW_COUNT; RETURN QUERY SELECT 'refresh_token_history', n;
  DELETE FROM public.auth_session WHERE ctid IN (SELECT s.ctid FROM public.auth_session s
    WHERE s.absolute_expires_at + p_grace < now()
      AND NOT EXISTS (SELECT 1 FROM public.refresh_token_history h
                      WHERE h.owner_id = s.owner_id AND h.session_id = s.id)
      AND NOT EXISTS (SELECT 1 FROM public.sync_snapshot x
                      WHERE x.owner_id = s.owner_id AND x.device_id = s.device_id)
    LIMIT p_limit);
  GET DIAGNOSTICS n = ROW_COUNT; RETURN QUERY SELECT 'auth_session', n;

  -- Idempotency receipts: older retries need reconciliation, not replay.
  DELETE FROM public.idempotency WHERE ctid IN (SELECT ctid FROM public.idempotency
    WHERE created_at < now() - p_feed_age LIMIT p_limit);
  GET DIAGNOSTICS n = ROW_COUNT; RETURN QUERY SELECT 'idempotency', n;

  -- Change feed: per owner under the feed lock; the floor moves to the last
  -- removed cursor, so an older client cursor must reset (RET-04).
  n := 0;
  FOR o IN SELECT DISTINCT c.owner_id FROM public.sync_change c
      WHERE c.created_at < now() - p_feed_age LIMIT p_limit LOOP
    PERFORM 1 FROM public.sync_owner_state s WHERE s.owner_id = o.owner_id FOR UPDATE;
    WITH gone AS (
      DELETE FROM public.sync_change c
      WHERE c.owner_id = o.owner_id AND c.created_at < now() - p_feed_age
      RETURNING c.cursor)
    SELECT max(cursor) INTO m FROM gone;
    IF m IS NOT NULL THEN
      UPDATE public.sync_owner_state SET retention_floor = greatest(retention_floor, m)
        WHERE owner_id = o.owner_id;
      n := n + 1;
    END IF;
  END LOOP;
  RETURN QUERY SELECT 'sync_change_owners', n;

  -- Cleanup receipts after verified deletion.
  DELETE FROM public.artifact_cleanup WHERE ctid IN (SELECT ctid FROM public.artifact_cleanup
    WHERE verified_deleted_at < now() - p_receipt_age LIMIT p_limit);
  GET DIAGNOSTICS n = ROW_COUNT; RETURN QUERY SELECT 'artifact_cleanup', n;

  -- Deletion evidence after its retention deadline (PF-16), never before the
  -- live purge completed.
  DELETE FROM public.deletion_job WHERE ctid IN (SELECT j.ctid FROM public.deletion_job j
    JOIN public.deletion_ledger l ON l.owner_id = j.owner_id
    WHERE j.status = 'completed' AND l.retain_until < now() LIMIT p_limit);
  GET DIAGNOSTICS n = ROW_COUNT; RETURN QUERY SELECT 'deletion_job', n;
  DELETE FROM public.deletion_ledger WHERE ctid IN (SELECT l.ctid FROM public.deletion_ledger l
    WHERE l.retain_until < now() AND l.live_purged_at IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM public.deletion_job j WHERE j.owner_id = l.owner_id)
    LIMIT p_limit);
  GET DIAGNOSTICS n = ROW_COUNT; RETURN QUERY SELECT 'deletion_ledger', n;
END $$;

-- ---------------------------------------------------------------------------
-- Restore replay (doc 53). Run in an isolated restore before any traffic.

-- Invalidates everything a restored backup must never serve (DR06, DR09,
-- DR13, DR14, DR16) and starts a new generation.
CREATE FUNCTION public.recovery_invalidate()
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE g integer;
BEGIN
  UPDATE public.auth_session SET revoked_at = now() WHERE revoked_at IS NULL;
  UPDATE public.refresh_token_history SET revoked_at = now() WHERE revoked_at IS NULL;
  DELETE FROM public.refresh_retry;
  DELETE FROM public.auth_replay;
  UPDATE public.pending_enrollment SET consumed_at = now()
    WHERE consumed_at IS NULL AND expires_at > now();
  UPDATE public.auth_challenge SET consumed_at = now() WHERE consumed_at IS NULL;
  DELETE FROM public.export_token;
  DELETE FROM public.sync_snapshot;
  DELETE FROM public.import_preview;
  -- Restored exports are never republished; their objects are reconciled.
  UPDATE public.export_job SET status = 'failed', failure = 'cancelled',
      lease_id = NULL, lease_until = NULL, worker_id = NULL
    WHERE status = 'pending';
  UPDATE public.export_job SET status = 'expired' WHERE status = 'completed';
  INSERT INTO public.artifact_cleanup(id, owner_id, object_key, job_id, next_attempt_at)
    SELECT gen_random_uuid(), j.owner_id, j.object_key, j.id, now()
    FROM public.export_job j WHERE j.object_key IS NOT NULL
  ON CONFLICT (object_key) DO NOTHING;
  -- A restored receipt is not proof of deletion: re-verify every object (DR15).
  UPDATE public.artifact_cleanup SET verified_deleted_at = NULL, next_attempt_at = now(),
      lease_id = NULL, lease_until = NULL, worker_id = NULL;
  UPDATE public.deletion_job SET status = 'pending', lease_id = NULL, lease_until = NULL,
      worker_id = NULL WHERE status = 'running';
  UPDATE public.recovery_state SET generation = generation + 1, restored_at = now()
    RETURNING generation INTO g;
  RETURN g;
END $$;

-- Replays one independent ledger entry (DR01, DR03, DR05). Idempotent:
-- deletion wins over any restored state; replaying twice changes nothing.
CREATE FUNCTION public.recovery_replay_deletion(
  p_seq bigint, p_owner uuid, p_requested_at timestamptz, p_retain_until timestamptz)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE a public.account; st public.recovery_state;
BEGIN
  SELECT * INTO st FROM public.recovery_state FOR UPDATE;
  IF p_seq <> st.ledger_seq + 1 THEN
    IF p_seq <= st.ledger_seq THEN RETURN 'already_applied'; END IF;
    RAISE EXCEPTION 'ledger_gap';
  END IF;
  INSERT INTO public.deletion_ledger(owner_id, requested_at, retain_until)
    VALUES (p_owner, p_requested_at, p_retain_until)
    ON CONFLICT (owner_id) DO NOTHING;
  SELECT * INTO a FROM public.account WHERE id = p_owner FOR UPDATE;
  IF FOUND THEN
    UPDATE public.account SET status = 'deleting' WHERE id = p_owner;
    UPDATE public.auth_session SET revoked_at = now() WHERE owner_id = p_owner AND revoked_at IS NULL;
    DELETE FROM public.refresh_retry WHERE owner_id = p_owner;
    DELETE FROM public.export_token WHERE owner_id = p_owner;
    UPDATE public.export_job SET status = 'failed', failure = 'cancelled',
        lease_id = NULL, lease_until = NULL, worker_id = NULL
      WHERE owner_id = p_owner AND status = 'pending';
    UPDATE public.artifact_cleanup SET next_attempt_at = now()
      WHERE owner_id = p_owner AND verified_deleted_at IS NULL;
  END IF;
  -- The purge (or its verification) runs again in this generation.
  INSERT INTO public.deletion_job(id, owner_id, status, created_at)
    VALUES (gen_random_uuid(), p_owner, 'pending', p_requested_at)
  ON CONFLICT (owner_id) DO UPDATE SET status = 'pending', completed_at = NULL,
    lease_id = NULL, lease_until = NULL, worker_id = NULL
    WHERE public.deletion_job.status <> 'running';
  UPDATE public.deletion_ledger SET live_purged_at = NULL
    WHERE owner_id = p_owner AND EXISTS (SELECT 1 FROM public.account x WHERE x.id = p_owner);
  UPDATE public.recovery_state SET ledger_seq = p_seq;
  RETURN 'applied';
END $$;

CREATE FUNCTION public.recovery_status()
RETURNS TABLE(generation integer, ledger_seq bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT generation, ledger_seq FROM public.recovery_state
$$;

-- Live mirror of the external ledger sequence (written by the API after
-- each acknowledged deletion) so a restore knows where the backup stops.
CREATE FUNCTION public.recovery_mark_ledger(p_seq bigint)
RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  UPDATE public.recovery_state SET ledger_seq = greatest(ledger_seq, p_seq)
$$;

GRANT EXECUTE ON FUNCTION
  public.retention_purge(int, interval, interval, interval),
  public.recovery_invalidate(),
  public.recovery_replay_deletion(bigint, uuid, timestamptz, timestamptz),
  public.recovery_status()
TO mf_deletion_worker;
GRANT EXECUTE ON FUNCTION public.recovery_mark_ledger(bigint) TO mf_auth_service;

GRANT CREATE ON SCHEMA public TO mf_fn_deletion;
DO $$
DECLARE f regprocedure;
BEGIN
  FOR f IN SELECT p.oid::regprocedure FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public' AND (p.proname LIKE 'recovery\_%' OR p.proname = 'retention_purge') LOOP
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('ALTER FUNCTION %s OWNER TO mf_fn_deletion', f);
  END LOOP;
END $$;
REVOKE CREATE ON SCHEMA public FROM mf_fn_deletion;
