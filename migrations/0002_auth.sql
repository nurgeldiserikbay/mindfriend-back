-- 0002: cloud account and scoped auth functions (docs 27, 47, 51; S4-01).
-- Identity is stored as a keyed digest plus a service-key ciphertext; the
-- plaintext e-mail never reaches the database (contract gap C30).
ALTER TABLE public.account DROP COLUMN email;
ALTER TABLE public.account
  ADD COLUMN email_digest bytea NOT NULL UNIQUE,
  ADD COLUMN email_ciphertext bytea NOT NULL;

ALTER TABLE public.auth_challenge
  ADD COLUMN email_ciphertext bytea NOT NULL,
  ADD COLUMN created_at timestamptz NOT NULL DEFAULT now();
CREATE INDEX auth_challenge_identity ON public.auth_challenge(email_digest, created_at);
CREATE INDEX auth_challenge_device ON public.auth_challenge(device_id, created_at);

-- Exact-retry results for unauthenticated auth routes (AUTH-24/25/27).
-- Only ciphertext under the service data key; short TTL.
CREATE TABLE public.auth_replay (
  route text NOT NULL CHECK (route IN ('challenge','verify','enroll')),
  key_digest bytea NOT NULL,
  request_digest bytea NOT NULL,
  result_ciphertext bytea NOT NULL,
  owner_id uuid,
  session_id uuid,
  refresh_digest bytea,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
  PRIMARY KEY (route, key_digest),
  CHECK ((session_id IS NULL) = (refresh_digest IS NULL))
);
CREATE INDEX auth_replay_expiry ON public.auth_replay(expires_at);

-- Every auth table is RLS-protected; only the function owner has a policy.
ALTER TABLE public.account ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.account FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON public.account FOR SELECT TO mf_user_runtime
  USING (id = nullif(current_setting('app.owner_id', true), '')::uuid);
ALTER TABLE public.auth_challenge ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.auth_challenge FORCE ROW LEVEL SECURITY;
ALTER TABLE public.pending_enrollment ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.pending_enrollment FORCE ROW LEVEL SECURITY;
ALTER TABLE public.auth_replay ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.auth_replay FORCE ROW LEVEL SECURITY;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['account','device','auth_challenge','pending_enrollment',
    'auth_session','refresh_token_history','refresh_retry','terms_acceptance',
    'sync_owner_state','auth_replay'] LOOP
    EXECUTE format('CREATE POLICY fn_auth ON public.%I TO mf_fn_auth USING (true) WITH CHECK (true)', t);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON public.%I TO mf_fn_auth', t);
  END LOOP;
END $$;
GRANT USAGE ON SCHEMA public TO mf_fn_auth;

-- Challenge: identity cooldown and device hourly cap; a new challenge
-- invalidates earlier ones for the same identity. Never checks whether an
-- account exists, so the response cannot reveal it (AUTH-01).
CREATE FUNCTION public.auth_create_challenge(
  p_id uuid, p_email_digest bytea, p_email_ciphertext bytea, p_device uuid,
  p_code_digest bytea, p_ttl interval, p_cooldown interval, p_device_hourly int)
RETURNS TABLE(status text, expires_at timestamptz, retry_after int)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE last_at timestamptz; recent int;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended(encode(p_email_digest, 'hex'), 1));
  SELECT max(c.created_at) INTO last_at FROM public.auth_challenge c
    WHERE c.email_digest = p_email_digest;
  IF last_at IS NOT NULL AND last_at + p_cooldown > now() THEN
    RETURN QUERY SELECT 'throttled'::text, NULL::timestamptz,
      ceil(extract(epoch FROM last_at + p_cooldown - now()))::int;
    RETURN;
  END IF;
  SELECT count(*) INTO recent FROM public.auth_challenge c
    WHERE c.device_id = p_device AND c.created_at > now() - interval '1 hour';
  IF recent >= p_device_hourly THEN
    RETURN QUERY SELECT 'throttled'::text, NULL::timestamptz, 3600;
    RETURN;
  END IF;
  UPDATE public.auth_challenge c SET consumed_at = now()
    WHERE c.email_digest = p_email_digest AND c.consumed_at IS NULL;
  INSERT INTO public.auth_challenge(id, email_digest, email_ciphertext, device_id, code_digest, expires_at)
    VALUES (p_id, p_email_digest, p_email_ciphertext, p_device, p_code_digest, now() + p_ttl);
  RETURN QUERY SELECT 'ok'::text, now() + p_ttl, 0;
END $$;

-- Opens a refresh family for an active account on a non-revoked device.
CREATE FUNCTION public.auth_open_session(
  p_owner uuid, p_device uuid, p_session uuid, p_refresh_digest bytea,
  p_idle interval, p_absolute interval)
RETURNS TABLE(status text, idle_expires_at timestamptz, absolute_expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE revoked timestamptz; abs_at timestamptz := now() + p_absolute;
  idle_at timestamptz := least(now() + p_idle, now() + p_absolute);
BEGIN
  INSERT INTO public.device(owner_id, id) VALUES (p_owner, p_device)
    ON CONFLICT (owner_id, id) DO NOTHING;
  SELECT d.revoked_at INTO revoked FROM public.device d
    WHERE d.owner_id = p_owner AND d.id = p_device FOR UPDATE;
  IF revoked IS NOT NULL THEN
    RETURN QUERY SELECT 'device_revoked'::text, NULL::timestamptz, NULL::timestamptz;
    RETURN;
  END IF;
  INSERT INTO public.auth_session(owner_id, id, device_id, refresh_digest, issued_at,
      recent_auth_at, idle_expires_at, absolute_expires_at)
    VALUES (p_owner, p_session, p_device, p_refresh_digest, now(), now(), idle_at, abs_at);
  INSERT INTO public.refresh_token_history(digest, owner_id, session_id, issued_at)
    VALUES (p_refresh_digest, p_owner, p_session, now());
  RETURN QUERY SELECT 'ok'::text, idle_at, abs_at;
END $$;

-- Atomic verify-and-consume (AUTH-02..04). Existing active identity gets a
-- session; a new identity gets only a pending enrollment credential.
CREATE FUNCTION public.auth_verify_challenge(
  p_challenge uuid, p_code_digest bytea, p_device uuid, p_max_attempts int,
  p_session uuid, p_refresh_digest bytea, p_idle interval, p_absolute interval,
  p_pending uuid, p_credential_digest bytea, p_pending_ttl interval, p_terms text)
RETURNS TABLE(status text, account_id uuid, idle_expires_at timestamptz,
  absolute_expires_at timestamptz, pending_expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE c public.auth_challenge; a public.account; s record;
BEGIN
  SELECT * INTO c FROM public.auth_challenge WHERE id = p_challenge FOR UPDATE;
  IF NOT FOUND OR c.consumed_at IS NOT NULL OR c.expires_at <= now()
     OR c.device_id <> p_device OR c.attempts >= p_max_attempts THEN
    RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::timestamptz, NULL::timestamptz, NULL::timestamptz;
    RETURN;
  END IF;
  IF c.code_digest <> p_code_digest THEN
    UPDATE public.auth_challenge SET attempts = attempts + 1 WHERE id = p_challenge;
    RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::timestamptz, NULL::timestamptz, NULL::timestamptz;
    RETURN;
  END IF;
  UPDATE public.auth_challenge SET consumed_at = now() WHERE id = p_challenge;
  SELECT * INTO a FROM public.account WHERE email_digest = c.email_digest FOR UPDATE;
  IF FOUND THEN
    IF a.status <> 'active' THEN
      RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::timestamptz, NULL::timestamptz, NULL::timestamptz;
      RETURN;
    END IF;
    SELECT * INTO s FROM public.auth_open_session(a.id, p_device, p_session, p_refresh_digest, p_idle, p_absolute);
    IF s.status <> 'ok' THEN
      RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::timestamptz, NULL::timestamptz, NULL::timestamptz;
      RETURN;
    END IF;
    RETURN QUERY SELECT 'session'::text, a.id, s.idle_expires_at, s.absolute_expires_at, NULL::timestamptz;
    RETURN;
  END IF;
  INSERT INTO public.pending_enrollment(id, credential_digest, email_digest, email_ciphertext,
      device_id, terms_version, expires_at)
    VALUES (p_pending, p_credential_digest, c.email_digest, c.email_ciphertext, p_device,
      p_terms, now() + p_pending_ttl);
  RETURN QUERY SELECT 'pending'::text, NULL::uuid, NULL::timestamptz, NULL::timestamptz, now() + p_pending_ttl;
END $$;

-- Explicit cloud enrollment (AUTH-19..23): one transaction creates account,
-- device, feed state, terms acceptance and session. No optional consent.
CREATE FUNCTION public.auth_enroll(
  p_credential_digest bytea, p_device uuid, p_current_terms text, p_accepted_terms text,
  p_account uuid, p_session uuid, p_refresh_digest bytea, p_idle interval, p_absolute interval)
RETURNS TABLE(status text, account_id uuid, idle_expires_at timestamptz, absolute_expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE pe public.pending_enrollment; ident bytea; s record;
BEGIN
  SELECT p.email_digest INTO ident FROM public.pending_enrollment p
    WHERE p.credential_digest = p_credential_digest;
  IF NOT FOUND THEN
    RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::timestamptz, NULL::timestamptz;
    RETURN;
  END IF;
  -- Serialize by identity, then lock the credential (doc 51).
  PERFORM pg_advisory_xact_lock(hashtextextended(encode(ident, 'hex'), 1));
  SELECT * INTO pe FROM public.pending_enrollment
    WHERE credential_digest = p_credential_digest FOR UPDATE;
  IF pe.consumed_at IS NOT NULL OR pe.expires_at <= now() OR pe.device_id <> p_device THEN
    RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::timestamptz, NULL::timestamptz;
    RETURN;
  END IF;
  IF p_accepted_terms <> p_current_terms OR pe.terms_version <> p_current_terms THEN
    RETURN QUERY SELECT 'stale_terms'::text, NULL::uuid, NULL::timestamptz, NULL::timestamptz;
    RETURN;
  END IF;
  IF EXISTS (SELECT 1 FROM public.account WHERE email_digest = pe.email_digest) THEN
    -- Another enrollment won, or the identity is being deleted: never merge.
    RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::timestamptz, NULL::timestamptz;
    RETURN;
  END IF;
  UPDATE public.pending_enrollment SET consumed_at = now() WHERE id = pe.id;
  INSERT INTO public.account(id, status, email_digest, email_ciphertext)
    VALUES (p_account, 'active', pe.email_digest, pe.email_ciphertext);
  INSERT INTO public.sync_owner_state(owner_id, retention_floor) VALUES (p_account, 0);
  INSERT INTO public.terms_acceptance(owner_id, terms_version) VALUES (p_account, p_accepted_terms);
  SELECT * INTO s FROM public.auth_open_session(p_account, p_device, p_session, p_refresh_digest, p_idle, p_absolute);
  RETURN QUERY SELECT 'session'::text, p_account, s.idle_expires_at, s.absolute_expires_at;
END $$;

-- Refresh rotation with exact-retry replay and reuse detection (PF-25..31).
-- Revocation is committed by returning normally, never by raising.
CREATE FUNCTION public.auth_rotate(
  p_old_digest bytea, p_device uuid, p_new_digest bytea, p_operation_digest bytea,
  p_request_digest bytea, p_result_ciphertext bytea, p_idle interval, p_retry_window interval)
RETURNS TABLE(status text, owner_id uuid, session_id uuid, idle_expires_at timestamptz,
  absolute_expires_at timestamptz, replay_ciphertext bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_owner uuid; v_session uuid; a public.account; d public.device; s public.auth_session;
  r public.refresh_retry; current boolean;
BEGIN
  SELECT x.owner_id, x.id INTO v_owner, v_session FROM public.auth_session x
    WHERE x.refresh_digest = p_old_digest;
  IF NOT FOUND THEN
    SELECT h.owner_id, h.session_id INTO v_owner, v_session FROM public.refresh_token_history h
      WHERE h.digest = p_old_digest;
    IF NOT FOUND THEN
      RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::uuid, NULL::timestamptz, NULL::timestamptz, NULL::bytea;
      RETURN;
    END IF;
  END IF;
  -- Lock order: account, device, session (doc 51).
  SELECT * INTO a FROM public.account WHERE id = v_owner FOR UPDATE;
  SELECT * INTO s FROM public.auth_session x WHERE x.owner_id = v_owner AND x.id = v_session;
  SELECT * INTO d FROM public.device WHERE device.owner_id = v_owner AND id = s.device_id FOR UPDATE;
  SELECT * INTO s FROM public.auth_session x WHERE x.owner_id = v_owner AND x.id = v_session FOR UPDATE;
  IF s.device_id <> p_device THEN
    -- Wrong device: generic rejection, unrelated family untouched (PF-31).
    RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::uuid, NULL::timestamptz, NULL::timestamptz, NULL::bytea;
    RETURN;
  END IF;
  IF a.status <> 'active' OR d.revoked_at IS NOT NULL OR s.revoked_at IS NOT NULL
     OR s.idle_expires_at <= now() OR s.absolute_expires_at <= now() THEN
    RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::uuid, NULL::timestamptz, NULL::timestamptz, NULL::bytea;
    RETURN;
  END IF;
  current := s.refresh_digest = p_old_digest;
  IF current THEN
    UPDATE public.refresh_token_history SET consumed_at = now() WHERE digest = p_old_digest;
    INSERT INTO public.refresh_token_history(digest, owner_id, session_id, issued_at)
      VALUES (p_new_digest, v_owner, v_session, now());
    UPDATE public.auth_session x SET refresh_digest = p_new_digest,
        idle_expires_at = least(now() + p_idle, x.absolute_expires_at)
      WHERE x.owner_id = v_owner AND x.id = v_session
      RETURNING * INTO s;
    DELETE FROM public.refresh_retry x WHERE x.owner_id = v_owner AND x.session_id = v_session;
    INSERT INTO public.refresh_retry(owner_id, session_id, operation_key_digest, request_digest,
        consumed_digest, result_refresh_digest, result_ciphertext, key_version, created_at, expires_at)
      VALUES (v_owner, v_session, p_operation_digest, p_request_digest, p_old_digest,
        p_new_digest, p_result_ciphertext, 1, now(), now() + p_retry_window);
    RETURN QUERY SELECT 'rotated'::text, v_owner, v_session, s.idle_expires_at, s.absolute_expires_at, NULL::bytea;
    RETURN;
  END IF;
  SELECT * INTO r FROM public.refresh_retry x
    WHERE x.owner_id = v_owner AND x.session_id = v_session AND x.consumed_digest = p_old_digest;
  IF FOUND AND r.operation_key_digest = p_operation_digest AND r.request_digest = p_request_digest
     AND r.expires_at > now() AND r.result_refresh_digest = s.refresh_digest THEN
    RETURN QUERY SELECT 'replay'::text, v_owner, v_session, s.idle_expires_at, s.absolute_expires_at, r.result_ciphertext;
    RETURN;
  END IF;
  -- Reuse of a consumed token outside an exact retry: revoke the family.
  UPDATE public.auth_session x SET revoked_at = now() WHERE x.owner_id = v_owner AND x.id = v_session;
  UPDATE public.refresh_token_history h SET revoked_at = now()
    WHERE h.owner_id = v_owner AND h.session_id = v_session AND h.revoked_at IS NULL;
  DELETE FROM public.refresh_retry x WHERE x.owner_id = v_owner AND x.session_id = v_session;
  RETURN QUERY SELECT 'reuse_revoked'::text, NULL::uuid, NULL::uuid, NULL::timestamptz, NULL::timestamptz, NULL::bytea;
END $$;

-- Session status for every authenticated request; owner derives from the
-- session, never from caller input.
CREATE FUNCTION public.auth_session_check(p_session uuid, p_device uuid)
RETURNS TABLE(owner_id uuid, recent_auth_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT s.owner_id, s.recent_auth_at
  FROM public.auth_session s
  JOIN public.account a ON a.id = s.owner_id
  JOIN public.device d ON d.owner_id = s.owner_id AND d.id = s.device_id
  WHERE s.id = p_session AND s.device_id = p_device AND s.revoked_at IS NULL
    AND s.idle_expires_at > now() AND s.absolute_expires_at > now()
    AND a.status = 'active' AND d.revoked_at IS NULL
$$;

CREATE FUNCTION public.auth_logout(p_session uuid, p_device uuid)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_owner uuid;
BEGIN
  SELECT c.owner_id INTO v_owner FROM public.auth_session_check(p_session, p_device) c;
  IF v_owner IS NULL THEN RETURN false; END IF;
  UPDATE public.auth_session SET revoked_at = now()
    WHERE owner_id = v_owner AND id = p_session AND revoked_at IS NULL;
  DELETE FROM public.refresh_retry WHERE owner_id = v_owner AND session_id = p_session;
  RETURN true;
END $$;

CREATE FUNCTION public.auth_list_sessions(p_session uuid, p_device uuid)
RETURNS TABLE(id uuid, device_id uuid, created_at timestamptz, expires_at timestamptz, current boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT s.id, s.device_id, s.issued_at, s.idle_expires_at, s.id = p_session
  FROM public.auth_session s
  WHERE s.owner_id = (SELECT c.owner_id FROM public.auth_session_check(p_session, p_device) c)
    AND s.revoked_at IS NULL AND s.idle_expires_at > now() AND s.absolute_expires_at > now()
  ORDER BY s.issued_at
$$;

-- Remote revocation needs recent authentication (<= p_recent).
CREATE FUNCTION public.auth_revoke_session(p_session uuid, p_device uuid, p_target uuid, p_recent interval)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE c record; n int;
BEGIN
  SELECT * INTO c FROM public.auth_session_check(p_session, p_device);
  IF c.owner_id IS NULL THEN RETURN 'invalid'; END IF;
  IF c.recent_auth_at + p_recent < now() THEN RETURN 'recent_auth_required'; END IF;
  UPDATE public.auth_session SET revoked_at = now()
    WHERE owner_id = c.owner_id AND id = p_target AND revoked_at IS NULL;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n = 0 THEN RETURN 'not_found'; END IF;
  DELETE FROM public.refresh_retry WHERE owner_id = c.owner_id AND session_id = p_target;
  RETURN 'ok';
END $$;

-- Exact retry of challenge/verify/enroll. A token-bearing result is only
-- replayed while its session is active and its refresh token is current.
CREATE FUNCTION public.auth_replay_get(p_route text, p_key_digest bytea, p_request_digest bytea)
RETURNS TABLE(status text, result_ciphertext bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE r public.auth_replay;
BEGIN
  SELECT * INTO r FROM public.auth_replay x
    WHERE x.route = p_route AND x.key_digest = p_key_digest AND x.expires_at > now();
  IF NOT FOUND THEN RETURN QUERY SELECT 'miss'::text, NULL::bytea; RETURN; END IF;
  IF r.request_digest <> p_request_digest THEN
    RETURN QUERY SELECT 'mismatch'::text, NULL::bytea; RETURN;
  END IF;
  IF r.session_id IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM public.auth_session s JOIN public.account a ON a.id = s.owner_id
      WHERE s.owner_id = r.owner_id AND s.id = r.session_id AND s.revoked_at IS NULL
        AND s.refresh_digest = r.refresh_digest AND a.status = 'active'
        AND s.idle_expires_at > now()) THEN
    RETURN QUERY SELECT 'stale'::text, NULL::bytea; RETURN;
  END IF;
  RETURN QUERY SELECT 'hit'::text, r.result_ciphertext;
END $$;

CREATE FUNCTION public.auth_replay_put(
  p_route text, p_key_digest bytea, p_request_digest bytea, p_result_ciphertext bytea,
  p_owner uuid, p_session uuid, p_refresh_digest bytea, p_ttl interval)
RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  INSERT INTO public.auth_replay(route, key_digest, request_digest, result_ciphertext,
      owner_id, session_id, refresh_digest, expires_at)
    VALUES (p_route, p_key_digest, p_request_digest, p_result_ciphertext,
      p_owner, p_session, p_refresh_digest, now() + p_ttl)
  ON CONFLICT (route, key_digest) DO UPDATE SET request_digest = EXCLUDED.request_digest,
    result_ciphertext = EXCLUDED.result_ciphertext, owner_id = EXCLUDED.owner_id,
    session_id = EXCLUDED.session_id, refresh_digest = EXCLUDED.refresh_digest,
    created_at = now(), expires_at = EXCLUDED.expires_at
  WHERE public.auth_replay.expires_at <= now()
$$;

-- Ownership and explicit EXECUTE only; nothing for PUBLIC (PF-12, PRIV-05).
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
  public.auth_create_challenge(uuid, bytea, bytea, uuid, bytea, interval, interval, int),
  public.auth_verify_challenge(uuid, bytea, uuid, int, uuid, bytea, interval, interval, uuid, bytea, interval, text),
  public.auth_enroll(bytea, uuid, text, text, uuid, uuid, bytea, interval, interval),
  public.auth_rotate(bytea, uuid, bytea, bytea, bytea, bytea, interval, interval),
  public.auth_session_check(uuid, uuid),
  public.auth_logout(uuid, uuid),
  public.auth_list_sessions(uuid, uuid),
  public.auth_revoke_session(uuid, uuid, uuid, interval),
  public.auth_replay_get(text, bytea, bytea),
  public.auth_replay_put(text, bytea, bytea, bytea, uuid, uuid, bytea, interval)
TO mf_auth_service;
-- Changing owner needs CREATE on the schema at that moment only.
GRANT CREATE ON SCHEMA public TO mf_fn_auth;
DO $$
DECLARE f regprocedure;
BEGIN
  FOR f IN SELECT p.oid::regprocedure FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public' AND p.proname LIKE 'auth\_%' LOOP
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('ALTER FUNCTION %s OWNER TO mf_fn_auth', f);
  END LOOP;
END $$;
REVOKE CREATE ON SCHEMA public FROM mf_fn_auth;
GRANT USAGE ON SCHEMA public TO mf_auth_service;
