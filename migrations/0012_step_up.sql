-- 0012: C65 step-up on the user API. A signed-in session asks for an e-mail
-- code to its own account and, with it, renews recent authentication for
-- that session only, instead of a new sign-in (docs 27, 37).
ALTER TABLE public.auth_challenge
  ADD COLUMN purpose text NOT NULL DEFAULT 'sign_in' CHECK (purpose IN ('sign_in','step_up')),
  ADD COLUMN session_id uuid,
  ADD CONSTRAINT auth_challenge_step_up_session CHECK ((purpose = 'step_up') = (session_id IS NOT NULL));

-- Functions are replaced and created as their owner, as in 0011.
GRANT CREATE ON SCHEMA public TO mf_fn_auth;
SET ROLE mf_fn_auth;

-- A step-up code never opens a session.
CREATE OR REPLACE FUNCTION public.auth_verify_challenge(
  p_challenge uuid, p_code_digest bytea, p_device uuid, p_max_attempts int,
  p_session uuid, p_refresh_digest bytea, p_idle interval, p_absolute interval,
  p_pending uuid, p_credential_digest bytea, p_pending_ttl interval, p_terms text)
RETURNS TABLE(status text, account_id uuid, idle_expires_at timestamptz,
  absolute_expires_at timestamptz, pending_expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE c public.auth_challenge; a public.account; s record;
BEGIN
  SELECT * INTO c FROM public.auth_challenge WHERE id = p_challenge FOR UPDATE;
  IF NOT FOUND OR c.purpose <> 'sign_in' OR c.consumed_at IS NOT NULL OR c.expires_at <= now()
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

-- Same identity cooldown and device cap as sign-in (it shares the mailbox);
-- the address comes from the session's own account, never from the caller.
CREATE FUNCTION public.auth_step_up_challenge(
  p_session uuid, p_device uuid, p_id uuid, p_code_digest bytea,
  p_ttl interval, p_cooldown interval, p_device_hourly int)
RETURNS TABLE(status text, email_ciphertext bytea, expires_at timestamptz, retry_after int)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE s record; a public.account; r record;
BEGIN
  SELECT * INTO s FROM public.auth_session_check(p_session, p_device);
  IF s.owner_id IS NULL THEN
    RETURN QUERY SELECT 'invalid'::text, NULL::bytea, NULL::timestamptz, 0; RETURN;
  END IF;
  SELECT * INTO a FROM public.account WHERE id = s.owner_id;
  SELECT * INTO r FROM public.auth_create_challenge(p_id, a.email_digest, a.email_ciphertext,
    p_device, p_code_digest, p_ttl, p_cooldown, p_device_hourly);
  IF r.status <> 'ok' THEN
    RETURN QUERY SELECT r.status, NULL::bytea, NULL::timestamptz, r.retry_after; RETURN;
  END IF;
  UPDATE public.auth_challenge SET purpose = 'step_up', session_id = p_session WHERE id = p_id;
  RETURN QUERY SELECT 'ok'::text, a.email_ciphertext, r.expires_at, 0;
END $$;

-- Verify-and-consume for the same session and device; renews
-- recent_auth_at of that session only.
CREATE FUNCTION public.auth_step_up_verify(
  p_session uuid, p_device uuid, p_challenge uuid, p_code_digest bytea, p_max_attempts int)
RETURNS TABLE(status text, recent_auth_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE s record; c public.auth_challenge;
BEGIN
  SELECT * INTO s FROM public.auth_session_check(p_session, p_device);
  IF s.owner_id IS NULL THEN
    RETURN QUERY SELECT 'unauthenticated'::text, NULL::timestamptz; RETURN;
  END IF;
  SELECT * INTO c FROM public.auth_challenge WHERE id = p_challenge FOR UPDATE;
  IF NOT FOUND OR c.purpose <> 'step_up' OR c.session_id <> p_session
     OR c.consumed_at IS NOT NULL OR c.expires_at <= now()
     OR c.device_id <> p_device OR c.attempts >= p_max_attempts THEN
    RETURN QUERY SELECT 'invalid'::text, NULL::timestamptz; RETURN;
  END IF;
  IF c.code_digest <> p_code_digest THEN
    UPDATE public.auth_challenge SET attempts = attempts + 1 WHERE id = p_challenge;
    RETURN QUERY SELECT 'invalid'::text, NULL::timestamptz; RETURN;
  END IF;
  UPDATE public.auth_challenge SET consumed_at = now() WHERE id = p_challenge;
  UPDATE public.auth_session SET recent_auth_at = now()
    WHERE owner_id = s.owner_id AND id = p_session;
  RETURN QUERY SELECT 'ok'::text, now();
END $$;

REVOKE ALL ON FUNCTION public.auth_step_up_challenge(uuid, uuid, uuid, bytea, interval, interval, int) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.auth_step_up_verify(uuid, uuid, uuid, bytea, int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
  public.auth_step_up_challenge(uuid, uuid, uuid, bytea, interval, interval, int),
  public.auth_step_up_verify(uuid, uuid, uuid, bytea, int)
TO mf_auth_service;
RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM mf_fn_auth;
