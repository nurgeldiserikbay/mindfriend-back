-- C68 (owner decision 2026-12-03): the deletion ledger lives in its own
-- Postgres database, separate from the main one, so a restored main backup
-- can be brought up to date from it (doc 53). Append-only: the writer role
-- may only read and insert; updates, deletes and truncation are refused
-- even for the owner. No e-mail, no content (doc 50).
CREATE TABLE public.deletion_ledger_entry (
  seq bigint PRIMARY KEY CHECK (seq > 0),
  owner_id uuid NOT NULL UNIQUE,
  requested_at text NOT NULL CHECK (length(requested_at) BETWEEN 20 AND 40),
  retain_until text NOT NULL CHECK (length(retain_until) BETWEEN 20 AND 40),
  prev text NOT NULL CHECK (length(prev) <= 64),
  mac text NOT NULL CHECK (mac ~ '^[A-Za-z0-9_-]{43}$'),
  written_at timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION public.deletion_ledger_append_only() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  RAISE EXCEPTION 'deletion ledger is append-only' USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER deletion_ledger_no_change BEFORE UPDATE OR DELETE ON public.deletion_ledger_entry
  FOR EACH ROW EXECUTE FUNCTION public.deletion_ledger_append_only();
CREATE TRIGGER deletion_ledger_no_truncate BEFORE TRUNCATE ON public.deletion_ledger_entry
  FOR EACH STATEMENT EXECUTE FUNCTION public.deletion_ledger_append_only();

REVOKE ALL ON public.deletion_ledger_entry FROM PUBLIC;
REVOKE ALL ON FUNCTION public.deletion_ledger_append_only() FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO mf_ledger_writer;
GRANT SELECT, INSERT ON public.deletion_ledger_entry TO mf_ledger_writer;
