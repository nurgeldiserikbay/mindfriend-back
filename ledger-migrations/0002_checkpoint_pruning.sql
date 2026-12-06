-- 0002: pruning behind a chain checkpoint (doc 50: the ledger is kept until
-- every affected backup has expired, then removed; doc 53). A checkpoint
-- records the sequence and MAC of the last entry it covers; the remaining
-- chain starts from it, so removing the covered prefix leaves a verifiable
-- ledger. Checkpoints hold no personal data, chain to each other and are
-- never removed. Only the pruner role may delete, and only entries that a
-- checkpoint covers and whose retain_until has passed; nobody may update.
CREATE TABLE public.deletion_ledger_checkpoint (
  n bigint PRIMARY KEY CHECK (n > 0),
  through_seq bigint NOT NULL UNIQUE CHECK (through_seq > 0),
  through_mac text NOT NULL CHECK (through_mac ~ '^[A-Za-z0-9_-]{43}$'),
  prev text NOT NULL CHECK (length(prev) <= 64),
  mac text NOT NULL CHECK (mac ~ '^[A-Za-z0-9_-]{43}$'),
  written_at timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER deletion_ledger_checkpoint_no_change BEFORE UPDATE OR DELETE ON public.deletion_ledger_checkpoint
  FOR EACH ROW EXECUTE FUNCTION public.deletion_ledger_append_only();
CREATE TRIGGER deletion_ledger_checkpoint_no_truncate BEFORE TRUNCATE ON public.deletion_ledger_checkpoint
  FOR EACH STATEMENT EXECUTE FUNCTION public.deletion_ledger_append_only();

-- A checkpoint must anchor on an existing entry and move forward.
CREATE FUNCTION public.deletion_ledger_checkpoint_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.deletion_ledger_entry
                  WHERE seq = NEW.through_seq AND mac = NEW.through_mac) THEN
    RAISE EXCEPTION 'checkpoint must anchor on an existing entry' USING ERRCODE = 'check_violation';
  END IF;
  IF EXISTS (SELECT 1 FROM public.deletion_ledger_checkpoint
              WHERE n >= NEW.n OR through_seq >= NEW.through_seq) THEN
    RAISE EXCEPTION 'checkpoint must move forward' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER deletion_ledger_checkpoint_forward BEFORE INSERT ON public.deletion_ledger_checkpoint
  FOR EACH ROW EXECUTE FUNCTION public.deletion_ledger_checkpoint_guard();

-- Entries: updates stay refused for everyone; a delete passes only for an
-- entry covered by a checkpoint and past its retain_until.
CREATE FUNCTION public.deletion_ledger_prune_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF OLD.retain_until::timestamptz < now()
     AND EXISTS (SELECT 1 FROM public.deletion_ledger_checkpoint WHERE through_seq >= OLD.seq) THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'deletion ledger is append-only' USING ERRCODE = 'insufficient_privilege';
END $$;
DROP TRIGGER deletion_ledger_no_change ON public.deletion_ledger_entry;
CREATE TRIGGER deletion_ledger_no_update BEFORE UPDATE ON public.deletion_ledger_entry
  FOR EACH ROW EXECUTE FUNCTION public.deletion_ledger_append_only();
CREATE TRIGGER deletion_ledger_prune_only BEFORE DELETE ON public.deletion_ledger_entry
  FOR EACH ROW EXECUTE FUNCTION public.deletion_ledger_prune_guard();

REVOKE ALL ON public.deletion_ledger_checkpoint FROM PUBLIC;
REVOKE ALL ON FUNCTION public.deletion_ledger_checkpoint_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.deletion_ledger_prune_guard() FROM PUBLIC;
GRANT SELECT ON public.deletion_ledger_checkpoint TO mf_ledger_writer;
GRANT USAGE ON SCHEMA public TO mf_ledger_pruner;
GRANT SELECT, DELETE ON public.deletion_ledger_entry TO mf_ledger_pruner;
GRANT SELECT, INSERT ON public.deletion_ledger_checkpoint TO mf_ledger_pruner;
