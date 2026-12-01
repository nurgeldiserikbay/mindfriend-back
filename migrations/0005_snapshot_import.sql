-- 0005: server snapshots and guest import (docs 38, 46; S4-02b).
-- Snapshot also binds the diary consent revision: a change to either purpose
-- invalidates it (doc 46 Server snapshot persistence).
ALTER TABLE public.sync_snapshot ADD COLUMN diary_revision bigint NOT NULL DEFAULT 0
  CHECK (diary_revision >= 0);
-- Import selection is recorded so an exact commit retry can be recognised.
ALTER TABLE public.import_preview
  ADD COLUMN created_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN conflicting boolean NOT NULL DEFAULT false;

-- Owner-scoped runtime access under FORCE RLS. Doc 46 asks for scoped
-- snapshot functions before direct grants; RLS keeps rows owner-bound and
-- the review item stays open (docs/s4-02-sync.md).
GRANT SELECT, INSERT, DELETE ON public.sync_snapshot, public.sync_snapshot_item TO mf_user_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.import_preview TO mf_user_runtime;
GRANT SELECT, INSERT ON public.import_provenance TO mf_user_runtime;
