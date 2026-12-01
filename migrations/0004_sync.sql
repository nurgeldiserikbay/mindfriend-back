-- 0004: consent endpoint and change feed (docs 26, 46; S4-02).
-- Consent rows get a stable id so they can appear in the change feed and in
-- Ack responses (contract gap C34).
ALTER TABLE public.consent ADD COLUMN id uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE;
-- Feed reads per owner in cursor order.
CREATE INDEX sync_change_owner_cursor ON public.sync_change(owner_id, cursor);
