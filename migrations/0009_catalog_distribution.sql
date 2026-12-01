-- 0009: signed catalog distribution (ADR-14, docs 17, 29, 33 SEC07; S5-02b).
-- The content publisher login imports releases produced by the admin
-- service after verifying their signature; the API serves the latest one
-- byte-exact. Catalog data is public: approved content metadata only.
CREATE TABLE public.catalog_release (
  sequence bigint PRIMARY KEY CHECK (sequence > 0),
  body text NOT NULL,
  signature text NOT NULL CHECK (signature ~ '^[A-Za-z0-9_-]{86}$'),
  key_id text NOT NULL CHECK (key_id ~ '^[a-z0-9-]{1,64}$'),
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  imported_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.program_version ADD COLUMN title text;
ALTER TABLE public.program_version ADD COLUMN catalog_sequence bigint;

GRANT SELECT ON public.catalog_release TO mf_user_runtime;
GRANT SELECT, INSERT ON public.catalog_release TO mf_content_publisher;
GRANT SELECT, INSERT, UPDATE ON public.program_version, public.program_card TO mf_content_publisher;
GRANT USAGE ON SCHEMA public TO mf_content_publisher;
