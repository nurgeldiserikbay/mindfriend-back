-- Cluster roles for development and CI. Production login provisioning is
-- external (doc 34): run the equivalent with secrets from the secret manager.
-- Usage (superuser): psql -v migrator_pw=... -v api_user_pw=... -v api_auth_pw=... \
--   -v export_worker_pw=... -v deletion_worker_pw=... -v catalog_import_pw=... -f db/roles.sql
\set ON_ERROR_STOP on
SELECT format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS', r)
FROM unnest(ARRAY['mf_user_runtime','mf_auth_service','mf_export_worker','mf_deletion_worker','mf_fn_auth','mf_fn_export','mf_fn_deletion','mf_content_publisher']) r
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) \gexec

SELECT 'CREATE ROLE mf_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mf_migrator') \gexec
SELECT 'CREATE ROLE mf_api_user LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS IN ROLE mf_user_runtime'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mf_api_user') \gexec
SELECT 'CREATE ROLE mf_api_auth LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS IN ROLE mf_auth_service'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mf_api_auth') \gexec
SELECT 'CREATE ROLE mf_worker_export LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS IN ROLE mf_export_worker'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mf_worker_export') \gexec
SELECT 'CREATE ROLE mf_worker_deletion LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS IN ROLE mf_deletion_worker'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mf_worker_deletion') \gexec

SELECT 'CREATE ROLE mf_catalog_import LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS IN ROLE mf_content_publisher'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mf_catalog_import') \gexec

ALTER ROLE mf_migrator PASSWORD :'migrator_pw';
ALTER ROLE mf_api_user PASSWORD :'api_user_pw';
ALTER ROLE mf_api_auth PASSWORD :'api_auth_pw';
ALTER ROLE mf_worker_export PASSWORD :'export_worker_pw';
ALTER ROLE mf_worker_deletion PASSWORD :'deletion_worker_pw';
ALTER ROLE mf_catalog_import PASSWORD :'catalog_import_pw';
-- The migrator creates functions owned by the function-owner role.
GRANT mf_fn_auth, mf_fn_export, mf_fn_deletion TO mf_migrator WITH INHERIT FALSE, SET TRUE;
