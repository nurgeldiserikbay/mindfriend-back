-- Cluster roles for the separate deletion ledger database (C68). Production
-- provisioning is external (doc 34): run the equivalent with secrets from
-- the secret manager, on the ledger's own server.
-- Usage (superuser): psql -v ledger_migrator_pw=... -v ledger_writer_pw=... \
--   -v ledger_pruner_pw=... -f db/ledger-roles.sql
\set ON_ERROR_STOP on
SELECT 'CREATE ROLE mf_ledger_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mf_ledger_migrator') \gexec
SELECT 'CREATE ROLE mf_ledger_writer LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mf_ledger_writer') \gexec
-- Removes entries past retain_until behind a checkpoint (migration 0002).
SELECT 'CREATE ROLE mf_ledger_pruner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mf_ledger_pruner') \gexec
ALTER ROLE mf_ledger_migrator PASSWORD :'ledger_migrator_pw';
ALTER ROLE mf_ledger_writer PASSWORD :'ledger_writer_pw';
ALTER ROLE mf_ledger_pruner PASSWORD :'ledger_pruner_pw';
