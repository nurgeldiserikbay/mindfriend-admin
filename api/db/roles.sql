-- Cluster roles for development and CI of the admin database (ADR-04: separate
-- identity and database from the user API). Production logins come from the
-- secret manager (doc 34).
-- Usage (superuser): psql -v migrator_pw=... -v api_pw=... -f db/roles.sql
\set ON_ERROR_STOP on
SELECT 'CREATE ROLE mfa_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mfa_runtime') \gexec
SELECT 'CREATE ROLE mfa_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mfa_migrator') \gexec
SELECT 'CREATE ROLE mfa_api LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS IN ROLE mfa_runtime'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mfa_api') \gexec
ALTER ROLE mfa_migrator PASSWORD :'migrator_pw';
ALTER ROLE mfa_api PASSWORD :'api_pw';
