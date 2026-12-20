-- Run as database administrator after provider roles exist. Passwords are supplied by deployment custody.
-- psql reads the variables from environment; never pass them as command-line arguments.
\set ON_ERROR_STOP on
\getenv admin_password IDENTITY_ADMIN_RUNTIME_PASSWORD
\getenv auth_password IDENTITY_OPERATOR_AUTH_PASSWORD
\if :{?admin_password}
\else
  \echo Missing IDENTITY_ADMIN_RUNTIME_PASSWORD
  SELECT 1/0 AS deployment_guard_failed;
\endif
\if :{?auth_password}
\else
  \echo Missing IDENTITY_OPERATOR_AUTH_PASSWORD
  SELECT 1/0 AS deployment_guard_failed;
\endif
BEGIN;
SELECT format('CREATE ROLE identity_admin_runtime LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT', :'admin_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='identity_admin_runtime') \gexec
SELECT format('CREATE ROLE identity_operator_auth LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT', :'auth_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='identity_operator_auth') \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO identity_admin_runtime, identity_operator_auth', current_database()) \gexec
COMMIT;
\unset admin_password
\unset auth_password
