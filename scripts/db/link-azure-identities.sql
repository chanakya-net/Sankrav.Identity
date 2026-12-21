-- Create the Identity database roles for Azure, each linked to the managed identity that uses it. No role gets a password.
-- Run with psql on the "postgres" database as the server's Microsoft Entra administrator, and pass the object
-- (principal) IDs from `tofu -chdir=infra/azure/envs/dev output database_logins`:
--   -v deployer_oid=... -v host_oid=... -v worker_oid=... -f scripts/db/link-azure-identities.sql
-- Safe to repeat. Afterwards the migration job creates the tables and applies the runtime grants.

\set ON_ERROR_STOP on

BEGIN;

DO $$
BEGIN
  IF current_database() <> 'postgres' THEN
    RAISE EXCEPTION 'Start in the postgres database';
  END IF;
  IF NOT EXISTS (SELECT FROM pg_database WHERE datname = 'sankrav_identity') THEN
    RAISE EXCEPTION 'Database sankrav_identity is missing: create the server with OpenTofu first';
  END IF;
END $$;

SELECT pg_advisory_xact_lock(hashtext('sankrav.identity.database-roles'));

CREATE TEMP TABLE desired_roles (role_name name PRIMARY KEY, object_id uuid NOT NULL UNIQUE) ON COMMIT DROP;
INSERT INTO desired_roles VALUES
  ('identity_deployer', :'deployer_oid'),
  ('identity_host_runtime', :'host_oid'),
  ('identity_worker_runtime', :'worker_oid');

SELECT format(
  'SELECT * FROM pg_catalog.pgaadauth_create_principal_with_oid(%L, %L, %L, false, false)',
  role_name, object_id, 'service'
)
FROM desired_roles AS desired
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = desired.role_name)
\gexec

-- The grants script needs this read-only reporting role. Nobody can log in with it.
SELECT 'CREATE ROLE identity_readonly_ops NOLOGIN'
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'identity_readonly_ops')
\gexec

-- A role that already existed must belong to the intended identity and hold no special powers.
DO $$
BEGIN
  IF EXISTS (
    SELECT FROM desired_roles AS desired
    LEFT JOIN pg_catalog.pgaadauth_list_principals(false) AS principal
      ON principal.rolname = desired.role_name
      AND principal.objectid = desired.object_id::text
      AND principal.principaltype = 'service'
      AND principal.isadmin = 0
    LEFT JOIN pg_roles AS db_role ON db_role.rolname = desired.role_name
    WHERE principal.rolname IS NULL OR NOT db_role.rolcanlogin
      OR db_role.rolsuper OR db_role.rolcreatedb OR db_role.rolcreaterole OR db_role.rolbypassrls OR db_role.rolreplication
      OR EXISTS (SELECT FROM pg_auth_members WHERE member = db_role.oid)
  ) THEN
    RAISE EXCEPTION 'Unexpected identity link or role privileges';
  END IF;
END $$;

-- The deployer owns the database, and through it the public schema, so migrations need no administrator.
-- Only the first run hands it over: afterwards the administrator no longer controls the database's grants.
SELECT pg_get_userbyid(datdba) <> 'identity_deployer' AS needs_handover,
       NOT pg_has_role(current_user, 'identity_deployer', 'SET') AS needs_set
FROM pg_database
WHERE datname = 'sankrav_identity' \gset
\if :needs_handover
  REVOKE CONNECT, TEMPORARY ON DATABASE sankrav_identity FROM PUBLIC;
  GRANT CONNECT ON DATABASE sankrav_identity TO identity_host_runtime, identity_worker_runtime, identity_readonly_ops;
  \if :needs_set
    GRANT identity_deployer TO CURRENT_USER WITH INHERIT FALSE, SET TRUE;
  \endif
  ALTER DATABASE sankrav_identity OWNER TO identity_deployer;
  \if :needs_set
    REVOKE identity_deployer FROM CURRENT_USER GRANTED BY CURRENT_USER;
  \endif
\endif

COMMIT;

\echo 'Expect three linked roles, all able to connect:'
SELECT rolname, objectid, has_database_privilege(rolname, 'sankrav_identity', 'CONNECT') AS can_connect
FROM pg_catalog.pgaadauth_list_principals(false)
WHERE rolname LIKE 'identity\_%'
ORDER BY rolname;
